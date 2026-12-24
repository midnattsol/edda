//! `AdapterRegistry`: tracks registered external agent adapters, active sessions,
//! honest `ExecutionCoverage` snapshots, request deadlines, and bounded backpressure.

mod session;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    CoverageChangeEvent, CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionHookKind,
    ExecutionSessionId, SessionCoverageSnapshot,
};
use edda_security_core::identity::ExecutionIdentity;
use edda_security_core::scopes::{HostApplicationId, ScopeRef};
use serde::{Deserialize, Serialize};

use crate::manifest::PluginKind;
use crate::rpc::{
    AgentRegisterParams, AgentRegisterResult, AgentSessionAction, AgentSessionParams,
    AgentSessionResult,
};

pub const DEFAULT_ADAPTER_MAX_CONCURRENT_REQUESTS: usize = 16;
pub const DEFAULT_ADAPTER_REQUEST_DEADLINE: Duration = Duration::from_millis(1_500);
pub const DEFAULT_ADAPTER_CRASH_WINDOW: Duration = Duration::from_secs(30);
pub const DEFAULT_ADAPTER_MAX_CRASHES: usize = 3;

/// Lifecycle state of an adapter instance in `AdapterRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterState {
    Registered,
    SessionActive,
    Degraded,
    CleanedUp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterRegistryConfig {
    pub max_concurrent_requests: usize,
    pub request_deadline: Duration,
    pub crash_loop_window: Duration,
    pub max_crashes: usize,
}

impl Default for AdapterRegistryConfig {
    fn default() -> Self {
        Self {
            max_concurrent_requests: DEFAULT_ADAPTER_MAX_CONCURRENT_REQUESTS,
            request_deadline: DEFAULT_ADAPTER_REQUEST_DEADLINE,
            crash_loop_window: DEFAULT_ADAPTER_CRASH_WINDOW,
            max_crashes: DEFAULT_ADAPTER_MAX_CRASHES,
        }
    }
}

/// Snapshot of a registered external agent adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterRecord {
    pub adapter_id: String,
    pub kind: PluginKind,
    pub agent_name: String,
    pub agent_version: String,
    pub supported_hooks: Vec<ExecutionHookKind>,
    pub capabilities: Vec<String>,
    pub reported_coverage: ExecutionCoverage,
    pub state: AdapterState,
    pub active_session_ids: Vec<ExecutionSessionId>,
    pub observed_events: u64,
    pub rejected_backpressure: u64,
    pub degraded_reason: Option<String>,
}

/// Snapshot of an active adapter-mediated execution session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSessionRecord {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub primary_scope: ScopeRef,
    pub scopes: Vec<ScopeRef>,
    pub identity: ExecutionIdentity,
    pub coverage: SessionCoverageSnapshot,
    pub aggregate_coverage: ExecutionCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterRegistryError {
    RoleNotAllowed(PluginKind),
    AdapterNotRegistered(String),
    AdapterDegraded {
        adapter_id: String,
        reason: String,
    },
    SessionNotFound(ExecutionSessionId),
    BackpressureLimitReached {
        adapter_id: String,
        limit: usize,
    },
    CoveragePromotionForbidden {
        domain: CoverageDomain,
        requested: ExecutionCoverage,
    },
}

impl fmt::Display for AdapterRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoleNotAllowed(kind) => {
                write!(
                    f,
                    "plugin kind '{kind}' is not permitted to register as an adapter"
                )
            }
            Self::AdapterNotRegistered(id) => write!(f, "adapter '{id}' is not registered"),
            Self::AdapterDegraded { adapter_id, reason } => {
                write!(f, "adapter '{adapter_id}' is degraded: {reason}")
            }
            Self::SessionNotFound(ses) => write!(f, "adapter session '{ses}' not found"),
            Self::BackpressureLimitReached { adapter_id, limit } => {
                write!(
                    f,
                    "adapter '{adapter_id}' exceeded concurrent request limit ({limit})"
                )
            }
            Self::CoveragePromotionForbidden { domain, requested } => {
                write!(
                    f,
                    "adapters cannot promote OS domain '{domain:?}' to '{requested}'"
                )
            }
        }
    }
}

impl std::error::Error for AdapterRegistryError {}

/// RAII permit enforcing bounded per-adapter concurrency and request deadline tracking.
pub struct RequestPermit {
    inflight: Arc<AtomicUsize>,
    deadline: Instant,
}

impl RequestPermit {
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() > self.deadline
    }
}

impl Drop for RequestPermit {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct AdapterEntry {
    record: AdapterRecord,
    inflight: Arc<AtomicUsize>,
    recent_crashes: VecDeque<Instant>,
}

struct RegistryInner {
    host_app_id: HostApplicationId,
    config: AdapterRegistryConfig,
    adapters: BTreeMap<String, AdapterEntry>,
    sessions: BTreeMap<ExecutionSessionId, AdapterSessionRecord>,
}

/// Thread-safe registry tracking active adapters, sessions, coverage, and backpressure.
pub struct AdapterRegistry {
    inner: Mutex<RegistryInner>,
}

impl AdapterRegistry {
    pub fn new(host_app_id: impl Into<HostApplicationId>, config: AdapterRegistryConfig) -> Self {
        Self {
            inner: Mutex::new(RegistryInner {
                host_app_id: host_app_id.into(),
                config,
                adapters: BTreeMap::new(),
                sessions: BTreeMap::new(),
            }),
        }
    }

    pub fn config(&self) -> AdapterRegistryConfig {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config.clone()
    }

    /// Registers an adapter or supervised execution backend. Rejects `PolicyPlugin` / `UtilityPlugin`.
    pub fn register_adapter(
        &self,
        kind: PluginKind,
        params: &AgentRegisterParams,
    ) -> Result<AgentRegisterResult, AdapterRegistryError> {
        if !kind.is_adapter_role() {
            return Err(AdapterRegistryError::RoleNotAllowed(kind));
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let host_app_id = guard.host_app_id.as_str().to_owned();
        // Plain `Adapter` plugins can never self-assert `Enforced` OS confinement; cap at `Cooperative`.
        let effective_reported_coverage = if kind == PluginKind::Adapter
            && params.reported_coverage == ExecutionCoverage::Enforced
        {
            ExecutionCoverage::Cooperative
        } else {
            params.reported_coverage
        };
        let entry = guard
            .adapters
            .entry(params.adapter_id.clone())
            .or_insert_with(|| AdapterEntry {
                record: AdapterRecord {
                    adapter_id: params.adapter_id.clone(),
                    kind,
                    agent_name: params.agent_name.clone(),
                    agent_version: params.agent_version.clone(),
                    supported_hooks: params.supported_hooks.clone(),
                    capabilities: params.capabilities.clone(),
                    reported_coverage: effective_reported_coverage,
                    state: AdapterState::Registered,
                    active_session_ids: Vec::new(),
                    observed_events: 0,
                    rejected_backpressure: 0,
                    degraded_reason: None,
                },
                inflight: Arc::new(AtomicUsize::new(0)),
                recent_crashes: VecDeque::new(),
            });
        entry.record.kind = kind;
        entry.record.agent_name = params.agent_name.clone();
        entry.record.agent_version = params.agent_version.clone();
        entry.record.supported_hooks = params.supported_hooks.clone();
        entry.record.capabilities = params.capabilities.clone();
        entry.record.reported_coverage = effective_reported_coverage;
        entry.record.state = if entry.record.active_session_ids.is_empty() {
            AdapterState::Registered
        } else {
            AdapterState::SessionActive
        };
        entry.record.degraded_reason = None;

        Ok(AgentRegisterResult {
            registered: true,
            adapter_id: params.adapter_id.clone(),
            host_app_id,
            coverage: effective_reported_coverage,
        })
    }

    /// Acquires a bounded concurrency permit for `adapter_id`, failing closed under backpressure
    /// or when the adapter is degraded/cleaned up.
    pub fn try_acquire_request_slot(
        &self,
        adapter_id: &str,
    ) -> Result<RequestPermit, AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let limit = guard.config.max_concurrent_requests;
        let deadline = Instant::now() + guard.config.request_deadline;
        let Some(adapter) = guard.adapters.get_mut(adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                adapter_id.to_owned(),
            ));
        };
        if matches!(
            adapter.record.state,
            AdapterState::Degraded | AdapterState::CleanedUp
        ) {
            return Err(AdapterRegistryError::AdapterDegraded {
                adapter_id: adapter_id.to_owned(),
                reason: adapter
                    .record
                    .degraded_reason
                    .clone()
                    .unwrap_or_else(|| "adapter unavailable".to_owned()),
            });
        }
        let inflight_arc = Arc::clone(&adapter.inflight);
        let current = inflight_arc.load(Ordering::Acquire);
        if current >= limit {
            adapter.record.rejected_backpressure =
                adapter.record.rejected_backpressure.saturating_add(1);
            return Err(AdapterRegistryError::BackpressureLimitReached {
                adapter_id: adapter_id.to_owned(),
                limit,
            });
        }
        inflight_arc.fetch_add(1, Ordering::AcqRel);
        Ok(RequestPermit {
            inflight: inflight_arc,
            deadline,
        })
    }

    /// Marks an adapter `Degraded`, downgrading all its active sessions to `ExecutionCoverage::Degraded`.
    pub fn mark_degraded(
        &self,
        adapter_id: &str,
        reason: &str,
        coverage_registry: &CoverageRegistry,
    ) -> Vec<CoverageChangeEvent> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (window, max_crashes) = (guard.config.crash_loop_window, guard.config.max_crashes);
        let session_ids = {
            let Some(adapter) = guard.adapters.get_mut(adapter_id) else {
                return Vec::new();
            };
            let now = Instant::now();
            while let Some(front) = adapter.recent_crashes.front() {
                if now.saturating_duration_since(*front) > window {
                    adapter.recent_crashes.pop_front();
                } else {
                    break;
                }
            }
            adapter.recent_crashes.push_back(now);
            let crash_loop = adapter.recent_crashes.len() >= max_crashes;
            adapter.record.state = if crash_loop {
                AdapterState::CleanedUp
            } else {
                AdapterState::Degraded
            };
            adapter.record.reported_coverage = ExecutionCoverage::Degraded;
            adapter.record.degraded_reason = Some(reason.to_owned());
            adapter.record.active_session_ids.clone()
        };

        let mut events = Vec::new();
        for sid in &session_ids {
            if let Some(session) = guard.sessions.get_mut(sid) {
                let current_snapshot = coverage_registry.snapshot(sid);
                for domain in CoverageDomain::ALL {
                    let current = current_snapshot.get(domain);
                    if matches!(
                        current,
                        ExecutionCoverage::Cooperative | ExecutionCoverage::Observed
                    ) && let Some(ev) = coverage_registry.update_domain(
                        sid,
                        domain,
                        ExecutionCoverage::Degraded,
                        reason,
                    ) {
                        let _ =
                            session
                                .coverage
                                .update(domain, ExecutionCoverage::Degraded, reason);
                        events.push(ev);
                    }
                }
                session.aggregate_coverage = session.coverage.minimum_coverage();
            }
        }
        events
    }

    pub fn cleanup_adapter(&self, adapter_id: &str, coverage_registry: &CoverageRegistry) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session_ids = if let Some(adapter) = guard.adapters.get_mut(adapter_id) {
            adapter.record.state = AdapterState::CleanedUp;
            std::mem::take(&mut adapter.record.active_session_ids)
        } else {
            return;
        };
        for sid in session_ids {
            guard.sessions.remove(&sid);
            coverage_registry.remove_session(&sid);
        }
    }

    pub fn get_adapter(&self, adapter_id: &str) -> Option<AdapterRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.adapters.get(adapter_id).map(|e| e.record.clone())
    }

    pub fn get_session(&self, session_id: &ExecutionSessionId) -> Option<AdapterSessionRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.get(session_id).cloned()
    }

    pub fn list_adapters(&self) -> Vec<AdapterRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.adapters.values().map(|e| e.record.clone()).collect()
    }
}

#[cfg(test)]
mod tests;
