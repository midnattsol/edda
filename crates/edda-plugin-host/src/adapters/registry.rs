//! `AdapterRegistry`: tracks registered external agent adapters, active sessions,
//! honest `ExecutionCoverage` snapshots, request deadlines, and bounded backpressure.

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

    /// Starts, updates, or closes an adapter session and updates `CoverageRegistry`.
    pub fn handle_session(
        &self,
        params: &AgentSessionParams,
        coverage_registry: &CoverageRegistry,
    ) -> Result<(AgentSessionResult, Vec<CoverageChangeEvent>), AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(adapter) = guard.adapters.get_mut(&params.adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                params.adapter_id.clone(),
            ));
        };
        if matches!(
            adapter.record.state,
            AdapterState::Degraded | AdapterState::CleanedUp
        ) {
            return Err(AdapterRegistryError::AdapterDegraded {
                adapter_id: params.adapter_id.clone(),
                reason: adapter
                    .record
                    .degraded_reason
                    .clone()
                    .unwrap_or_else(|| "adapter degraded".to_owned()),
            });
        }

        let adapter_kind = adapter.record.kind;
        let reported_cov = adapter.record.reported_coverage;
        let mut events = Vec::new();
        match params.action {
            AgentSessionAction::Start | AgentSessionAction::Update => {
                if !adapter
                    .record
                    .active_session_ids
                    .contains(&params.session_id)
                {
                    adapter
                        .record
                        .active_session_ids
                        .push(params.session_id.clone());
                }
                adapter.record.state = AdapterState::SessionActive;
                let existing_snapshot = coverage_registry.snapshot(&params.session_id);
                let mut snapshot = if params.coverage.domains.is_empty() {
                    SessionCoverageSnapshot::with_uniform(reported_cov)
                } else {
                    params.coverage.clone()
                };
                if adapter_kind == PluginKind::Adapter {
                    // Adapters may only report cooperative coverage for `ToolCall`; OS domains
                    // (`ProcessTree`, `CommandExec`, `FileSystem`, `Network`, `CredentialAccess`)
                    // can NEVER be promoted to `Cooperative` or `Enforced` by an adapter.
                    for domain in CoverageDomain::ALL {
                        let existing = existing_snapshot.get(domain);
                        if domain == CoverageDomain::ToolCall {
                            let requested = snapshot.get(domain);
                            let capped = if requested == ExecutionCoverage::Enforced {
                                ExecutionCoverage::Cooperative
                            } else {
                                requested
                            };
                            if existing != ExecutionCoverage::Enforced {
                                snapshot.domains.insert(domain, capped);
                            }
                        } else {
                            let requested = snapshot.get(domain);
                            let safe = if existing == ExecutionCoverage::Enforced {
                                ExecutionCoverage::Enforced
                            } else if matches!(
                                requested,
                                ExecutionCoverage::Degraded | ExecutionCoverage::Unavailable
                            ) {
                                requested
                            } else {
                                existing
                            };
                            snapshot.domains.insert(domain, safe);
                        }
                    }
                } else {
                    // Preserve any OS-enforced coverage already recorded by the host sandbox.
                    for domain in CoverageDomain::ALL {
                        let existing = existing_snapshot.get(domain);
                        if existing == ExecutionCoverage::Enforced {
                            snapshot.domains.insert(domain, ExecutionCoverage::Enforced);
                        }
                    }
                }
                for (&domain, &cov) in &snapshot.domains {
                    if let Some(ev) = coverage_registry.update_domain(
                        &params.session_id,
                        domain,
                        cov,
                        format!("adapter {} session {:?}", params.adapter_id, params.action),
                    ) {
                        events.push(ev);
                    }
                }
                let aggregate_coverage = snapshot.minimum_coverage();
                guard.sessions.insert(
                    params.session_id.clone(),
                    AdapterSessionRecord {
                        session_id: params.session_id.clone(),
                        adapter_id: params.adapter_id.clone(),
                        primary_scope: params.primary_scope.clone(),
                        scopes: params.scopes.clone(),
                        identity: params.identity.clone(),
                        coverage: snapshot,
                        aggregate_coverage,
                    },
                );
                Ok((
                    AgentSessionResult {
                        ok: true,
                        session_id: params.session_id.clone(),
                        aggregate_coverage,
                    },
                    events,
                ))
            }
            AgentSessionAction::Close => {
                adapter
                    .record
                    .active_session_ids
                    .retain(|s| s != &params.session_id);
                if adapter.record.active_session_ids.is_empty()
                    && adapter.record.state == AdapterState::SessionActive
                {
                    adapter.record.state = AdapterState::Registered;
                }
                guard.sessions.remove(&params.session_id);
                let existing_snapshot = coverage_registry.snapshot(&params.session_id);
                let has_os_enforced = [
                    CoverageDomain::ProcessTree,
                    CoverageDomain::FileSystem,
                    CoverageDomain::Network,
                    CoverageDomain::CommandExec,
                    CoverageDomain::CredentialAccess,
                ]
                .into_iter()
                .any(|d| existing_snapshot.get(d) == ExecutionCoverage::Enforced);
                if has_os_enforced {
                    if let Some(ev) = coverage_registry.update_domain(
                        &params.session_id,
                        CoverageDomain::ToolCall,
                        ExecutionCoverage::Unavailable,
                        format!("adapter {} session closed", params.adapter_id),
                    ) {
                        events.push(ev);
                    }
                } else {
                    coverage_registry.remove_session(&params.session_id);
                }
                Ok((
                    AgentSessionResult {
                        ok: true,
                        session_id: params.session_id.clone(),
                        aggregate_coverage: ExecutionCoverage::Unknown,
                    },
                    events,
                ))
            }
        }
    }

    pub fn record_observation(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
    ) -> Result<(), AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.sessions.contains_key(session_id) {
            return Err(AdapterRegistryError::SessionNotFound(session_id.clone()));
        }
        let Some(adapter) = guard.adapters.get_mut(adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                adapter_id.to_owned(),
            ));
        };
        adapter.record.observed_events = adapter.record.observed_events.saturating_add(1);
        Ok(())
    }

    /// Records a post-hoc `agent.observe` telemetry event and advances `CoverageDomain::ToolCall`
    /// to `Observed` when weaker than `Observed` (and not `Degraded`).
    ///
    /// Security invariant: `agent.observe` NEVER promotes `CoverageDomain::ProcessTree` or
    /// `CoverageDomain::CommandExec` (or any domain) to `Cooperative` or `Enforced`.
    pub fn record_observation_with_coverage(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        coverage_registry: &CoverageRegistry,
    ) -> Result<Option<CoverageChangeEvent>, AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(adapter) = guard.adapters.get_mut(adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                adapter_id.to_owned(),
            ));
        };
        adapter.record.observed_events = adapter.record.observed_events.saturating_add(1);

        let current_tool_cov = coverage_registry
            .snapshot(session_id)
            .get(CoverageDomain::ToolCall);
        let mut event = None;
        if matches!(
            current_tool_cov,
            ExecutionCoverage::Unknown
                | ExecutionCoverage::Unsupported
                | ExecutionCoverage::Unavailable
        ) {
            event = coverage_registry.update_domain(
                session_id,
                CoverageDomain::ToolCall,
                ExecutionCoverage::Observed,
                format!("adapter {adapter_id} post-hoc observation"),
            );
            if let Some(session) = guard.sessions.get_mut(session_id) {
                let _ = session.coverage.update(
                    CoverageDomain::ToolCall,
                    ExecutionCoverage::Observed,
                    "post-hoc observation",
                );
                session.aggregate_coverage = session.coverage.minimum_coverage();
            }
        }
        Ok(event)
    }

    /// Updates a specific coverage domain for a session and returns any transition event.
    /// Plain `Adapter` instances cannot self-promote any domain to `Enforced`.
    pub fn update_session_coverage(
        &self,
        session_id: &ExecutionSessionId,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: &str,
        coverage_registry: &CoverageRegistry,
    ) -> Result<Option<CoverageChangeEvent>, AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let adapter_id = guard
            .sessions
            .get(session_id)
            .map(|s| s.adapter_id.clone())
            .ok_or_else(|| AdapterRegistryError::SessionNotFound(session_id.clone()))?;
        let is_plain_adapter = guard
            .adapters
            .get(&adapter_id)
            .is_some_and(|a| a.record.kind == PluginKind::Adapter);
        if is_plain_adapter
            && domain != CoverageDomain::ToolCall
            && matches!(
                new_coverage,
                ExecutionCoverage::Cooperative | ExecutionCoverage::Enforced
            )
        {
            return Err(AdapterRegistryError::CoveragePromotionForbidden {
                domain,
                requested: new_coverage,
            });
        }
        let effective_coverage = if is_plain_adapter && new_coverage == ExecutionCoverage::Enforced
        {
            ExecutionCoverage::Cooperative
        } else {
            new_coverage
        };
        let Some(session) = guard.sessions.get_mut(session_id) else {
            return Err(AdapterRegistryError::SessionNotFound(session_id.clone()));
        };
        let _ = session.coverage.update(domain, effective_coverage, reason);
        session.aggregate_coverage = session.coverage.minimum_coverage();
        Ok(coverage_registry.update_domain(session_id, domain, effective_coverage, reason))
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
mod tests {
    use super::*;
    use edda_security_core::identity::ExecutionActorKind;

    #[test]
    fn adapter_registry_enforces_roles_coverage_downgrade_and_backpressure() {
        let cov_reg = CoverageRegistry::new();
        let reg = AdapterRegistry::new(
            "headless-workspace-host",
            AdapterRegistryConfig {
                max_concurrent_requests: 2,
                request_deadline: Duration::from_millis(200),
                crash_loop_window: Duration::from_secs(30),
                max_crashes: 3,
            },
        );

        assert!(matches!(
            reg.register_adapter(
                PluginKind::PolicyPlugin,
                &AgentRegisterParams {
                    adapter_id: "bad".into(),
                    agent_name: "Bad".into(),
                    agent_version: "1.0".into(),
                    supported_hooks: vec![],
                    reported_coverage: ExecutionCoverage::Cooperative,
                    capabilities: vec![],
                    os_pid: None,
                    executable_path: None,
                },
            ),
            Err(AdapterRegistryError::RoleNotAllowed(
                PluginKind::PolicyPlugin
            ))
        ));

        let res = reg
            .register_adapter(
                PluginKind::Adapter,
                &AgentRegisterParams {
                    adapter_id: "claude-code".into(),
                    agent_name: "Claude Code".into(),
                    agent_version: "2.1.63".into(),
                    supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                    reported_coverage: ExecutionCoverage::Cooperative,
                    capabilities: vec!["agent.tool_call".into()],
                    os_pid: Some(4242),
                    executable_path: None,
                },
            )
            .unwrap();
        assert!(res.registered);
        assert_eq!(res.host_app_id, "headless-workspace-host");

        let ses_id = ExecutionSessionId::new("ses-claude-1");
        let (ses_res, _) = reg
            .handle_session(
                &AgentSessionParams {
                    session_id: ses_id.clone(),
                    adapter_id: "claude-code".into(),
                    action: AgentSessionAction::Start,
                    primary_scope: ScopeRef::agent("claude-code"),
                    scopes: vec![ScopeRef::workspace("ws-1"), ScopeRef::agent("claude-code")],
                    identity: ExecutionIdentity::declared(
                        "adapter:claude-code",
                        ExecutionActorKind::AgentAdapter,
                    ),
                    coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
                },
                &cov_reg,
            )
            .unwrap();
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
            ExecutionCoverage::Cooperative
        );
        // OS domains are never promoted to Cooperative/Enforced by a plain adapter.
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Unknown
        );
        assert_eq!(ses_res.aggregate_coverage, ExecutionCoverage::Unknown);
        assert!(matches!(
            reg.update_session_coverage(
                &ses_id,
                CoverageDomain::ProcessTree,
                ExecutionCoverage::Cooperative,
                "spoof",
                &cov_reg,
            ),
            Err(AdapterRegistryError::CoveragePromotionForbidden {
                domain: CoverageDomain::ProcessTree,
                requested: ExecutionCoverage::Cooperative,
            })
        ));

        // Backpressure cap = 2.
        let p1 = reg.try_acquire_request_slot("claude-code").unwrap();
        let p2 = reg.try_acquire_request_slot("claude-code").unwrap();
        assert!(matches!(
            reg.try_acquire_request_slot("claude-code"),
            Err(AdapterRegistryError::BackpressureLimitReached { limit: 2, .. })
        ));
        drop(p1);
        drop(p2);
        assert!(reg.try_acquire_request_slot("claude-code").is_ok());

        // Degrading adapter emits downgrade transitions for adapter-mediated domains only.
        let downgrade_events = reg.mark_degraded("claude-code", "disconnect", &cov_reg);
        assert!(!downgrade_events.is_empty());
        assert!(downgrade_events.iter().all(|e| e.transition.is_downgrade));
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
            ExecutionCoverage::Degraded
        );
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Unknown
        );
        assert!(matches!(
            reg.try_acquire_request_slot("claude-code"),
            Err(AdapterRegistryError::AdapterDegraded { .. })
        ));
    }

    #[test]
    fn observation_advances_tool_call_to_observed_without_promoting_os_domains() {
        let cov_reg = CoverageRegistry::new();
        let reg = AdapterRegistry::new("edda", AdapterRegistryConfig::default());

        // Plain Adapter claiming Enforced is clamped to Cooperative.
        let reg_res = reg
            .register_adapter(
                PluginKind::Adapter,
                &AgentRegisterParams {
                    adapter_id: "claude-code".into(),
                    agent_name: "Claude Code".into(),
                    agent_version: "2.1".into(),
                    supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                    reported_coverage: ExecutionCoverage::Enforced,
                    capabilities: vec!["agent.observe".into()],
                    os_pid: None,
                    executable_path: None,
                },
            )
            .unwrap();
        assert_eq!(reg_res.coverage, ExecutionCoverage::Cooperative);

        let ses_id = ExecutionSessionId::new("ses-obs-1");
        // Seed OS-enforced sandbox domains before adapter attaches.
        cov_reg.update_domain(
            &ses_id,
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Enforced,
            "sandbox",
        );
        cov_reg.update_domain(
            &ses_id,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Enforced,
            "sandbox",
        );

        let (start_res, _) = reg
            .handle_session(
                &AgentSessionParams {
                    session_id: ses_id.clone(),
                    adapter_id: "claude-code".into(),
                    action: AgentSessionAction::Start,
                    primary_scope: ScopeRef::agent("claude-code"),
                    scopes: vec![],
                    identity: ExecutionIdentity::declared(
                        "adapter:claude-code",
                        ExecutionActorKind::AgentAdapter,
                    ),
                    coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
                },
                &cov_reg,
            )
            .unwrap();
        assert!(start_res.ok);
        // Existing OS-enforced domains must remain Enforced.
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
            ExecutionCoverage::Cooperative
        );

        // Close preserves OS-enforced domains while marking ToolCall Unavailable.
        reg.handle_session(
            &AgentSessionParams {
                session_id: ses_id.clone(),
                adapter_id: "claude-code".into(),
                action: AgentSessionAction::Close,
                primary_scope: ScopeRef::agent("claude-code"),
                scopes: vec![],
                identity: ExecutionIdentity::declared(
                    "adapter:claude-code",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::default(),
            },
            &cov_reg,
        )
        .unwrap();
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
            ExecutionCoverage::Unavailable
        );

        // Fresh session with Unknown/Unavailable domains: observe advances ToolCall -> Observed
        // and NEVER promotes ProcessTree or CommandExec to Cooperative/Enforced.
        let ses_obs = ExecutionSessionId::new("ses-obs-only");
        let ev = reg
            .record_observation_with_coverage("claude-code", &ses_obs, &cov_reg)
            .unwrap()
            .expect("ToolCall should advance Unknown -> Observed");
        assert_eq!(ev.transition.domain, CoverageDomain::ToolCall);
        assert_eq!(ev.transition.current, ExecutionCoverage::Observed);
        assert_eq!(
            cov_reg.snapshot(&ses_obs).get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Unknown
        );
        assert_eq!(
            cov_reg.snapshot(&ses_obs).get(CoverageDomain::CommandExec),
            ExecutionCoverage::Unknown
        );
    }
}
