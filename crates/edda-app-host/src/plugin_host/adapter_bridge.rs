//! Production [`AdapterBridge`] wiring for [`ProductionSecurityRuntime`].
//!
//! Responsibilities:
//! - Wraps [`HostAdapterBridgeHandler`] with [`EddaBridgeContext`] backed by
//!   `ProductionSecurityRuntime`'s shared `ExecutionCoordinator`, `CoverageRegistry`,
//!   `AuditLog`, and `PluginHost`.
//! - Lazily starts a scoped local IPC bridge (`AdapterBridge::start_scoped`) with stale UDS
//!   cleanup and strict per-`(adapter_id, session_id)` CSPRNG tokens.
//! - Mints `EDDA_ADAPTER_*` environment variables **only** for consented
//!   [`LaunchTarget::AgentAdapter`] launches (never for ordinary shell PTYs, and never
//!   logging raw tokens).
//! - Provides non-GPUI worker-thread confirmation and policy hooks so Wave 2 (`EddaApp`) can
//!   attach `PendingOperation::AdapterToolCall` and live workspace protection snapshots.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use edda_security_core::execution::{
    ExecutionCoordinator, ExecutionDecision, ExecutionEvaluationVerdict, ExecutionPluginEvaluator,
    ExecutionPolicy, ExecutionRequest, ExecutionSessionId,
};
use edda_security_core::identity::{ActorId, ExecutionActorKind};
use edda_security_core::policy::ScopedPolicyRule;
use edda_security_core::scopes::HostContextSnapshot;

use crate::audit::{AuditEventKind, AuditLog, AuditRecord};
use crate::plugin_host::adapters::{
    AdapterBridge, AdapterBridgeHandler, AdapterRegistry, BridgeAuditEvent,
    BridgeConfirmResolution, BridgeHostBackend, BridgePeerIdentity, HostAdapterBridgeHandler,
    ScopedAdapterTokenRegistry, ScopedTokenSpec,
};
use crate::plugin_host::{AgentTurnState, ScopedTokenGrant};
use crate::plugin_host::{
    HostAppConfig, PluginCapability, PluginEventBus, PluginHost, RpcErrorObject, global_plugin_host,
};
use crate::sandbox::LaunchTarget;
use crate::security_runtime::{LiveBridgeState, ProductionSecurityRuntime};

/// Maximum number of recent cancellation records retained per [`EddaBridgeContext`].
const MAX_RETAINED_CANCELLATIONS: usize = 128;

/// Confirmation payload forwarded from the bridge worker thread to the host UI callback.
#[derive(Debug, Clone)]
pub struct AdapterConfirmRequest {
    pub request: ExecutionRequest,
    pub verdict: ExecutionEvaluationVerdict,
    pub tool_name: Option<String>,
    pub preview: Option<String>,
}

/// Interactive confirmation callback installed by the host UI (Wave 2).
///
/// Always invoked on a bridge worker thread (never the GPUI main thread) and MUST return
/// promptly (e.g., enqueue `PendingOperation::AdapterToolCall` and return
/// [`BridgeConfirmResolution::Pending`] immediately) rather than blocking a 1.5s bridge socket.
pub type AdapterConfirmCallback =
    Arc<dyn Fn(&AdapterConfirmRequest) -> BridgeConfirmResolution + Send + Sync + 'static>;

/// Non-blocking poll callback checking whether a previously queued `pending_id` has been
/// approved, denied, or expired (`agent/confirm_status`).
pub type AdapterConfirmStatusCallback =
    Arc<dyn Fn(&str, &ExecutionSessionId, &str) -> BridgeConfirmResolution + Send + Sync + 'static>;

/// Policy & scoped-rule provider callback installed by the host.
pub type AdapterPolicyProvider = Arc<
    dyn Fn(&ExecutionRequest) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>)
        + Send
        + Sync
        + 'static,
>;

/// Live host snapshot provider callback (windows/groups/tabs/protected state).
pub type AdapterHostSnapshotProvider = Arc<dyn Fn() -> HostContextSnapshot + Send + Sync + 'static>;

/// Cancellation record captured when an adapter invokes `agent/cancel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterCancelRecord {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    pub pending_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone)]
enum PluginHostTarget {
    Global(&'static PluginHost),
    Isolated(Arc<PluginHost>),
}

impl PluginHostTarget {
    fn as_host(&self) -> &PluginHost {
        match self {
            Self::Global(host) => host,
            Self::Isolated(host) => host.as_ref(),
        }
    }
}

/// Shared runtime context attached to an active Edda [`AdapterBridge`].
///
/// Does not own a strong reference back to [`ProductionSecurityRuntime`] so `LiveBridgeState`
/// and `ProductionSecurityRuntime` never form an `Arc` cycle.
pub struct EddaBridgeContext {
    host_config: HostAppConfig,
    coordinator: Arc<ExecutionCoordinator>,
    audit_log: Arc<AuditLog>,
    plugin_host: PluginHostTarget,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    consented_adapters: RwLock<HashSet<String>>,
    confirm_callback: RwLock<Option<AdapterConfirmCallback>>,
    confirm_status_callback: RwLock<Option<AdapterConfirmStatusCallback>>,
    policy_provider: RwLock<Option<AdapterPolicyProvider>>,
    host_snapshot_provider: RwLock<Option<AdapterHostSnapshotProvider>>,
    recent_cancellations: Mutex<Vec<AdapterCancelRecord>>,
    turns: Mutex<HashMap<String, std::sync::Weak<TurnMonitor>>>,
}

/// Owned by one PTY. The bridge only keeps a weak reference keyed by token ID,
/// so a replaced pane cannot receive delayed reports from its previous launch.
pub struct TurnMonitor {
    state: Mutex<Option<(AgentTurnState, std::time::Instant, u64)>>,
    binding: OnceLock<(
        std::sync::Weak<EddaBridgeContext>,
        String,
        std::time::Instant,
    )>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl TurnMonitor {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            state: Mutex::new(None),
            binding: OnceLock::new(),
            wake: Box::new(wake),
        }
    }

    fn set(&self, next: AgentTurnState) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = state.map(|s| s.0);
        if previous != Some(next) {
            // Count starts at the authenticated bridge, before UI samples can merge.
            // A tool resuming after a permission wait belongs to the same turn.
            let mut id = state.map_or(0, |s| s.2);
            if next == AgentTurnState::Working
                && (id == 0
                    || matches!(
                        previous,
                        Some(
                            AgentTurnState::Ready
                                | AgentTurnState::Completed
                                | AgentTurnState::Closed
                        )
                    ))
            {
                id = id.saturating_add(1);
            }
            *state = Some((next, std::time::Instant::now(), id));
            drop(state);
            (self.wake)();
        }
    }
}

impl EddaBridgeContext {
    /// Builds a bridge context wired to `runtime`'s shared coordinator, audit log, and
    /// host configuration, using [`global_plugin_host()`].
    pub fn for_runtime(runtime: &ProductionSecurityRuntime) -> Self {
        Self {
            host_config: runtime.host_config.clone(),
            coordinator: Arc::clone(&runtime.coordinator),
            audit_log: Arc::clone(&runtime.audit_log),
            plugin_host: PluginHostTarget::Global(global_plugin_host()),
            token_registry: Arc::new(ScopedAdapterTokenRegistry::new()),
            consented_adapters: RwLock::new(HashSet::new()),
            confirm_callback: RwLock::new(None),
            confirm_status_callback: RwLock::new(None),
            policy_provider: RwLock::new(None),
            host_snapshot_provider: RwLock::new(None),
            recent_cancellations: Mutex::new(Vec::new()),
            turns: Mutex::new(HashMap::new()),
        }
    }

    /// Builds an isolated bridge context using a caller-supplied [`PluginHost`] (useful in tests).
    pub fn for_runtime_with_plugin_host(
        runtime: &ProductionSecurityRuntime,
        plugin_host: Arc<PluginHost>,
    ) -> Self {
        Self {
            host_config: runtime.host_config.clone(),
            coordinator: Arc::clone(&runtime.coordinator),
            audit_log: Arc::clone(&runtime.audit_log),
            plugin_host: PluginHostTarget::Isolated(plugin_host),
            token_registry: Arc::new(ScopedAdapterTokenRegistry::new()),
            consented_adapters: RwLock::new(HashSet::new()),
            confirm_callback: RwLock::new(None),
            confirm_status_callback: RwLock::new(None),
            policy_provider: RwLock::new(None),
            host_snapshot_provider: RwLock::new(None),
            recent_cancellations: Mutex::new(Vec::new()),
            turns: Mutex::new(HashMap::new()),
        }
    }

    pub fn token_registry(&self) -> &Arc<ScopedAdapterTokenRegistry> {
        &self.token_registry
    }

    pub fn set_consented_adapters<I, S>(&self, adapter_ids: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut guard = self
            .consented_adapters
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
        for id in adapter_ids {
            let trimmed = id.into().trim().to_owned();
            if !trimmed.is_empty() {
                guard.insert(trimmed);
            }
        }
    }

    pub fn add_consented_adapter(&self, adapter_id: impl Into<String>) {
        let trimmed = adapter_id.into().trim().to_owned();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = self
            .consented_adapters
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(trimmed);
    }

    pub fn remove_consented_adapter(&self, adapter_id: &str) -> bool {
        let mut guard = self
            .consented_adapters
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(adapter_id.trim())
    }

    pub fn is_adapter_consented(&self, adapter_id: &str) -> bool {
        let guard = self
            .consented_adapters
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains(adapter_id.trim())
    }

    pub fn set_confirm_callback(&self, callback: Option<AdapterConfirmCallback>) {
        let mut guard = self
            .confirm_callback
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = callback;
    }

    pub fn set_confirm_status_callback(&self, callback: Option<AdapterConfirmStatusCallback>) {
        let mut guard = self
            .confirm_status_callback
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = callback;
    }

    pub fn set_policy_provider(&self, provider: Option<AdapterPolicyProvider>) {
        let mut guard = self
            .policy_provider
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = provider;
    }

    pub fn set_host_snapshot_provider(&self, provider: Option<AdapterHostSnapshotProvider>) {
        let mut guard = self
            .host_snapshot_provider
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = provider;
    }

    pub fn recent_cancellations(&self) -> Vec<AdapterCancelRecord> {
        self.recent_cancellations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

mod backend;
pub use backend::{EddaAdapterBridgeHandler, EddaBridgeBackend};

mod runtime;
pub use runtime::{
    PreparedAdapterEnv, bind_bridge_context_for_runtime, bridge_context_for_runtime,
    default_scoped_adapter_capabilities, ensure_adapter_bridge_started,
    ensure_adapter_bridge_started_with_context, mint_scoped_adapter_env, prepare_adapter_env,
    register_consented_adapter_for_runtime, revoke_adapter_session_tokens,
    set_adapter_confirm_callback_for_runtime, set_adapter_confirm_status_callback_for_runtime,
    set_adapter_host_snapshot_provider_for_runtime, set_adapter_policy_provider_for_runtime,
    stop_adapter_bridge_for_runtime, sync_consented_adapters_for_runtime,
};

#[cfg(test)]
mod tests;

impl edda_plugin_host::adapters::TurnObserver for TurnMonitor {
    fn adapter(&self) -> Option<&str> {
        let (context, adapter, expires) = self.binding.get()?;
        if std::time::Instant::now() >= *expires
            || !context.upgrade()?.is_adapter_consented(adapter)
        {
            return None;
        }
        Some(adapter)
    }

    fn observation(&self) -> Option<(AgentTurnState, u64)> {
        self.adapter()?;
        self.state.lock().ok()?.map(|(state, _, id)| (state, id))
    }

    fn elapsed_secs(&self) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.map(|(_, at, _)| at.elapsed().as_secs()))
            .unwrap_or(0)
    }
}
