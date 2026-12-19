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
    IssuedAdapterToken, ScopedAdapterTokenRegistry, ScopedTokenSpec,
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

    pub fn current(&self) -> Option<AgentTurnState> {
        self.observation().map(|(state, _)| state)
    }

    pub fn adapter(&self) -> Option<&str> {
        let (context, adapter, expires) = self.binding.get()?;
        if std::time::Instant::now() >= *expires
            || !context.upgrade()?.is_adapter_consented(adapter)
        {
            return None;
        }
        Some(adapter)
    }

    pub fn observation(&self) -> Option<(AgentTurnState, u64)> {
        self.adapter()?;
        self.state.lock().ok()?.map(|(state, _, id)| (state, id))
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.map(|(_, at, _)| at.elapsed().as_secs()))
            .unwrap_or(0)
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

/// [`BridgeHostBackend`] implementation bridging [`HostAdapterBridgeHandler`] into Edda's
/// [`ProductionSecurityRuntime`].
pub struct EddaBridgeBackend {
    context: Arc<EddaBridgeContext>,
}

impl EddaBridgeBackend {
    pub fn new(context: Arc<EddaBridgeContext>) -> Self {
        Self { context }
    }

    pub fn context(&self) -> &Arc<EddaBridgeContext> {
        &self.context
    }
}

impl BridgeHostBackend for EddaBridgeBackend {
    fn host_app_config(&self) -> &HostAppConfig {
        &self.context.host_config
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        Arc::clone(&self.context.coordinator)
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.context.plugin_host.as_host().adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self.context.plugin_host.as_host())
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        let guard = self
            .context
            .host_snapshot_provider
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(provider) = guard.as_ref() {
            provider()
        } else {
            self.context.plugin_host.as_host().host_snapshot()
        }
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(self.context.plugin_host.as_host() as &dyn ExecutionPluginEvaluator)
    }

    fn collect_policies_and_rules(
        &self,
        req: &ExecutionRequest,
    ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
        let guard = self
            .context
            .policy_provider
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(provider) = guard.as_ref() {
            provider(req)
        } else {
            (Vec::new(), Vec::new())
        }
    }

    fn is_adapter_consented(&self, adapter_id: &str) -> bool {
        self.context.is_adapter_consented(adapter_id)
    }

    fn handle_confirm(
        &self,
        req: &ExecutionRequest,
        verdict: &ExecutionEvaluationVerdict,
    ) -> BridgeConfirmResolution {
        let callback = {
            let guard = self
                .context
                .confirm_callback
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let Some(callback) = callback else {
            return BridgeConfirmResolution::FailClosed {
                reason: Some("interactive confirmation handler unavailable".to_owned()),
            };
        };
        let confirm_req = AdapterConfirmRequest {
            request: req.clone(),
            verdict: verdict.clone(),
            tool_name: None,
            preview: req.preview.clone(),
        };
        callback(&confirm_req)
    }

    fn check_confirm_status(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        pending_id: &str,
    ) -> BridgeConfirmResolution {
        let callback = {
            let guard = self
                .context
                .confirm_status_callback
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let Some(callback) = callback else {
            return BridgeConfirmResolution::Pending {
                pending_id: pending_id.to_owned(),
                reason: Some("confirmation still pending".to_owned()),
            };
        };
        callback(adapter_id, session_id, pending_id)
    }

    fn on_cancel_operation(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        pending_id: Option<&str>,
        reason: Option<&str>,
    ) {
        let mut guard = self
            .context
            .recent_cancellations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_RETAINED_CANCELLATIONS {
            guard.remove(0);
        }
        guard.push(AdapterCancelRecord {
            adapter_id: adapter_id.to_owned(),
            session_id: session_id.clone(),
            pending_id: pending_id.map(str::to_owned),
            reason: reason.map(str::to_owned),
        });
    }

    fn report_turn(&self, grant: &ScopedTokenGrant, state: AgentTurnState) -> bool {
        let monitor = self
            .context
            .turns
            .lock()
            .ok()
            .and_then(|map| map.get(&grant.token_id)?.upgrade());
        let Some(monitor) = monitor else { return false };
        monitor.set(state);
        true
    }

    fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
        let app_id = self.context.host_config.app_id.clone();
        let record = match event {
            BridgeAuditEvent::AdapterRegistered {
                adapter_id,
                kind,
                coverage,
                decision,
                reason,
            } => {
                let event_kind = if decision == ExecutionDecision::Allow {
                    AuditEventKind::Custom("adapter_registered".to_owned())
                } else {
                    AuditEventKind::AuthorizationRejected
                };
                let mut rec = AuditRecord::new(app_id, event_kind);
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.decision = Some(decision);
                rec.coverage = Some(coverage);
                rec.target_summary = Some(format!("adapter:{adapter_id}"));
                rec.reason = reason.map(str::to_owned);
                rec.metadata
                    .insert("adapter_kind".to_owned(), format!("{kind:?}"));
                rec
            }
            BridgeAuditEvent::SessionLifecycle {
                adapter_id,
                session_id,
                action,
                coverage,
            } => {
                let mut rec =
                    AuditRecord::new(app_id, AuditEventKind::Custom("adapter_session".to_owned()));
                rec.session_id = Some(session_id.clone());
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.coverage = Some(coverage);
                rec.target_summary = Some(format!("adapter:{adapter_id}"));
                rec.outcome_code = Some(format!("{action:?}").to_lowercase());
                rec
            }
            BridgeAuditEvent::ExecutionEvaluated {
                request,
                decision,
                coverage,
                reason,
                outcome_code,
                pending_id,
            } => {
                let mut rec = AuditRecord::new(app_id, AuditEventKind::ExecutionEvaluated);
                rec.session_id = Some(request.session_id.clone());
                rec.scope = request.context.active_scope.clone();
                rec.actor_id = Some(request.actor.id.clone());
                rec.actor_kind = Some(request.actor.kind);
                rec.hook = Some(request.hook);
                rec.action = Some(request.action);
                rec.decision = Some(decision);
                rec.coverage = Some(coverage);
                rec.target_summary = request.preview.clone();
                rec.reason = reason.map(str::to_owned);
                rec.outcome_code = outcome_code.map(str::to_owned);
                if let Some(pid) = pending_id {
                    rec.metadata.insert("pending_id".to_owned(), pid.to_owned());
                }
                rec
            }
            BridgeAuditEvent::OperationCancelled {
                adapter_id,
                session_id,
                pending_id,
                reason,
            } => {
                let mut rec = AuditRecord::new(
                    app_id,
                    AuditEventKind::Custom("adapter_operation_cancelled".to_owned()),
                );
                rec.session_id = Some(session_id.clone());
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.reason = reason.map(str::to_owned);
                if let Some(pid) = pending_id {
                    rec.metadata.insert("pending_id".to_owned(), pid.to_owned());
                }
                rec
            }
            BridgeAuditEvent::ObservationRecorded {
                adapter_id,
                session_id,
                hook,
                action,
                summary,
                outcome_code,
                coverage,
            } => {
                let mut rec = AuditRecord::new(app_id, AuditEventKind::ExecutionEvaluated);
                rec.session_id = Some(session_id.clone());
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.hook = Some(hook);
                rec.action = Some(action);
                rec.coverage = Some(coverage);
                rec.target_summary = Some(summary.to_owned());
                rec.outcome_code = Some(outcome_code.to_owned());
                rec
            }
            BridgeAuditEvent::AuthRejected {
                peer_uid,
                peer_pid,
                adapter_id,
                session_id,
                method,
                reason,
            } => {
                let mut rec = AuditRecord::new(app_id, AuditEventKind::AuthorizationRejected);
                rec.session_id = session_id.cloned();
                rec.actor_id = adapter_id.map(|id| ActorId::new(format!("adapter:{id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.decision = Some(ExecutionDecision::Deny);
                rec.reason = Some(reason.to_owned());
                rec.outcome_code = Some(method.to_owned());
                if let Some(uid) = peer_uid {
                    rec.metadata.insert("peer_uid".to_owned(), uid.to_string());
                }
                if let Some(pid) = peer_pid {
                    rec.metadata.insert("peer_pid".to_owned(), pid.to_string());
                }
                rec
            }
        };
        let _ = self.context.audit_log.record(record.redacted());
    }
}

/// Production [`AdapterBridgeHandler`] backed by [`HostAdapterBridgeHandler`] and
/// [`EddaBridgeContext`].
pub struct EddaAdapterBridgeHandler {
    inner: HostAdapterBridgeHandler<EddaBridgeBackend>,
}

impl EddaAdapterBridgeHandler {
    pub fn new(context: Arc<EddaBridgeContext>) -> Self {
        let token_registry = Arc::clone(context.token_registry());
        let backend = EddaBridgeBackend::new(context);
        Self {
            inner: HostAdapterBridgeHandler::with_scoped_tokens(backend, token_registry),
        }
    }

    pub fn context(&self) -> &Arc<EddaBridgeContext> {
        self.inner.backend().context()
    }
}

impl AdapterBridgeHandler for EddaAdapterBridgeHandler {
    fn handle_bridge_request(
        &self,
        peer: &BridgePeerIdentity,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        self.inner.handle_bridge_request(peer, method, params)
    }

    fn handle_authenticated_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&crate::plugin_host::adapters::ScopedTokenGrant>,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        if auth.is_some_and(|grant| grant.adapter_id == "com.edda.adapter.antigravity")
            && method.trim() != "agent/turn"
        {
            return Err(RpcErrorObject::new(
                crate::plugin_host::ERR_CAPABILITY_DENIED,
                "turn telemetry only",
            ));
        }
        self.inner
            .handle_authenticated_request(peer, auth, method, params)
    }
}

static RUNTIME_BRIDGE_CONTEXTS: OnceLock<Mutex<HashMap<usize, Arc<EddaBridgeContext>>>> =
    OnceLock::new();
static RUNTIME_START_LOCK: Mutex<()> = Mutex::new(());

fn runtime_contexts_map() -> &'static Mutex<HashMap<usize, Arc<EddaBridgeContext>>> {
    RUNTIME_BRIDGE_CONTEXTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn runtime_key(runtime: &ProductionSecurityRuntime) -> usize {
    (runtime as *const ProductionSecurityRuntime) as usize
}

/// Returns the existing [`EddaBridgeContext`] associated with `runtime` or lazily creates
/// a new one without starting the socket listener yet.
pub fn bridge_context_for_runtime(runtime: &ProductionSecurityRuntime) -> Arc<EddaBridgeContext> {
    let key = runtime_key(runtime);
    let mut map = runtime_contexts_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = map.get(&key) {
        return Arc::clone(existing);
    }
    let ctx = Arc::new(EddaBridgeContext::for_runtime(runtime));
    map.insert(key, Arc::clone(&ctx));
    ctx
}

/// Replaces or binds a custom [`EddaBridgeContext`] for `runtime` (only before bridge start).
pub fn bind_bridge_context_for_runtime(
    runtime: &ProductionSecurityRuntime,
    context: Arc<EddaBridgeContext>,
) {
    let key = runtime_key(runtime);
    let mut map = runtime_contexts_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(key, context);
}

/// Registers a consented adapter ID for `runtime`.
pub fn register_consented_adapter_for_runtime(
    runtime: &ProductionSecurityRuntime,
    adapter_id: impl Into<String>,
) {
    bridge_context_for_runtime(runtime).add_consented_adapter(adapter_id);
}

/// Replaces the set of consented adapter IDs for `runtime`.
pub fn sync_consented_adapters_for_runtime<I, S>(
    runtime: &ProductionSecurityRuntime,
    adapter_ids: I,
) where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    bridge_context_for_runtime(runtime).set_consented_adapters(adapter_ids);
}

/// Installs or clears the interactive confirmation callback for `runtime`.
pub fn set_adapter_confirm_callback_for_runtime(
    runtime: &ProductionSecurityRuntime,
    callback: Option<AdapterConfirmCallback>,
) {
    bridge_context_for_runtime(runtime).set_confirm_callback(callback);
}

/// Installs or clears the non-blocking confirmation status poll callback for `runtime`.
pub fn set_adapter_confirm_status_callback_for_runtime(
    runtime: &ProductionSecurityRuntime,
    callback: Option<AdapterConfirmStatusCallback>,
) {
    bridge_context_for_runtime(runtime).set_confirm_status_callback(callback);
}

/// Installs or clears the policy & scoped-rule provider for `runtime`.
pub fn set_adapter_policy_provider_for_runtime(
    runtime: &ProductionSecurityRuntime,
    provider: Option<AdapterPolicyProvider>,
) {
    bridge_context_for_runtime(runtime).set_policy_provider(provider);
}

/// Installs or clears the host context snapshot provider for `runtime`.
pub fn set_adapter_host_snapshot_provider_for_runtime(
    runtime: &ProductionSecurityRuntime,
    provider: Option<AdapterHostSnapshotProvider>,
) {
    bridge_context_for_runtime(runtime).set_host_snapshot_provider(provider);
}

/// Lazily cleans up stale UDS sockets in `runtime.host_config.runtime_dir` and starts
/// a scoped [`AdapterBridge`] backed by [`EddaAdapterBridgeHandler`].
pub fn ensure_adapter_bridge_started(
    runtime: &ProductionSecurityRuntime,
) -> Result<Arc<LiveBridgeState>, String> {
    let context = bridge_context_for_runtime(runtime);
    ensure_adapter_bridge_started_with_context(runtime, context)
}

/// Lazily starts an [`AdapterBridge`] for `runtime` using the provided `context`.
pub fn ensure_adapter_bridge_started_with_context(
    runtime: &ProductionSecurityRuntime,
    context: Arc<EddaBridgeContext>,
) -> Result<Arc<LiveBridgeState>, String> {
    if let Some(existing) = runtime.adapter_bridge_state() {
        return Ok(existing);
    }
    let _guard = RUNTIME_START_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = runtime.adapter_bridge_state() {
        return Ok(existing);
    }

    bind_bridge_context_for_runtime(runtime, Arc::clone(&context));
    AdapterBridge::cleanup_stale_sockets(&runtime.host_config);
    let token_registry = Arc::clone(context.token_registry());
    let handler: Arc<dyn AdapterBridgeHandler> =
        Arc::new(EddaAdapterBridgeHandler::new(Arc::clone(&context)));
    let bridge = AdapterBridge::start_scoped(&runtime.host_config, token_registry, handler)
        .map_err(|e| format!("failed to start scoped adapter bridge: {e}"))?;
    Ok(runtime.set_adapter_bridge(bridge))
}

/// Stops any active [`AdapterBridge`] on `runtime` and detaches its runtime context entry.
pub fn stop_adapter_bridge_for_runtime(runtime: &ProductionSecurityRuntime) {
    runtime.stop_adapter_bridge();
    let mut map = runtime_contexts_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.remove(&runtime_key(runtime));
}

/// Capabilities granted to a scoped per-session agent adapter token.
///
/// Strictly excludes host-only/terminal-mutating capabilities (`TerminalWrite`,
/// `TerminalReadBuffer`, `CommandsRegister`, `CredentialBrokerRef`, `PolicyHook`) and
/// `ExecutionCoverage` so adapters can never promote OS security domains.
pub fn default_scoped_adapter_capabilities() -> Vec<PluginCapability> {
    vec![
        PluginCapability::AgentRegister,
        PluginCapability::AgentSession,
        PluginCapability::AgentObserve,
        PluginCapability::AgentAuthorize,
        PluginCapability::AgentToolCall,
        PluginCapability::ExecutionEvaluate,
        PluginCapability::ExecutionObserve,
    ]
}

/// Mints a per-`(adapter_id, session_id)` scoped token and returns the 4 `EDDA_ADAPTER_*`
/// environment variables when `target` is [`LaunchTarget::AgentAdapter`] for `adapter_id`
/// **and** `adapter_id` is consented.
///
/// Returns an empty vector for arbitrary shells (`LaunchTarget::UserShell`), SSH sessions,
/// plugin commands, daemon PTYs, or unconsented adapters, and never logs the minted token.
pub fn mint_scoped_adapter_env(
    runtime: &ProductionSecurityRuntime,
    adapter_id: &str,
    session_id: &ExecutionSessionId,
    target: &LaunchTarget,
) -> Result<Vec<(String, String)>, String> {
    mint_monitored_adapter_env(runtime, adapter_id, session_id, target, None)
}

pub fn mint_monitored_adapter_env(
    runtime: &ProductionSecurityRuntime,
    adapter_id: &str,
    session_id: &ExecutionSessionId,
    target: &LaunchTarget,
    monitor: Option<&Arc<TurnMonitor>>,
) -> Result<Vec<(String, String)>, String> {
    if !target.allows_adapter_bridge_env() {
        return Ok(Vec::new());
    }
    let LaunchTarget::AgentAdapter {
        adapter_id: target_adapter_id,
    } = target
    else {
        return Ok(Vec::new());
    };
    let adapter_id = adapter_id.trim();
    if adapter_id.is_empty() {
        return Err("adapter_id cannot be empty when minting scoped adapter env".to_owned());
    }
    if target_adapter_id.trim() != adapter_id {
        return Err(format!(
            "LaunchTarget adapter_id '{}' does not match requested adapter_id '{}'",
            target_adapter_id, adapter_id
        ));
    }

    let context = bridge_context_for_runtime(runtime);
    if !context.is_adapter_consented(adapter_id) {
        return Ok(Vec::new());
    }

    let state = ensure_adapter_bridge_started_with_context(runtime, Arc::clone(&context))?;
    let spec = ScopedTokenSpec::for_session(
        adapter_id,
        session_id.clone(),
        if adapter_id == "com.edda.adapter.antigravity" {
            vec![PluginCapability::AgentObserve]
        } else {
            default_scoped_adapter_capabilities()
        },
    );
    let issued: IssuedAdapterToken = context
        .token_registry()
        .issue_token(spec)
        .map_err(|e| format!("failed to issue scoped adapter token: {e}"))?;

    if let Some(monitor) = monitor {
        monitor
            .binding
            .set((
                Arc::downgrade(&context),
                issued.adapter_id.clone(),
                issued.expires_at,
            ))
            .map_err(|_| "turn monitor already bound")?;
        let mut turns = context
            .turns
            .lock()
            .map_err(|_| "turn registry unavailable")?;
        turns.retain(|_, handle| handle.strong_count() > 0);
        turns.insert(issued.token_id.clone(), Arc::downgrade(monitor));
    }
    Ok(vec![
        ("EDDA_ADAPTER_BRIDGE".to_owned(), state.endpoint.to_string()),
        (
            "EDDA_ADAPTER_TOKEN".to_owned(),
            issued.expose_token().to_owned(),
        ),
        (
            "EDDA_EXECUTION_SESSION_ID".to_owned(),
            session_id.as_str().to_owned(),
        ),
        (
            "EDDA_HOST_APP_ID".to_owned(),
            runtime.host_config.app_id.as_str().to_owned(),
        ),
    ])
}

/// Revokes all scoped bridge tokens issued for `session_id` on `runtime`.
pub fn revoke_adapter_session_tokens(
    runtime: &ProductionSecurityRuntime,
    session_id: &ExecutionSessionId,
) -> usize {
    bridge_context_for_runtime(runtime)
        .token_registry()
        .revoke_session(None, session_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditConfig;
    use crate::credential_broker::InMemorySecretStore;
    use crate::execution::{CoverageDomain, ExecutionCoverage, ExecutionHookKind};
    use crate::fs_mediation::FsPolicyConfig;
    use crate::identity::{ExecutionActorKind, ExecutionIdentity};
    use crate::plugin_host::{ADAPTER_BRIDGE_TIMEOUT, AdapterBridgeClient};
    use edda_plugin_host::rpc::{
        AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
        METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL,
    };
    use edda_security_core::execution::SessionCoverageSnapshot;
    use edda_security_core::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel};
    use edda_security_core::scopes::{HostApplicationId, ScopeRef};
    use std::path::PathBuf;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "edda-adapter-bridge-test-{}-{}-{}",
            label,
            std::process::id(),
            ExecutionSessionId::new("tmp").as_str().len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn isolated_runtime(root: &std::path::Path) -> (ProductionSecurityRuntime, Arc<PluginHost>) {
        let host_cfg = HostAppConfig::isolated_in(
            root,
            HostApplicationId::new("edda-bridge-test"),
            "Edda Bridge Test",
            vec!["terminal".to_owned(), "agent".to_owned()],
        );
        let plugin_host = Arc::new(PluginHost::with_app_config(host_cfg.clone()));
        let audit_cfg = AuditConfig::new(host_cfg.audit_dir(), host_cfg.app_id.clone());
        let rt = ProductionSecurityRuntime::new_isolated(
            plugin_host.execution_coordinator(),
            host_cfg,
            audit_cfg,
            FsPolicyConfig {
                allowed_roots: vec![root.to_path_buf()],
                ..FsPolicyConfig::default()
            },
            Arc::new(InMemorySecretStore::new()),
        )
        .expect("isolated runtime");
        (rt, plugin_host)
    }

    #[test]
    fn mint_scoped_adapter_env_emits_only_for_consented_agent_adapter_and_never_user_shell() {
        let root = temp_root("mint");
        let (rt, plugin_host) = isolated_runtime(&root);
        let ctx = Arc::new(EddaBridgeContext::for_runtime_with_plugin_host(
            &rt,
            plugin_host,
        ));
        bind_bridge_context_for_runtime(&rt, Arc::clone(&ctx));

        let sid = ExecutionSessionId::new("ses-mint-1");

        // Arbitrary UserShell NEVER receives adapter credentials even if adapter is consented.
        register_consented_adapter_for_runtime(&rt, "claude-code");
        let shell_env = mint_scoped_adapter_env(&rt, "claude-code", &sid, &LaunchTarget::UserShell)
            .expect("user shell returns empty env");
        assert!(shell_env.is_empty());

        // Unconsented adapter NEVER receives adapter credentials.
        let unconsented_env = mint_scoped_adapter_env(
            &rt,
            "codex",
            &sid,
            &LaunchTarget::AgentAdapter {
                adapter_id: "codex".to_owned(),
            },
        )
        .expect("unconsented returns empty env");
        assert!(unconsented_env.is_empty());

        // Consented AgentAdapter receives exactly the 4 scoped variables.
        let adapter_env = mint_scoped_adapter_env(
            &rt,
            "claude-code",
            &sid,
            &LaunchTarget::AgentAdapter {
                adapter_id: "claude-code".to_owned(),
            },
        )
        .expect("consented agent adapter mints scoped env");
        assert_eq!(adapter_env.len(), 4);
        let keys: HashSet<&str> = adapter_env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            HashSet::from([
                "EDDA_ADAPTER_BRIDGE",
                "EDDA_ADAPTER_TOKEN",
                "EDDA_EXECUTION_SESSION_ID",
                "EDDA_HOST_APP_ID",
            ])
        );

        stop_adapter_bridge_for_runtime(&rt);
        rt.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn edda_adapter_bridge_enforces_activation_confirm_callback_and_revocation() {
        let root = temp_root("lifecycle");
        let (rt, plugin_host) = isolated_runtime(&root);
        let ctx = Arc::new(EddaBridgeContext::for_runtime_with_plugin_host(
            &rt,
            plugin_host,
        ));
        ctx.add_consented_adapter("claude-code");
        ctx.set_policy_provider(Some(Arc::new(|req| {
            if req.hook == ExecutionHookKind::BeforeCommand {
                (
                    vec![],
                    vec![ScopedPolicyRule {
                        rule_id: "confirm-bash".to_owned(),
                        scope_level: PolicyScopeLevel::Global,
                        scope_id: None,
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: "Confirm Bash command".to_owned(),
                        reason_es: None,
                        code: None,
                    }],
                )
            } else {
                (vec![], vec![])
            }
        })));
        ctx.set_confirm_callback(Some(Arc::new(|req| {
            assert_eq!(req.request.hook, ExecutionHookKind::BeforeCommand);
            BridgeConfirmResolution::Pending {
                pending_id: "pend-wave2-42".to_owned(),
                reason: Some("awaiting human approval".to_owned()),
            }
        })));
        bind_bridge_context_for_runtime(&rt, Arc::clone(&ctx));

        let sid = ExecutionSessionId::new("ses-e2e-1");
        let env = mint_scoped_adapter_env(
            &rt,
            "claude-code",
            &sid,
            &LaunchTarget::AgentAdapter {
                adapter_id: "claude-code".to_owned(),
            },
        )
        .expect("mint env");
        let endpoint = env
            .iter()
            .find(|(k, _)| k == "EDDA_ADAPTER_BRIDGE")
            .unwrap()
            .1
            .clone();
        let token = env
            .iter()
            .find(|(k, _)| k == "EDDA_ADAPTER_TOKEN")
            .unwrap()
            .1
            .clone();

        let state = rt.adapter_bridge_state().expect("bridge running");
        assert_eq!(state.endpoint.to_string(), endpoint);

        let reg_res = AdapterBridgeClient::call(
            &state.endpoint,
            &token,
            METHOD_AGENT_REGISTER,
            serde_json::to_value(&AgentRegisterParams {
                adapter_id: "claude-code".to_owned(),
                agent_name: "Claude Code".to_owned(),
                agent_version: "1.0.0".to_owned(),
                supported_hooks: vec![
                    ExecutionHookKind::BeforeCommand,
                    ExecutionHookKind::BeforeToolCall,
                ],
                reported_coverage: ExecutionCoverage::Enforced,
                capabilities: vec!["PreToolUse".to_owned()],
                os_pid: Some(std::process::id()),
                executable_path: None,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .expect("register succeeds");
        assert_eq!(reg_res["coverage"], serde_json::json!("cooperative"));

        AdapterBridgeClient::call(
            &state.endpoint,
            &token,
            METHOD_AGENT_SESSION,
            serde_json::to_value(&AgentSessionParams {
                adapter_id: "claude-code".to_owned(),
                session_id: sid.clone(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::session(sid.as_str()),
                scopes: vec![ScopeRef::session(sid.as_str())],
                identity: ExecutionIdentity::declared(
                    "adapter:claude-code",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .expect("session start");

        let tool_res = AdapterBridgeClient::call(
            &state.endpoint,
            &token,
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(&AgentToolCallParams {
                adapter_id: "claude-code".to_owned(),
                session_id: sid.clone(),
                tool_name: "Bash".to_owned(),
                arguments_preview: "ls -la".to_owned(),
                targets: vec![],
                resources: vec![],
                payload_hash: "h".to_owned(),
                payload_bytes: 6,
                coverage: ExecutionCoverage::Cooperative,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .expect("tool_call evaluates");
        assert_eq!(tool_res["decision"], serde_json::json!("confirm"));
        assert_eq!(tool_res["allowed"], serde_json::json!(false));
        assert_eq!(tool_res["code"], serde_json::json!("confirmation_required"));
        assert_eq!(tool_res["pending_id"], serde_json::json!("pend-wave2-42"));

        // Ensure raw bearer token was NEVER persisted in AuditLog.
        let _ = rt.audit_log.flush();
        let audit_raw =
            std::fs::read_to_string(rt.host_config.audit_dir().join("audit.ndjson")).unwrap();
        assert!(!audit_raw.contains(&token));

        // Revocation rejects subsequent calls with the old token.
        assert!(revoke_adapter_session_tokens(&rt, &sid) >= 1);
        let revoked_err = AdapterBridgeClient::call(
            &state.endpoint,
            &token,
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(&AgentToolCallParams {
                adapter_id: "claude-code".to_owned(),
                session_id: sid.clone(),
                tool_name: "Bash".to_owned(),
                arguments_preview: "ls".to_owned(),
                targets: vec![],
                resources: vec![],
                payload_hash: "h2".to_owned(),
                payload_bytes: 2,
                coverage: ExecutionCoverage::Cooperative,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(
            revoked_err,
            crate::plugin_host::AdapterBridgeError::RemoteError(_)
        ));

        // Check `ExecutionAction` import used in test assertion on audit coverage.
        assert_eq!(
            rt.coordinator
                .coverage_registry()
                .snapshot(&sid)
                .get(CoverageDomain::ToolCall),
            ExecutionCoverage::Cooperative
        );
        // OS domains remain unpromoted (Unknown) even after adapter session registration.
        assert_eq!(
            rt.coordinator
                .coverage_registry()
                .snapshot(&sid)
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Unknown
        );
        // Scoped adapter capability set must exclude ExecutionCoverage.
        assert!(
            !default_scoped_adapter_capabilities().contains(&PluginCapability::ExecutionCoverage)
        );

        stop_adapter_bridge_for_runtime(&rt);
        rt.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }
}
