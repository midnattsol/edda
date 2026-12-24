//! Per-runtime bridge lifecycle, token issuance and revocation.

use super::*;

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
    let Some(prepared) = prepare_adapter_env(runtime, adapter_id, session_id, target, None)? else {
        return Ok(Vec::new());
    };
    prepared.activation.activate();
    Ok(prepared.variables)
}

/// Keep the activation guard in the host until the session belongs to a published pane.
/// Dropping it on any failed launch invalidates the credential.
pub struct PreparedAdapterEnv {
    pub variables: Vec<(String, String)>,
    pub activation: edda_plugin_host::adapters::PendingAdapterToken,
}

pub fn prepare_adapter_env(
    runtime: &ProductionSecurityRuntime,
    adapter_id: &str,
    session_id: &ExecutionSessionId,
    target: &LaunchTarget,
    monitor: Option<&Arc<TurnMonitor>>,
) -> Result<Option<PreparedAdapterEnv>, String> {
    if !target.allows_adapter_bridge_env() {
        return Ok(None);
    }
    let LaunchTarget::AgentAdapter {
        adapter_id: target_adapter_id,
    } = target
    else {
        return Ok(None);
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
        return Ok(None);
    }

    let state = ensure_adapter_bridge_started_with_context(runtime, Arc::clone(&context))?;
    let spec = ScopedTokenSpec::for_session(
        adapter_id,
        session_id.clone(),
        if edda_agents::catalog::turns_only(adapter_id) {
            vec![PluginCapability::AgentObserve]
        } else {
            default_scoped_adapter_capabilities()
        },
    );
    let (issued, activation) = context
        .token_registry()
        .prepare_token(spec)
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
    let variables = vec![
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
    ];
    Ok(Some(PreparedAdapterEnv {
        variables,
        activation,
    }))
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
