//! Thin re-export facade for [`edda_plugin_host`] plus [`EddaContextProviderBridge`].

pub mod adapter_bridge;
pub use edda_plugin_host::adapters::bridge::AgentTurnState;
pub mod bus;
pub mod capabilities;
pub mod manifest;
pub mod rpc;
pub mod supervisor;

use std::collections::BTreeMap;
use std::sync::Arc;

use edda_security_core::protection::parse_external_id;
use edda_security_core::scopes::{
    HostApplicationId, HostCapability, HostContextSnapshot, HostScopeNode, ScopeKind, ScopeRef,
};

pub use adapter_bridge::{
    AdapterCancelRecord, AdapterConfirmCallback, AdapterConfirmRequest,
    AdapterHostSnapshotProvider, AdapterPolicyProvider, EddaAdapterBridgeHandler,
    EddaBridgeBackend, EddaBridgeContext, bind_bridge_context_for_runtime,
    bridge_context_for_runtime, default_scoped_adapter_capabilities, ensure_adapter_bridge_started,
    ensure_adapter_bridge_started_with_context, mint_scoped_adapter_env,
    register_consented_adapter_for_runtime, revoke_adapter_session_tokens,
    set_adapter_confirm_callback_for_runtime, set_adapter_host_snapshot_provider_for_runtime,
    set_adapter_policy_provider_for_runtime, stop_adapter_bridge_for_runtime,
    sync_consented_adapters_for_runtime,
};
pub use edda_plugin_host::adapters::{
    AgentCancelParams, AgentCancelResult, AgentCompleteParams, AgentCompleteResult,
    BridgeAuditEvent, BridgeConfirmResolution, BridgeHostBackend, DEFAULT_SCOPED_TOKEN_TTL,
    HostAdapterBridgeHandler, IssuedAdapterToken, METHOD_AGENT_CANCEL, METHOD_AGENT_COMPLETE,
    ScopedAdapterTokenRegistry, ScopedTokenGrant, ScopedTokenSpec, classify_tool_call_hooks,
};
pub use edda_plugin_host::{
    ADAPTER_BRIDGE_TIMEOUT, ActionContribution, ActionSurface, AdapterBridge, AdapterBridgeClient,
    AdapterBridgeError, AdapterBridgeHandler, AdapterLifecyclePhase, AdapterRecord,
    AdapterRegistry, AdapterRegistryConfig, AdapterRegistryError, AdapterSessionRecord,
    AdapterState, AdapterTargetKind, AtomicInstallResult, BridgeEndpoint, BridgePeerIdentity,
    BridgeRequestFrame, BusShutdownError, COMMAND_EXECUTE_TIMEOUT, CURRENT_PROTOCOL_VERSION,
    CURRENT_PROTOCOL_VERSION_STR, CapabilityDeniedError, CapabilityRiskTier, CommandContribution,
    CommandLifecyclePhase, ConsentEvaluation, ConsentRecord, ContextGroupSnapshotV1,
    ContextMenuContribution, ContextMenuTarget, ContextPaneSnapshotV1, ContextSnapshotV1,
    ContextTabSnapshotV1, ContextWindowSnapshotV1, DiagnosticRingBuffer, DiscoveredManifestEntry,
    DispatchedEvent, EDDA_ADAPTER_TOKEN_ENV, ERR_CAPABILITY_DENIED, ERR_CONSENT_REQUIRED,
    ERR_FRAME_TOO_LARGE, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE, ERR_PROTECTED_REJECTED, ERR_TIMEOUT, EVENT_COALESCE_WINDOW,
    EventSubscriberSink, ExecutionCoverageParams, ExecutionCoverageResult, ExecutionEvaluateParams,
    ExecutionFingerprintBinding, ExecutionVerdictResult, FrameReadError, HOST_MAX_PROTOCOL,
    HOST_MIN_PROTOCOL, HostActionError, HostAppConfig, HostContextProvider, HostPersistedStore,
    HostPolicyOverride, INITIALIZE_TIMEOUT, IncomingRpcMessage, InitializeParams, InitializeResult,
    InstallConsent, InstallError, InvalidManifestEntry, MANIFEST_SCHEMA_VERSION,
    MAX_BRIDGE_INFLIGHT, MAX_CONCURRENT_EXECUTION_EVALUATIONS, MAX_FRAME_BYTES,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE, METHOD_EXECUTION_EVALUATE,
    ManifestActivation, ManifestCapabilities, ManifestContributions, ManifestEntrypoints,
    ManifestError, NotificationContribution, NotificationLevel, NullContextProvider,
    NullHostContextProvider, OUTBOUND_QUEUE_CAPACITY, POLICY_EVALUATE_TIMEOUT, PluginCapability,
    PluginEventBus, PluginEventKind, PluginEventPayload, PluginHost, PluginHostConfig,
    PluginHostContextProvider, PluginHostError, PluginKind, PluginManifest, PluginNotification,
    PluginPolicyOverride, PluginRecordSnapshot, PluginState, PluginStateKind,
    PolicyConfirmationContribution, ProtectionFilter, RPC_PROTOCOL_ID, RPC_PROTOCOL_VERSION,
    RPC_PROTOCOL_VERSION_1_1, RedactedBuffer, RequestPermit, RoleSeparationError, RpcConnection,
    RpcErrorObject, RpcEventSink, RpcHostHandler, RpcId, RpcNotification, RpcRequest, RpcResponse,
    RpcTransportError, SHUTDOWN_TIMEOUT, SUBSCRIBER_EVENT_QUEUE_CAPACITY, SettingContribution,
    SettingKind, ShellTelemetryCapability, TerminalWriteOutcome, ValidatedManifest, adapters,
    authorize_host_method, build_clean_plugin_env, build_clean_plugin_env_for_protocol,
    compute_capability_fingerprint, compute_execution_capability_fingerprint, constant_time_eq,
    current_platform_key, discover_manifests_in_dirs, encode_ndjson_frame, evaluate_consent,
    evaluate_execution_consent, generate_adapter_token, global_plugin_host, hash_file_sha256,
    host_profile, install_json_hook_entry, install_local_plugin, install_toml_section,
    is_supported_protocol_version, load_and_validate_manifest, negotiate_protocol_range,
    parse_and_validate_manifest, parse_incoming_rpc_line, read_ndjson_line_bounded,
    redact_terminal_buffer_for_plugin, required_capability_for_method, shutdown_global_host,
    uninstall_json_hook_entry, uninstall_local_plugin, uninstall_toml_section, update_local_plugin,
    validate_plugin_id, validate_plugin_role, validate_relative_entrypoint_str, validate_semver,
};

/// Bridges Edda's existing [`PluginHostContextProvider`] (`ContextSnapshotV1` with
/// windows/groups/tabs/panes) into the host-agnostic [`HostContextProvider`]
/// (`HostContextSnapshot` with `ScopeRef` nodes and `HostCapability` metadata).
pub struct EddaContextProviderBridge {
    inner: Arc<dyn PluginHostContextProvider>,
}

impl EddaContextProviderBridge {
    pub fn new(inner: Arc<dyn PluginHostContextProvider>) -> Self {
        Self { inner }
    }

    pub fn project_snapshot(snap: &ContextSnapshotV1) -> HostContextSnapshot {
        let app_scope = ScopeRef::application("edda");
        let mut out = HostContextSnapshot::new(
            HostApplicationId::new("edda"),
            vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::TERMINAL.to_owned(),
                HostCapability::TAB.to_owned(),
                HostCapability::GROUP.to_owned(),
                HostCapability::PROCESS.to_owned(),
                HostCapability::PTY.to_owned(),
            ],
            snap.protection_epoch,
        );
        out.active_scope = snap
            .active_pane_id
            .as_deref()
            .map(ScopeRef::terminal)
            .or_else(|| snap.active_tab_id.as_deref().map(ScopeRef::tab))
            .or_else(|| snap.active_window_id.as_deref().map(ScopeRef::workspace));

        for win in &snap.windows {
            let win_scope = ScopeRef::workspace(&win.external_id);
            let win_protected = win.tabs.iter().any(|t| t.protection.protected);
            let win_prot = edda_security_core::protection::EffectiveProtection {
                protected: win_protected,
                ..Default::default()
            };
            out.scopes.push(HostScopeNode {
                scope: win_scope.clone(),
                parent: Some(app_scope.clone()),
                label: win.external_id.clone(),
                is_active: win.is_focused,
                protection: win_prot,
                metadata: BTreeMap::new(),
            });

            for grp in &win.groups {
                let mut meta = BTreeMap::new();
                if let Some(pid) = &grp.profile_id {
                    meta.insert("profile_id".to_owned(), pid.clone());
                }
                out.scopes.push(HostScopeNode {
                    scope: ScopeRef::group(&grp.external_id),
                    parent: Some(win_scope.clone()),
                    label: grp.name.clone(),
                    is_active: false,
                    protection: edda_security_core::protection::EffectiveProtection {
                        protected: grp.default_protected,
                        ..Default::default()
                    },
                    metadata: meta,
                });
            }

            for tab in &win.tabs {
                let tab_scope = ScopeRef::tab(&tab.external_id);
                let tab_parent = tab
                    .group_id
                    .as_deref()
                    .map(ScopeRef::group)
                    .unwrap_or_else(|| win_scope.clone());
                out.scopes.push(HostScopeNode {
                    scope: tab_scope.clone(),
                    parent: Some(tab_parent),
                    label: tab.title.clone(),
                    is_active: tab.is_active,
                    protection: tab.protection,
                    metadata: BTreeMap::new(),
                });

                for pane in &tab.panes {
                    let mut meta = BTreeMap::new();
                    if let Some(cwd) = &pane.cwd {
                        meta.insert("cwd".to_owned(), cwd.clone());
                    }
                    meta.insert("is_remote".to_owned(), pane.is_remote.to_string());
                    meta.insert(
                        "has_running_process".to_owned(),
                        pane.has_running_process.to_string(),
                    );
                    out.scopes.push(HostScopeNode {
                        scope: ScopeRef::terminal(&pane.external_id),
                        parent: Some(tab_scope.clone()),
                        label: pane.title.clone(),
                        is_active: pane.is_active,
                        protection: pane.protection,
                        metadata: meta,
                    });
                }
            }
        }
        out
    }
}

impl HostContextProvider for EddaContextProviderBridge {
    fn host_snapshot(&self) -> HostContextSnapshot {
        let snap = self.inner.snapshot();
        Self::project_snapshot(&snap)
    }

    fn read_scope_buffer(
        &self,
        scope: &ScopeRef,
        max_lines: usize,
    ) -> Result<String, HostActionError> {
        if scope.kind != ScopeKind::Terminal || parse_external_id(&scope.id).is_none() {
            return Err(HostActionError::InvalidTarget(scope.to_string()));
        }
        self.inner.read_terminal_buffer(&scope.id, max_lines)
    }

    fn send_scope_input(
        &self,
        plugin_id: &str,
        scope: &ScopeRef,
        text: &str,
        propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        if scope.kind != ScopeKind::Terminal || parse_external_id(&scope.id).is_none() {
            return Err(HostActionError::InvalidTarget(scope.to_string()));
        }
        self.inner
            .send_terminal_input(plugin_id, &scope.id, text, propose_only)
    }

    fn notify_ui(&self, notification: PluginNotification) {
        self.inner.notify_ui(notification);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda_security_core::protection::{
        GroupProtectionSummary, ProtectionOrigin, ProtectionOverride, resolve_protection,
    };

    #[test]
    fn edda_context_provider_bridge_projects_windows_groups_tabs_panes_to_scopes() {
        let prot = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        );
        let snap = ContextSnapshotV1 {
            schema_version: 1,
            protection_epoch: 5,
            active_window_id: Some("win:1".to_owned()),
            active_tab_id: Some("win:1:tab:2".to_owned()),
            active_pane_id: Some("win:1:pane:3".to_owned()),
            windows: vec![ContextWindowSnapshotV1 {
                external_id: "win:1".to_owned(),
                window_id: 1,
                is_focused: true,
                active_tab_id: Some("win:1:tab:2".to_owned()),
                groups: vec![ContextGroupSnapshotV1 {
                    profile_id: Some("prod".to_owned()),
                    external_id: "win:1:grp:1".to_owned(),
                    window_id: 1,
                    group_id: 1,
                    name: "Prod".to_owned(),
                    default_protected: true,
                    protection_summary: GroupProtectionSummary::Full { total_tabs: 1 },
                }],
                tabs: vec![ContextTabSnapshotV1 {
                    external_id: "win:1:tab:2".to_owned(),
                    window_id: 1,
                    tab_id: 2,
                    group_id: Some("win:1:grp:1".to_owned()),
                    title: "Shell".to_owned(),
                    is_active: true,
                    protection: prot,
                    active_pane_id: Some("win:1:pane:3".to_owned()),
                    panes: vec![ContextPaneSnapshotV1 {
                        external_id: "win:1:pane:3".to_owned(),
                        window_id: 1,
                        tab_id: 2,
                        pane_id: 3,
                        title: "zsh".to_owned(),
                        cwd: Some("/srv".to_owned()),
                        is_active: true,
                        is_remote: false,
                        shell_capability: ShellTelemetryCapability::TelemetryAndHook,
                        has_running_process: true,
                        protection: prot,
                    }],
                }],
            }],
        };

        let host_snap = EddaContextProviderBridge::project_snapshot(&snap);
        assert_eq!(host_snap.host_app_id.as_str(), "edda");
        assert_eq!(host_snap.policy_epoch, 5);
        assert_eq!(
            host_snap.active_scope,
            Some(ScopeRef::terminal("win:1:pane:3"))
        );
        assert!(host_snap.has_capability(HostCapability::TERMINAL));
        assert!(host_snap.has_capability(HostCapability::TAB));
        assert!(host_snap.any_protected());
        assert!(
            host_snap
                .find_scope(&ScopeRef::terminal("win:1:pane:3"))
                .is_some()
        );
    }
}
