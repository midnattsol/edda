//! Reusable, host-agnostic plugin host (`edda-plugin-rpc/1` v1.0 & v1.1) and
//! authenticated Agent Adapter Framework.
//!
//! This crate intentionally has zero dependencies on `gpui`, `tokio`, PTYs,
//! or Edda's application shell.

pub mod adapters;
pub mod bus;
pub mod capabilities;
pub mod host_profile;
pub mod manifest;
pub mod rpc;
pub mod supervisor;

use std::fmt;

use edda_security_core::protection::{EffectiveProtection, GroupProtectionSummary};
use edda_security_core::scopes::{HostApplicationId, HostContextSnapshot, ScopeRef};
use serde::{Deserialize, Serialize};

pub use adapters::{
    ADAPTER_BRIDGE_TIMEOUT, AdapterBridge, AdapterBridgeClient, AdapterBridgeError,
    AdapterBridgeHandler, AdapterRecord, AdapterRegistry, AdapterRegistryConfig,
    AdapterRegistryError, AdapterSessionRecord, AdapterState, AdapterTargetKind,
    AtomicInstallResult, BridgeEndpoint, BridgePeerIdentity, BridgeRequestFrame,
    EDDA_ADAPTER_TOKEN_ENV, InstallConsent, InstallError, MAX_BRIDGE_INFLIGHT, RequestPermit,
    RoleSeparationError, constant_time_eq, generate_adapter_token, install_json_hook_entry,
    install_toml_section, uninstall_json_hook_entry, uninstall_toml_section, validate_plugin_role,
};
pub use bus::{
    AdapterLifecyclePhase, BusShutdownError, CommandLifecyclePhase, DispatchedEvent,
    EVENT_COALESCE_WINDOW, EventSubscriberSink, PluginEventBus, PluginEventKind,
    PluginEventPayload, SUBSCRIBER_EVENT_QUEUE_CAPACITY,
};
pub use capabilities::{
    CapabilityDeniedError, CapabilityRiskTier, ConsentEvaluation, ConsentRecord,
    ExecutionFingerprintBinding, PluginCapability, PluginState, PluginStateKind, RedactedBuffer,
    authorize_host_method, compute_capability_fingerprint,
    compute_execution_capability_fingerprint, evaluate_consent, evaluate_execution_consent,
    hash_file_sha256, redact_terminal_buffer_for_plugin, required_capability_for_method,
};
pub use host_profile::{HostAppConfig, HostPersistedStore, HostPolicyOverride};
pub use manifest::{
    ActionContribution, ActionSurface, CURRENT_PROTOCOL_VERSION, CURRENT_PROTOCOL_VERSION_STR,
    CommandContribution, ContextMenuContribution, ContextMenuTarget, DiscoveredManifestEntry,
    HOST_MAX_PROTOCOL, HOST_MIN_PROTOCOL, InvalidManifestEntry, MANIFEST_SCHEMA_VERSION,
    ManifestActivation, ManifestCapabilities, ManifestContributions, ManifestEntrypoints,
    ManifestError, NotificationContribution, NotificationLevel, PluginKind, PluginManifest,
    PolicyConfirmationContribution, ProtectionFilter, SettingContribution, SettingKind,
    ValidatedManifest, current_platform_key, discover_manifests_in_dirs, install_local_plugin,
    load_and_validate_manifest, negotiate_protocol_range, parse_and_validate_manifest,
    uninstall_local_plugin, update_local_plugin, validate_plugin_id,
    validate_relative_entrypoint_str, validate_semver,
};
pub use rpc::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentRegisterResult, AgentSessionAction, AgentSessionParams,
    AgentSessionResult, AgentToolCallParams, AgentToolCallResult, COMMAND_EXECUTE_TIMEOUT,
    DiagnosticRingBuffer, ERR_CAPABILITY_DENIED, ERR_CONSENT_REQUIRED, ERR_FRAME_TOO_LARGE,
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE,
    ERR_PROTECTED_REJECTED, ERR_TIMEOUT, ExecutionCoverageParams, ExecutionCoverageResult,
    ExecutionEvaluateParams, ExecutionVerdictResult, FrameReadError, INITIALIZE_TIMEOUT,
    IncomingRpcMessage, InitializeParams, InitializeResult, MAX_FRAME_BYTES,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE, METHOD_EXECUTION_EVALUATE,
    OUTBOUND_QUEUE_CAPACITY, POLICY_EVALUATE_TIMEOUT, RPC_PROTOCOL_ID, RPC_PROTOCOL_VERSION,
    RPC_PROTOCOL_VERSION_1_1, RpcConnection, RpcErrorObject, RpcEventSink, RpcHostHandler, RpcId,
    RpcNotification, RpcRequest, RpcResponse, RpcTransportError, SHUTDOWN_TIMEOUT,
    encode_ndjson_frame, is_supported_protocol_version, parse_incoming_rpc_line,
    read_ndjson_line_bounded,
};
pub use supervisor::{
    MAX_CONCURRENT_EXECUTION_EVALUATIONS, PluginHost, PluginHostConfig, PluginHostError,
    PluginPolicyOverride, PluginRecordSnapshot, build_clean_plugin_env,
    build_clean_plugin_env_for_protocol, global_plugin_host, shutdown_global_host,
};

/// Verified shell telemetry/blocking capability reported per pane in [`ContextSnapshotV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellTelemetryCapability {
    #[default]
    None,
    OpaqueRemote,
    GatewayMultiplexed,
    TelemetryLimited,
    ObserveCommand,
    TelemetryAndHook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPaneSnapshotV1 {
    pub external_id: String,
    pub window_id: u64,
    pub tab_id: u64,
    pub pane_id: u64,
    pub title: String,
    pub cwd: Option<String>,
    pub is_active: bool,
    pub is_remote: bool,
    pub shell_capability: ShellTelemetryCapability,
    pub has_running_process: bool,
    pub protection: EffectiveProtection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextTabSnapshotV1 {
    pub external_id: String,
    pub window_id: u64,
    pub tab_id: u64,
    pub group_id: Option<String>,
    pub title: String,
    pub is_active: bool,
    pub protection: EffectiveProtection,
    pub active_pane_id: Option<String>,
    pub panes: Vec<ContextPaneSnapshotV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextGroupSnapshotV1 {
    #[serde(default)]
    pub profile_id: Option<String>,
    pub external_id: String,
    pub window_id: u64,
    pub group_id: u64,
    pub name: String,
    pub default_protected: bool,
    pub protection_summary: GroupProtectionSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextWindowSnapshotV1 {
    pub external_id: String,
    pub window_id: u64,
    pub is_focused: bool,
    pub active_tab_id: Option<String>,
    pub tabs: Vec<ContextTabSnapshotV1>,
    pub groups: Vec<ContextGroupSnapshotV1>,
}

/// Stable cross-window host context snapshot exposed to authorized `"1.0"` plugins (`context.read`).
/// Contains globally unique composite IDs and never exposes raw PTY FDs, env vars, or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSnapshotV1 {
    pub schema_version: u32,
    pub protection_epoch: u64,
    pub active_window_id: Option<String>,
    pub active_tab_id: Option<String>,
    pub active_pane_id: Option<String>,
    pub windows: Vec<ContextWindowSnapshotV1>,
}

impl Default for ContextSnapshotV1 {
    fn default() -> Self {
        Self {
            schema_version: 1,
            protection_epoch: 0,
            active_window_id: None,
            active_tab_id: None,
            active_pane_id: None,
            windows: Vec::new(),
        }
    }
}

/// Notification emitted by an authorized plugin (`ui.notify`) for host-rendered UI toasts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginNotification {
    pub plugin_id: String,
    pub plugin_name: String,
    pub level: NotificationLevel,
    pub title: String,
    pub body: String,
}

/// Outcome of a plugin-requested terminal/scope write (`terminal.send` / `terminal.propose_send`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalWriteOutcome {
    Sent,
    ProposalQueued,
}

/// Errors returned by [`PluginHostContextProvider`] and [`HostContextProvider`] host callbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostActionError {
    NotFound(String),
    InvalidTarget(String),
    ProtectedDenied(String),
    RequiresConfirmation(String),
    Internal(String),
}

impl fmt::Display for HostActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::InvalidTarget(msg) => write!(f, "invalid target: {msg}"),
            Self::ProtectedDenied(msg) => write!(f, "protected terminal denied write: {msg}"),
            Self::RequiresConfirmation(msg) => write!(f, "confirmation required: {msg}"),
            Self::Internal(msg) => write!(f, "host internal error: {msg}"),
        }
    }
}

impl std::error::Error for HostActionError {}

/// Legacy `"1.0"` host callback interface implemented by Edda (`EddaApp` / shared state bridge).
pub trait PluginHostContextProvider: Send + Sync {
    fn snapshot(&self) -> ContextSnapshotV1;

    fn read_terminal_buffer(
        &self,
        pane_external_id: &str,
        max_lines: usize,
    ) -> Result<String, HostActionError>;

    fn send_terminal_input(
        &self,
        plugin_id: &str,
        pane_external_id: &str,
        text: &str,
        propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError>;

    fn notify_ui(&self, notification: PluginNotification);
}

/// Host-agnostic v1.1 context provider interface implemented by Edda, `edda-headless-host`,
/// or any future embedding application (such as Cynamon at the `Space`/`Workspace` level).
pub trait HostContextProvider: Send + Sync {
    fn host_snapshot(&self) -> HostContextSnapshot;

    fn read_scope_buffer(
        &self,
        scope: &ScopeRef,
        _max_lines: usize,
    ) -> Result<String, HostActionError> {
        Err(HostActionError::NotFound(format!(
            "scope buffer unavailable for '{scope}'"
        )))
    }

    fn send_scope_input(
        &self,
        _plugin_id: &str,
        scope: &ScopeRef,
        _text: &str,
        _propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        Err(HostActionError::NotFound(format!(
            "scope input unavailable for '{scope}'"
        )))
    }

    fn notify_ui(&self, notification: PluginNotification);
}

/// Default no-op legacy context provider active before GUI registration or in CLI/headless checks.
#[derive(Debug, Default)]
pub struct NullContextProvider;

impl PluginHostContextProvider for NullContextProvider {
    fn snapshot(&self) -> ContextSnapshotV1 {
        ContextSnapshotV1::default()
    }

    fn read_terminal_buffer(
        &self,
        pane_external_id: &str,
        _max_lines: usize,
    ) -> Result<String, HostActionError> {
        Err(HostActionError::NotFound(format!(
            "no active pane '{pane_external_id}'"
        )))
    }

    fn send_terminal_input(
        &self,
        _plugin_id: &str,
        pane_external_id: &str,
        _text: &str,
        _propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        Err(HostActionError::NotFound(format!(
            "no active pane '{pane_external_id}'"
        )))
    }

    fn notify_ui(&self, _notification: PluginNotification) {}
}

/// Default no-op host-agnostic context provider.
#[derive(Debug, Clone)]
pub struct NullHostContextProvider {
    pub app_id: HostApplicationId,
    pub host_capabilities: Vec<String>,
}

impl Default for NullHostContextProvider {
    fn default() -> Self {
        Self {
            app_id: HostApplicationId::new("edda"),
            host_capabilities: Vec::new(),
        }
    }
}

impl HostContextProvider for NullHostContextProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        HostContextSnapshot::new(self.app_id.clone(), self.host_capabilities.clone(), 0)
    }

    fn notify_ui(&self, _notification: PluginNotification) {}
}
