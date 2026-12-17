//! Wire types, SHA-256 digests, and bounded NDJSON framing for `edda-plugin-rpc/1` (`"1.0"` & `"1.1"`).

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read};

use serde::{Deserialize, Serialize};

pub const RPC_PROTOCOL_ID: &str = "edda-plugin-rpc/1";
pub const RPC_PROTOCOL_VERSION: &str = "1.0";
pub const RPC_PROTOCOL_VERSION_1_1: &str = "1.1";
pub const CURRENT_PROTOCOL_VERSION_STR: &str = RPC_PROTOCOL_VERSION_1_1;
pub const JSONRPC_VERSION: &str = "2.0";

pub const METHOD_EXECUTION_EVALUATE: &str = "execution/evaluate";
pub const METHOD_EXECUTION_COVERAGE: &str = "execution/coverage";
pub const METHOD_CONTEXT_GET_HOST_SNAPSHOT: &str = "context/get_host_snapshot";
pub const METHOD_AGENT_REGISTER: &str = "agent/register";
pub const METHOD_AGENT_SESSION: &str = "agent/session";
pub const METHOD_AGENT_OBSERVE: &str = "agent/observe";
pub const METHOD_AGENT_AUTHORIZE: &str = "agent/authorize";
pub const METHOD_AGENT_TOOL_CALL: &str = "agent/tool_call";

pub const EDDA_ADAPTER_TOKEN_ENV: &str = "EDDA_ADAPTER_TOKEN";
pub const EDDA_ADAPTER_ENDPOINT_ENV: &str = "EDDA_ADAPTER_ENDPOINT";
pub const EDDA_ADAPTER_SOCKET_ENV: &str = "EDDA_ADAPTER_SOCKET";

/// Strict `1 MiB` NDJSON frame limit in both directions.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Standard JSON-RPC 2.0 and Edda plugin protocol error codes.
pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_FRAME_TOO_LARGE: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;
pub const ERR_CAPABILITY_DENIED: i64 = -32002;
pub const ERR_CONSENT_REQUIRED: i64 = -32003;
pub const ERR_TIMEOUT: i64 = -32004;
pub const ERR_PROTECTED_REJECTED: i64 = -32005;

pub fn is_supported_protocol_version(version: &str) -> bool {
    matches!(
        version.trim(),
        RPC_PROTOCOL_VERSION | RPC_PROTOCOL_VERSION_1_1
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    Number(i64),
    String(String),
}

impl fmt::Display for RpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl RpcErrorObject {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(ERR_METHOD_NOT_FOUND, format!("unknown method '{method}'"))
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_PARAMS, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ERR_INTERNAL, msg)
    }

    pub fn capability_denied(msg: impl Into<String>) -> Self {
        Self::new(ERR_CAPABILITY_DENIED, msg)
    }

    pub fn frame_too_large(bytes_seen: usize) -> Self {
        Self {
            code: ERR_FRAME_TOO_LARGE,
            message: "FrameTooLarge".to_owned(),
            data: Some(serde_json::json!({
                "limit_bytes": MAX_FRAME_BYTES,
                "bytes_seen": bytes_seen,
            })),
        }
    }
}

impl fmt::Display for RpcErrorObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcErrorObject {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: RpcId,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: RpcId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObject>,
}

impl RpcResponse {
    pub fn ok(id: RpcId, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: RpcId, error: RpcErrorObject) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Authenticated NDJSON request frame sent by local agent adapters over UDS / Named Pipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeRequestFrame {
    pub jsonrpc: String,
    pub id: RpcId,
    pub token: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

impl BridgeRequestFrame {
    pub fn new(
        id: RpcId,
        token: impl Into<String>,
        method: impl Into<String>,
        params: serde_json::Value,
    ) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            token: token.into(),
            method: method.into(),
            params,
        }
    }
}

/// Authenticated NDJSON response frame returned by the host adapter bridge.
pub type BridgeResponseFrame = RpcResponse;

/// Four-role plugin/adapter taxonomy matching `edda-plugin-host::manifest::PluginKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    Adapter,
    PolicyPlugin,
    #[default]
    UtilityPlugin,
    SupervisedExecutionBackend,
}

impl PluginKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adapter => "adapter",
            Self::PolicyPlugin => "policy_plugin",
            Self::UtilityPlugin => "utility_plugin",
            Self::SupervisedExecutionBackend => "supervised_execution_backend",
        }
    }

    pub const fn is_adapter_role(self) -> bool {
        matches!(self, Self::Adapter | Self::SupervisedExecutionBackend)
    }
}

impl fmt::Display for PluginKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Backward-compatible `"1.0"` `initialize` parameters.
///
/// For `"1.1"` host identity & capability negotiation fields (`host_app_id`,
/// `host_capabilities`), see [`InitializeParamsV11`] or `PluginContext::host_app_id()` /
/// `PluginContext::host_capabilities()`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InitializeParams {
    pub protocol_version: String,
    pub edda_version: String,
    pub plugin_id: String,
    pub granted_capabilities: Vec<String>,
    pub subscribed_events: Vec<String>,
    pub settings: BTreeMap<String, serde_json::Value>,
    pub locale: String,
}

/// Extended `"1.1"` `initialize` parameters carrying host application identity and capabilities.
///
/// Deserializes cleanly from both `"1.0"` (omitting `host_app_id` and `host_capabilities`)
/// and `"1.1"` payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InitializeParamsV11 {
    pub protocol_version: String,
    pub edda_version: String,
    pub plugin_id: String,
    pub granted_capabilities: Vec<String>,
    pub subscribed_events: Vec<String>,
    pub settings: BTreeMap<String, serde_json::Value>,
    pub locale: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_capabilities: Vec<String>,
}

impl InitializeParamsV11 {
    pub fn as_v1_0(&self) -> InitializeParams {
        InitializeParams {
            protocol_version: self.protocol_version.clone(),
            edda_version: self.edda_version.clone(),
            plugin_id: self.plugin_id.clone(),
            granted_capabilities: self.granted_capabilities.clone(),
            subscribed_events: self.subscribed_events.clone(),
            settings: self.settings.clone(),
            locale: self.locale.clone(),
        }
    }

    pub fn has_host_capability(&self, cap: &str) -> bool {
        self.host_capabilities.iter().any(|c| c == cap)
    }
}

impl From<InitializeParams> for InitializeParamsV11 {
    fn from(value: InitializeParams) -> Self {
        Self {
            protocol_version: value.protocol_version,
            edda_version: value.edda_version,
            plugin_id: value.plugin_id,
            granted_capabilities: value.granted_capabilities,
            subscribed_events: value.subscribed_events,
            settings: value.settings,
            locale: value.locale,
            host_app_id: None,
            host_capabilities: Vec::new(),
        }
    }
}

impl From<&InitializeParamsV11> for InitializeParams {
    fn from(value: &InitializeParamsV11) -> Self {
        value.as_v1_0()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InitializeResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandExecuteParams {
    pub command_id: String,
    #[serde(default)]
    pub args: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRequestParams {
    pub id: RpcId,
}

/// Risk tier assigned to each plugin capability for explicit user consent UX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityRiskTier {
    Low,
    Medium,
    High,
    Critical,
}

impl CapabilityRiskTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Granular API capabilities matching `edda-plugin-host::capabilities::PluginCapability`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PluginCapability {
    #[serde(rename = "context.read")]
    ContextRead,
    #[serde(rename = "terminal.output_meta")]
    TerminalOutputMeta,
    #[serde(rename = "shell.telemetry")]
    ShellTelemetry,
    #[serde(rename = "terminal.read_buffer")]
    TerminalReadBuffer,
    #[serde(rename = "terminal.write")]
    TerminalWrite,
    #[serde(rename = "policy.evaluate")]
    PolicyEvaluate,
    #[serde(rename = "policy.observe")]
    PolicyObserve,
    #[serde(rename = "ui.notify")]
    UiNotify,
    #[serde(rename = "commands.register")]
    CommandsRegister,
    // R3 capabilities (RPC v1.1 + Agent Adapter Framework)
    #[serde(rename = "agent.register")]
    AgentRegister,
    #[serde(rename = "agent.session")]
    AgentSession,
    #[serde(rename = "agent.observe")]
    AgentObserve,
    #[serde(rename = "agent.authorize")]
    AgentAuthorize,
    #[serde(rename = "agent.tool_call")]
    AgentToolCall,
    #[serde(rename = "execution.evaluate")]
    ExecutionEvaluate,
    #[serde(rename = "execution.observe")]
    ExecutionObserve,
    #[serde(rename = "execution.coverage")]
    ExecutionCoverage,
    #[serde(rename = "credential.broker_ref")]
    CredentialBrokerRef,
}

impl PluginCapability {
    pub const ALL: [Self; 18] = [
        Self::ContextRead,
        Self::TerminalOutputMeta,
        Self::ShellTelemetry,
        Self::TerminalReadBuffer,
        Self::TerminalWrite,
        Self::PolicyEvaluate,
        Self::PolicyObserve,
        Self::UiNotify,
        Self::CommandsRegister,
        Self::AgentRegister,
        Self::AgentSession,
        Self::AgentObserve,
        Self::AgentAuthorize,
        Self::AgentToolCall,
        Self::ExecutionEvaluate,
        Self::ExecutionObserve,
        Self::ExecutionCoverage,
        Self::CredentialBrokerRef,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContextRead => "context.read",
            Self::TerminalOutputMeta => "terminal.output_meta",
            Self::ShellTelemetry => "shell.telemetry",
            Self::TerminalReadBuffer => "terminal.read_buffer",
            Self::TerminalWrite => "terminal.write",
            Self::PolicyEvaluate => "policy.evaluate",
            Self::PolicyObserve => "policy.observe",
            Self::UiNotify => "ui.notify",
            Self::CommandsRegister => "commands.register",
            Self::AgentRegister => "agent.register",
            Self::AgentSession => "agent.session",
            Self::AgentObserve => "agent.observe",
            Self::AgentAuthorize => "agent.authorize",
            Self::AgentToolCall => "agent.tool_call",
            Self::ExecutionEvaluate => "execution.evaluate",
            Self::ExecutionObserve => "execution.observe",
            Self::ExecutionCoverage => "execution.coverage",
            Self::CredentialBrokerRef => "credential.broker_ref",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "context.read" => Some(Self::ContextRead),
            "terminal.output_meta" => Some(Self::TerminalOutputMeta),
            "shell.telemetry" => Some(Self::ShellTelemetry),
            "terminal.read_buffer" => Some(Self::TerminalReadBuffer),
            "terminal.write" => Some(Self::TerminalWrite),
            "policy.evaluate" => Some(Self::PolicyEvaluate),
            "policy.observe" => Some(Self::PolicyObserve),
            "ui.notify" => Some(Self::UiNotify),
            "commands.register" => Some(Self::CommandsRegister),
            "agent.register" => Some(Self::AgentRegister),
            "agent.session" => Some(Self::AgentSession),
            "agent.observe" => Some(Self::AgentObserve),
            "agent.authorize" => Some(Self::AgentAuthorize),
            "agent.tool_call" => Some(Self::AgentToolCall),
            "execution.evaluate" => Some(Self::ExecutionEvaluate),
            "execution.observe" => Some(Self::ExecutionObserve),
            "execution.coverage" => Some(Self::ExecutionCoverage),
            "credential.broker_ref" => Some(Self::CredentialBrokerRef),
            _ => None,
        }
    }

    pub const fn risk_tier(self) -> CapabilityRiskTier {
        match self {
            Self::ContextRead
            | Self::PolicyObserve
            | Self::UiNotify
            | Self::CommandsRegister
            | Self::AgentObserve
            | Self::ExecutionObserve
            | Self::ExecutionCoverage => CapabilityRiskTier::Low,
            Self::TerminalOutputMeta
            | Self::ShellTelemetry
            | Self::PolicyEvaluate
            | Self::AgentRegister
            | Self::AgentSession
            | Self::ExecutionEvaluate => CapabilityRiskTier::Medium,
            Self::TerminalReadBuffer
            | Self::AgentAuthorize
            | Self::AgentToolCall
            | Self::CredentialBrokerRef => CapabilityRiskTier::High,
            Self::TerminalWrite => CapabilityRiskTier::Critical,
        }
    }
}

impl fmt::Display for PluginCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOverride {
    #[default]
    Inherit,
    Protected,
    Unprotected,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOrigin {
    #[default]
    None,
    TabOverride,
    GroupDefault,
    WorkspaceRule,
    MigratedProfile,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub struct EffectiveProtection {
    pub protected: bool,
    pub origin: ProtectionOrigin,
    pub override_mode: ProtectionOverride,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupProtectionSummary {
    None,
    Partial {
        protected_tabs: usize,
        total_tabs: usize,
    },
    Full {
        total_tabs: usize,
    },
}

/// Stable host application identifier (e.g., `"edda"`, `"cynamon"`, `"headless-workspace-host"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HostApplicationId(pub String);

impl HostApplicationId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostApplicationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for HostApplicationId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for HostApplicationId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for HostApplicationId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Structural capability advertised by a host application during initialization.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HostCapability(pub String);

impl HostCapability {
    pub const WORKSPACE: &'static str = "workspace";
    pub const SESSION: &'static str = "session";
    pub const AGENT: &'static str = "agent";
    pub const TERMINAL: &'static str = "terminal";
    pub const TAB: &'static str = "tab";
    pub const GROUP: &'static str = "group";
    pub const PROCESS: &'static str = "process";
    pub const PTY: &'static str = "pty";

    pub fn new(cap: impl Into<String>) -> Self {
        Self(cap.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for HostCapability {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Host-agnostic structural scope classification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Application,
    Workspace,
    Session,
    Agent,
    Terminal,
    Tab,
    Group,
    Process,
    Custom(String),
}

impl ScopeKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Application => "application",
            Self::Workspace => "workspace",
            Self::Session => "session",
            Self::Agent => "agent",
            Self::Terminal => "terminal",
            Self::Tab => "tab",
            Self::Group => "group",
            Self::Process => "process",
            Self::Custom(name) => name.as_str(),
        }
    }
}

impl fmt::Display for ScopeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical, UI-index-independent reference to a host scope node.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopeRef {
    pub kind: ScopeKind,
    pub id: String,
}

impl ScopeRef {
    pub fn new(kind: ScopeKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
        }
    }

    pub fn application(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Application, id)
    }

    pub fn workspace(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Workspace, id)
    }

    pub fn session(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Session, id)
    }

    pub fn agent(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Agent, id)
    }

    pub fn terminal(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Terminal, id)
    }

    pub fn tab(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Tab, id)
    }

    pub fn group(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Group, id)
    }

    pub fn process(pid: u32) -> Self {
        Self::new(ScopeKind::Process, pid.to_string())
    }

    pub fn custom(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Custom(kind.into()), id)
    }
}

impl fmt::Display for ScopeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.id)
    }
}

/// Node in a host's scope hierarchy carrying effective protection and optional metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostScopeNode {
    pub scope: ScopeRef,
    #[serde(default)]
    pub parent: Option<ScopeRef>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub is_active: bool,
    pub protection: EffectiveProtection,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Host-agnostic canonical SHA-256 digest over `(policy_epoch, sorted Vec<(ScopeRef, EffectiveProtection)>)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopeTargetDigest {
    pub epoch: u64,
    pub scope_count: usize,
    pub sha256_hex: String,
}

fn encode_protection_fields(buf: &mut Vec<u8>, prot: EffectiveProtection) {
    buf.push(u8::from(prot.protected));
    buf.push(match prot.origin {
        ProtectionOrigin::None => 0,
        ProtectionOrigin::TabOverride => 1,
        ProtectionOrigin::GroupDefault => 2,
        ProtectionOrigin::WorkspaceRule => 3,
        ProtectionOrigin::MigratedProfile => 4,
    });
    buf.push(match prot.override_mode {
        ProtectionOverride::Inherit => 0,
        ProtectionOverride::Protected => 1,
        ProtectionOverride::Unprotected => 2,
    });
}

impl ScopeTargetDigest {
    pub fn compute(epoch: u64, scopes: &[(ScopeRef, EffectiveProtection)]) -> Self {
        let mut sorted = scopes.to_vec();
        sorted.sort();
        sorted.dedup();

        let mut buf = Vec::with_capacity(16 + sorted.len() * 40);
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        for (scope_ref, prot) in &sorted {
            let kind_bytes = scope_ref.kind.as_str().as_bytes();
            buf.extend_from_slice(&(kind_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(kind_bytes);
            let id_bytes = scope_ref.id.as_bytes();
            buf.extend_from_slice(&(id_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(id_bytes);
            encode_protection_fields(&mut buf, *prot);
        }

        Self {
            epoch,
            scope_count: sorted.len(),
            sha256_hex: sha256_hex(&buf),
        }
    }
}

/// Versioned, host-agnostic context snapshot shared across hosts, policies, and plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostContextSnapshot {
    pub schema_version: u32,
    pub host_app_id: HostApplicationId,
    #[serde(default)]
    pub host_capabilities: Vec<String>,
    pub policy_epoch: u64,
    #[serde(default)]
    pub active_scope: Option<ScopeRef>,
    #[serde(default)]
    pub scopes: Vec<HostScopeNode>,
}

impl HostContextSnapshot {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    pub fn new(
        host_app_id: impl Into<HostApplicationId>,
        host_capabilities: Vec<String>,
        policy_epoch: u64,
    ) -> Self {
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            host_app_id: host_app_id.into(),
            host_capabilities,
            policy_epoch,
            active_scope: None,
            scopes: Vec::new(),
        }
    }

    pub fn has_capability(&self, capability: &str) -> bool {
        self.host_capabilities.iter().any(|c| c == capability)
    }

    pub fn find_scope(&self, target: &ScopeRef) -> Option<&HostScopeNode> {
        self.scopes.iter().find(|n| &n.scope == target)
    }

    pub fn any_protected(&self) -> bool {
        self.scopes.iter().any(|n| n.protection.protected)
    }

    pub fn scope_digest(&self) -> ScopeTargetDigest {
        let pairs: Vec<(ScopeRef, EffectiveProtection)> = self
            .scopes
            .iter()
            .map(|node| (node.scope.clone(), node.protection))
            .collect();
        ScopeTargetDigest::compute(self.policy_epoch, &pairs)
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationLevel {
    Info,
    Warn,
    Danger,
}

impl NotificationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Danger => "danger",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalWriteOutcome {
    Sent,
    ProposalQueued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBufferResult {
    pub pane_id: String,
    pub text: String,
    pub redaction_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalWriteResult {
    pub pane_id: String,
    pub outcome: TerminalWriteOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHookKind {
    BeforePaste,
    BeforeBroadcast,
    BeforeAgentWrite,
    BeforeExternalWrite,
    BeforeClose,
    BeforeProtectionChange,
    BeforeCommand,
}

impl PolicyHookKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforePaste => "before_paste",
            Self::BeforeBroadcast => "before_broadcast",
            Self::BeforeAgentWrite => "before_agent_write",
            Self::BeforeExternalWrite => "before_external_write",
            Self::BeforeClose => "before_close",
            Self::BeforeProtectionChange => "before_protection_change",
            Self::BeforeCommand => "before_command",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecisionKind {
    Allow,
    Confirm,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteSource {
    InteractiveKeyboard,
    Paste,
    Drop,
    Snippet,
    History,
    Broadcast,
    MissionControlQuick,
    ControlApi,
    Mcp,
    AgentGrant,
    AgentProposal,
    SpawnCommand,
    Plugin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtectionTarget {
    pub window_id: u64,
    pub tab_id: u64,
    pub pane_id: u64,
    pub protection: EffectiveProtection,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtectionTargetDigest {
    pub epoch: u64,
    pub target_count: usize,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteScanResult {
    pub total_bytes: usize,
    pub scanned_bytes: usize,
    pub line_count: usize,
    pub is_multiline: bool,
    pub has_dangerous_control: bool,
    pub truncated_scan: bool,
    pub truncated_preview: bool,
    pub preview: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionChangeContext {
    pub from_protected: bool,
    pub to_protected: bool,
    pub is_downgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationRequest {
    pub hook: PolicyHookKind,
    pub source: WriteSource,
    pub target_digest: ProtectionTargetDigest,
    pub targets: Vec<ProtectionTarget>,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub paste_scan: Option<PasteScanResult>,
    #[serde(default)]
    pub has_running_process: bool,
    #[serde(default)]
    pub explicit_broadcast_opt_in: bool,
    #[serde(default)]
    pub has_protected_grant: bool,
    #[serde(default)]
    pub protection_change: Option<ProtectionChangeContext>,
    #[serde(default)]
    pub command_preview: Option<String>,
    #[serde(default)]
    pub shell_capable_preexec: bool,
    #[serde(default)]
    pub plugin_id_actor: Option<String>,
}

impl PolicyEvaluationRequest {
    pub fn any_target_protected(&self) -> bool {
        self.targets.iter().any(|t| t.protection.protected)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdictResult {
    pub decision: PolicyDecisionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl PolicyVerdictResult {
    pub fn allow() -> Self {
        Self {
            decision: PolicyDecisionKind::Allow,
            reason: None,
            code: None,
        }
    }

    pub fn confirm(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecisionKind::Confirm,
            reason: Some(reason.into()),
            code: Some(code.into()),
        }
    }

    pub fn deny(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecisionKind::Deny,
            reason: Some(reason.into()),
            code: Some(code.into()),
        }
    }
}

// ---------------------------------------------------------------------------
// RPC v1.1 Identity & Execution API types (edda-security-core & edda-plugin-host)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ActorId(pub String);

impl ActorId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ActorId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ActorId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ActorId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionActorKind {
    HumanUser,
    TerminalShell,
    AgentAdapter,
    McpClient,
    ControlClient,
    Plugin,
    ChildProcess,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionActor {
    pub id: ActorId,
    pub kind: ExecutionActorKind,
    #[serde(default)]
    pub display_name: Option<String>,
}

impl ExecutionActor {
    pub fn new(id: impl Into<ActorId>, kind: ExecutionActorKind) -> Self {
        Self {
            id: id.into(),
            kind,
            display_name: None,
        }
    }

    pub fn with_display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = Some(name.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityTrust {
    VerifiedOs,
    VerifiedChannel,
    Declared,
    Unknown,
}

impl IdentityTrust {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::VerifiedOs | Self::VerifiedChannel)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessFingerprint {
    pub pid: u32,
    pub start_time: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionIdentity {
    pub actor_id: ActorId,
    pub actor_kind: ExecutionActorKind,
    pub trust: IdentityTrust,
    #[serde(default)]
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub process_start_time: Option<u64>,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub adapter_id: Option<String>,
}

impl ExecutionIdentity {
    pub fn declared(actor_id: impl Into<ActorId>, actor_kind: ExecutionActorKind) -> Self {
        Self {
            actor_id: actor_id.into(),
            actor_kind,
            trust: IdentityTrust::Declared,
            os_pid: None,
            process_start_time: None,
            parent_pid: None,
            executable_path: None,
            channel_id: None,
            adapter_id: None,
        }
    }

    pub fn human_user() -> Self {
        Self {
            actor_id: ActorId::new("human:local"),
            actor_kind: ExecutionActorKind::HumanUser,
            trust: IdentityTrust::VerifiedOs,
            os_pid: None,
            process_start_time: None,
            parent_pid: None,
            executable_path: None,
            channel_id: Some("interactive_ui".to_owned()),
            adapter_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionRequestId(pub u64);

impl fmt::Display for ExecutionRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "req:{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionSessionId(pub String);

impl ExecutionSessionId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ExecutionSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ExecutionSessionId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ExecutionSessionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorizationId(pub u64);

impl fmt::Display for AuthorizationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "auth:{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyId(pub String);

impl PolicyId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionAction {
    Paste,
    Broadcast,
    AgentWrite,
    ExternalWrite,
    CloseSession,
    ProtectionChange,
    ShellCommand,
    ProcessSpawn,
    ToolCall,
    AgentAction,
    NetworkRequest,
    FileRead,
    FileWrite,
    FileDelete,
    SecretAccess,
    PrivilegeChange,
    PolicyChange,
    AdapterActivation,
}

/// All 19 execution hooks (`7` preserved + `11` new pre-hooks + `1` post-hoc `AfterAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionHookKind {
    BeforePaste,
    BeforeBroadcast,
    BeforeAgentWrite,
    BeforeExternalWrite,
    BeforeClose,
    BeforeProtectionChange,
    BeforeCommand,
    BeforeProcessSpawn,
    BeforeToolCall,
    BeforeAgentAction,
    BeforeNetworkRequest,
    BeforeFileRead,
    BeforeFileWrite,
    BeforeFileDelete,
    BeforeSecretAccess,
    BeforePrivilegeChange,
    BeforePolicyChange,
    BeforeAdapterActivation,
    AfterAction,
}

impl ExecutionHookKind {
    pub const ALL: [Self; 19] = [
        Self::BeforePaste,
        Self::BeforeBroadcast,
        Self::BeforeAgentWrite,
        Self::BeforeExternalWrite,
        Self::BeforeClose,
        Self::BeforeProtectionChange,
        Self::BeforeCommand,
        Self::BeforeProcessSpawn,
        Self::BeforeToolCall,
        Self::BeforeAgentAction,
        Self::BeforeNetworkRequest,
        Self::BeforeFileRead,
        Self::BeforeFileWrite,
        Self::BeforeFileDelete,
        Self::BeforeSecretAccess,
        Self::BeforePrivilegeChange,
        Self::BeforePolicyChange,
        Self::BeforeAdapterActivation,
        Self::AfterAction,
    ];

    pub const fn bit(self) -> usize {
        1usize << (self as usize)
    }

    pub const fn is_post_hoc(self) -> bool {
        matches!(self, Self::AfterAction)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforePaste => "before_paste",
            Self::BeforeBroadcast => "before_broadcast",
            Self::BeforeAgentWrite => "before_agent_write",
            Self::BeforeExternalWrite => "before_external_write",
            Self::BeforeClose => "before_close",
            Self::BeforeProtectionChange => "before_protection_change",
            Self::BeforeCommand => "before_command",
            Self::BeforeProcessSpawn => "before_process_spawn",
            Self::BeforeToolCall => "before_tool_call",
            Self::BeforeAgentAction => "before_agent_action",
            Self::BeforeNetworkRequest => "before_network_request",
            Self::BeforeFileRead => "before_file_read",
            Self::BeforeFileWrite => "before_file_write",
            Self::BeforeFileDelete => "before_file_delete",
            Self::BeforeSecretAccess => "before_secret_access",
            Self::BeforePrivilegeChange => "before_privilege_change",
            Self::BeforePolicyChange => "before_policy_change",
            Self::BeforeAdapterActivation => "before_adapter_activation",
            Self::AfterAction => "after_action",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "before_paste" => Some(Self::BeforePaste),
            "before_broadcast" => Some(Self::BeforeBroadcast),
            "before_agent_write" => Some(Self::BeforeAgentWrite),
            "before_external_write" => Some(Self::BeforeExternalWrite),
            "before_close" => Some(Self::BeforeClose),
            "before_protection_change" => Some(Self::BeforeProtectionChange),
            "before_command" => Some(Self::BeforeCommand),
            "before_process_spawn" => Some(Self::BeforeProcessSpawn),
            "before_tool_call" => Some(Self::BeforeToolCall),
            "before_agent_action" => Some(Self::BeforeAgentAction),
            "before_network_request" => Some(Self::BeforeNetworkRequest),
            "before_file_read" => Some(Self::BeforeFileRead),
            "before_file_write" => Some(Self::BeforeFileWrite),
            "before_file_delete" => Some(Self::BeforeFileDelete),
            "before_secret_access" => Some(Self::BeforeSecretAccess),
            "before_privilege_change" => Some(Self::BeforePrivilegeChange),
            "before_policy_change" => Some(Self::BeforePolicyChange),
            "before_adapter_activation" => Some(Self::BeforeAdapterActivation),
            "after_action" => Some(Self::AfterAction),
            _ => None,
        }
    }

    pub const fn to_legacy_policy_hook(self) -> Option<PolicyHookKind> {
        match self {
            Self::BeforePaste => Some(PolicyHookKind::BeforePaste),
            Self::BeforeBroadcast => Some(PolicyHookKind::BeforeBroadcast),
            Self::BeforeAgentWrite => Some(PolicyHookKind::BeforeAgentWrite),
            Self::BeforeExternalWrite => Some(PolicyHookKind::BeforeExternalWrite),
            Self::BeforeClose => Some(PolicyHookKind::BeforeClose),
            Self::BeforeProtectionChange => Some(PolicyHookKind::BeforeProtectionChange),
            Self::BeforeCommand => Some(PolicyHookKind::BeforeCommand),
            _ => None,
        }
    }
}

impl From<PolicyHookKind> for ExecutionHookKind {
    fn from(value: PolicyHookKind) -> Self {
        match value {
            PolicyHookKind::BeforePaste => Self::BeforePaste,
            PolicyHookKind::BeforeBroadcast => Self::BeforeBroadcast,
            PolicyHookKind::BeforeAgentWrite => Self::BeforeAgentWrite,
            PolicyHookKind::BeforeExternalWrite => Self::BeforeExternalWrite,
            PolicyHookKind::BeforeClose => Self::BeforeClose,
            PolicyHookKind::BeforeProtectionChange => Self::BeforeProtectionChange,
            PolicyHookKind::BeforeCommand => Self::BeforeCommand,
        }
    }
}

impl fmt::Display for ExecutionHookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionTarget {
    Scope {
        scope: ScopeRef,
        protection: EffectiveProtection,
    },
    Pane {
        window_id: u64,
        tab_id: u64,
        pane_id: u64,
        protection: EffectiveProtection,
    },
    FilePath {
        path: String,
        #[serde(default)]
        resolved: Option<String>,
    },
    NetworkEndpoint {
        host: String,
        port: u16,
        scheme: String,
    },
    Process {
        pid: u32,
        program: String,
    },
    SecretRef {
        ref_id: String,
        scope: ScopeRef,
    },
    Adapter {
        adapter_id: String,
    },
    Policy {
        policy_id: PolicyId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    File,
    Directory,
    NetworkEndpoint,
    SecretRef,
    Process,
    Scope,
    Tool,
    Policy,
    Adapter,
    Custom(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTier {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Protected = 3,
    Restricted = 4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResource {
    pub kind: ResourceKind,
    pub uri_or_id: String,
    pub scope: ScopeRef,
    pub sensitivity: SensitivityTier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOrigin {
    InteractiveUi,
    HeadlessHost,
    ControlSocket,
    McpStdio,
    PluginRpc,
    AgentHook,
    ProcessMonitor,
    Daemon,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ExecutionScope {
    Global,
    Application(String),
    Workspace(String),
    Profile(String),
    Group(String),
    Tab(String),
    Session(ExecutionSessionId),
    Agent(String),
    Terminal(String),
    Process(u32),
    Adapter(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCapability {
    ReadScope,
    WriteScope,
    SpawnProcess,
    InvokeTool,
    AccessFile,
    AccessNetwork,
    BrokerSecretRef,
    ManagePolicy,
    RegisterAdapter,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCoverage {
    #[default]
    Unknown,
    Unsupported,
    Unavailable,
    Degraded,
    Observed,
    Cooperative,
    Enforced,
}

impl ExecutionCoverage {
    pub const fn strength_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Unsupported => 1,
            Self::Unavailable => 2,
            Self::Degraded => 3,
            Self::Observed => 4,
            Self::Cooperative => 5,
            Self::Enforced => 6,
        }
    }

    pub const fn satisfies(self, minimum: Self) -> bool {
        self.strength_rank() >= minimum.strength_rank()
    }

    pub const fn is_downgrade(from: Self, to: Self) -> bool {
        to.strength_rank() < from.strength_rank()
    }

    pub const fn can_block_pre_exec(self) -> bool {
        matches!(self, Self::Enforced | Self::Cooperative)
    }

    pub const fn is_os_enforced(self) -> bool {
        matches!(self, Self::Enforced)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Degraded => "degraded",
            Self::Observed => "observed",
            Self::Cooperative => "cooperative",
            Self::Enforced => "enforced",
        }
    }
}

impl fmt::Display for ExecutionCoverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageDomain {
    CommandExec,
    ToolCall,
    FileSystem,
    Network,
    ProcessTree,
    CredentialAccess,
}

impl CoverageDomain {
    pub const ALL: [Self; 6] = [
        Self::CommandExec,
        Self::ToolCall,
        Self::FileSystem,
        Self::Network,
        Self::ProcessTree,
        Self::CredentialAccess,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageTransition {
    pub domain: CoverageDomain,
    pub previous: ExecutionCoverage,
    pub current: ExecutionCoverage,
    pub is_downgrade: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageChangeEvent {
    pub session_id: ExecutionSessionId,
    pub transition: CoverageTransition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionCoverageSnapshot {
    pub domains: BTreeMap<CoverageDomain, ExecutionCoverage>,
}

impl SessionCoverageSnapshot {
    pub fn with_uniform(coverage: ExecutionCoverage) -> Self {
        let mut domains = BTreeMap::new();
        for d in CoverageDomain::ALL {
            domains.insert(d, coverage);
        }
        Self { domains }
    }

    pub fn get(&self, domain: CoverageDomain) -> ExecutionCoverage {
        self.domains
            .get(&domain)
            .copied()
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    pub fn update(
        &mut self,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: impl Into<String>,
    ) -> Option<CoverageTransition> {
        let previous = self.get(domain);
        self.domains.insert(domain, new_coverage);
        if previous == new_coverage {
            return None;
        }
        Some(CoverageTransition {
            domain,
            previous,
            current: new_coverage,
            is_downgrade: ExecutionCoverage::is_downgrade(previous, new_coverage),
            reason: reason.into(),
        })
    }

    pub fn minimum_coverage(&self) -> ExecutionCoverage {
        CoverageDomain::ALL
            .into_iter()
            .map(|d| self.get(d))
            .min_by_key(|c| c.strength_rank())
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    pub fn satisfies_minimum(
        &self,
        minimum: ExecutionCoverage,
        domain: Option<CoverageDomain>,
    ) -> bool {
        match domain {
            Some(d) => self.get(d).satisfies(minimum),
            None => self.minimum_coverage().satisfies(minimum),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionDecision {
    Allow = 0,
    Confirm = 1,
    Deny = 2,
}

impl From<PolicyDecisionKind> for ExecutionDecision {
    fn from(value: PolicyDecisionKind) -> Self {
        match value {
            PolicyDecisionKind::Allow => Self::Allow,
            PolicyDecisionKind::Confirm => Self::Confirm,
            PolicyDecisionKind::Deny => Self::Deny,
        }
    }
}

impl From<ExecutionDecision> for PolicyDecisionKind {
    fn from(value: ExecutionDecision) -> Self {
        match value {
            ExecutionDecision::Allow => Self::Allow,
            ExecutionDecision::Confirm => Self::Confirm,
            ExecutionDecision::Deny => Self::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    HostMandatory,
    #[default]
    Mandatory,
    Advisory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub request_id: ExecutionRequestId,
    pub decision: ExecutionDecision,
    pub executed: bool,
    pub outcome_code: String,
    pub coverage_at_eval: ExecutionCoverage,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionContext {
    pub host_app_id: HostApplicationId,
    #[serde(default)]
    pub host_capabilities: Vec<String>,
    pub origin: ExecutionOrigin,
    #[serde(default)]
    pub scopes: Vec<ScopeRef>,
    #[serde(default)]
    pub active_scope: Option<ScopeRef>,
    pub scope_target_digest: ScopeTargetDigest,
    pub policy_epoch: u64,
    #[serde(default)]
    pub snapshot: Option<HostContextSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequest {
    pub request_id: ExecutionRequestId,
    pub hook: ExecutionHookKind,
    pub action: ExecutionAction,
    pub session_id: ExecutionSessionId,
    pub actor: ExecutionActor,
    pub identity: ExecutionIdentity,
    pub context: ExecutionContext,
    #[serde(default)]
    pub targets: Vec<ExecutionTarget>,
    #[serde(default)]
    pub resources: Vec<ExecutionResource>,
    #[serde(default)]
    pub required_capability: Option<ExecutionCapability>,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub preview: Option<String>,
    pub coverage_domain: CoverageDomain,
    pub observed_coverage: ExecutionCoverage,
    pub policy_hash: String,
    pub any_protected: bool,
    #[serde(default)]
    pub shell_capable_preexec: bool,
    #[serde(default)]
    pub is_protection_downgrade: bool,
    #[serde(default)]
    pub legacy_policy_request: Option<PolicyEvaluationRequest>,
}

impl ExecutionRequest {
    pub fn hash_payload(bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }

    pub fn has_host_capability(&self, cap: &str) -> bool {
        self.context.host_capabilities.iter().any(|c| c == cap)
    }

    pub fn has_scope_kind(&self, kind: &ScopeKind) -> bool {
        self.context.scopes.iter().any(|s| &s.kind == kind)
            || self
                .context
                .active_scope
                .as_ref()
                .is_some_and(|s| &s.kind == kind)
    }
}

/// Request parameters for `execution/evaluate` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvaluateParams {
    pub request: ExecutionRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Verdict returned by a v1.1 policy plugin or host `execution/evaluate` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionVerdictResult {
    pub decision: ExecutionDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_at_eval: Option<ExecutionCoverage>,
}

impl ExecutionVerdictResult {
    pub fn allow() -> Self {
        Self {
            decision: ExecutionDecision::Allow,
            reason: None,
            code: None,
            coverage_at_eval: None,
        }
    }

    pub fn confirm(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: ExecutionDecision::Confirm,
            reason: Some(reason.into()),
            code: Some(code.into()),
            coverage_at_eval: None,
        }
    }

    pub fn deny(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: ExecutionDecision::Deny,
            reason: Some(reason.into()),
            code: Some(code.into()),
            coverage_at_eval: None,
        }
    }

    pub fn with_coverage(mut self, coverage: ExecutionCoverage) -> Self {
        self.coverage_at_eval = Some(coverage);
        self
    }
}

/// Request parameters for `agent/register` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRegisterParams {
    pub adapter_id: String,
    pub agent_name: String,
    pub agent_version: String,
    #[serde(default)]
    pub supported_hooks: Vec<ExecutionHookKind>,
    pub reported_coverage: ExecutionCoverage,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub executable_path: Option<String>,
}

/// Response returned by `agent/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRegisterResult {
    pub registered: bool,
    pub adapter_id: String,
    pub host_app_id: String,
    pub coverage: ExecutionCoverage,
}

/// Session lifecycle action for `agent/session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentSessionAction {
    Start,
    Update,
    Close,
}

/// Request parameters for `agent/session` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionParams {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub action: AgentSessionAction,
    pub primary_scope: ScopeRef,
    #[serde(default)]
    pub scopes: Vec<ScopeRef>,
    pub identity: ExecutionIdentity,
    #[serde(default)]
    pub coverage: SessionCoverageSnapshot,
}

/// Response returned by `agent/session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionResult {
    pub ok: bool,
    pub session_id: ExecutionSessionId,
    pub aggregate_coverage: ExecutionCoverage,
}

/// Request parameters for `agent/observe` (RPC v1.1 post-hoc telemetry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentObserveParams {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub hook: ExecutionHookKind,
    pub action: ExecutionAction,
    pub summary: String,
    pub outcome_code: String,
    pub duration_ms: u64,
    pub coverage: ExecutionCoverage,
}

/// Response returned by `agent/observe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentObserveResult {
    pub recorded: bool,
}

/// Request parameters for `agent/authorize` (RPC v1.1 pre-execution authorization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthorizeParams {
    pub request: ExecutionRequest,
    #[serde(default)]
    pub require_human_confirm: bool,
}

/// Response returned by `agent/authorize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthorizeResult {
    pub decision: ExecutionDecision,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_id: Option<AuthorizationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub coverage: ExecutionCoverage,
}

/// Request parameters for `agent/tool_call` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentToolCallParams {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub tool_name: String,
    pub arguments_preview: String,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub targets: Vec<ExecutionTarget>,
    #[serde(default)]
    pub resources: Vec<ExecutionResource>,
    pub coverage: ExecutionCoverage,
}

/// Response returned by `agent/tool_call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentToolCallResult {
    pub decision: ExecutionDecision,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub coverage: ExecutionCoverage,
}

/// Request parameters for `execution/coverage` (query or report coverage state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCoverageParams {
    #[serde(default)]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default)]
    pub adapter_id: Option<String>,
    #[serde(default)]
    pub domain: Option<CoverageDomain>,
    #[serde(default)]
    pub coverage: Option<ExecutionCoverage>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response returned by `execution/coverage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCoverageResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SessionCoverageSnapshot>,
    pub aggregate_coverage: ExecutionCoverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterLifecyclePhase {
    Registered,
    SessionStarted,
    SessionClosed,
    Degraded,
    CleanedUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PluginEventKind {
    #[serde(rename = "tab.focused")]
    TabFocused,
    #[serde(rename = "tab.protection_changed")]
    TabProtectionChanged,
    #[serde(rename = "group.protection_changed")]
    GroupProtectionChanged,
    #[serde(rename = "terminal.cwd_changed")]
    TerminalCwdChanged,
    #[serde(rename = "terminal.command_lifecycle")]
    TerminalCommandLifecycle,
    #[serde(rename = "tab.closed")]
    TabClosed,
    #[serde(rename = "window.closed")]
    WindowClosed,
    #[serde(rename = "app.ready")]
    AppReady,
    #[serde(rename = "window.created")]
    WindowCreated,
    #[serde(rename = "workspace.opened")]
    WorkspaceOpened,
    #[serde(rename = "tab.created")]
    TabCreated,
    #[serde(rename = "tab.moved")]
    TabMoved,
    #[serde(rename = "group.created")]
    GroupCreated,
    #[serde(rename = "group.changed")]
    GroupChanged,
    #[serde(rename = "group.removed")]
    GroupRemoved,
    #[serde(rename = "profile.changed")]
    ProfileChanged,
    #[serde(rename = "pane.created")]
    PaneCreated,
    #[serde(rename = "pane.closed")]
    PaneClosed,
    #[serde(rename = "pane.focused")]
    PaneFocused,
    #[serde(rename = "session.detached")]
    SessionDetached,
    #[serde(rename = "session.reattached")]
    SessionReattached,
    #[serde(rename = "execution.coverage_changed")]
    ExecutionCoverageChanged,
    #[serde(rename = "execution.decision_recorded")]
    ExecutionDecisionRecorded,
    #[serde(rename = "adapter.lifecycle_changed")]
    AdapterLifecycleChanged,
}

impl PluginEventKind {
    pub const fn as_topic(self) -> &'static str {
        match self {
            Self::TabFocused => "tab.focused",
            Self::TabProtectionChanged => "tab.protection_changed",
            Self::GroupProtectionChanged => "group.protection_changed",
            Self::TerminalCwdChanged => "terminal.cwd_changed",
            Self::TerminalCommandLifecycle => "terminal.command_lifecycle",
            Self::TabClosed => "tab.closed",
            Self::WindowClosed => "window.closed",
            Self::AppReady => "app.ready",
            Self::WindowCreated => "window.created",
            Self::WorkspaceOpened => "workspace.opened",
            Self::TabCreated => "tab.created",
            Self::TabMoved => "tab.moved",
            Self::GroupCreated => "group.created",
            Self::GroupChanged => "group.changed",
            Self::GroupRemoved => "group.removed",
            Self::ProfileChanged => "profile.changed",
            Self::PaneCreated => "pane.created",
            Self::PaneClosed => "pane.closed",
            Self::PaneFocused => "pane.focused",
            Self::SessionDetached => "session.detached",
            Self::SessionReattached => "session.reattached",
            Self::ExecutionCoverageChanged => "execution.coverage_changed",
            Self::ExecutionDecisionRecorded => "execution.decision_recorded",
            Self::AdapterLifecycleChanged => "adapter.lifecycle_changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandLifecyclePhase {
    Prompt,
    CommandStart,
    PreExec,
    Finished,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "topic", rename_all = "snake_case")]
pub enum PluginEventPayload {
    #[serde(rename = "tab.focused")]
    TabFocused {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        group_id: Option<String>,
        effective_protection: EffectiveProtection,
    },
    #[serde(rename = "tab.protection_changed")]
    TabProtectionChanged {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        old: EffectiveProtection,
        new: EffectiveProtection,
        origin: ProtectionOrigin,
    },
    #[serde(rename = "group.protection_changed")]
    GroupProtectionChanged {
        schema_version: u32,
        window_id: String,
        group_id: String,
        default_protected: bool,
        summary: GroupProtectionSummary,
    },
    #[serde(rename = "terminal.cwd_changed")]
    TerminalCwdChanged {
        schema_version: u32,
        pane_id: String,
        cwd: String,
        hostname: Option<String>,
        is_remote: bool,
    },
    #[serde(rename = "terminal.command_lifecycle")]
    TerminalCommandLifecycle {
        schema_version: u32,
        pane_id: String,
        phase: CommandLifecyclePhase,
        shell_kind: Option<String>,
        command_preview: Option<String>,
        exit_code: Option<i32>,
        duration_ms: Option<u64>,
    },
    #[serde(rename = "tab.closed")]
    TabClosed {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        was_protected: bool,
    },
    #[serde(rename = "window.closed")]
    WindowClosed {
        schema_version: u32,
        window_id: String,
    },
    #[serde(rename = "app.ready")]
    AppReady { schema_version: u32 },
    #[serde(rename = "window.created")]
    WindowCreated {
        schema_version: u32,
        window_id: String,
    },
    #[serde(rename = "workspace.opened")]
    WorkspaceOpened {
        schema_version: u32,
        window_id: String,
        workspace: String,
    },
    #[serde(rename = "tab.created")]
    TabCreated {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        group_id: Option<String>,
    },
    #[serde(rename = "tab.moved")]
    TabMoved {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        old_group_id: Option<String>,
        group_id: Option<String>,
        index: usize,
    },
    #[serde(rename = "group.created")]
    GroupCreated {
        schema_version: u32,
        window_id: String,
        group_id: String,
    },
    #[serde(rename = "group.changed")]
    GroupChanged {
        schema_version: u32,
        window_id: String,
        group_id: String,
    },
    #[serde(rename = "group.removed")]
    GroupRemoved {
        schema_version: u32,
        window_id: String,
        group_id: String,
    },
    #[serde(rename = "profile.changed")]
    ProfileChanged {
        schema_version: u32,
        window_id: String,
        group_id: String,
        profile_id: Option<String>,
    },
    #[serde(rename = "pane.created")]
    PaneCreated {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        pane_id: String,
    },
    #[serde(rename = "pane.closed")]
    PaneClosed {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        pane_id: String,
    },
    #[serde(rename = "pane.focused")]
    PaneFocused {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        pane_id: String,
    },
    #[serde(rename = "session.detached")]
    SessionDetached {
        schema_version: u32,
        window_id: String,
        daemon_pane_id: u64,
    },
    #[serde(rename = "session.reattached")]
    SessionReattached {
        schema_version: u32,
        window_id: String,
        daemon_pane_id: u64,
    },
    #[serde(rename = "execution.coverage_changed")]
    ExecutionCoverageChanged {
        schema_version: u32,
        host_app_id: String,
        session_id: String,
        domain: CoverageDomain,
        previous: ExecutionCoverage,
        current: ExecutionCoverage,
        is_downgrade: bool,
        reason: String,
    },
    #[serde(rename = "execution.decision_recorded")]
    ExecutionDecisionRecorded {
        schema_version: u32,
        host_app_id: String,
        request_id: u64,
        hook: ExecutionHookKind,
        action: ExecutionAction,
        decision: ExecutionDecision,
        coverage_at_eval: ExecutionCoverage,
        outcome_code: String,
    },
    #[serde(rename = "adapter.lifecycle_changed")]
    AdapterLifecycleChanged {
        schema_version: u32,
        host_app_id: String,
        adapter_id: String,
        session_id: Option<String>,
        phase: AdapterLifecyclePhase,
        coverage: ExecutionCoverage,
        detail: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchedEvent {
    pub seq: u64,
    pub topic: PluginEventKind,
    pub payload: PluginEventPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameReadError {
    FrameTooLarge { bytes_seen: usize },
    Io(String),
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { bytes_seen } => {
                write!(
                    f,
                    "NDJSON frame exceeded {MAX_FRAME_BYTES} bytes ({bytes_seen})"
                )
            }
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

/// Reads a single NDJSON line bounded to [`MAX_FRAME_BYTES`], draining oversized lines cleanly.
pub fn read_ndjson_line_bounded<R: Read>(
    reader: &mut BufReader<R>,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    let mut buf = Vec::new();
    let mut total_seen = 0usize;
    let mut oversized = false;

    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| FrameReadError::Io(e.to_string()))?;
        if available.is_empty() {
            if oversized {
                return Err(FrameReadError::FrameTooLarge {
                    bytes_seen: total_seen,
                });
            }
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            total_seen = total_seen.saturating_add(nl_pos + 1);
            if !oversized {
                if buf.len().saturating_add(nl_pos + 1) > MAX_FRAME_BYTES {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..nl_pos]);
                }
            }
            reader.consume(nl_pos + 1);
            if oversized {
                return Err(FrameReadError::FrameTooLarge {
                    bytes_seen: total_seen,
                });
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }

        let chunk_len = available.len();
        total_seen = total_seen.saturating_add(chunk_len);
        if !oversized {
            if buf.len().saturating_add(chunk_len) > MAX_FRAME_BYTES {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

/// Encodes any serializable JSON-RPC / Bridge frame as a single NDJSON line capped at [`MAX_FRAME_BYTES`].
pub fn encode_ndjson_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, RpcErrorObject> {
    let mut bytes = serde_json::to_vec(msg)
        .map_err(|e| RpcErrorObject::internal(format!("serialize frame: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(RpcErrorObject::frame_too_large(bytes.len()));
    }
    Ok(bytes)
}

#[derive(Debug)]
pub enum IncomingRpcMessage {
    Request(RpcRequest),
    Notification(RpcNotification),
    Response(RpcResponse),
}

pub fn parse_incoming_rpc_line(line: &[u8]) -> Result<IncomingRpcMessage, RpcErrorObject> {
    let raw_str = std::str::from_utf8(line)
        .map_err(|e| RpcErrorObject::new(ERR_PARSE, format!("invalid UTF-8: {e}")))?;
    let val: serde_json::Value = serde_json::from_str(raw_str)
        .map_err(|e| RpcErrorObject::new(ERR_PARSE, format!("invalid JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC frame must be a JSON object",
        ));
    };
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some(JSONRPC_VERSION) {
        return Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "missing or unsupported jsonrpc version (expected \"2.0\")",
        ));
    }

    let has_method = obj.contains_key("method");
    let has_id = obj.contains_key("id");
    if has_method {
        if has_id {
            let req: RpcRequest = serde_json::from_value(val)
                .map_err(|e| RpcErrorObject::new(ERR_INVALID_REQUEST, e.to_string()))?;
            Ok(IncomingRpcMessage::Request(req))
        } else {
            let notif: RpcNotification = serde_json::from_value(val)
                .map_err(|e| RpcErrorObject::new(ERR_INVALID_REQUEST, e.to_string()))?;
            Ok(IncomingRpcMessage::Notification(notif))
        }
    } else if has_id {
        let resp: RpcResponse = serde_json::from_value(val)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_REQUEST, e.to_string()))?;
        Ok(IncomingRpcMessage::Response(resp))
    } else {
        Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC object must have 'method' or 'id'",
        ))
    }
}

/// Parses an incoming NDJSON line from the host adapter bridge into a [`BridgeResponseFrame`].
pub fn parse_bridge_response_line(line: &[u8]) -> Result<BridgeResponseFrame, RpcErrorObject> {
    let raw_str = std::str::from_utf8(line)
        .map_err(|e| RpcErrorObject::new(ERR_PARSE, format!("invalid UTF-8: {e}")))?;
    let resp: BridgeResponseFrame = serde_json::from_str(raw_str).map_err(|e| {
        RpcErrorObject::new(ERR_INVALID_REQUEST, format!("invalid bridge response: {e}"))
    })?;
    if resp.jsonrpc != JSONRPC_VERSION {
        return Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "missing or unsupported jsonrpc version (expected \"2.0\")",
        ));
    }
    Ok(resp)
}

/// Computes the standard SHA-256 digest of `data` as 32 raw bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress_block = |block: &[u8; 64], s: &mut [u32; 8]| {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(b);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
        s[4] = s[4].wrapping_add(e);
        s[5] = s[5].wrapping_add(f);
        s[6] = s[6].wrapping_add(g);
        s[7] = s[7].wrapping_add(h);
    };

    let full_blocks = data.len() / 64;
    for i in 0..full_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[i * 64..(i + 1) * 64]);
        compress_block(&block, &mut state);
    }

    let rem = &data[full_blocks * 64..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_len_bits = (data.len() as u64).wrapping_mul(8);
    let pad_blocks = if rem.len() < 56 { 1 } else { 2 };
    let len_offset = pad_blocks * 64 - 8;
    pad[len_offset..len_offset + 8].copy_from_slice(&total_len_bits.to_be_bytes());

    for b_idx in 0..pad_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&pad[b_idx * 64..(b_idx + 1) * 64]);
        compress_block(&block, &mut state);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}
