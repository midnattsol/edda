//! Wire types, SHA-256 digests, and bounded NDJSON framing for `edda-plugin-rpc/1` (`"1.0"` & `"1.1"`).

mod context;
mod events;
mod execution;
mod framing;
mod identity;
mod policy;
mod requests;

pub use context::*;
pub use events::*;
pub use execution::*;
pub use framing::*;
pub use identity::*;
pub use policy::*;
pub use requests::*;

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
