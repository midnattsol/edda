//! Bidirectional JSON-RPC 2.0 over stdio NDJSON (`edda-plugin-rpc/1`, `"1.0"` & `"1.1"`).
//!
//! Enforces a strict `1 MiB` frame limit, `stderr` separation into a bounded diagnostic
//! ringbuffer, bounded outbound queues (`64` messages) with backpressure counters, request
//! correlation/cancellation (`$/cancelRequest`), per-RPC deadlines, and typed v1.1
//! Execution API + Agent Adapter payloads.

mod connection;
mod framing;

pub use connection::*;
pub use framing::*;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use edda_security_core::execution::{
    AuthorizationId, CoverageDomain, ExecutionAction, ExecutionCoverage, ExecutionDecision,
    ExecutionHookKind, ExecutionRequest, ExecutionResource, ExecutionSessionId, ExecutionTarget,
    SessionCoverageSnapshot,
};
use edda_security_core::identity::ExecutionIdentity;
use edda_security_core::scopes::ScopeRef;
use serde::{Deserialize, Serialize};

use crate::bus::{DispatchedEvent, EventSubscriberSink};

pub const RPC_PROTOCOL_ID: &str = "edda-plugin-rpc/1";
pub const RPC_PROTOCOL_VERSION: &str = "1.0";
pub const RPC_PROTOCOL_VERSION_1_1: &str = "1.1";
pub const JSONRPC_VERSION: &str = "2.0";

pub const METHOD_EXECUTION_EVALUATE: &str = "execution/evaluate";
pub const METHOD_EXECUTION_COVERAGE: &str = "execution/coverage";
pub const METHOD_AGENT_REGISTER: &str = "agent/register";
pub const METHOD_AGENT_SESSION: &str = "agent/session";
pub const METHOD_AGENT_OBSERVE: &str = "agent/observe";
pub const METHOD_AGENT_AUTHORIZE: &str = "agent/authorize";
pub const METHOD_AGENT_TOOL_CALL: &str = "agent/tool_call";

/// Strict `1 MiB` NDJSON frame limit in both directions.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Bounded outbound message queue capacity per plugin.
pub const OUTBOUND_QUEUE_CAPACITY: usize = 64;
/// Bounded incoming host-request worker queue capacity per plugin.
pub const INBOUND_REQUEST_QUEUE_CAPACITY: usize = 64;

pub const INITIALIZE_TIMEOUT: Duration = Duration::from_millis(3_000);
pub const POLICY_EVALUATE_TIMEOUT: Duration = Duration::from_millis(1_500);
pub const COMMAND_EXECUTE_TIMEOUT: Duration = Duration::from_millis(10_000);
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(1_000);

pub const STDERR_MAX_LINES: usize = 256;
pub const STDERR_MAX_BYTES: usize = 64 * 1024;
const STDERR_MAX_LINE_BYTES: usize = 4096;

/// JSON-RPC 2.0 and Edda plugin protocol error codes.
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InitializeParams {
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

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InitializeResult {
    #[serde(default)]
    pub protocol_version: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub policies: Vec<String>,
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

/// Host-side callback handler for incoming plugin requests and notifications.
pub trait RpcHostHandler: Send + Sync + 'static {
    fn handle_request(
        &self,
        plugin_id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject>;

    fn handle_notification(&self, _plugin_id: &str, _method: &str, _params: serde_json::Value) {}

    fn on_transport_closed(&self, _plugin_id: &str, _generation: u64) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcTransportError {
    FrameTooLarge,
    QueueFull,
    Disconnected,
    Timeout,
    RemoteError(RpcErrorObject),
    InvalidResponse(String),
}

impl fmt::Display for RpcTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge => f.write_str("frame exceeds 1 MiB limit"),
            Self::QueueFull => f.write_str("outbound plugin queue full"),
            Self::Disconnected => f.write_str("plugin stdio transport disconnected"),
            Self::Timeout => f.write_str("plugin RPC timed out"),
            Self::RemoteError(err) => write!(f, "RPC error {}: {}", err.code, err.message),
            Self::InvalidResponse(msg) => write!(f, "invalid RPC response: {msg}"),
        }
    }
}

#[cfg(test)]
mod tests;
