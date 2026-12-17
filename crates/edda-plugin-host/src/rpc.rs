//! Bidirectional JSON-RPC 2.0 over stdio NDJSON (`edda-plugin-rpc/1`, `"1.0"` & `"1.1"`).
//!
//! Enforces a strict `1 MiB` frame limit, `stderr` separation into a bounded diagnostic
//! ringbuffer, bounded outbound queues (`64` messages) with backpressure counters, request
//! correlation/cancellation (`$/cancelRequest`), per-RPC deadlines, and typed v1.1
//! Execution API + Agent Adapter payloads.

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

/// Bounded ringbuffer storing `stderr` diagnostic lines without mixing them into stdout RPC.
#[derive(Debug, Default)]
struct RingInner {
    lines: VecDeque<String>,
    total_bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticRingBuffer {
    inner: Arc<Mutex<RingInner>>,
}

impl DiagnosticRingBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_line(&self, raw_line: &str) {
        let mut line = raw_line.trim_end_matches(['\r', '\n']).to_owned();
        if line.len() > STDERR_MAX_LINE_BYTES {
            let mut end = STDERR_MAX_LINE_BYTES;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
            line.push_str("...");
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let line_bytes = line.len();
        while guard.lines.len() >= STDERR_MAX_LINES
            || (guard.total_bytes.saturating_add(line_bytes) > STDERR_MAX_BYTES
                && !guard.lines.is_empty())
        {
            if let Some(removed) = guard.lines.pop_front() {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.len());
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(line_bytes);
        guard.lines.push_back(line);
    }

    pub fn snapshot(&self) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.lines.iter().cloned().collect()
    }

    pub fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.lines.clear();
        guard.total_bytes = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameReadError {
    FrameTooLarge { bytes_seen: usize },
    Io(String),
}

/// Reads a single NDJSON line from `reader` with a hard `MAX_FRAME_BYTES` cap,
/// draining any oversized line without allocating unbounded memory.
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

/// Encodes a JSON-RPC message into an NDJSON line enforcing [`MAX_FRAME_BYTES`].
pub fn encode_ndjson_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, RpcErrorObject> {
    let mut bytes = serde_json::to_vec(msg)
        .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, format!("serialize frame: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(RpcErrorObject::frame_too_large(bytes.len()));
    }
    Ok(bytes)
}

fn read_stderr_line_bounded<R: Read>(reader: &mut BufReader<R>) -> Option<String> {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(avail) => avail,
            Err(_) => {
                if buf.is_empty() {
                    return None;
                }
                break;
            }
        };
        if available.is_empty() {
            if buf.is_empty() {
                return None;
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !truncated {
                let take = nl_pos.min(STDERR_MAX_LINE_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&available[..take]);
                if take < nl_pos {
                    truncated = true;
                }
            }
            reader.consume(nl_pos + 1);
            break;
        }
        let chunk_len = available.len();
        if !truncated {
            let remaining = STDERR_MAX_LINE_BYTES.saturating_sub(buf.len());
            let take = chunk_len.min(remaining);
            buf.extend_from_slice(&available[..take]);
            if take < chunk_len {
                truncated = true;
            }
        }
        reader.consume(chunk_len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("...");
    }
    Some(text)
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

type PendingWaiters = Arc<Mutex<HashMap<RpcId, mpsc::SyncSender<RpcResponse>>>>;

enum OutboundCmd {
    Frame(Vec<u8>),
    Close,
}

/// Bidirectional JSON-RPC 2.0 NDJSON connection over child `stdin`/`stdout`/`stderr` streams.
pub struct RpcConnection {
    plugin_id: String,
    outbound_tx: mpsc::SyncSender<OutboundCmd>,
    close_requested: Arc<AtomicBool>,
    pending: PendingWaiters,
    next_id: AtomicI64,
    alive: Arc<AtomicBool>,
    outbound_dropped: Arc<AtomicU64>,
    frame_too_large_count: Arc<AtomicU64>,
    diagnostics: DiagnosticRingBuffer,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl RpcConnection {
    /// Starts dedicated writer, stdout reader, stderr reader, and inbound worker threads
    /// over arbitrary `Write`/`Read` streams (real child stdio pipes or in-memory test pipes).
    pub fn spawn_io<W, ROut, RErr>(
        plugin_id: String,
        generation: u64,
        stdin: W,
        stdout: ROut,
        stderr: RErr,
        handler: Arc<dyn RpcHostHandler>,
        diagnostics: DiagnosticRingBuffer,
    ) -> Arc<Self>
    where
        W: Write + Send + 'static,
        ROut: Read + Send + 'static,
        RErr: Read + Send + 'static,
    {
        let (outbound_tx, outbound_rx) = mpsc::sync_channel::<OutboundCmd>(OUTBOUND_QUEUE_CAPACITY);
        let (inbound_req_tx, inbound_req_rx) =
            mpsc::sync_channel::<RpcRequest>(INBOUND_REQUEST_QUEUE_CAPACITY);
        let pending: PendingWaiters = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let close_requested = Arc::new(AtomicBool::new(false));
        let outbound_dropped = Arc::new(AtomicU64::new(0));
        let frame_too_large_count = Arc::new(AtomicU64::new(0));

        let conn = Arc::new(Self {
            plugin_id: plugin_id.clone(),
            outbound_tx: outbound_tx.clone(),
            close_requested: Arc::clone(&close_requested),
            pending: Arc::clone(&pending),
            next_id: AtomicI64::new(1),
            alive: Arc::clone(&alive),
            outbound_dropped: Arc::clone(&outbound_dropped),
            frame_too_large_count: Arc::clone(&frame_too_large_count),
            diagnostics: diagnostics.clone(),
            threads: Mutex::new(Vec::with_capacity(4)),
        });

        let mut handles = Vec::with_capacity(4);

        // 1. Writer thread
        {
            let alive_w = Arc::clone(&alive);
            let close_w = Arc::clone(&close_requested);
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-wr-{plugin_id}"))
                .spawn(move || {
                    let mut writer = stdin;
                    while !close_w.load(Ordering::Acquire) {
                        match outbound_rx.recv() {
                            Ok(OutboundCmd::Frame(frame)) => {
                                if writer.write_all(&frame).is_err() || writer.flush().is_err() {
                                    break;
                                }
                            }
                            Ok(OutboundCmd::Close) | Err(_) => break,
                        }
                    }
                    drop(writer);
                    alive_w.store(false, Ordering::Release);
                })
            {
                handles.push(h);
            }
        }

        // 2. Inbound request worker thread (decoupled from stdout reader so responses never deadlock)
        {
            let pid = plugin_id.clone();
            let handler_w = Arc::clone(&handler);
            let tx_w = outbound_tx.clone();
            let dropped_w = Arc::clone(&outbound_dropped);
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-in-{plugin_id}"))
                .spawn(move || {
                    while let Ok(req) = inbound_req_rx.recv() {
                        let resp = match handler_w.handle_request(&pid, &req.method, req.params) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(err) => RpcResponse::err(req.id, err),
                        };
                        match encode_ndjson_frame(&resp) {
                            Ok(frame) => {
                                if tx_w.try_send(OutboundCmd::Frame(frame)).is_err() {
                                    dropped_w.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(err) => {
                                let fallback = RpcResponse::err(resp.id, err);
                                if let Ok(frame) = encode_ndjson_frame(&fallback) {
                                    let _ = tx_w.try_send(OutboundCmd::Frame(frame));
                                }
                            }
                        }
                    }
                })
            {
                handles.push(h);
            }
        }

        // 3. Stdout NDJSON reader thread
        {
            let pid = plugin_id.clone();
            let alive_r = Arc::clone(&alive);
            let pending_r = Arc::clone(&pending);
            let tx_r = outbound_tx;
            let dropped_r = Arc::clone(&outbound_dropped);
            let ftl_r = Arc::clone(&frame_too_large_count);
            let diag_r = diagnostics.clone();
            let handler_r = Arc::clone(&handler);
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-rd-{plugin_id}"))
                .spawn(move || {
                    let mut reader = BufReader::new(stdout);
                    loop {
                        match read_ndjson_line_bounded(&mut reader) {
                            Ok(Some(line)) => {
                                if line.is_empty() {
                                    continue;
                                }
                                match parse_incoming_rpc_line(&line) {
                                    Ok(IncomingRpcMessage::Response(resp)) => {
                                        let waiter = {
                                            let mut guard = pending_r
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            guard.remove(&resp.id)
                                        };
                                        if let Some(ch) = waiter {
                                            let _ = ch.send(resp);
                                        }
                                    }
                                    Ok(IncomingRpcMessage::Request(req)) => {
                                        let req_id = req.id.clone();
                                        if inbound_req_tx.try_send(req).is_err() {
                                            dropped_r.fetch_add(1, Ordering::Relaxed);
                                            let busy = RpcResponse::err(
                                                req_id,
                                                RpcErrorObject::new(
                                                    ERR_INTERNAL,
                                                    "host request queue saturated",
                                                ),
                                            );
                                            if let Ok(frame) = encode_ndjson_frame(&busy) {
                                                let _ = tx_r.try_send(OutboundCmd::Frame(frame));
                                            }
                                        }
                                    }
                                    Ok(IncomingRpcMessage::Notification(notif)) => {
                                        handler_r.handle_notification(
                                            &pid,
                                            &notif.method,
                                            notif.params,
                                        );
                                    }
                                    Err(err) => {
                                        diag_r.push_line(&format!(
                                            "[rpc-error {}] {}",
                                            err.code, err.message
                                        ));
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(FrameReadError::FrameTooLarge { bytes_seen }) => {
                                ftl_r.fetch_add(1, Ordering::Relaxed);
                                let err_obj = RpcErrorObject::frame_too_large(bytes_seen);
                                diag_r.push_line(&format!(
                                    "[rpc-error {}] {} ({bytes_seen} bytes > {MAX_FRAME_BYTES})",
                                    err_obj.code, err_obj.message
                                ));
                            }
                            Err(FrameReadError::Io(msg)) => {
                                diag_r.push_line(&format!("[stdout-io] {msg}"));
                                break;
                            }
                        }
                    }

                    alive_r.store(false, Ordering::Release);
                    {
                        let mut guard = pending_r
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.clear();
                    }
                    handler_r.on_transport_closed(&pid, generation);
                })
            {
                handles.push(h);
            }
        }

        // 4. Dedicated stderr diagnostic reader thread (never parsed as RPC; lossy UTF-8 & bounded)
        {
            let diag_err = diagnostics;
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-err-{plugin_id}"))
                .spawn(move || {
                    let mut reader = BufReader::new(stderr);
                    while let Some(line) = read_stderr_line_bounded(&mut reader) {
                        diag_err.push_line(&line);
                    }
                })
            {
                handles.push(h);
            }
        }

        {
            let mut tguard = conn
                .threads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *tguard = handles;
        }
        conn
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn outbound_dropped_count(&self) -> u64 {
        self.outbound_dropped.load(Ordering::Relaxed)
    }

    pub fn frame_too_large_count(&self) -> u64 {
        self.frame_too_large_count.load(Ordering::Relaxed)
    }

    pub fn stderr_lines(&self) -> Vec<String> {
        self.diagnostics.snapshot()
    }

    /// Sends a JSON-RPC notification non-blockingly over the bounded queue.
    pub fn notify(&self, method: &str, params: serde_json::Value) -> Result<(), RpcTransportError> {
        if !self.is_alive() {
            return Err(RpcTransportError::Disconnected);
        }
        let notif = RpcNotification {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: method.to_owned(),
            params,
        };
        let frame = encode_ndjson_frame(&notif).map_err(|err| {
            if err.code == ERR_FRAME_TOO_LARGE {
                self.frame_too_large_count.fetch_add(1, Ordering::Relaxed);
                RpcTransportError::FrameTooLarge
            } else {
                RpcTransportError::RemoteError(err)
            }
        })?;
        self.outbound_tx
            .try_send(OutboundCmd::Frame(frame))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    self.outbound_dropped.fetch_add(1, Ordering::Relaxed);
                    RpcTransportError::QueueFull
                }
                mpsc::TrySendError::Disconnected(_) => RpcTransportError::Disconnected,
            })
    }

    /// Sends a JSON-RPC request and awaits response up to `timeout`, issuing `$/cancelRequest`
    /// if the deadline expires.
    pub fn request(
        &self,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, RpcTransportError> {
        if !self.is_alive() {
            return Err(RpcTransportError::Disconnected);
        }
        let id = RpcId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
        let req = RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.clone(),
            method: method.to_owned(),
            params,
        };
        let frame = encode_ndjson_frame(&req).map_err(|err| {
            if err.code == ERR_FRAME_TOO_LARGE {
                self.frame_too_large_count.fetch_add(1, Ordering::Relaxed);
                RpcTransportError::FrameTooLarge
            } else {
                RpcTransportError::RemoteError(err)
            }
        })?;

        let (resp_tx, resp_rx) = mpsc::sync_channel::<RpcResponse>(1);
        {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(id.clone(), resp_tx);
        }

        if let Err(send_err) = self.outbound_tx.try_send(OutboundCmd::Frame(frame)) {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&id);
            return Err(match send_err {
                mpsc::TrySendError::Full(_) => {
                    self.outbound_dropped.fetch_add(1, Ordering::Relaxed);
                    RpcTransportError::QueueFull
                }
                mpsc::TrySendError::Disconnected(_) => RpcTransportError::Disconnected,
            });
        }

        match resp_rx.recv_timeout(timeout) {
            Ok(resp) => {
                if let Some(err) = resp.error {
                    Err(RpcTransportError::RemoteError(err))
                } else {
                    Ok(resp.result.unwrap_or(serde_json::Value::Null))
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                {
                    let mut guard = self
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.remove(&id);
                }
                let _ = self.notify("$/cancelRequest", serde_json::json!({ "id": id }));
                Err(RpcTransportError::Timeout)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(RpcTransportError::Disconnected),
        }
    }

    /// Performs the `initialize` -> `initialized` protocol handshake supporting `"1.0"` and `"1.1"`.
    pub fn initialize(
        &self,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcTransportError> {
        let raw_params = serde_json::to_value(params)
            .map_err(|e| RpcTransportError::InvalidResponse(e.to_string()))?;
        let raw_result = self.request("initialize", raw_params, INITIALIZE_TIMEOUT)?;
        let init_res: InitializeResult = serde_json::from_value(raw_result)
            .map_err(|e| RpcTransportError::InvalidResponse(e.to_string()))?;
        if let Some(proto) = &init_res.protocol_version {
            let valid = if params.protocol_version == RPC_PROTOCOL_VERSION {
                proto == RPC_PROTOCOL_VERSION
            } else {
                is_supported_protocol_version(proto)
            };
            if !valid {
                return Err(RpcTransportError::InvalidResponse(format!(
                    "unsupported plugin protocol_version '{proto}' (expected '{}')",
                    params.protocol_version
                )));
            }
        }
        self.notify("initialized", serde_json::json!({}))?;
        Ok(init_res)
    }

    /// Signals the writer thread to exit and drop `ChildStdin` (EOF).
    fn close_outbound_writer(&self) {
        self.close_requested.store(true, Ordering::Release);
        let _ = self.outbound_tx.try_send(OutboundCmd::Close);
    }

    /// Sends a graceful `shutdown` RPC request with `SHUTDOWN_TIMEOUT`, then closes `stdin`.
    pub fn shutdown_graceful(&self) -> Result<(), RpcTransportError> {
        if !self.is_alive() {
            self.close_outbound_writer();
            return Ok(());
        }
        let res = self.request("shutdown", serde_json::json!({}), SHUTDOWN_TIMEOUT);
        self.alive.store(false, Ordering::Release);
        self.close_outbound_writer();
        res.map(|_| ())
    }

    /// Marks the connection closed, signals `stdin` close, and wakes any pending request waiters.
    pub fn close_and_clear_waiters(&self) {
        self.alive.store(false, Ordering::Release);
        self.close_outbound_writer();
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }

    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }
}

/// Bridges [`crate::bus::PluginEventBus`] deliveries directly onto an active
/// [`RpcConnection`] outbound queue without blocking.
pub struct RpcEventSink {
    conn: Arc<RpcConnection>,
}

impl RpcEventSink {
    pub fn new(conn: Arc<RpcConnection>) -> Self {
        Self { conn }
    }
}

impl EventSubscriberSink for RpcEventSink {
    fn try_send_event(&self, event: DispatchedEvent) -> bool {
        if !self.conn.is_alive() {
            return false;
        }
        let Ok(params) = serde_json::to_value(&event) else {
            return false;
        };
        self.conn.notify("event.emit", params).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn initialize_params_preserve_v10_and_deserialize_v11_host_fields() {
        let v10_json = serde_json::json!({
            "protocol_version": "1.0",
            "edda_version": "0.1.0",
            "plugin_id": "com.example.demo",
            "granted_capabilities": ["context.read"],
            "subscribed_events": [],
            "settings": {},
            "locale": "en"
        });
        let parsed: InitializeParams = serde_json::from_value(v10_json).unwrap();
        assert_eq!(parsed.host_app_id, None);
        assert!(parsed.host_capabilities.is_empty());

        let v11 = InitializeParams {
            protocol_version: RPC_PROTOCOL_VERSION_1_1.to_owned(),
            edda_version: "0.1.0".to_owned(),
            plugin_id: "com.edda.aws-shield".to_owned(),
            granted_capabilities: vec!["execution.evaluate".to_owned()],
            subscribed_events: vec![],
            settings: BTreeMap::new(),
            locale: "en".to_owned(),
            host_app_id: Some("headless-workspace-host".to_owned()),
            host_capabilities: vec!["workspace".to_owned(), "agent".to_owned()],
        };
        let encoded = serde_json::to_value(&v11).unwrap();
        let roundtrip: InitializeParams = serde_json::from_value(encoded).unwrap();
        assert_eq!(roundtrip, v11);
    }

    #[test]
    fn bounded_ndjson_reader_rejects_oversized_frames_with_32600_without_oom() {
        let mut payload = vec![b'a'; MAX_FRAME_BYTES + 128];
        payload.push(b'\n');
        payload.extend_from_slice(br#"{"jsonrpc":"2.0","method":"ping"}"#);
        payload.push(b'\n');

        let mut reader = BufReader::new(Cursor::new(payload));
        let err = read_ndjson_line_bounded(&mut reader).unwrap_err();
        assert!(matches!(err, FrameReadError::FrameTooLarge { .. }));

        let err_obj = RpcErrorObject::frame_too_large(MAX_FRAME_BYTES + 128);
        assert_eq!(err_obj.code, -32600);
        assert_eq!(err_obj.message, "FrameTooLarge");

        let next = read_ndjson_line_bounded(&mut reader)
            .unwrap()
            .expect("second line should be present");
        let parsed = parse_incoming_rpc_line(&next).unwrap();
        assert!(matches!(parsed, IncomingRpcMessage::Notification(_)));
    }

    #[test]
    fn diagnostic_ringbuffer_enforces_line_and_byte_caps() {
        let ring = DiagnosticRingBuffer::new();
        for i in 0..400 {
            ring.push_line(&format!("stderr line {i}\n"));
        }
        let snap = ring.snapshot();
        assert_eq!(snap.len(), STDERR_MAX_LINES);
        assert_eq!(snap.first().map(String::as_str), Some("stderr line 144"));
        assert_eq!(snap.last().map(String::as_str), Some("stderr line 399"));
    }

    #[test]
    fn outbound_encoder_rejects_oversized_frame() {
        let huge = "x".repeat(MAX_FRAME_BYTES + 64);
        let notif = RpcNotification {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: "test".to_owned(),
            params: serde_json::json!({ "blob": huge }),
        };
        let err = encode_ndjson_frame(&notif).unwrap_err();
        assert_eq!(err.code, -32600);
        assert_eq!(err.message, "FrameTooLarge");
    }

    #[test]
    fn stderr_reader_handles_invalid_utf8_and_caps_long_lines() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"\xff\xfe invalid utf8\n");
        raw.extend(std::iter::repeat_n(b'a', STDERR_MAX_LINE_BYTES + 500));
        raw.push(b'\n');
        raw.extend_from_slice(b"tail line\n");

        let mut reader = BufReader::new(Cursor::new(raw));
        let l1 = read_stderr_line_bounded(&mut reader).unwrap();
        assert!(l1.contains("invalid utf8"));
        let l2 = read_stderr_line_bounded(&mut reader).unwrap();
        assert!(l2.ends_with("..."));
        assert!(l2.len() <= STDERR_MAX_LINE_BYTES + 3);
        let l3 = read_stderr_line_bounded(&mut reader).unwrap();
        assert_eq!(l3, "tail line");
        assert!(read_stderr_line_bounded(&mut reader).is_none());
    }
}
