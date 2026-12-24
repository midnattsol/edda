//! Bidirectional stdio JSON-RPC 2.0 plugin runtime, v1.1 Execution API
//! capability negotiation, and authenticated local Adapter Bridge client.

mod bridge;
mod dispatch;
mod handlers;

pub use bridge::*;
pub use dispatch::*;
pub use handlers::*;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentRegisterResult, AgentSessionParams, AgentSessionResult,
    AgentToolCallParams, AgentToolCallResult, BridgeRequestFrame, CancelRequestParams,
    CommandExecuteParams, ContextSnapshotV1, DispatchedEvent, EDDA_ADAPTER_ENDPOINT_ENV,
    EDDA_ADAPTER_SOCKET_ENV, EDDA_ADAPTER_TOKEN_ENV, ExecutionCoverageParams,
    ExecutionCoverageResult, ExecutionEvaluateParams, ExecutionVerdictResult, FrameReadError,
    HostCapability, HostContextSnapshot, IncomingRpcMessage, InitializeParams, InitializeParamsV11,
    InitializeResult, JSONRPC_VERSION, METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE,
    METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL,
    METHOD_CONTEXT_GET_HOST_SNAPSHOT, METHOD_EXECUTION_COVERAGE, METHOD_EXECUTION_EVALUATE,
    NotificationLevel, PolicyEvaluationRequest, PolicyVerdictResult, RPC_PROTOCOL_VERSION,
    RPC_PROTOCOL_VERSION_1_1, ReadBufferResult, RpcErrorObject, RpcId, RpcNotification, RpcRequest,
    RpcResponse, ScopeKind, TerminalWriteResult, encode_ndjson_frame, parse_bridge_response_line,
    parse_incoming_rpc_line, read_ndjson_line_bounded,
};

const DEFAULT_HOST_CALL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_ADAPTER_BRIDGE_TIMEOUT: Duration = Duration::from_millis(1_500);
const INBOUND_CHANNEL_CAPACITY: usize = 128;
pub const EDDA_ADAPTER_BRIDGE_ENV: &str = "EDDA_ADAPTER_BRIDGE";
pub const EDDA_EXECUTION_SESSION_ID_ENV: &str = "EDDA_EXECUTION_SESSION_ID";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    NotInitialized,
    TransportClosed,
    Timeout,
    FrameTooLarge,
    InvalidConfig(String),
    Serialize(String),
    Deserialize(String),
    Remote(RpcErrorObject),
    Io(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("plugin is not initialized yet"),
            Self::TransportClosed => f.write_str("host stdio transport closed"),
            Self::Timeout => f.write_str("host RPC request timed out"),
            Self::FrameTooLarge => f.write_str("frame exceeds 1 MiB limit"),
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            Self::Serialize(msg) => write!(f, "serialization error: {msg}"),
            Self::Deserialize(msg) => write!(f, "deserialization error: {msg}"),
            Self::Remote(err) => write!(f, "{err}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Negotiated structural capabilities advertised by the active host application.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NegotiatedHostCapabilities {
    pub host_app_id: Option<String>,
    pub protocol_version: String,
    pub host_capabilities: Vec<String>,
    pub supports_workspace: bool,
    pub supports_session: bool,
    pub supports_agent: bool,
    pub supports_terminal: bool,
    pub supports_tab: bool,
    pub supports_group: bool,
    pub supports_process: bool,
    pub supports_pty: bool,
}

impl NegotiatedHostCapabilities {
    pub fn from_raw(
        host_app_id: Option<String>,
        protocol_version: String,
        host_capabilities: Vec<String>,
    ) -> Self {
        let has = |cap: &str| host_capabilities.iter().any(|c| c == cap);
        Self {
            supports_workspace: has(HostCapability::WORKSPACE),
            supports_session: has(HostCapability::SESSION),
            supports_agent: has(HostCapability::AGENT),
            supports_terminal: has(HostCapability::TERMINAL),
            supports_tab: has(HostCapability::TAB),
            supports_group: has(HostCapability::GROUP),
            supports_process: has(HostCapability::PROCESS),
            supports_pty: has(HostCapability::PTY),
            host_app_id,
            protocol_version,
            host_capabilities,
        }
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        self.host_capabilities.iter().any(|c| c == cap)
    }

    pub fn supports_scope_kind(&self, kind: &ScopeKind) -> bool {
        match kind {
            ScopeKind::Application => true,
            _ => self.has_capability(kind.as_str()),
        }
    }
}

#[derive(Debug, Default)]
struct InitSnapshot {
    protocol_version: String,
    plugin_id: String,
    locale: String,
    granted_capabilities: Vec<String>,
    subscribed_events: Vec<String>,
    settings: BTreeMap<String, serde_json::Value>,
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
}

type PendingMap = HashMap<RpcId, mpsc::SyncSender<RpcResponse>>;

struct SharedTransport<W: Write + Send> {
    writer: Mutex<W>,
    pending: Mutex<PendingMap>,
    next_id: AtomicI64,
    closed: AtomicBool,
    init: Mutex<InitSnapshot>,
}

impl<W: Write + Send> SharedTransport<W> {
    fn new(writer: W) -> Self {
        Self {
            writer: Mutex::new(writer),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicI64::new(1),
            closed: AtomicBool::new(false),
            init: Mutex::new(InitSnapshot {
                protocol_version: RPC_PROTOCOL_VERSION.to_owned(),
                locale: "en".to_owned(),
                ..Default::default()
            }),
        }
    }

    fn send_frame<T: Serialize>(&self, msg: &T) -> Result<(), ClientError> {
        let frame = encode_ndjson_frame(msg).map_err(|err| {
            if err.message == "FrameTooLarge" {
                ClientError::FrameTooLarge
            } else {
                ClientError::Remote(err)
            }
        })?;
        let mut writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        writer
            .write_all(&frame)
            .map_err(|e| ClientError::Io(e.to_string()))?;
        writer.flush().map_err(|e| ClientError::Io(e.to_string()))
    }

    fn call_host(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ClientError::TransportClosed);
        }
        let id = RpcId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
        let req = RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.clone(),
            method: method.to_owned(),
            params,
        };
        let (tx, rx) = mpsc::sync_channel::<RpcResponse>(1);
        {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.insert(id.clone(), tx);
        }

        if let Err(err) = self.send_frame(&req) {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.remove(&id);
            return Err(err);
        }

        match rx.recv_timeout(DEFAULT_HOST_CALL_TIMEOUT) {
            Ok(resp) => {
                if let Some(err) = resp.error {
                    Err(ClientError::Remote(err))
                } else {
                    Ok(resp.result.unwrap_or(serde_json::Value::Null))
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut pending = self
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                pending.remove(&id);
                Err(ClientError::Timeout)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ClientError::TransportClosed),
        }
    }

    fn close_and_fail_waiters(&self) {
        self.closed.store(true, Ordering::Release);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.clear();
    }
}

trait TransportOps: Send + Sync {
    fn call_host(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError>;
    fn send_response(&self, resp: RpcResponse) -> Result<(), ClientError>;
    fn with_init_snapshot(&self, f: &mut dyn FnMut(&InitSnapshot));
}

impl<W: Write + Send> TransportOps for SharedTransport<W> {
    fn call_host(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        SharedTransport::call_host(self, method, params)
    }

    fn send_response(&self, resp: RpcResponse) -> Result<(), ClientError> {
        self.send_frame(&resp)
    }

    fn with_init_snapshot(&self, f: &mut dyn FnMut(&InitSnapshot)) {
        let guard = self
            .init
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&guard);
    }
}

/// Capability-aware handle passed to [`PluginHandler`] and [`ExecutionPluginHandler`] callbacks
/// for invoking host RPCs and inspecting negotiated host capabilities & settings.
pub struct PluginContext {
    transport: Arc<dyn TransportOps>,
}

impl PluginContext {
    pub fn protocol_version(&self) -> String {
        let mut out = String::new();
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.protocol_version.clone();
        });
        out
    }

    pub fn is_protocol_v1_1(&self) -> bool {
        self.protocol_version().trim() == RPC_PROTOCOL_VERSION_1_1
    }

    pub fn plugin_id(&self) -> String {
        let mut out = String::new();
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.plugin_id.clone();
        });
        out
    }

    pub fn locale(&self) -> String {
        let mut out = String::new();
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.locale.clone();
        });
        out
    }

    pub fn is_spanish(&self) -> bool {
        self.locale().eq_ignore_ascii_case("es")
    }

    pub fn host_app_id(&self) -> Option<String> {
        let mut out = None;
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.host_app_id.clone();
        });
        out
    }

    pub fn host_capabilities(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.host_capabilities.clone();
        });
        out
    }

    pub fn has_host_capability(&self, cap: &str) -> bool {
        let mut found = false;
        self.transport.with_init_snapshot(&mut |snap| {
            found = snap.host_capabilities.iter().any(|c| c == cap);
        });
        found
    }

    pub fn has_all_host_capabilities(&self, caps: &[&str]) -> bool {
        let mut ok = true;
        self.transport.with_init_snapshot(&mut |snap| {
            ok = caps
                .iter()
                .all(|req| snap.host_capabilities.iter().any(|c| c == req));
        });
        ok
    }

    pub fn supports_scope_kind(&self, kind: &ScopeKind) -> bool {
        match kind {
            ScopeKind::Application => true,
            _ => self.has_host_capability(kind.as_str()),
        }
    }

    pub fn negotiated_host(&self) -> NegotiatedHostCapabilities {
        let mut out = NegotiatedHostCapabilities::default();
        self.transport.with_init_snapshot(&mut |snap| {
            out = NegotiatedHostCapabilities::from_raw(
                snap.host_app_id.clone(),
                snap.protocol_version.clone(),
                snap.host_capabilities.clone(),
            );
        });
        out
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        let mut found = false;
        self.transport.with_init_snapshot(&mut |snap| {
            found = snap.granted_capabilities.iter().any(|c| c == cap);
        });
        found
    }

    pub fn granted_capabilities(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.granted_capabilities.clone();
        });
        out
    }

    pub fn setting(&self, key: &str) -> Option<serde_json::Value> {
        let mut out = None;
        self.transport.with_init_snapshot(&mut |snap| {
            out = snap.settings.get(key).cloned();
        });
        out
    }

    pub fn setting_bool(&self, key: &str, default: bool) -> bool {
        self.setting(key)
            .and_then(|v| v.as_bool())
            .unwrap_or(default)
    }

    pub fn setting_i64(&self, key: &str, default: i64) -> i64 {
        self.setting(key)
            .and_then(|v| v.as_i64())
            .unwrap_or(default)
    }

    pub fn setting_str(&self, key: &str) -> Option<String> {
        self.setting(key)
            .and_then(|v| v.as_str().map(str::to_owned))
    }

    /// Writes a diagnostic message strictly to `stderr` (never polluting stdout NDJSON RPC).
    pub fn log_diag(&self, msg: &str) {
        let _ = writeln!(std::io::stderr(), "{msg}");
    }

    /// Requests the current [`ContextSnapshotV1`] from Edda (`context.get_snapshot`).
    /// Requires the `context.read` capability.
    pub fn get_snapshot(&self) -> Result<ContextSnapshotV1, ClientError> {
        let raw = self
            .transport
            .call_host("context.get_snapshot", serde_json::json!({}))?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    /// Requests the host-agnostic [`HostContextSnapshot`] (`context/get_host_snapshot`).
    /// Requires the `context.read` capability.
    pub fn get_host_snapshot(&self) -> Result<HostContextSnapshot, ClientError> {
        let raw = self
            .transport
            .call_host(METHOD_CONTEXT_GET_HOST_SNAPSHOT, serde_json::json!({}))?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    /// Reads redacted terminal scrollback lines for `pane_id` (`terminal.read_buffer`).
    /// Requires `terminal.read_buffer`; Edda's Secret Shield always redacts secrets host-side.
    pub fn read_terminal_buffer(
        &self,
        pane_id: &str,
        max_lines: Option<usize>,
    ) -> Result<ReadBufferResult, ClientError> {
        let params = match max_lines {
            Some(limit) => serde_json::json!({ "pane_id": pane_id, "max_lines": limit }),
            None => serde_json::json!({ "pane_id": pane_id }),
        };
        let raw = self.transport.call_host("terminal.read_buffer", params)?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    /// Requests writing `text` directly to `pane_id` (`terminal.send`).
    /// Requires `terminal.write`; subject to host Policy Engine and Protected Mode gates.
    pub fn send_terminal(
        &self,
        pane_id: &str,
        text: &str,
    ) -> Result<TerminalWriteResult, ClientError> {
        let raw = self.transport.call_host(
            "terminal.send",
            serde_json::json!({ "pane_id": pane_id, "text": text }),
        )?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    /// Queues a user-approved proposal to write `text` to `pane_id` (`terminal.propose_send`).
    /// Requires `terminal.write`.
    pub fn propose_send(
        &self,
        pane_id: &str,
        text: &str,
    ) -> Result<TerminalWriteResult, ClientError> {
        let raw = self.transport.call_host(
            "terminal.propose_send",
            serde_json::json!({ "pane_id": pane_id, "text": text }),
        )?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    /// Emits a host-rendered UI notification (`ui.notify`). Requires `ui.notify`.
    pub fn notify(
        &self,
        level: NotificationLevel,
        title: &str,
        body: &str,
    ) -> Result<(), ClientError> {
        let _ = self.transport.call_host(
            "ui.notify",
            serde_json::json!({
                "level": level.as_str(),
                "title": title,
                "body": body,
            }),
        )?;
        Ok(())
    }

    /// Evaluates a v1.1 execution request against the host (`execution/evaluate`).
    pub fn evaluate_execution(
        &self,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_EXECUTION_EVALUATE, params)
    }

    /// Queries or reports execution coverage (`execution/coverage`).
    pub fn query_coverage(
        &self,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_EXECUTION_COVERAGE, params)
    }

    /// Registers an agent adapter with the host (`agent/register`).
    pub fn register_agent(
        &self,
        params: &AgentRegisterParams,
    ) -> Result<AgentRegisterResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_AGENT_REGISTER, params)
    }

    /// Reports agent session lifecycle transitions (`agent/session`).
    pub fn send_agent_session(
        &self,
        params: &AgentSessionParams,
    ) -> Result<AgentSessionResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_AGENT_SESSION, params)
    }

    /// Emits post-hoc observed telemetry (`agent/observe`).
    pub fn observe_agent_action(
        &self,
        params: &AgentObserveParams,
    ) -> Result<AgentObserveResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_AGENT_OBSERVE, params)
    }

    /// Requests pre-execution authorization (`agent/authorize`).
    pub fn authorize_agent_action(
        &self,
        params: &AgentAuthorizeParams,
    ) -> Result<AgentAuthorizeResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_AGENT_AUTHORIZE, params)
    }

    /// Mediates an agent tool call (`agent/tool_call`).
    pub fn call_agent_tool(
        &self,
        params: &AgentToolCallParams,
    ) -> Result<AgentToolCallResult, ClientError> {
        call_host_typed(&*self.transport, METHOD_AGENT_TOOL_CALL, params)
    }
}

fn call_host_typed<P: Serialize, R: DeserializeOwned>(
    transport: &dyn TransportOps,
    method: &str,
    params: &P,
) -> Result<R, ClientError> {
    let val = serde_json::to_value(params).map_err(|e| ClientError::Serialize(e.to_string()))?;
    let raw = transport.call_host(method, val)?;
    serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
}
