//! Bidirectional stdio JSON-RPC 2.0 plugin runtime, v1.1 Execution API
//! capability negotiation, and authenticated local Adapter Bridge client.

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

/// Trait implemented by Rust Edda plugins (`"1.0"` & `"1.1"`).
///
/// Existing `"1.0"` plugins implement `on_initialize` / `on_policy_evaluate` unchanged;
/// `"1.1"` plugins can inspect `ctx.host_app_id()` / `ctx.host_capabilities()` and
/// override `on_execution_evaluate` (or implement [`ExecutionPluginHandler`]).
pub trait PluginHandler {
    fn on_initialize(
        &mut self,
        _ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION.to_owned()),
            name: None,
            version: None,
            capabilities: params.granted_capabilities.clone(),
            policies: Vec::new(),
        })
    }

    /// Extended `"1.1"` initialization callback receiving [`InitializeParamsV11`].
    ///
    /// By default, delegates to [`PluginHandler::on_initialize`] with the `"1.0"` view.
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.on_initialize(ctx, &params.as_v1_0())
    }

    fn on_initialized(&mut self, _ctx: &PluginContext) {}

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        Err(RpcErrorObject::method_not_found(command_id))
    }

    fn on_policy_evaluate(
        &mut self,
        _ctx: &PluginContext,
        _req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        Ok(PolicyVerdictResult::allow())
    }

    /// Evaluates a `"1.1"` `execution/evaluate` hook across any of the 19 `ExecutionHookKind`s.
    fn on_execution_evaluate(
        &mut self,
        _ctx: &PluginContext,
        _params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        Ok(ExecutionVerdictResult::allow())
    }

    /// Optional `"1.1"` handler for `execution/coverage` queries/updates pushed to a plugin.
    fn on_execution_coverage(
        &mut self,
        _ctx: &PluginContext,
        _params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, RpcErrorObject> {
        Err(RpcErrorObject::method_not_found(METHOD_EXECUTION_COVERAGE))
    }

    fn on_event(&mut self, _ctx: &PluginContext, _event: &DispatchedEvent) {}

    fn on_cancel(&mut self, _id: &RpcId) {}

    fn on_shutdown(&mut self, _ctx: &PluginContext) {}
}

/// Ergonomic `"1.1"` trait for cross-host Execution API policy plugins (such as AWS Shield v2)
/// that negotiate `host_capabilities` and `scopes` across Edda and headless/Workspace hosts.
pub trait ExecutionPluginHandler {
    fn on_initialize(
        &mut self,
        _ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: None,
            version: None,
            capabilities: params.granted_capabilities.clone(),
            policies: Vec::new(),
        })
    }

    fn on_initialized(&mut self, _ctx: &PluginContext) {}

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject>;

    fn on_policy_evaluate(
        &mut self,
        _ctx: &PluginContext,
        _req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        Ok(PolicyVerdictResult::allow())
    }

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        Err(RpcErrorObject::method_not_found(command_id))
    }

    fn on_event(&mut self, _ctx: &PluginContext, _event: &DispatchedEvent) {}

    fn on_cancel(&mut self, _id: &RpcId) {}

    fn on_shutdown(&mut self, _ctx: &PluginContext) {}
}

/// Adapter wrapping an [`ExecutionPluginHandler`] as a [`PluginHandler`].
pub struct ExecutionPluginAdapter<'a, H: ExecutionPluginHandler> {
    inner: &'a mut H,
}

impl<'a, H: ExecutionPluginHandler> ExecutionPluginAdapter<'a, H> {
    pub fn new(inner: &'a mut H) -> Self {
        Self { inner }
    }
}

impl<H: ExecutionPluginHandler> PluginHandler for ExecutionPluginAdapter<'_, H> {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        let v11 = InitializeParamsV11::from(params.clone());
        self.inner.on_initialize(ctx, &v11)
    }

    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.inner.on_initialize(ctx, params)
    }

    fn on_initialized(&mut self, ctx: &PluginContext) {
        self.inner.on_initialized(ctx);
    }

    fn on_command(
        &mut self,
        ctx: &PluginContext,
        command_id: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        self.inner.on_command(ctx, command_id, args)
    }

    fn on_policy_evaluate(
        &mut self,
        ctx: &PluginContext,
        req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        self.inner.on_policy_evaluate(ctx, req)
    }

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        self.inner.on_execution_evaluate(ctx, params)
    }

    fn on_event(&mut self, ctx: &PluginContext, event: &DispatchedEvent) {
        self.inner.on_event(ctx, event);
    }

    fn on_cancel(&mut self, id: &RpcId) {
        self.inner.on_cancel(id);
    }

    fn on_shutdown(&mut self, ctx: &PluginContext) {
        self.inner.on_shutdown(ctx);
    }
}

enum InboundItem {
    Request(RpcRequest),
    Notification(RpcNotification),
}

/// Executes a [`PluginHandler`] or [`ExecutionPluginHandler`] over process `stdin`/`stdout`
/// or arbitrary `Read`/`Write` streams.
pub struct PluginClient;

impl PluginClient {
    /// Runs the plugin RPC loop over `std::io::stdin()` and `std::io::stdout()`.
    pub fn run_stdio<H: PluginHandler>(handler: &mut H) -> Result<(), ClientError> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        Self::run_io(stdin, stdout, handler)
    }

    /// Runs a v1.1 [`ExecutionPluginHandler`] over `std::io::stdin()` and `std::io::stdout()`.
    pub fn run_execution_stdio<H: ExecutionPluginHandler>(
        handler: &mut H,
    ) -> Result<(), ClientError> {
        let mut adapted = ExecutionPluginAdapter::new(handler);
        Self::run_stdio(&mut adapted)
    }

    /// Runs a v1.1 [`ExecutionPluginHandler`] over arbitrary `Read + Send` and `Write + Send` streams.
    pub fn run_execution_io<R, W, H>(
        reader: R,
        writer: W,
        handler: &mut H,
    ) -> Result<(), ClientError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
        H: ExecutionPluginHandler,
    {
        let mut adapted = ExecutionPluginAdapter::new(handler);
        Self::run_io(reader, writer, &mut adapted)
    }

    /// Runs the plugin RPC loop over arbitrary `Read + Send` and `Write + Send` streams.
    ///
    /// Uses a dedicated reader thread so synchronous callbacks (`on_command`, `on_event`, etc.)
    /// can make concurrent RPC calls back to the Edda host without deadlocking. Exits cleanly
    /// right after sending the `shutdown` response without blocking on `stdin` EOF.
    pub fn run_io<R, W, H>(reader: R, writer: W, handler: &mut H) -> Result<(), ClientError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
        H: PluginHandler,
    {
        let transport = Arc::new(SharedTransport::new(writer));
        let ops: Arc<dyn TransportOps> = Arc::clone(&transport) as Arc<dyn TransportOps>;
        let ctx = PluginContext { transport: ops };
        let (inbound_tx, inbound_rx) = mpsc::sync_channel::<InboundItem>(INBOUND_CHANNEL_CAPACITY);

        let transport_rd = Arc::clone(&transport);
        let reader_handle = thread::spawn(move || -> Result<(), ClientError> {
            let mut buf_reader = BufReader::new(reader);
            let mut result = Ok(());
            loop {
                match read_ndjson_line_bounded(&mut buf_reader) {
                    Ok(Some(line)) => {
                        if line.is_empty() {
                            continue;
                        }
                        match parse_incoming_rpc_line(&line) {
                            Ok(IncomingRpcMessage::Response(resp)) => {
                                let waiter = {
                                    let mut pending = transport_rd
                                        .pending
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    pending.remove(&resp.id)
                                };
                                if let Some(ch) = waiter {
                                    let _ = ch.send(resp);
                                }
                            }
                            Ok(IncomingRpcMessage::Request(req)) => {
                                if inbound_tx.send(InboundItem::Request(req)).is_err() {
                                    break;
                                }
                            }
                            Ok(IncomingRpcMessage::Notification(notif)) => {
                                if inbound_tx.send(InboundItem::Notification(notif)).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "[edda-plugin-sdk] invalid incoming RPC frame {}: {}",
                                    err.code,
                                    err.message
                                );
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(FrameReadError::FrameTooLarge { bytes_seen }) => {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[edda-plugin-sdk] dropped oversized incoming frame ({bytes_seen} bytes)"
                        );
                    }
                    Err(FrameReadError::Io(msg)) => {
                        result = Err(ClientError::Io(msg));
                        break;
                    }
                }
            }
            transport_rd.close_and_fail_waiters();
            result
        });

        let mut exited_on_shutdown = false;
        while let Ok(item) = inbound_rx.recv() {
            match item {
                InboundItem::Request(req) => {
                    let should_exit = dispatch_request(&transport, &ctx, handler, req)?;
                    if should_exit {
                        exited_on_shutdown = true;
                        break;
                    }
                }
                InboundItem::Notification(notif) => {
                    dispatch_notification(&ctx, handler, notif);
                }
            }
        }

        drop(inbound_rx);
        if exited_on_shutdown {
            transport.close_and_fail_waiters();
            return Ok(());
        }

        match reader_handle.join() {
            Ok(res) => res,
            Err(_) => Err(ClientError::Io("reader thread panicked".to_owned())),
        }
    }
}

fn dispatch_request<W: Write + Send, H: PluginHandler>(
    transport: &Arc<SharedTransport<W>>,
    ctx: &PluginContext,
    handler: &mut H,
    req: RpcRequest,
) -> Result<bool, ClientError> {
    match req.method.as_str() {
        "initialize" => match serde_json::from_value::<InitializeParamsV11>(req.params) {
            Ok(params) => {
                {
                    let mut guard = transport
                        .init
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.protocol_version = if params.protocol_version.trim().is_empty() {
                        RPC_PROTOCOL_VERSION.to_owned()
                    } else {
                        params.protocol_version.trim().to_owned()
                    };
                    guard.plugin_id = params.plugin_id.clone();
                    guard.locale = if params.locale.trim().is_empty() {
                        "en".to_owned()
                    } else {
                        params.locale.clone()
                    };
                    guard.granted_capabilities = params.granted_capabilities.clone();
                    guard.subscribed_events = params.subscribed_events.clone();
                    guard.settings = params.settings.clone();
                    guard.host_app_id = params.host_app_id.clone();
                    guard.host_capabilities = params.host_capabilities.clone();
                }
                let resp = match handler.on_initialize_v11(ctx, &params) {
                    Ok(mut init_res) => {
                        if init_res.protocol_version.is_none() {
                            let fallback =
                                if params.protocol_version.trim() == RPC_PROTOCOL_VERSION_1_1 {
                                    RPC_PROTOCOL_VERSION_1_1
                                } else {
                                    RPC_PROTOCOL_VERSION
                                };
                            init_res.protocol_version = Some(fallback.to_owned());
                        }
                        match serde_json::to_value(init_res) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(e) => {
                                RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string()))
                            }
                        }
                    }
                    Err(err) => RpcResponse::err(req.id, err),
                };
                transport.send_response(resp)?;
                Ok(false)
            }
            Err(e) => {
                transport.send_response(RpcResponse::err(
                    req.id,
                    RpcErrorObject::invalid_params(format!("invalid initialize params: {e}")),
                ))?;
                Ok(false)
            }
        },
        "command.execute" => match serde_json::from_value::<CommandExecuteParams>(req.params) {
            Ok(cmd) => {
                let resp = match handler.on_command(ctx, &cmd.command_id, cmd.args) {
                    Ok(val) => RpcResponse::ok(req.id, val),
                    Err(err) => RpcResponse::err(req.id, err),
                };
                transport.send_response(resp)?;
                Ok(false)
            }
            Err(e) => {
                transport.send_response(RpcResponse::err(
                    req.id,
                    RpcErrorObject::invalid_params(format!("invalid command.execute params: {e}")),
                ))?;
                Ok(false)
            }
        },
        "policy.evaluate" => match serde_json::from_value::<PolicyEvaluationRequest>(req.params) {
            Ok(eval_req) => {
                let resp = match handler.on_policy_evaluate(ctx, &eval_req) {
                    Ok(verdict) => match serde_json::to_value(verdict) {
                        Ok(val) => RpcResponse::ok(req.id, val),
                        Err(e) => RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string())),
                    },
                    Err(err) => RpcResponse::err(req.id, err),
                };
                transport.send_response(resp)?;
                Ok(false)
            }
            Err(e) => {
                transport.send_response(RpcResponse::err(
                    req.id,
                    RpcErrorObject::invalid_params(format!("invalid policy.evaluate params: {e}")),
                ))?;
                Ok(false)
            }
        },
        METHOD_EXECUTION_EVALUATE | "execution.evaluate" => {
            match serde_json::from_value::<ExecutionEvaluateParams>(req.params) {
                Ok(eval_params) => {
                    let resp = match handler.on_execution_evaluate(ctx, &eval_params) {
                        Ok(verdict) => match serde_json::to_value(verdict) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(e) => {
                                RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string()))
                            }
                        },
                        Err(err) => RpcResponse::err(req.id, err),
                    };
                    transport.send_response(resp)?;
                    Ok(false)
                }
                Err(e) => {
                    transport.send_response(RpcResponse::err(
                        req.id,
                        RpcErrorObject::invalid_params(format!(
                            "invalid execution/evaluate params: {e}"
                        )),
                    ))?;
                    Ok(false)
                }
            }
        }
        METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
            match serde_json::from_value::<ExecutionCoverageParams>(req.params) {
                Ok(cov_params) => {
                    let resp = match handler.on_execution_coverage(ctx, &cov_params) {
                        Ok(cov) => match serde_json::to_value(cov) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(e) => {
                                RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string()))
                            }
                        },
                        Err(err) => RpcResponse::err(req.id, err),
                    };
                    transport.send_response(resp)?;
                    Ok(false)
                }
                Err(e) => {
                    transport.send_response(RpcResponse::err(
                        req.id,
                        RpcErrorObject::invalid_params(format!(
                            "invalid execution/coverage params: {e}"
                        )),
                    ))?;
                    Ok(false)
                }
            }
        }
        "shutdown" => {
            handler.on_shutdown(ctx);
            transport.send_response(RpcResponse::ok(req.id, serde_json::json!({ "ok": true })))?;
            Ok(true)
        }
        other => {
            transport.send_response(RpcResponse::err(
                req.id,
                RpcErrorObject::method_not_found(other),
            ))?;
            Ok(false)
        }
    }
}

fn dispatch_notification<H: PluginHandler>(
    ctx: &PluginContext,
    handler: &mut H,
    notif: RpcNotification,
) {
    match notif.method.as_str() {
        "initialized" => handler.on_initialized(ctx),
        "event.emit" => {
            if let Ok(event) = serde_json::from_value::<DispatchedEvent>(notif.params) {
                handler.on_event(ctx, &event);
            }
        }
        "$/cancelRequest" => {
            if let Ok(cancel) = serde_json::from_value::<CancelRequestParams>(notif.params) {
                handler.on_cancel(&cancel.id);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Authenticated local UDS / Windows Named Pipe Adapter Bridge client
// ---------------------------------------------------------------------------

/// Local-only IPC endpoint for [`AdapterClient`] (zero open HTTP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

impl AdapterEndpoint {
    /// Parses a local endpoint path (`unix:///...`, `/path/to.sock`, or `\\.\pipe\...`),
    /// explicitly rejecting any network/HTTP URL.
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ClientError::InvalidConfig(
                "adapter endpoint cannot be empty".to_owned(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
            || lower.starts_with("tcp://")
        {
            return Err(ClientError::InvalidConfig(format!(
                "network/HTTP endpoints are forbidden for adapter bridge: '{trimmed}'"
            )));
        }
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            if rest.trim().is_empty() {
                return Err(ClientError::InvalidConfig(
                    "unix:// endpoint path is empty".to_owned(),
                ));
            }
            return Ok(Self::UnixSocket(PathBuf::from(rest)));
        }
        if trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with("//./pipe/") {
            return Ok(Self::WindowsNamedPipe(trimmed.to_owned()));
        }
        Ok(Self::UnixSocket(PathBuf::from(trimmed)))
    }
}

impl fmt::Display for AdapterEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(p) => write!(f, "{}", p.display()),
            Self::WindowsNamedPipe(name) => f.write_str(name),
        }
    }
}

/// Configuration for [`AdapterClient`], binding an authenticated local endpoint and
/// 256-bit CSPRNG bearer token (`EDDA_ADAPTER_TOKEN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterClientConfig {
    pub endpoint: AdapterEndpoint,
    pub token: String,
    pub timeout: Duration,
}

impl AdapterClientConfig {
    pub fn new(endpoint: AdapterEndpoint, token: impl Into<String>) -> Result<Self, ClientError> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(ClientError::InvalidConfig(
                "adapter bearer token cannot be empty".to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            token,
            timeout: DEFAULT_ADAPTER_BRIDGE_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads `EDDA_ADAPTER_TOKEN` from process environment for a given local `endpoint`.
    pub fn with_token_from_env(endpoint: AdapterEndpoint) -> Result<Self, ClientError> {
        let token = std::env::var(EDDA_ADAPTER_TOKEN_ENV).map_err(|_| {
            ClientError::InvalidConfig(format!(
                "missing environment variable {EDDA_ADAPTER_TOKEN_ENV}"
            ))
        })?;
        Self::new(endpoint, token)
    }

    /// Reads endpoint (`EDDA_ADAPTER_BRIDGE`, `EDDA_ADAPTER_ENDPOINT`, or `EDDA_ADAPTER_SOCKET`)
    /// and `EDDA_ADAPTER_TOKEN` from process environment.
    pub fn from_env() -> Result<Self, ClientError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    fn from_env_with<F: Fn(&str) -> Option<String>>(get_env: F) -> Result<Self, ClientError> {
        let raw_endpoint = get_env(EDDA_ADAPTER_BRIDGE_ENV)
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                get_env(EDDA_ADAPTER_ENDPOINT_ENV).filter(|v| !v.trim().is_empty())
            })
            .or_else(|| get_env(EDDA_ADAPTER_SOCKET_ENV).filter(|v| !v.trim().is_empty()))
            .ok_or_else(|| {
                ClientError::InvalidConfig(format!(
                    "missing {EDDA_ADAPTER_BRIDGE_ENV} / {EDDA_ADAPTER_ENDPOINT_ENV} / {EDDA_ADAPTER_SOCKET_ENV}"
                ))
            })?;
        let endpoint = AdapterEndpoint::parse(&raw_endpoint)?;
        let token = get_env(EDDA_ADAPTER_TOKEN_ENV).ok_or_else(|| {
            ClientError::InvalidConfig(format!(
                "missing environment variable {EDDA_ADAPTER_TOKEN_ENV}"
            ))
        })?;
        Self::new(endpoint, token)
    }
}

/// Authenticated local IPC client used by agent adapters to call `AdapterBridge`
/// over Unix domain sockets or Windows named pipes (zero open HTTP).
pub struct AdapterClient {
    config: AdapterClientConfig,
    next_id: AtomicI64,
}

impl AdapterClient {
    pub fn new(config: AdapterClientConfig) -> Result<Self, ClientError> {
        if config.token.trim().is_empty() {
            return Err(ClientError::InvalidConfig(
                "adapter bearer token cannot be empty".to_owned(),
            ));
        }
        Ok(Self {
            config,
            next_id: AtomicI64::new(1),
        })
    }

    pub fn from_env() -> Result<Self, ClientError> {
        Self::new(AdapterClientConfig::from_env()?)
    }

    pub fn endpoint(&self) -> &AdapterEndpoint {
        &self.config.endpoint
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = timeout;
        self
    }

    /// Executes a single authenticated `BridgeRequestFrame` over arbitrary `Read`/`Write` streams.
    pub fn call_io<R: Read, W: Write>(
        &self,
        reader_stream: R,
        mut writer_stream: W,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let id = RpcId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
        let frame_req = BridgeRequestFrame::new(id, &self.config.token, method, params);
        let encoded = encode_ndjson_frame(&frame_req).map_err(|err| {
            if err.message == "FrameTooLarge" {
                ClientError::FrameTooLarge
            } else {
                ClientError::Remote(err)
            }
        })?;
        writer_stream
            .write_all(&encoded)
            .and_then(|()| writer_stream.flush())
            .map_err(|e| ClientError::Io(e.to_string()))?;

        let mut reader = BufReader::new(reader_stream);
        let line = match read_ndjson_line_bounded(&mut reader) {
            Ok(Some(l)) => l,
            Ok(None) => return Err(ClientError::TransportClosed),
            Err(FrameReadError::FrameTooLarge { .. }) => return Err(ClientError::FrameTooLarge),
            Err(FrameReadError::Io(msg)) => return Err(ClientError::Io(msg)),
        };
        let resp = parse_bridge_response_line(&line).map_err(ClientError::Remote)?;
        if let Some(err) = resp.error {
            return Err(ClientError::Remote(err));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Sends a single authenticated request over the configured local UDS / Windows Named Pipe.
    pub fn call_raw(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        match &self.config.endpoint {
            AdapterEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let stream = std::os::unix::net::UnixStream::connect(path)
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    let _ = stream.set_read_timeout(Some(self.config.timeout));
                    let _ = stream.set_write_timeout(Some(self.config.timeout));
                    let reader_stream = stream
                        .try_clone()
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    self.call_io(reader_stream, stream, method, params)
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, method, params);
                    Err(ClientError::Io(
                        "unix domain sockets unavailable on this OS".to_owned(),
                    ))
                }
            }
            AdapterEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    let file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(pipe_name)
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    let reader_file = file
                        .try_clone()
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    self.call_io(reader_file, file, method, params)
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, method, params);
                    Err(ClientError::Io(
                        "windows named pipes unavailable on this OS".to_owned(),
                    ))
                }
            }
        }
    }

    pub fn call_typed<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ClientError> {
        let val =
            serde_json::to_value(params).map_err(|e| ClientError::Serialize(e.to_string()))?;
        let raw = self.call_raw(method, val)?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    pub fn register(
        &self,
        params: &AgentRegisterParams,
    ) -> Result<AgentRegisterResult, ClientError> {
        self.call_typed(METHOD_AGENT_REGISTER, params)
    }

    pub fn session(&self, params: &AgentSessionParams) -> Result<AgentSessionResult, ClientError> {
        self.call_typed(METHOD_AGENT_SESSION, params)
    }

    pub fn observe(&self, params: &AgentObserveParams) -> Result<AgentObserveResult, ClientError> {
        self.call_typed(METHOD_AGENT_OBSERVE, params)
    }

    pub fn authorize(
        &self,
        params: &AgentAuthorizeParams,
    ) -> Result<AgentAuthorizeResult, ClientError> {
        self.call_typed(METHOD_AGENT_AUTHORIZE, params)
    }

    pub fn tool_call(
        &self,
        params: &AgentToolCallParams,
    ) -> Result<AgentToolCallResult, ClientError> {
        self.call_typed(METHOD_AGENT_TOOL_CALL, params)
    }

    pub fn evaluate_execution(
        &self,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, ClientError> {
        self.call_typed(METHOD_EXECUTION_EVALUATE, params)
    }

    pub fn coverage(
        &self,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, ClientError> {
        self.call_typed(METHOD_EXECUTION_COVERAGE, params)
    }

    /// Queries the status of a non-blocking pending human confirmation (`agent/confirm_status`)
    /// without holding a bridge socket blocked across interactive UI confirmation.
    pub fn query_confirm_status(
        &self,
        adapter_id: &str,
        session_id: &str,
        pending_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        self.call_raw(
            "agent/confirm_status",
            serde_json::json!({
                "adapter_id": adapter_id,
                "session_id": session_id,
                "pending_id": pending_id,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_client_config_from_env_prefers_edda_adapter_bridge() {
        let cfg = AdapterClientConfig::from_env_with(|key| match key {
            EDDA_ADAPTER_BRIDGE_ENV => Some("/tmp/bridge-preferred.sock".to_owned()),
            EDDA_ADAPTER_ENDPOINT_ENV => Some("/tmp/endpoint-fallback.sock".to_owned()),
            EDDA_ADAPTER_SOCKET_ENV => Some("/tmp/socket-fallback.sock".to_owned()),
            EDDA_ADAPTER_TOKEN_ENV => Some("tok-test-value".to_owned()),
            _ => None,
        })
        .expect("from_env_with succeeds");
        assert_eq!(
            cfg.endpoint,
            AdapterEndpoint::UnixSocket(PathBuf::from("/tmp/bridge-preferred.sock"))
        );
        assert_eq!(cfg.token, "tok-test-value");

        let fallback_cfg = AdapterClientConfig::from_env_with(|key| match key {
            EDDA_ADAPTER_BRIDGE_ENV => Some("   ".to_owned()),
            EDDA_ADAPTER_ENDPOINT_ENV => Some("/tmp/endpoint-fallback.sock".to_owned()),
            EDDA_ADAPTER_TOKEN_ENV => Some("tok-test-value".to_owned()),
            _ => None,
        })
        .expect("fallback to EDDA_ADAPTER_ENDPOINT succeeds");
        assert_eq!(
            fallback_cfg.endpoint,
            AdapterEndpoint::UnixSocket(PathBuf::from("/tmp/endpoint-fallback.sock"))
        );
    }
}
