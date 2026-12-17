//! Offline deterministic testing utilities (`FakeHost`, `FakeAdapter`,
//! `FakeToolExecutor`, and synthetic fixtures) requiring zero real cloud APIs,
//! credentials, network access, or Edda UI processes.

use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::thread;

use crate::client::{ClientError, ExecutionPluginHandler, PluginClient, PluginHandler};
use crate::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentRegisterResult, AgentSessionAction, AgentSessionParams,
    AgentSessionResult, AgentToolCallParams, AgentToolCallResult, BridgeRequestFrame,
    BridgeResponseFrame, ContextSnapshotV1, CoverageDomain, ERR_CAPABILITY_DENIED,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, EffectiveProtection, ExecutionAction,
    ExecutionContext, ExecutionCoverage, ExecutionCoverageParams, ExecutionCoverageResult,
    ExecutionDecision, ExecutionEvaluateParams, ExecutionHookKind, ExecutionOrigin,
    ExecutionRequest, ExecutionRequestId, ExecutionResource, ExecutionSessionId, ExecutionTarget,
    ExecutionVerdictResult, HostApplicationId, HostCapability, HostContextSnapshot, HostScopeNode,
    IncomingRpcMessage, InitializeParamsV11, InitializeResult, JSONRPC_VERSION,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_CONTEXT_GET_HOST_SNAPSHOT, METHOD_EXECUTION_COVERAGE,
    METHOD_EXECUTION_EVALUATE, NotificationLevel, PasteScanResult, PluginCapability,
    PolicyEvaluationRequest, PolicyHookKind, PolicyVerdictResult, ProtectionOrigin,
    ProtectionOverride, ProtectionTarget, ProtectionTargetDigest, RPC_PROTOCOL_VERSION,
    RPC_PROTOCOL_VERSION_1_1, ReadBufferResult, ResourceKind, RpcErrorObject, RpcId,
    RpcNotification, RpcRequest, RpcResponse, ScopeRef, ScopeTargetDigest, SensitivityTier,
    SessionCoverageSnapshot, TerminalWriteOutcome, WriteSource, encode_ndjson_frame,
    parse_incoming_rpc_line, read_ndjson_line_bounded, sha256_hex,
};

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

// ---------------------------------------------------------------------------
// FakeToolExecutor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedToolCall {
    pub request_id: ExecutionRequestId,
    pub tool_name: String,
    pub action: ExecutionAction,
    pub decision: ExecutionDecision,
    pub human_confirmed: bool,
    pub args_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedToolCall {
    pub request_id: ExecutionRequestId,
    pub tool_name: String,
    pub action: ExecutionAction,
    pub decision: ExecutionDecision,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolExecutionOutcome {
    Executed { summary: String },
    Blocked { reason: String },
    AwaitingConfirmation { reason: String },
}

impl ToolExecutionOutcome {
    pub const fn was_executed(&self) -> bool {
        matches!(self, Self::Executed { .. })
    }

    pub const fn was_blocked(&self) -> bool {
        !self.was_executed()
    }
}

/// Offline simulated tool & resource executor tracking final state without real
/// disk, network, or cloud side effects.
#[derive(Debug, Default, Clone)]
pub struct FakeToolExecutor {
    pub files: BTreeMap<String, String>,
    pub deleted_files: Vec<String>,
    pub cloud_resources: BTreeMap<String, String>,
    pub network_requests: Vec<String>,
    pub secret_leases_issued: Vec<String>,
    pub executed_calls: Vec<ExecutedToolCall>,
    pub blocked_calls: Vec<BlockedToolCall>,
}

impl FakeToolExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_seed_file(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(path.into(), content.into());
        self
    }

    pub fn with_seed_resource(mut self, id: impl Into<String>, state: impl Into<String>) -> Self {
        self.cloud_resources.insert(id.into(), state.into());
        self
    }

    pub fn executed_count(&self) -> usize {
        self.executed_calls.len()
    }

    pub fn blocked_count(&self) -> usize {
        self.blocked_calls.len()
    }

    pub fn was_tool_executed(&self, tool_name: &str) -> bool {
        self.executed_calls.iter().any(|c| c.tool_name == tool_name)
    }

    pub fn was_tool_blocked(&self, tool_name: &str) -> bool {
        self.blocked_calls.iter().any(|c| c.tool_name == tool_name)
    }

    /// Evaluates whether `req` may execute under `decision` + `human_confirmed`, mutating
    /// only simulated in-memory state when authorized.
    pub fn execute_with_decision(
        &mut self,
        req: &ExecutionRequest,
        decision: ExecutionDecision,
        human_confirmed: bool,
        tool_name: &str,
        args: serde_json::Value,
    ) -> ToolExecutionOutcome {
        match decision {
            ExecutionDecision::Deny => {
                let reason = "blocked by security policy (Deny)".to_owned();
                self.blocked_calls.push(BlockedToolCall {
                    request_id: req.request_id,
                    tool_name: tool_name.to_owned(),
                    action: req.action,
                    decision,
                    reason: reason.clone(),
                });
                ToolExecutionOutcome::Blocked { reason }
            }
            ExecutionDecision::Confirm if !human_confirmed => {
                let reason = "requires explicit human confirmation".to_owned();
                self.blocked_calls.push(BlockedToolCall {
                    request_id: req.request_id,
                    tool_name: tool_name.to_owned(),
                    action: req.action,
                    decision,
                    reason: reason.clone(),
                });
                ToolExecutionOutcome::AwaitingConfirmation { reason }
            }
            ExecutionDecision::Allow | ExecutionDecision::Confirm => {
                self.apply_simulated_effect(req, tool_name, &args);
                self.executed_calls.push(ExecutedToolCall {
                    request_id: req.request_id,
                    tool_name: tool_name.to_owned(),
                    action: req.action,
                    decision,
                    human_confirmed,
                    args_preview: args.to_string(),
                });
                ToolExecutionOutcome::Executed {
                    summary: format!("executed '{tool_name}' ({:?})", req.action),
                }
            }
        }
    }

    fn apply_simulated_effect(
        &mut self,
        req: &ExecutionRequest,
        tool_name: &str,
        args: &serde_json::Value,
    ) {
        match req.action {
            ExecutionAction::FileWrite => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        req.targets.iter().find_map(|t| match t {
                            ExecutionTarget::FilePath { path, .. } => Some(path.as_str()),
                            _ => None,
                        })
                    })
                    .unwrap_or("simulated.txt");
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("simulated-content");
                self.files.insert(path.to_owned(), content.to_owned());
            }
            ExecutionAction::FileDelete => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        req.targets.iter().find_map(|t| match t {
                            ExecutionTarget::FilePath { path, .. } => Some(path.as_str()),
                            _ => None,
                        })
                    })
                    .unwrap_or("simulated.txt");
                self.files.remove(path);
                self.deleted_files.push(path.to_owned());
            }
            ExecutionAction::NetworkRequest => {
                let endpoint = req
                    .targets
                    .iter()
                    .find_map(|t| match t {
                        ExecutionTarget::NetworkEndpoint { host, port, scheme } => {
                            Some(format!("{scheme}://{host}:{port}"))
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| {
                        args.get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("https://mock.local")
                            .to_owned()
                    });
                self.network_requests.push(endpoint);
            }
            ExecutionAction::SecretAccess => {
                let ref_id = req
                    .targets
                    .iter()
                    .find_map(|t| match t {
                        ExecutionTarget::SecretRef { ref_id, .. } => Some(ref_id.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "secret-ref:default".to_owned());
                self.secret_leases_issued.push(ref_id);
            }
            _ => {
                if let Some(res_id) = args.get("resource_id").and_then(|v| v.as_str()) {
                    let next_state = args
                        .get("state")
                        .and_then(|v| v.as_str())
                        .unwrap_or(tool_name);
                    if next_state == "destroyed" {
                        self.cloud_resources.remove(res_id);
                    } else {
                        self.cloud_resources
                            .insert(res_id.to_owned(), next_state.to_owned());
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FakeHost
// ---------------------------------------------------------------------------

/// In-memory simulated Edda or headless Workspace host for offline plugin & adapter tests.
#[derive(Debug, Clone)]
pub struct FakeHost {
    pub host_app_id: HostApplicationId,
    pub host_capabilities: Vec<String>,
    pub protocol_version: String,
    pub plugin_id: String,
    pub locale: String,
    pub granted_capabilities: Vec<String>,
    pub subscribed_events: Vec<String>,
    pub settings: BTreeMap<String, serde_json::Value>,
    pub snapshot_v1: ContextSnapshotV1,
    pub host_snapshot: HostContextSnapshot,
    pub terminal_buffers: BTreeMap<String, ReadBufferResult>,
    pub notifications: Vec<(NotificationLevel, String, String)>,
    pub sent_writes: Vec<(String, String, bool)>,
    pub registered_adapters: BTreeMap<String, AgentRegisterParams>,
    pub sessions: BTreeMap<ExecutionSessionId, SessionCoverageSnapshot>,
    pub observed_actions: Vec<AgentObserveParams>,
    pub decision_history: Vec<(ExecutionRequestId, ExecutionDecision, ExecutionCoverage)>,
    pub auto_confirm_for_test: bool,
    pub last_initialize_result: Option<InitializeResult>,
}

impl FakeHost {
    pub fn new(app_id: impl Into<HostApplicationId>, host_capabilities: Vec<String>) -> Self {
        let host_app_id = app_id.into();
        let host_snapshot =
            fixtures::sample_host_snapshot(host_app_id.as_str(), host_capabilities.clone(), true);
        Self {
            host_app_id,
            host_capabilities,
            protocol_version: RPC_PROTOCOL_VERSION_1_1.to_owned(),
            plugin_id: "com.edda.test-plugin".to_owned(),
            locale: "en".to_owned(),
            granted_capabilities: PluginCapability::ALL
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect(),
            subscribed_events: Vec::new(),
            settings: BTreeMap::new(),
            snapshot_v1: fixtures::sample_context_snapshot_v1(true),
            host_snapshot,
            terminal_buffers: BTreeMap::new(),
            notifications: Vec::new(),
            sent_writes: Vec::new(),
            registered_adapters: BTreeMap::new(),
            sessions: BTreeMap::new(),
            observed_actions: Vec::new(),
            decision_history: Vec::new(),
            auto_confirm_for_test: false,
            last_initialize_result: None,
        }
    }

    pub fn edda_preset() -> Self {
        Self::new("edda", fixtures::edda_host_capabilities())
    }

    pub fn headless_workspace_preset() -> Self {
        Self::new(
            "headless-workspace-host",
            fixtures::headless_workspace_capabilities(),
        )
    }

    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = locale.into();
        self
    }

    pub fn with_setting(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.settings.insert(key.into(), value);
        self
    }

    pub fn with_terminal_buffer(
        mut self,
        pane_id: impl Into<String>,
        text: impl Into<String>,
        redaction_count: usize,
    ) -> Self {
        let id = pane_id.into();
        self.terminal_buffers.insert(
            id.clone(),
            ReadBufferResult {
                pane_id: id,
                text: text.into(),
                redaction_count,
            },
        );
        self
    }

    pub fn initialize_params_v11(&self) -> InitializeParamsV11 {
        InitializeParamsV11 {
            protocol_version: self.protocol_version.clone(),
            edda_version: "0.2.0-test".to_owned(),
            plugin_id: self.plugin_id.clone(),
            granted_capabilities: self.granted_capabilities.clone(),
            subscribed_events: self.subscribed_events.clone(),
            settings: self.settings.clone(),
            locale: self.locale.clone(),
            host_app_id: Some(self.host_app_id.as_str().to_owned()),
            host_capabilities: self.host_capabilities.clone(),
        }
    }

    /// Runs a single `execution/evaluate` cycle against a [`PluginHandler`] over an in-memory
    /// bidirectional `std::io::pipe()`, handling nested host callbacks (`context/get_host_snapshot`,
    /// `context.get_snapshot`, `terminal.read_buffer`, `ui.notify`, etc.).
    pub fn evaluate_plugin_request<H: PluginHandler>(
        &mut self,
        handler: &mut H,
        req: &ExecutionRequest,
    ) -> Result<ExecutionVerdictResult, ClientError> {
        let verdicts = self.evaluate_plugin_batch(handler, std::slice::from_ref(req))?;
        verdicts
            .into_iter()
            .next()
            .ok_or_else(|| ClientError::Io("missing evaluation verdict".to_owned()))
    }

    /// Runs a single `execution/evaluate` cycle against an [`ExecutionPluginHandler`] over
    /// an in-memory bidirectional `std::io::pipe()`.
    pub fn evaluate_execution_plugin<H: ExecutionPluginHandler>(
        &mut self,
        handler: &mut H,
        req: &ExecutionRequest,
    ) -> Result<ExecutionVerdictResult, ClientError> {
        let mut adapted = crate::client::ExecutionPluginAdapter::new(handler);
        self.evaluate_plugin_request(&mut adapted, req)
    }

    /// Runs a batch of `ExecutionRequest`s inside a single initialized plugin session over `std::io::pipe()`.
    pub fn evaluate_plugin_batch<H: PluginHandler>(
        &mut self,
        handler: &mut H,
        requests: &[ExecutionRequest],
    ) -> Result<Vec<ExecutionVerdictResult>, ClientError> {
        let (host_to_plugin_r, mut host_to_plugin_w) =
            std::io::pipe().map_err(|e| ClientError::Io(e.to_string()))?;
        let (plugin_to_host_r, plugin_to_host_w) =
            std::io::pipe().map_err(|e| ClientError::Io(e.to_string()))?;

        let init_params = self.initialize_params_v11();

        let (plugin_res, host_res) = thread::scope(|scope| {
            let host_join = scope.spawn(|| -> Result<Vec<ExecutionVerdictResult>, ClientError> {
                let mut results = Vec::with_capacity(requests.len());
                let mut reader = BufReader::new(plugin_to_host_r);
                let mut next_id = 1i64;

                // 1. initialize
                let init_id = RpcId::Number(next_id);
                next_id += 1;
                send_frame(
                    &mut host_to_plugin_w,
                    &RpcRequest {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        id: init_id.clone(),
                        method: "initialize".to_owned(),
                        params: serde_json::to_value(&init_params)
                            .map_err(|e| ClientError::Serialize(e.to_string()))?,
                    },
                )?;
                let init_resp =
                    self.drive_until_response(&mut reader, &mut host_to_plugin_w, &init_id)?;
                if let Some(err) = init_resp.error {
                    return Err(ClientError::Remote(err));
                }
                if let Some(val) = init_resp.result {
                    let parsed: InitializeResult = serde_json::from_value(val)
                        .map_err(|e| ClientError::Deserialize(e.to_string()))?;
                    self.last_initialize_result = Some(parsed);
                }

                // 2. initialized notification
                send_frame(
                    &mut host_to_plugin_w,
                    &RpcNotification {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        method: "initialized".to_owned(),
                        params: serde_json::json!({}),
                    },
                )?;

                // 3. Evaluate all requests
                for req in requests {
                    let eval_id = RpcId::Number(next_id);
                    next_id += 1;
                    let eval_params = ExecutionEvaluateParams {
                        request: req.clone(),
                        timeout_ms: Some(1_500),
                    };
                    send_frame(
                        &mut host_to_plugin_w,
                        &RpcRequest {
                            jsonrpc: JSONRPC_VERSION.to_owned(),
                            id: eval_id.clone(),
                            method: METHOD_EXECUTION_EVALUATE.to_owned(),
                            params: serde_json::to_value(&eval_params)
                                .map_err(|e| ClientError::Serialize(e.to_string()))?,
                        },
                    )?;
                    let resp =
                        self.drive_until_response(&mut reader, &mut host_to_plugin_w, &eval_id)?;
                    if let Some(err) = resp.error {
                        return Err(ClientError::Remote(err));
                    }
                    let verdict: ExecutionVerdictResult =
                        serde_json::from_value(resp.result.unwrap_or(serde_json::Value::Null))
                            .map_err(|e| ClientError::Deserialize(e.to_string()))?;
                    self.decision_history.push((
                        req.request_id,
                        verdict.decision,
                        verdict.coverage_at_eval.unwrap_or(req.observed_coverage),
                    ));
                    results.push(verdict);
                }

                // 4. shutdown
                let sd_id = RpcId::Number(next_id);
                send_frame(
                    &mut host_to_plugin_w,
                    &RpcRequest {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        id: sd_id.clone(),
                        method: "shutdown".to_owned(),
                        params: serde_json::json!({}),
                    },
                )?;
                let _ = self.drive_until_response(&mut reader, &mut host_to_plugin_w, &sd_id)?;
                drop(host_to_plugin_w);
                Ok(results)
            });

            let plugin_res = PluginClient::run_io(host_to_plugin_r, plugin_to_host_w, handler);
            let host_res = match host_join.join() {
                Ok(res) => res,
                Err(_) => Err(ClientError::Io("fake host thread panicked".to_owned())),
            };
            (plugin_res, host_res)
        });

        plugin_res?;
        host_res
    }

    /// Evaluates a legacy `"1.0"` `PolicyEvaluationRequest` against a [`PluginHandler`] over `std::io::pipe()`.
    pub fn evaluate_legacy_policy<H: PluginHandler>(
        &mut self,
        handler: &mut H,
        req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, ClientError> {
        let (host_to_plugin_r, mut host_to_plugin_w) =
            std::io::pipe().map_err(|e| ClientError::Io(e.to_string()))?;
        let (plugin_to_host_r, plugin_to_host_w) =
            std::io::pipe().map_err(|e| ClientError::Io(e.to_string()))?;

        let mut init_params = self.initialize_params_v11();
        init_params.protocol_version = RPC_PROTOCOL_VERSION.to_owned();

        let (plugin_res, host_res) = thread::scope(|scope| {
            let host_join = scope.spawn(|| -> Result<PolicyVerdictResult, ClientError> {
                let mut reader = BufReader::new(plugin_to_host_r);
                send_frame(
                    &mut host_to_plugin_w,
                    &RpcRequest {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        id: RpcId::Number(1),
                        method: "initialize".to_owned(),
                        params: serde_json::to_value(&init_params)
                            .map_err(|e| ClientError::Serialize(e.to_string()))?,
                    },
                )?;
                let _ = self.drive_until_response(
                    &mut reader,
                    &mut host_to_plugin_w,
                    &RpcId::Number(1),
                )?;

                send_frame(
                    &mut host_to_plugin_w,
                    &RpcNotification {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        method: "initialized".to_owned(),
                        params: serde_json::json!({}),
                    },
                )?;

                send_frame(
                    &mut host_to_plugin_w,
                    &RpcRequest {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        id: RpcId::Number(2),
                        method: "policy.evaluate".to_owned(),
                        params: serde_json::to_value(req)
                            .map_err(|e| ClientError::Serialize(e.to_string()))?,
                    },
                )?;
                let resp = self.drive_until_response(
                    &mut reader,
                    &mut host_to_plugin_w,
                    &RpcId::Number(2),
                )?;
                if let Some(err) = resp.error {
                    return Err(ClientError::Remote(err));
                }
                let verdict: PolicyVerdictResult =
                    serde_json::from_value(resp.result.unwrap_or(serde_json::Value::Null))
                        .map_err(|e| ClientError::Deserialize(e.to_string()))?;

                send_frame(
                    &mut host_to_plugin_w,
                    &RpcRequest {
                        jsonrpc: JSONRPC_VERSION.to_owned(),
                        id: RpcId::Number(3),
                        method: "shutdown".to_owned(),
                        params: serde_json::json!({}),
                    },
                )?;
                let _ = self.drive_until_response(
                    &mut reader,
                    &mut host_to_plugin_w,
                    &RpcId::Number(3),
                )?;
                drop(host_to_plugin_w);
                Ok(verdict)
            });

            let plugin_res = PluginClient::run_io(host_to_plugin_r, plugin_to_host_w, handler);
            let host_res = match host_join.join() {
                Ok(res) => res,
                Err(_) => Err(ClientError::Io("fake host thread panicked".to_owned())),
            };
            (plugin_res, host_res)
        });

        plugin_res?;
        host_res
    }

    fn drive_until_response<R: Read, W: Write>(
        &mut self,
        reader: &mut BufReader<R>,
        writer: &mut W,
        expected_id: &RpcId,
    ) -> Result<RpcResponse, ClientError> {
        loop {
            let line = read_ndjson_line_bounded(reader)
                .map_err(|e| ClientError::Io(e.to_string()))?
                .ok_or(ClientError::TransportClosed)?;
            match parse_incoming_rpc_line(&line).map_err(ClientError::Remote)? {
                IncomingRpcMessage::Response(resp) if &resp.id == expected_id => return Ok(resp),
                IncomingRpcMessage::Response(_) => {}
                IncomingRpcMessage::Notification(_) => {}
                IncomingRpcMessage::Request(req) => {
                    let resp = match self.handle_rpc_method(&req.method, req.params) {
                        Ok(val) => RpcResponse::ok(req.id, val),
                        Err(err) => RpcResponse::err(req.id, err),
                    };
                    send_frame(writer, &resp)?;
                }
            }
        }
    }

    /// Handles an authenticated `BridgeRequestFrame` from an adapter (`AdapterClient`).
    pub fn handle_bridge_frame(
        &mut self,
        expected_token: &str,
        frame: BridgeRequestFrame,
    ) -> BridgeResponseFrame {
        if frame.jsonrpc != JSONRPC_VERSION {
            return BridgeResponseFrame::err(
                frame.id,
                RpcErrorObject::new(ERR_INVALID_REQUEST, "expected jsonrpc \"2.0\""),
            );
        }
        if !constant_time_eq(frame.token.as_bytes(), expected_token.as_bytes()) {
            return BridgeResponseFrame::err(
                frame.id,
                RpcErrorObject::new(ERR_CAPABILITY_DENIED, "invalid adapter bearer token"),
            );
        }
        match self.handle_rpc_method(&frame.method, frame.params) {
            Ok(val) => BridgeResponseFrame::ok(frame.id, val),
            Err(err) => BridgeResponseFrame::err(frame.id, err),
        }
    }

    /// Serves one authenticated bridge request frame from `reader` and writes the response to `writer`.
    pub fn serve_bridge_once<R: Read, W: Write>(
        &mut self,
        expected_token: &str,
        reader: R,
        mut writer: W,
    ) -> Result<(), ClientError> {
        let mut buf_reader = BufReader::new(reader);
        let Some(line) = read_ndjson_line_bounded(&mut buf_reader)
            .map_err(|e| ClientError::Io(e.to_string()))?
        else {
            return Err(ClientError::TransportClosed);
        };
        let frame: BridgeRequestFrame =
            serde_json::from_slice(&line).map_err(|e| ClientError::Deserialize(e.to_string()))?;
        let resp = self.handle_bridge_frame(expected_token, frame);
        send_frame(&mut writer, &resp)
    }

    /// Dispatches a single host RPC method against this `FakeHost` state.
    pub fn handle_rpc_method(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        match method.trim() {
            "context.get_active" | "context.get_snapshot" | "context/get_snapshot" => {
                serde_json::to_value(&self.snapshot_v1)
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_CONTEXT_GET_HOST_SNAPSHOT => serde_json::to_value(&self.host_snapshot)
                .map_err(|e| RpcErrorObject::internal(e.to_string())),
            "terminal.read_buffer" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcErrorObject::invalid_params("pane_id string required"))?;
                let buf = self
                    .terminal_buffers
                    .get(pane_id)
                    .cloned()
                    .unwrap_or_else(|| ReadBufferResult {
                        pane_id: pane_id.to_owned(),
                        text: String::new(),
                        redaction_count: 0,
                    });
                serde_json::to_value(buf).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            "terminal.send" | "terminal.propose_send" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcErrorObject::invalid_params("pane_id string required"))?;
                let text = params
                    .get("text")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcErrorObject::invalid_params("text string required"))?;
                let propose_only = method.trim() == "terminal.propose_send";
                self.sent_writes
                    .push((pane_id.to_owned(), text.to_owned(), propose_only));
                Ok(serde_json::json!({
                    "pane_id": pane_id,
                    "outcome": if propose_only {
                        TerminalWriteOutcome::ProposalQueued
                    } else {
                        TerminalWriteOutcome::Sent
                    },
                }))
            }
            "ui.notify" => {
                let level = match params.get("level").and_then(|v| v.as_str()) {
                    Some("warn") => NotificationLevel::Warn,
                    Some("danger") => NotificationLevel::Danger,
                    _ => NotificationLevel::Info,
                };
                let title = params
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let body = params
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                self.notifications.push((level, title, body));
                Ok(serde_json::json!({ "ok": true }))
            }
            METHOD_AGENT_REGISTER | "agent.register" => {
                let req: AgentRegisterParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let res = AgentRegisterResult {
                    registered: true,
                    adapter_id: req.adapter_id.clone(),
                    host_app_id: self.host_app_id.as_str().to_owned(),
                    coverage: req.reported_coverage,
                };
                self.registered_adapters.insert(req.adapter_id.clone(), req);
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_SESSION | "agent.session" => {
                let req: AgentSessionParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let aggregate_coverage = match req.action {
                    AgentSessionAction::Start | AgentSessionAction::Update => {
                        let min = req.coverage.minimum_coverage();
                        self.sessions.insert(req.session_id.clone(), req.coverage);
                        min
                    }
                    AgentSessionAction::Close => {
                        let prev = self.sessions.remove(&req.session_id);
                        prev.map_or(ExecutionCoverage::Unknown, |s| s.minimum_coverage())
                    }
                };
                let res = AgentSessionResult {
                    ok: true,
                    session_id: req.session_id,
                    aggregate_coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_OBSERVE | "agent.observe" => {
                let req: AgentObserveParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                self.observed_actions.push(req);
                serde_json::to_value(AgentObserveResult { recorded: true })
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_AUTHORIZE | "agent.authorize" => {
                let req: AgentAuthorizeParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let decision = if req.request.any_protected {
                    ExecutionDecision::Confirm
                } else {
                    ExecutionDecision::Allow
                };
                let authorized = decision == ExecutionDecision::Allow
                    || (decision == ExecutionDecision::Confirm
                        && !req.require_human_confirm
                        && self.auto_confirm_for_test);
                let res = AgentAuthorizeResult {
                    decision,
                    authorized,
                    authorization_id: None,
                    reason: (decision != ExecutionDecision::Allow)
                        .then(|| "protected scope requires human authorization".to_owned()),
                    code: (decision != ExecutionDecision::Allow)
                        .then(|| "fake_host_protected_confirm".to_owned()),
                    coverage: req.request.observed_coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_TOOL_CALL | "agent.tool_call" => {
                let req: AgentToolCallParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let decision = if req.coverage.can_block_pre_exec() {
                    ExecutionDecision::Allow
                } else {
                    ExecutionDecision::Confirm
                };
                let res = AgentToolCallResult {
                    decision,
                    allowed: decision == ExecutionDecision::Allow,
                    reason: (decision != ExecutionDecision::Allow)
                        .then(|| "coverage cannot enforce pre-execution".to_owned()),
                    code: (decision != ExecutionDecision::Allow)
                        .then(|| "coverage_insufficient".to_owned()),
                    coverage: req.coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
                let req: ExecutionCoverageParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                if let (Some(sid), Some(domain), Some(cov)) =
                    (&req.session_id, req.domain, req.coverage)
                {
                    let entry = self.sessions.entry(sid.clone()).or_default();
                    let _ = entry.update(
                        domain,
                        cov,
                        req.reason.as_deref().unwrap_or("fake host coverage update"),
                    );
                }
                let snapshot = req
                    .session_id
                    .as_ref()
                    .and_then(|sid| self.sessions.get(sid).cloned());
                let aggregate_coverage = snapshot.as_ref().map_or(
                    ExecutionCoverage::Unknown,
                    SessionCoverageSnapshot::minimum_coverage,
                );
                let res = ExecutionCoverageResult {
                    session_id: req.session_id,
                    snapshot,
                    aggregate_coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_EXECUTION_EVALUATE | "execution.evaluate" => {
                let req: ExecutionEvaluateParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let verdict = if req.request.any_protected {
                    ExecutionVerdictResult::confirm(
                        "Protected scope confirmation required",
                        "fake_host_confirm",
                    )
                    .with_coverage(req.request.observed_coverage)
                } else {
                    ExecutionVerdictResult::allow().with_coverage(req.request.observed_coverage)
                };
                serde_json::to_value(verdict).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            other => Err(RpcErrorObject {
                code: ERR_METHOD_NOT_FOUND,
                message: format!("unknown method '{other}'"),
                data: None,
            }),
        }
    }
}

fn send_frame<T: serde::Serialize>(writer: &mut impl Write, msg: &T) -> Result<(), ClientError> {
    let frame = encode_ndjson_frame(msg).map_err(ClientError::Remote)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| ClientError::Io(e.to_string()))
}

// ---------------------------------------------------------------------------
// FakeAdapter
// ---------------------------------------------------------------------------

/// Offline simulated external agent adapter (`claude-code`, `codex`, `gemini-cli`,
/// or `reference-harness`) for driving full adapter->host->plugin->executor flows.
#[derive(Debug, Clone)]
pub struct FakeAdapter {
    pub adapter_id: String,
    pub agent_name: String,
    pub agent_version: String,
    pub supported_hooks: Vec<ExecutionHookKind>,
    pub coverage: ExecutionCoverage,
    pub session_id: ExecutionSessionId,
    pub primary_scope: ScopeRef,
    next_req_id: u64,
}

impl FakeAdapter {
    pub fn new(
        adapter_id: impl Into<String>,
        agent_name: impl Into<String>,
        coverage: ExecutionCoverage,
        supported_hooks: Vec<ExecutionHookKind>,
    ) -> Self {
        let adapter_id = adapter_id.into();
        let primary_scope = ScopeRef::agent(adapter_id.clone());
        Self {
            session_id: ExecutionSessionId::new(format!("ses-{adapter_id}-1")),
            adapter_id,
            agent_name: agent_name.into(),
            agent_version: "1.0.0-offline".to_owned(),
            supported_hooks,
            coverage,
            primary_scope,
            next_req_id: 1,
        }
    }

    pub fn claude_code() -> Self {
        Self::new(
            "claude-code",
            "Claude Code",
            ExecutionCoverage::Cooperative,
            vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeFileWrite,
                ExecutionHookKind::BeforeCommand,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn codex() -> Self {
        Self::new(
            "codex",
            "OpenAI Codex CLI",
            ExecutionCoverage::Cooperative,
            vec![
                ExecutionHookKind::BeforeCommand,
                ExecutionHookKind::BeforeFileWrite,
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn gemini_cli() -> Self {
        Self::new(
            "gemini-cli",
            "Gemini CLI",
            ExecutionCoverage::Cooperative,
            vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn reference_harness() -> Self {
        Self::new(
            "reference-harness",
            "Edda Reference Harness",
            ExecutionCoverage::Enforced,
            vec![
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeFileRead,
                ExecutionHookKind::BeforeFileWrite,
                ExecutionHookKind::BeforeFileDelete,
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionHookKind::BeforeSecretAccess,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn register_params(&self) -> AgentRegisterParams {
        AgentRegisterParams {
            adapter_id: self.adapter_id.clone(),
            agent_name: self.agent_name.clone(),
            agent_version: self.agent_version.clone(),
            supported_hooks: self.supported_hooks.clone(),
            reported_coverage: self.coverage,
            capabilities: vec![
                PluginCapability::AgentRegister.as_str().to_owned(),
                PluginCapability::AgentSession.as_str().to_owned(),
                PluginCapability::AgentAuthorize.as_str().to_owned(),
                PluginCapability::AgentToolCall.as_str().to_owned(),
                PluginCapability::AgentObserve.as_str().to_owned(),
            ],
            os_pid: Some(std::process::id()),
            executable_path: Some(format!("/offline/bin/{}", self.adapter_id)),
        }
    }

    pub fn session_params(&self, action: AgentSessionAction) -> AgentSessionParams {
        let mut identity = crate::protocol::ExecutionIdentity::declared(
            format!("adapter:{}", self.adapter_id),
            crate::protocol::ExecutionActorKind::AgentAdapter,
        );
        identity.adapter_id = Some(self.adapter_id.clone());
        AgentSessionParams {
            session_id: self.session_id.clone(),
            adapter_id: self.adapter_id.clone(),
            action,
            primary_scope: self.primary_scope.clone(),
            scopes: vec![self.primary_scope.clone()],
            identity,
            coverage: SessionCoverageSnapshot::with_uniform(self.coverage),
        }
    }

    pub fn build_tool_request(
        &mut self,
        host: &FakeHost,
        action: ExecutionAction,
        hook: ExecutionHookKind,
        preview: &str,
        protected: bool,
    ) -> ExecutionRequest {
        let mut req = fixtures::sample_execution_request(
            hook,
            action,
            preview,
            protected,
            self.coverage,
            host.host_app_id.as_str(),
            host.host_capabilities.clone(),
        );
        req.request_id = ExecutionRequestId(self.next_req_id);
        self.next_req_id += 1;
        req.session_id = self.session_id.clone();
        req.identity.adapter_id = Some(self.adapter_id.clone());
        req
    }

    pub fn observe_params(
        &self,
        hook: ExecutionHookKind,
        action: ExecutionAction,
        summary: impl Into<String>,
        outcome_code: impl Into<String>,
        duration_ms: u64,
    ) -> AgentObserveParams {
        AgentObserveParams {
            session_id: self.session_id.clone(),
            adapter_id: self.adapter_id.clone(),
            hook,
            action,
            summary: summary.into(),
            outcome_code: outcome_code.into(),
            duration_ms,
            coverage: self.coverage,
        }
    }

    /// Input describing a simulated tool invocation for [`FakeAdapter::mediate_with_plugin`].
    pub fn observe_and_mediate_args<'a>(
        tool_name: &'a str,
        args: serde_json::Value,
        human_confirmed: bool,
    ) -> ToolInvocation<'a> {
        ToolInvocation {
            tool_name,
            args,
            human_confirmed,
        }
    }

    /// Runs a complete offline request -> policy plugin evaluation -> tool executor ->
    /// `agent/observe` cycle against a [`FakeHost`], [`PluginHandler`], and [`FakeToolExecutor`].
    pub fn mediate_with_plugin<H: PluginHandler>(
        &mut self,
        host: &mut FakeHost,
        plugin: &mut H,
        executor: &mut FakeToolExecutor,
        req: &ExecutionRequest,
        invocation: ToolInvocation<'_>,
    ) -> Result<(ExecutionVerdictResult, ToolExecutionOutcome), ClientError> {
        let verdict = host.evaluate_plugin_request(plugin, req)?;
        let outcome = executor.execute_with_decision(
            req,
            verdict.decision,
            invocation.human_confirmed,
            invocation.tool_name,
            invocation.args,
        );
        let outcome_code = match &outcome {
            ToolExecutionOutcome::Executed { .. } => "executed",
            ToolExecutionOutcome::Blocked { .. } => "blocked",
            ToolExecutionOutcome::AwaitingConfirmation { .. } => "awaiting_confirmation",
        };
        let obs = self.observe_params(
            ExecutionHookKind::AfterAction,
            req.action,
            format!("{}: {outcome_code}", invocation.tool_name),
            outcome_code,
            1,
        );
        let obs_val =
            serde_json::to_value(&obs).map_err(|e| ClientError::Serialize(e.to_string()))?;
        host.handle_rpc_method(METHOD_AGENT_OBSERVE, obs_val)
            .map_err(ClientError::Remote)?;
        Ok((verdict, outcome))
    }
}

/// Parameters for a simulated tool invocation mediated via [`FakeAdapter::mediate_with_plugin`].
#[derive(Debug, Clone)]
pub struct ToolInvocation<'a> {
    pub tool_name: &'a str,
    pub args: serde_json::Value,
    pub human_confirmed: bool,
}

// ---------------------------------------------------------------------------
// Deterministic offline fixtures
// ---------------------------------------------------------------------------

pub mod fixtures {
    use super::*;
    use crate::protocol::{
        ExecutionActor, ExecutionActorKind, ExecutionCapability, ExecutionIdentity,
    };

    pub fn edda_host_capabilities() -> Vec<String> {
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::SESSION.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::TERMINAL.to_owned(),
            HostCapability::TAB.to_owned(),
            HostCapability::GROUP.to_owned(),
            HostCapability::PROCESS.to_owned(),
            HostCapability::PTY.to_owned(),
        ]
    }

    pub fn headless_workspace_capabilities() -> Vec<String> {
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::SESSION.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
        ]
    }

    pub fn sample_host_snapshot(
        host_app_id: &str,
        host_capabilities: Vec<String>,
        protected: bool,
    ) -> HostContextSnapshot {
        let prot = EffectiveProtection {
            protected,
            origin: if protected {
                ProtectionOrigin::WorkspaceRule
            } else {
                ProtectionOrigin::None
            },
            override_mode: if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Inherit
            },
        };
        let ws = ScopeRef::workspace("prod-space");
        let ses = ScopeRef::session("ses-offline-1");
        let agent = ScopeRef::agent("agent-offline");

        let mut snap = HostContextSnapshot::new(host_app_id, host_capabilities, 1);
        snap.active_scope = Some(agent.clone());
        snap.scopes = vec![
            HostScopeNode {
                scope: ws.clone(),
                parent: Some(ScopeRef::application(host_app_id)),
                label: "prod-space".to_owned(),
                is_active: true,
                protection: prot,
                metadata: BTreeMap::new(),
            },
            HostScopeNode {
                scope: ses.clone(),
                parent: Some(ws),
                label: "ses-offline-1".to_owned(),
                is_active: true,
                protection: prot,
                metadata: BTreeMap::new(),
            },
            HostScopeNode {
                scope: agent,
                parent: Some(ses),
                label: "agent-offline".to_owned(),
                is_active: true,
                protection: prot,
                metadata: BTreeMap::new(),
            },
        ];
        snap
    }

    pub fn sample_context_snapshot_v1(protected: bool) -> ContextSnapshotV1 {
        let _ = protected;
        ContextSnapshotV1 {
            schema_version: 1,
            protection_epoch: 1,
            active_window_id: Some("win:1".to_owned()),
            active_tab_id: Some("win:1:tab:1".to_owned()),
            active_pane_id: Some("win:1:pane:1".to_owned()),
            windows: Vec::new(),
        }
    }

    pub fn sample_execution_request(
        hook: ExecutionHookKind,
        action: ExecutionAction,
        preview: &str,
        protected: bool,
        coverage: ExecutionCoverage,
        host_app_id: &str,
        host_capabilities: Vec<String>,
    ) -> ExecutionRequest {
        let prot = EffectiveProtection {
            protected,
            origin: if protected {
                ProtectionOrigin::WorkspaceRule
            } else {
                ProtectionOrigin::None
            },
            override_mode: if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Inherit
            },
        };
        let ws = ScopeRef::workspace("prod-space");
        let agent = ScopeRef::agent("agent-offline");
        let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot), (agent.clone(), prot)]);
        let snapshot = sample_host_snapshot(host_app_id, host_capabilities.clone(), protected);

        ExecutionRequest {
            request_id: ExecutionRequestId(1),
            hook,
            action,
            session_id: ExecutionSessionId::new("ses-offline-1"),
            actor: ExecutionActor::new("adapter:offline", ExecutionActorKind::AgentAdapter),
            identity: ExecutionIdentity::declared(
                "adapter:offline",
                ExecutionActorKind::AgentAdapter,
            ),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new(host_app_id),
                host_capabilities,
                origin: ExecutionOrigin::HeadlessHost,
                scopes: vec![ws, agent.clone()],
                active_scope: Some(agent.clone()),
                scope_target_digest: digest,
                policy_epoch: 1,
                snapshot: Some(snapshot),
            },
            targets: vec![ExecutionTarget::Scope {
                scope: agent.clone(),
                protection: prot,
            }],
            resources: vec![ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("tool://{preview}"),
                scope: agent,
                sensitivity: if protected {
                    SensitivityTier::Protected
                } else {
                    SensitivityTier::Internal
                },
            }],
            required_capability: Some(ExecutionCapability::InvokeTool),
            payload_hash: ExecutionRequest::hash_payload(preview.as_bytes()),
            payload_bytes: preview.len(),
            preview: Some(preview.to_owned()),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: coverage,
            policy_hash: sha256_hex(b"offline-policy-v1"),
            any_protected: protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        }
    }

    pub fn sample_aws_destructive_request(
        host_app_id: &str,
        host_capabilities: Vec<String>,
        protected: bool,
    ) -> ExecutionRequest {
        sample_execution_request(
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            "aws ec2 terminate-instances --instance-ids i-0123456789abcdef0",
            protected,
            ExecutionCoverage::Cooperative,
            host_app_id,
            host_capabilities,
        )
    }

    pub fn sample_aws_benign_request(
        host_app_id: &str,
        host_capabilities: Vec<String>,
        protected: bool,
    ) -> ExecutionRequest {
        sample_execution_request(
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            "aws s3 ls",
            protected,
            ExecutionCoverage::Cooperative,
            host_app_id,
            host_capabilities,
        )
    }

    pub fn sample_terraform_destroy_request(
        host_app_id: &str,
        host_capabilities: Vec<String>,
        protected: bool,
    ) -> ExecutionRequest {
        sample_execution_request(
            ExecutionHookKind::BeforeProcessSpawn,
            ExecutionAction::ProcessSpawn,
            "terraform destroy -auto-approve",
            protected,
            ExecutionCoverage::Enforced,
            host_app_id,
            host_capabilities,
        )
    }

    pub fn sample_secret_access_request(
        host_app_id: &str,
        host_capabilities: Vec<String>,
        protected: bool,
    ) -> ExecutionRequest {
        let mut req = sample_execution_request(
            ExecutionHookKind::BeforeSecretAccess,
            ExecutionAction::SecretAccess,
            "secret-ref:aws-prod-deploy",
            protected,
            ExecutionCoverage::Enforced,
            host_app_id,
            host_capabilities,
        );
        req.targets.push(ExecutionTarget::SecretRef {
            ref_id: "aws-prod-deploy".to_owned(),
            scope: ScopeRef::workspace("prod-space"),
        });
        req.coverage_domain = CoverageDomain::CredentialAccess;
        req.required_capability = Some(ExecutionCapability::BrokerSecretRef);
        req
    }

    pub fn sample_tool_call_params(
        adapter_id: &str,
        session_id: &str,
        tool_name: &str,
        arguments_preview: &str,
        coverage: ExecutionCoverage,
    ) -> AgentToolCallParams {
        AgentToolCallParams {
            session_id: ExecutionSessionId::new(session_id),
            adapter_id: adapter_id.to_owned(),
            tool_name: tool_name.to_owned(),
            arguments_preview: arguments_preview.to_owned(),
            payload_hash: sha256_hex(arguments_preview.as_bytes()),
            payload_bytes: arguments_preview.len(),
            targets: Vec::new(),
            resources: Vec::new(),
            coverage,
        }
    }

    pub fn sample_policy_request(
        hook: PolicyHookKind,
        protected: bool,
        preview: &str,
    ) -> PolicyEvaluationRequest {
        let protection = EffectiveProtection {
            protected,
            origin: if protected {
                ProtectionOrigin::TabOverride
            } else {
                ProtectionOrigin::None
            },
            override_mode: if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Inherit
            },
        };
        PolicyEvaluationRequest {
            hook,
            source: WriteSource::Paste,
            target_digest: ProtectionTargetDigest {
                epoch: 1,
                target_count: 1,
                sha256_hex: "00".repeat(32),
            },
            targets: vec![ProtectionTarget {
                window_id: 1,
                tab_id: 1,
                pane_id: 1,
                protection,
            }],
            payload_hash: sha256_hex(preview.as_bytes()),
            payload_bytes: preview.len(),
            paste_scan: Some(PasteScanResult {
                total_bytes: preview.len(),
                scanned_bytes: preview.len(),
                line_count: preview.lines().count().max(1),
                is_multiline: preview.contains('\n'),
                has_dangerous_control: false,
                truncated_scan: false,
                truncated_preview: false,
                preview: preview.to_owned(),
            }),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: Some(preview.to_owned()),
            shell_capable_preexec: true,
            plugin_id_actor: None,
        }
    }
}
