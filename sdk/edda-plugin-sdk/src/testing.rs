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

mod adapter;
mod bridge;
mod executor;
pub use adapter::*;
pub use executor::*;
pub mod fixtures;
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
}

fn send_frame<T: serde::Serialize>(writer: &mut impl Write, msg: &T) -> Result<(), ClientError> {
    let frame = encode_ndjson_frame(msg).map_err(ClientError::Remote)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| ClientError::Io(e.to_string()))
}
