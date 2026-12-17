//! Shared deterministic offline runner implementations for the 5 Rust examples
//! in `examples/offline-suite/`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use edda_plugin_sdk::client::ExecutionPluginAdapter;
use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentRegisterResult, AgentSessionAction,
    AgentSessionResult, AgentToolCallResult, CoverageDomain, ExecutionAction, ExecutionCoverage,
    ExecutionCoverageParams, ExecutionCoverageResult, ExecutionDecision, ExecutionHookKind,
    ExecutionSessionId, METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER,
    METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE,
};
use edda_plugin_sdk::testing::{FakeAdapter, FakeHost, FakeToolExecutor, ToolExecutionOutcome};
use edda_plugin_sdk::{
    AdapterClient, AdapterClientConfig, AdapterEndpoint, ClientError, ExecutionEvaluateParams,
    ExecutionPluginHandler, ExecutionVerdictResult, InitializeParamsV11, InitializeResult,
    NegotiatedHostCapabilities, PluginContext, RPC_PROTOCOL_VERSION_1_1, RpcErrorObject,
};

/// Example 1: Minimal v1.1 policy/utility plugin negotiating `host_capabilities` across
/// Edda (`terminal`, `tab`) and headless Workspace hosts (`workspace`, `agent`).
#[derive(Debug, Default)]
pub struct MinimalPolicyPlugin {
    pub host_caps: NegotiatedHostCapabilities,
    pub evaluations: u64,
}

impl ExecutionPluginHandler for MinimalPolicyPlugin {
    fn on_initialize(
        &mut self,
        _ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_caps = NegotiatedHostCapabilities::from_raw(
            params.host_app_id.clone(),
            RPC_PROTOCOL_VERSION_1_1.to_owned(),
            params.host_capabilities.clone(),
        );
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("Minimal Offline Policy Plugin".to_owned()),
            version: Some("0.1.0".to_owned()),
            capabilities: params.granted_capabilities.clone(),
            policies: vec![
                "before_tool_call".to_owned(),
                "before_process_spawn".to_owned(),
                "after_action".to_owned(),
            ],
        })
    }

    fn on_execution_evaluate(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        self.evaluations = self.evaluations.saturating_add(1);
        let req = &params.request;
        if req.hook.is_post_hoc() {
            return Ok(ExecutionVerdictResult::allow().with_coverage(req.observed_coverage));
        }

        let preview = req.preview.as_deref().unwrap_or("").to_ascii_lowercase();
        let host_label = if self.host_caps.supports_workspace {
            "workspace"
        } else {
            "host"
        };

        if preview.contains("rm -rf") || preview.contains("destroy") {
            return Ok(ExecutionVerdictResult::deny(
                format!("Minimal plugin blocked destructive action in {host_label}"),
                "minimal_plugin_destructive_deny",
            )
            .with_coverage(req.observed_coverage));
        }
        if req.any_protected && preview.contains("write") {
            return Ok(ExecutionVerdictResult::confirm(
                format!("Minimal plugin requires confirmation in protected {host_label}"),
                "minimal_plugin_protected_confirm",
            )
            .with_coverage(req.observed_coverage));
        }
        Ok(ExecutionVerdictResult::allow().with_coverage(req.observed_coverage))
    }
}

/// Runs Example 1 offline against `FakeHost::headless_workspace_preset()`.
pub fn run_minimal_plugin_demo() -> Result<Vec<ExecutionDecision>, ClientError> {
    let mut host = FakeHost::headless_workspace_preset();
    let mut plugin = MinimalPolicyPlugin::default();

    let safe_req = edda_plugin_sdk::testing::fixtures::sample_aws_benign_request(
        host.host_app_id.as_str(),
        host.host_capabilities.clone(),
        true,
    );
    let destructive_req = edda_plugin_sdk::testing::fixtures::sample_terraform_destroy_request(
        host.host_app_id.as_str(),
        host.host_capabilities.clone(),
        true,
    );

    let v1 = host.evaluate_execution_plugin(&mut plugin, &safe_req)?;
    let v2 = host.evaluate_execution_plugin(&mut plugin, &destructive_req)?;
    Ok(vec![v1.decision, v2.decision])
}

/// Runs Example 2: authenticated local adapter calling `FakeHost` bridge over `std::io::pipe()`.
pub fn run_minimal_adapter_demo() -> Result<(AgentRegisterResult, AgentToolCallResult), ClientError>
{
    let mut host = FakeHost::headless_workspace_preset();
    let adapter = FakeAdapter::codex();
    let expected_token = "offline-256bit-demo-bearer-token-0001";
    let cfg = AdapterClientConfig::new(
        AdapterEndpoint::UnixSocket(PathBuf::from("/offline/demo-adapter.sock")),
        expected_token,
    )?;
    let client = AdapterClient::new(cfg)?;

    let invoke_bridge = |host: &mut FakeHost,
                         token: &str,
                         method: &str,
                         params: serde_json::Value|
     -> Result<serde_json::Value, ClientError> {
        let (c_to_h_r, c_to_h_w) = std::io::pipe().map_err(|e| ClientError::Io(e.to_string()))?;
        let (h_to_c_r, h_to_c_w) = std::io::pipe().map_err(|e| ClientError::Io(e.to_string()))?;
        let local_client = AdapterClient::new(AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket(PathBuf::from("/offline/demo-adapter.sock")),
            token,
        )?)?;
        thread::scope(|s| {
            let server = s.spawn(|| host.serve_bridge_once(expected_token, c_to_h_r, h_to_c_w));
            let res = local_client.call_io(h_to_c_r, c_to_h_w, method, params);
            let srv_res = server
                .join()
                .map_err(|_| ClientError::Io("bridge server thread panicked".to_owned()))?;
            srv_res?;
            res
        })
    };

    // Invalid bearer token must be rejected.
    let rejected = invoke_bridge(
        &mut host,
        "wrong-token",
        METHOD_AGENT_REGISTER,
        serde_json::to_value(adapter.register_params())
            .map_err(|e| ClientError::Serialize(e.to_string()))?,
    );
    if rejected.is_ok() {
        return Err(ClientError::InvalidConfig(
            "expected unauthenticated adapter call to fail".to_owned(),
        ));
    }

    // Valid token: agent/register -> agent/session -> agent/tool_call -> agent/observe.
    let _ = &client;
    let reg_raw = invoke_bridge(
        &mut host,
        expected_token,
        METHOD_AGENT_REGISTER,
        serde_json::to_value(adapter.register_params())
            .map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let reg: AgentRegisterResult =
        serde_json::from_value(reg_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    let ses_raw = invoke_bridge(
        &mut host,
        expected_token,
        METHOD_AGENT_SESSION,
        serde_json::to_value(adapter.session_params(AgentSessionAction::Start))
            .map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let _ses: AgentSessionResult =
        serde_json::from_value(ses_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    let tool_raw = invoke_bridge(
        &mut host,
        expected_token,
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(edda_plugin_sdk::testing::fixtures::sample_tool_call_params(
            &adapter.adapter_id,
            adapter.session_id.as_str(),
            "read_status",
            "status --short",
            ExecutionCoverage::Cooperative,
        ))
        .map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let tool_res: AgentToolCallResult =
        serde_json::from_value(tool_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    let _obs_raw = invoke_bridge(
        &mut host,
        expected_token,
        METHOD_AGENT_OBSERVE,
        serde_json::to_value(adapter.observe_params(
            ExecutionHookKind::AfterAction,
            ExecutionAction::ToolCall,
            "read_status completed",
            "ok",
            2,
        ))
        .map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;

    Ok((reg, tool_res))
}

/// Runs Example 3: independent execution harness driving `FakeHost` + `FakeAdapter` +
/// `MinimalPolicyPlugin` + `FakeToolExecutor` without Edda UI/PTY/daemon.
pub fn run_independent_harness_demo() -> Result<FakeToolExecutor, ClientError> {
    let mut host = FakeHost::headless_workspace_preset();
    let mut adapter = FakeAdapter::reference_harness();
    let mut plugin = MinimalPolicyPlugin::default();
    let mut adapted = ExecutionPluginAdapter::new(&mut plugin);
    let mut executor = FakeToolExecutor::new().with_seed_resource("cluster:demo", "healthy");

    let safe_req = adapter.build_tool_request(
        &host,
        ExecutionAction::ToolCall,
        ExecutionHookKind::BeforeToolCall,
        "describe cluster:demo",
        true,
    );
    let (_v_safe, out_safe) = adapter.mediate_with_plugin(
        &mut host,
        &mut adapted,
        &mut executor,
        &safe_req,
        FakeAdapter::observe_and_mediate_args(
            "describe",
            serde_json::json!({ "resource_id": "cluster:demo", "state": "inspected" }),
            false,
        ),
    )?;
    if !out_safe.was_executed() {
        return Err(ClientError::InvalidConfig(
            "expected safe harness tool call to execute".to_owned(),
        ));
    }

    let bad_req = adapter.build_tool_request(
        &host,
        ExecutionAction::ProcessSpawn,
        ExecutionHookKind::BeforeProcessSpawn,
        "terraform destroy -auto-approve",
        true,
    );
    let (_v_bad, out_bad) = adapter.mediate_with_plugin(
        &mut host,
        &mut adapted,
        &mut executor,
        &bad_req,
        FakeAdapter::observe_and_mediate_args(
            "terraform",
            serde_json::json!({ "resource_id": "cluster:demo", "state": "destroyed" }),
            true,
        ),
    )?;
    if !out_bad.was_blocked() {
        return Err(ClientError::InvalidConfig(
            "expected destructive harness process spawn to be blocked".to_owned(),
        ));
    }

    Ok(executor)
}

/// Single-use human confirmation handle used in Example 4.
struct SingleUseConfirmGate {
    consumed: AtomicBool,
}

impl SingleUseConfirmGate {
    fn new() -> Self {
        Self {
            consumed: AtomicBool::new(false),
        }
    }

    fn consume_once(&self) -> bool {
        self.consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Runs Example 4: structured authorization request & single-use confirmation flow.
pub fn run_authorization_request_demo() -> Result<FakeToolExecutor, ClientError> {
    let mut host = FakeHost::headless_workspace_preset();
    let mut adapter = FakeAdapter::claude_code();
    let mut executor = FakeToolExecutor::new().with_seed_file("/workspace/config.toml", "v1");

    let req = adapter.build_tool_request(
        &host,
        ExecutionAction::FileWrite,
        ExecutionHookKind::BeforeFileWrite,
        "write /workspace/config.toml",
        true,
    );

    let auth_params = AgentAuthorizeParams {
        request: req.clone(),
        require_human_confirm: true,
    };
    let raw = host
        .handle_rpc_method(
            METHOD_AGENT_AUTHORIZE,
            serde_json::to_value(&auth_params)
                .map_err(|e| ClientError::Serialize(e.to_string()))?,
        )
        .map_err(ClientError::Remote)?;
    let auth_res: AgentAuthorizeResult =
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;
    if auth_res.decision != ExecutionDecision::Confirm || auth_res.authorized {
        return Err(ClientError::InvalidConfig(
            "expected Confirm without API auto-approval".to_owned(),
        ));
    }

    // Without human confirmation, FakeToolExecutor refuses to mutate state.
    let unconfirmed = executor.execute_with_decision(
        &req,
        auth_res.decision,
        false,
        "fs_write",
        serde_json::json!({ "path": "/workspace/config.toml", "content": "v2" }),
    );
    if !matches!(
        unconfirmed,
        ToolExecutionOutcome::AwaitingConfirmation { .. }
    ) {
        return Err(ClientError::InvalidConfig(
            "expected AwaitingConfirmation before human approval".to_owned(),
        ));
    }

    // Consume single-use confirmation token and execute once; second replay fails.
    let gate = SingleUseConfirmGate::new();
    let first_confirmed = gate.consume_once();
    let second_replay = gate.consume_once();
    if !first_confirmed || second_replay {
        return Err(ClientError::InvalidConfig(
            "single-use confirmation gate invariant violated".to_owned(),
        ));
    }

    let approved = executor.execute_with_decision(
        &req,
        auth_res.decision,
        first_confirmed,
        "fs_write",
        serde_json::json!({ "path": "/workspace/config.toml", "content": "v2" }),
    );
    if !approved.was_executed() {
        return Err(ClientError::InvalidConfig(
            "expected approved execution to succeed".to_owned(),
        ));
    }

    let replay_out = executor.execute_with_decision(
        &req,
        auth_res.decision,
        second_replay,
        "fs_write",
        serde_json::json!({ "path": "/workspace/config.toml", "content": "v3-replayed" }),
    );
    if !replay_out.was_blocked() {
        return Err(ClientError::InvalidConfig(
            "expected replayed execution to be blocked".to_owned(),
        ));
    }

    Ok(executor)
}

/// Runs Example 5: dynamic `execution/coverage` query & downgrade handling.
pub fn run_coverage_query_demo() -> Result<
    (
        ExecutionCoverageResult,
        ExecutionCoverageResult,
        AgentToolCallResult,
    ),
    ClientError,
> {
    let mut host = FakeHost::headless_workspace_preset();
    let adapter = FakeAdapter::reference_harness();
    let ses_id: ExecutionSessionId = adapter.session_id.clone();

    let start_raw = serde_json::to_value(adapter.session_params(AgentSessionAction::Start))
        .map_err(|e| ClientError::Serialize(e.to_string()))?;
    host.handle_rpc_method(METHOD_AGENT_SESSION, start_raw)
        .map_err(ClientError::Remote)?;

    // 1. Query initial uniform Enforced coverage.
    let query_params = ExecutionCoverageParams {
        session_id: Some(ses_id.clone()),
        adapter_id: Some(adapter.adapter_id.clone()),
        domain: None,
        coverage: None,
        reason: None,
    };
    let initial_raw = host
        .handle_rpc_method(
            METHOD_EXECUTION_COVERAGE,
            serde_json::to_value(&query_params)
                .map_err(|e| ClientError::Serialize(e.to_string()))?,
        )
        .map_err(ClientError::Remote)?;
    let initial: ExecutionCoverageResult =
        serde_json::from_value(initial_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    // 2. Downgrade ToolCall domain to Observed -> aggregate coverage drops to Observed.
    let downgrade_params = ExecutionCoverageParams {
        session_id: Some(ses_id.clone()),
        adapter_id: Some(adapter.adapter_id.clone()),
        domain: Some(CoverageDomain::ToolCall),
        coverage: Some(ExecutionCoverage::Observed),
        reason: Some("sandbox hook detached".to_owned()),
    };
    let downgraded_raw = host
        .handle_rpc_method(
            METHOD_EXECUTION_COVERAGE,
            serde_json::to_value(&downgrade_params)
                .map_err(|e| ClientError::Serialize(e.to_string()))?,
        )
        .map_err(ClientError::Remote)?;
    let downgraded: ExecutionCoverageResult = serde_json::from_value(downgraded_raw)
        .map_err(|e| ClientError::Deserialize(e.to_string()))?;

    // 3. Tool call under downgraded Observed coverage fails closed (Confirm / allowed=false).
    let tool_raw = host
        .handle_rpc_method(
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(edda_plugin_sdk::testing::fixtures::sample_tool_call_params(
                &adapter.adapter_id,
                ses_id.as_str(),
                "write_file",
                "/workspace/out.txt",
                downgraded.aggregate_coverage,
            ))
            .map_err(|e| ClientError::Serialize(e.to_string()))?,
        )
        .map_err(ClientError::Remote)?;
    let tool_after_downgrade: AgentToolCallResult =
        serde_json::from_value(tool_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    Ok((initial, downgraded, tool_after_downgrade))
}
