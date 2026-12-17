use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use edda_adapter_harness::{
    ADAPTER_ID, BridgeRpcCaller, HARNESS_HOOKS, HarnessStep, HostProfile, ReferenceHarnessPlugin,
    SandboxPosture, honest_limitations, run_harness_plan,
};
use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, BridgeRequestFrame, ExecutionAction,
    ExecutionCoverage, ExecutionCoverageParams, ExecutionDecision, ExecutionHookKind,
    ExecutionVerdictResult, METHOD_AGENT_AUTHORIZE, ScopeKind,
};
use edda_plugin_sdk::testing::{FakeHost, FakeToolExecutor, fixtures};
use edda_plugin_sdk::{ClientError, RpcId};

fn fixture_str(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::read_to_string(&path).expect("fixture should exist")
}

#[cfg(unix)]
struct TempDirGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-harness-adapter-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

#[cfg(unix)]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct MockHarnessBridge {
    host: FakeHost,
    token: String,
    deny_step_ids: Vec<String>,
    host_authorized_keywords: Vec<String>,
    fail_authorize_for_step: Option<String>,
    saw_require_human_confirm_false: bool,
}

impl MockHarnessBridge {
    fn new(host: FakeHost) -> Self {
        Self {
            host,
            token: "tok-harness-test-256bit".to_owned(),
            deny_step_ids: Vec::new(),
            host_authorized_keywords: Vec::new(),
            fail_authorize_for_step: None,
            saw_require_human_confirm_false: false,
        }
    }
}

impl BridgeRpcCaller for MockHarnessBridge {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        if method == METHOD_AGENT_AUTHORIZE {
            let req: AgentAuthorizeParams = serde_json::from_value(params.clone())
                .map_err(|e| ClientError::Deserialize(e.to_string()))?;
            if !req.require_human_confirm {
                self.saw_require_human_confirm_false = true;
            }
            let preview = req.request.preview.as_deref().unwrap_or("");
            if let Some(fail_kw) = &self.fail_authorize_for_step
                && preview.contains(fail_kw)
            {
                return Err(ClientError::Timeout);
            }
            if let Some(kw) = self
                .deny_step_ids
                .iter()
                .find(|k| preview.contains(k.as_str()))
            {
                let res = AgentAuthorizeResult {
                    decision: ExecutionDecision::Deny,
                    authorized: false,
                    authorization_id: None,
                    reason: Some(format!("harness policy denied '{kw}'")),
                    code: Some("harness_policy_deny".to_owned()),
                    coverage: req.request.observed_coverage,
                };
                return serde_json::to_value(res)
                    .map_err(|e| ClientError::Serialize(e.to_string()));
            }
            if self
                .host_authorized_keywords
                .iter()
                .any(|k| preview.contains(k.as_str()))
            {
                let res = AgentAuthorizeResult {
                    decision: ExecutionDecision::Confirm,
                    authorized: true,
                    authorization_id: Some(edda_plugin_sdk::AuthorizationId(101)),
                    reason: Some("host human authorization token verified".to_owned()),
                    code: Some("host_human_authorized".to_owned()),
                    coverage: req.request.observed_coverage,
                };
                return serde_json::to_value(res)
                    .map_err(|e| ClientError::Serialize(e.to_string()));
            }
        }
        let frame = BridgeRequestFrame::new(RpcId::Number(1), &self.token, method, params);
        let resp = self.host.handle_bridge_frame(&self.token, frame);
        if let Some(err) = resp.error {
            return Err(ClientError::Remote(err));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }
}

#[test]
fn runs_all_8_hooks_against_edda_host_and_verifies_fake_executor_state() {
    let profile: HostProfile =
        serde_json::from_str(&fixture_str("edda_host_profile.json")).unwrap();
    assert_eq!(profile.reported_coverage(), ExecutionCoverage::Cooperative);
    let scopes = profile.build_scopes();
    assert!(scopes.iter().any(|s| s.kind == ScopeKind::Terminal));
    assert!(scopes.iter().any(|s| s.kind == ScopeKind::Tab));

    let steps: Vec<HarnessStep> = serde_json::from_str(&fixture_str("sample_plan.json")).unwrap();
    assert_eq!(steps.len(), 8);

    let mut bridge = MockHarnessBridge::new(FakeHost::edda_preset());
    bridge.deny_step_ids.push("stale.tmp".to_owned());

    let mut executor = FakeToolExecutor::new().with_seed_file("/workspace/stale.tmp", "keep-me");
    let report = run_harness_plan(&mut bridge, &profile, &steps, &mut executor).unwrap();

    assert_eq!(report.host_app_id, "edda");
    assert_eq!(report.reported_coverage, ExecutionCoverage::Cooperative);
    assert_eq!(report.executed_count, 6);
    assert_eq!(report.blocked_count, 1);
    assert_eq!(report.observed_count, 8);
    // Denied delete NEVER mutated FakeToolExecutor
    assert_eq!(
        executor
            .files
            .get("/workspace/stale.tmp")
            .map(String::as_str),
        Some("keep-me")
    );
    assert!(executor.deleted_files.is_empty());
    // Allowed write, network, secret lease DID execute in FakeToolExecutor
    assert_eq!(
        executor.files.get("/workspace/out.txt").map(String::as_str),
        Some("hello-harness")
    );
    assert_eq!(
        executor.network_requests,
        vec!["https://api.mock.local:443".to_owned()]
    );
    assert_eq!(
        executor.secret_leases_issued,
        vec!["secret-ref:deploy-key".to_owned()]
    );
}

#[test]
fn runs_identically_against_non_edda_workspace_host_with_strict_enforced_and_fail_closed() {
    let profile: HostProfile =
        serde_json::from_str(&fixture_str("headless_host_profile.json")).unwrap();
    assert_eq!(profile.reported_coverage(), ExecutionCoverage::Enforced);
    let scopes = profile.build_scopes();
    assert!(scopes.iter().any(|s| s.kind == ScopeKind::Workspace));
    assert!(!scopes.iter().any(|s| s.kind == ScopeKind::Terminal));
    assert!(!scopes.iter().any(|s| s.kind == ScopeKind::Tab));

    let steps: Vec<HarnessStep> = serde_json::from_str(&fixture_str("sample_plan.json")).unwrap();

    // Host bridge grants single-use human authorization ONLY for `/workspace/out.txt`;
    // all other steps in protected scope return `Confirm` with `authorized: false`.
    let mut bridge = MockHarnessBridge::new(FakeHost::headless_workspace_preset());
    bridge
        .host_authorized_keywords
        .push("/workspace/out.txt".to_owned());
    bridge.fail_authorize_for_step = Some("deploy-key".to_owned());

    let mut executor = FakeToolExecutor::new();
    let report = run_harness_plan(&mut bridge, &profile, &steps, &mut executor).unwrap();

    assert!(!bridge.saw_require_human_confirm_false);
    assert_eq!(report.host_app_id, "headless-workspace-host");
    assert_eq!(report.reported_coverage, ExecutionCoverage::Enforced);
    // Only the host-authorized write executed; unconfirmed Confirm steps and timed-out secret access stayed blocked
    assert_eq!(report.executed_count, 1);
    assert_eq!(report.blocked_count, 6);
    assert_eq!(
        executor.files.get("/workspace/out.txt").map(String::as_str),
        Some("hello-harness")
    );
    assert!(executor.secret_leases_issued.is_empty());

    let secret_rep = report
        .step_reports
        .iter()
        .find(|r| r.step_id == "step-secret-1")
        .unwrap();
    assert_eq!(secret_rep.decision, ExecutionDecision::Deny);
    assert_eq!(secret_rep.coverage, ExecutionCoverage::Degraded);
}

#[cfg(unix)]
#[test]
fn real_unix_socket_bridge_roundtrip() {
    use edda_plugin_sdk::{AdapterClient, AdapterClientConfig, AdapterEndpoint};

    let dir = TempDirGuard::new("uds");
    let sock_path = dir.path.join("harness-bridge.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let token = "f".repeat(64);
    let tok_srv = token.clone();

    let srv = thread::spawn(move || {
        let mut host = FakeHost::headless_workspace_preset();
        // Serve 5 sequential requests: register, session start, 1 authorize, 1 observe, session close
        for _ in 0..5 {
            let (stream, _) = listener.accept().unwrap();
            let reader = stream.try_clone().unwrap();
            host.serve_bridge_once(&tok_srv, reader, stream).unwrap();
        }
        host
    });

    let cfg = AdapterClientConfig::new(AdapterEndpoint::UnixSocket(sock_path), token).unwrap();
    let mut client = AdapterClient::new(cfg).unwrap();

    let profile = HostProfile::headless_workspace_preset(false, SandboxPosture::StrictOsEnforced);
    let steps: Vec<HarnessStep> = serde_json::from_str(&fixture_str("sample_plan.json")).unwrap();
    let single = vec![steps[3].clone()]; // before_file_write
    let mut executor = FakeToolExecutor::new();
    let report = run_harness_plan(&mut client, &profile, &single, &mut executor).unwrap();
    assert_eq!(report.executed_count, 1);

    let host_after = srv.join().unwrap();
    assert!(host_after.registered_adapters.contains_key(ADAPTER_ID));
    assert_eq!(host_after.observed_actions.len(), 1);
}

#[test]
fn plugin_rpc_v11_reports_enforced_vs_cooperative_and_cross_host_status() {
    // 1. Cooperative when sandbox is Off/Observe
    let mut host_edda = FakeHost::edda_preset();
    let mut plugin_coop = ReferenceHarnessPlugin::new();
    let req = fixtures::sample_execution_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        "echo ok",
        false,
        ExecutionCoverage::Cooperative,
        "edda",
        fixtures::edda_host_capabilities(),
    );
    let v_coop: ExecutionVerdictResult = host_edda
        .evaluate_plugin_request(&mut plugin_coop, &req)
        .unwrap();
    assert_eq!(
        v_coop.coverage_at_eval,
        Some(ExecutionCoverage::Cooperative)
    );

    // 2. Enforced ONLY when coupled with attested strict OS sandbox (`os_sandbox_enforced: true`)
    let mut host_ws = FakeHost::headless_workspace_preset()
        .with_setting("sandbox_strict", serde_json::json!(true))
        .with_setting("os_sandbox_enforced", serde_json::json!(true));
    let mut plugin_strict = ReferenceHarnessPlugin::new();
    let mut req_enforced = fixtures::sample_execution_request(
        ExecutionHookKind::BeforeProcessSpawn,
        ExecutionAction::ProcessSpawn,
        "git status",
        false,
        ExecutionCoverage::Enforced,
        "headless-workspace-host",
        fixtures::headless_workspace_capabilities(),
    );
    req_enforced.hook = ExecutionHookKind::BeforeProcessSpawn;
    let v_enf = host_ws
        .evaluate_plugin_request(&mut plugin_strict, &req_enforced)
        .unwrap();
    assert_eq!(v_enf.coverage_at_eval, Some(ExecutionCoverage::Enforced));

    // Direct execution/coverage + run_sample_plan command check
    let (h2p_r, mut h2p_w) = std::io::pipe().unwrap();
    let (p2h_r, p2h_w) = std::io::pipe().unwrap();
    let mut plugin3 = ReferenceHarnessPlugin::new()
        .with_sandbox_posture(SandboxPosture::StrictOsEnforced)
        .with_os_sandbox_enforced(true);
    let t = thread::spawn(move || {
        edda_plugin_sdk::PluginClient::run_io(h2p_r, p2h_w, &mut plugin3).unwrap();
    });
    let mut reader = std::io::BufReader::new(p2h_r);

    let write_frame = |w: &mut std::io::PipeWriter, val: serde_json::Value| {
        let bytes = edda_plugin_sdk::encode_ndjson_frame(&val).unwrap();
        std::io::Write::write_all(w, &bytes).unwrap();
        std::io::Write::flush(w).unwrap();
    };
    let read_resp = |r: &mut std::io::BufReader<std::io::PipeReader>| -> serde_json::Value {
        let line = edda_plugin_sdk::read_ndjson_line_bounded(r)
            .unwrap()
            .unwrap();
        serde_json::from_slice(&line).unwrap()
    };

    let mut init_p = host_ws.initialize_params_v11();
    init_p
        .settings
        .insert("sandbox_strict".to_owned(), serde_json::json!(true));
    init_p
        .settings
        .insert("os_sandbox_enforced".to_owned(), serde_json::json!(true));
    write_frame(
        &mut h2p_w,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": init_p
        }),
    );
    let init_resp = read_resp(&mut reader);
    assert_eq!(
        init_resp["result"]["policies"].as_array().unwrap().len(),
        HARNESS_HOOKS.len()
    );

    write_frame(
        &mut h2p_w,
        serde_json::json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    );
    write_frame(
        &mut h2p_w,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "execution/coverage",
            "params": ExecutionCoverageParams {
                session_id: Some(edda_plugin_sdk::ExecutionSessionId::new("h1")),
                adapter_id: Some(ADAPTER_ID.to_owned()),
                domain: None,
                coverage: None,
                reason: None,
            }
        }),
    );
    let cov = read_resp(&mut reader);
    assert_eq!(cov["result"]["aggregate_coverage"], "enforced");

    write_frame(
        &mut h2p_w,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "command.execute",
            "params": { "command_id": "run_sample_plan", "args": {} }
        }),
    );
    let sample_resp = read_resp(&mut reader);
    assert_eq!(sample_resp["result"]["executed"], true);
    assert_eq!(sample_resp["result"]["coverage"], "enforced");

    write_frame(
        &mut h2p_w,
        serde_json::json!({ "jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": {} }),
    );
    let _ = read_resp(&mut reader);
    drop(h2p_w);
    t.join().unwrap();

    let lim = honest_limitations();
    assert_eq!(lim.strict_sandbox_coverage, ExecutionCoverage::Enforced);
    assert_eq!(lim.unsandboxed_coverage, ExecutionCoverage::Cooperative);
    assert_eq!(lim.post_action_coverage, ExecutionCoverage::Observed);
}

#[test]
fn forged_step_human_confirmed_true_never_bypasses_host_authorization() {
    let profile = HostProfile::headless_workspace_preset(true, SandboxPosture::ObserveOrOff);
    let mut steps: Vec<HarnessStep> =
        serde_json::from_str(&fixture_str("sample_plan.json")).unwrap();
    // Attacker/plan sets `"human_confirmed": true` in JSON, but host returns `Confirm` with `authorized: false`.
    let mut write_step = steps.remove(3);
    write_step.human_confirmed = true;

    let mut bridge = MockHarnessBridge::new(FakeHost::headless_workspace_preset());
    let mut executor = FakeToolExecutor::new();
    let report = run_harness_plan(
        &mut bridge,
        &profile,
        std::slice::from_ref(&write_step),
        &mut executor,
    )
    .unwrap();

    assert!(
        !bridge.saw_require_human_confirm_false,
        "adapter must always send require_human_confirm=true to host"
    );
    assert_eq!(report.executed_count, 0);
    assert_eq!(report.blocked_count, 1);
    assert!(!report.step_reports[0].executed);
    assert_eq!(report.step_reports[0].outcome_code, "awaiting_confirmation");
    assert!(executor.files.is_empty());
}

#[test]
fn sandbox_strict_without_os_sandbox_attestation_reports_cooperative_not_enforced() {
    // 1. HostProfile with StrictOsEnforced but os_sandbox_enforced = false -> Cooperative
    let unattested =
        HostProfile::headless_workspace_preset(false, SandboxPosture::StrictOsEnforced);
    assert!(!unattested.os_sandbox_enforced);
    assert_eq!(
        unattested.reported_coverage(),
        ExecutionCoverage::Cooperative
    );

    // 2. Plugin initialized with `sandbox_strict = true` but NO `os_sandbox_enforced = true`
    let host_unattested = FakeHost::headless_workspace_preset()
        .with_setting("sandbox_strict", serde_json::json!(true));
    let (h2p_r, mut h2p_w) = std::io::pipe().unwrap();
    let (p2h_r, p2h_w) = std::io::pipe().unwrap();
    let mut plugin = ReferenceHarnessPlugin::new();
    let t = thread::spawn(move || {
        edda_plugin_sdk::PluginClient::run_io(h2p_r, p2h_w, &mut plugin).unwrap();
    });
    let mut reader = std::io::BufReader::new(p2h_r);
    let write_frame = |w: &mut std::io::PipeWriter, val: serde_json::Value| {
        let bytes = edda_plugin_sdk::encode_ndjson_frame(&val).unwrap();
        std::io::Write::write_all(w, &bytes).unwrap();
        std::io::Write::flush(w).unwrap();
    };
    let read_resp = |r: &mut std::io::BufReader<std::io::PipeReader>| -> serde_json::Value {
        let line = edda_plugin_sdk::read_ndjson_line_bounded(r)
            .unwrap()
            .unwrap();
        serde_json::from_slice(&line).unwrap()
    };

    write_frame(
        &mut h2p_w,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": host_unattested.initialize_params_v11()
        }),
    );
    let _ = read_resp(&mut reader);
    write_frame(
        &mut h2p_w,
        serde_json::json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    );
    write_frame(
        &mut h2p_w,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "command.execute",
            "params": { "command_id": "status", "args": {} }
        }),
    );
    let status = read_resp(&mut reader);
    assert_eq!(status["result"]["coverage"], "cooperative");
    assert_eq!(status["result"]["os_sandbox_enforced"], false);

    write_frame(
        &mut h2p_w,
        serde_json::json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": {} }),
    );
    let _ = read_resp(&mut reader);
    drop(h2p_w);
    t.join().unwrap();
}
