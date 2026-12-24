use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use edda_adapter_codex::{
    ADAPTER_ID, AppServerApprovalResponse, AppServerDecision, BridgeRpcCaller, CodexApprovalPolicy,
    CodexBridgeOptions, CodexHookInput, CodexPlugin, InstallConsent, InstallError,
    handle_app_server_line, honest_limitations, install_codex_config_toml_snippet,
    install_codex_hooks_json, process_codex_hook, process_codex_hook_with_env,
    run_app_server_bridge_io, uninstall_codex_config_toml_snippet, uninstall_codex_hooks_json,
};
use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, BridgeRequestFrame, ExecutionAction,
    ExecutionCoverage, ExecutionCoverageParams, ExecutionDecision, ExecutionHookKind,
    ExecutionVerdictResult, METHOD_AGENT_AUTHORIZE,
};
use edda_plugin_sdk::testing::{FakeHost, fixtures};
use edda_plugin_sdk::turn::EddaSessionEnv;
use edda_plugin_sdk::{ClientError, RpcId};

fn fixture_str(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::read_to_string(&path).expect("fixture should exist")
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-codex-adapter-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct MockBridge {
    host: FakeHost,
    token: String,
    deny_keywords: Vec<String>,
    simulate_error: Option<ClientError>,
}

impl MockBridge {
    fn new() -> Self {
        Self {
            host: FakeHost::edda_preset(),
            token: "tok-codex-test-256bit".to_owned(),
            deny_keywords: vec![
                "terminate-instances".to_owned(),
                "terraform destroy".to_owned(),
            ],
            simulate_error: None,
        }
    }
}

impl BridgeRpcCaller for MockBridge {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        if let Some(err) = &self.simulate_error {
            return Err(err.clone());
        }
        if method == METHOD_AGENT_AUTHORIZE {
            let req: AgentAuthorizeParams = serde_json::from_value(params.clone())
                .map_err(|e| ClientError::Deserialize(e.to_string()))?;
            let preview = req.request.preview.as_deref().unwrap_or("");
            if let Some(kw) = self
                .deny_keywords
                .iter()
                .find(|k| preview.contains(k.as_str()))
            {
                let res = AgentAuthorizeResult {
                    decision: ExecutionDecision::Deny,
                    authorized: false,
                    authorization_id: None,
                    reason: Some(format!("blocked destructive pattern '{kw}'")),
                    code: Some("codex_policy_deny".to_owned()),
                    coverage: ExecutionCoverage::Cooperative,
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
fn app_server_bidirectional_command_and_file_approval_flows() {
    let mut bridge = MockBridge::new();
    let opts = CodexBridgeOptions::default();

    // 1. Benign command -> accept
    let cmd_allow = fixture_str("app_server_cmd_approval.jsonl");
    let resp_allow = handle_app_server_line(&mut bridge, cmd_allow.trim().as_bytes(), &opts)
        .unwrap()
        .unwrap();
    assert_eq!(resp_allow.id, RpcId::Number(10));
    let parsed_allow: AppServerApprovalResponse =
        serde_json::from_value(resp_allow.result.unwrap()).unwrap();
    assert_eq!(parsed_allow.decision, AppServerDecision::Accept);

    // 2. Destructive command -> decline
    let cmd_deny = fixture_str("app_server_cmd_deny.jsonl");
    let resp_deny = handle_app_server_line(&mut bridge, cmd_deny.trim().as_bytes(), &opts)
        .unwrap()
        .unwrap();
    assert_eq!(resp_deny.id, RpcId::Number(11));
    let parsed_deny: AppServerApprovalResponse =
        serde_json::from_value(resp_deny.result.unwrap()).unwrap();
    assert_eq!(parsed_deny.decision, AppServerDecision::Decline);

    // 3. Protected scope fileChange -> Confirm (unconfirmed -> decline)
    let file_line = fixture_str("app_server_file_approval.jsonl");
    let prot_opts = CodexBridgeOptions {
        protected_scope: true,
        ..Default::default()
    };
    let resp_file = handle_app_server_line(&mut bridge, file_line.trim().as_bytes(), &prot_opts)
        .unwrap()
        .unwrap();
    let parsed_file: AppServerApprovalResponse =
        serde_json::from_value(resp_file.result.unwrap()).unwrap();
    assert_eq!(parsed_file.decision, AppServerDecision::Decline);

    // 4. approval_policy = "never" cancels unhandled approvals cleanly
    let never_opts = CodexBridgeOptions {
        approval_policy: CodexApprovalPolicy::Never,
        ..Default::default()
    };
    let resp_never = handle_app_server_line(&mut bridge, cmd_allow.trim().as_bytes(), &never_opts)
        .unwrap()
        .unwrap();
    let parsed_never: AppServerApprovalResponse =
        serde_json::from_value(resp_never.result.unwrap()).unwrap();
    assert_eq!(parsed_never.decision, AppServerDecision::Cancel);

    // 5. Stream NDJSON loop with notification (`item/completed`) + request
    let mut input_stream = Vec::new();
    input_stream.extend_from_slice(
        br#"{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"thr-1","itemId":"item-0"}}"#,
    );
    input_stream.push(b'\n');
    input_stream.extend_from_slice(cmd_allow.as_bytes());
    let mut out_buf = Vec::new();
    run_app_server_bridge_io(input_stream.as_slice(), &mut out_buf, &mut bridge, &opts).unwrap();
    assert_eq!(bridge.host.observed_actions.len(), 1);
    let out_str = String::from_utf8(out_buf).unwrap();
    assert_eq!(out_str.lines().count(), 1);
    assert!(out_str.contains("\"accept\""));
}

#[test]
fn app_server_bridge_crash_or_timeout_fails_closed() {
    let mut bridge = MockBridge::new();
    bridge.simulate_error = Some(ClientError::Timeout);
    let cmd_allow = fixture_str("app_server_cmd_approval.jsonl");
    let resp = handle_app_server_line(
        &mut bridge,
        cmd_allow.trim().as_bytes(),
        &CodexBridgeOptions::default(),
    )
    .unwrap()
    .unwrap();
    let parsed: AppServerApprovalResponse = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(parsed.decision, AppServerDecision::Cancel);
}

#[test]
fn hooks_json_session_start_pre_tool_use_post_tool_use_and_untrusted_dir() {
    let mut bridge = MockBridge::new();

    // 1. SessionStart
    let start_in: CodexHookInput =
        serde_json::from_str(&fixture_str("hook_session_start.json")).unwrap();
    let start_out = process_codex_hook(&mut bridge, &start_in, &CodexBridgeOptions::default());
    assert_eq!(start_out.exit_code, 0);
    assert_eq!(start_out.coverage, ExecutionCoverage::Cooperative);
    assert_eq!(bridge.host.sessions.len(), 1);

    // 2. PreToolUse deny -> exit code 2 + stderr
    let deny_in: CodexHookInput =
        serde_json::from_str(&fixture_str("hook_pre_tool_use_deny.json")).unwrap();
    let deny_out = process_codex_hook(&mut bridge, &deny_in, &CodexBridgeOptions::default());
    assert_eq!(deny_out.exit_code, 2);
    assert_eq!(deny_out.stdout_json["decision"], "deny");
    assert!(
        deny_out
            .stderr_message
            .as_deref()
            .is_some_and(|s| s.contains("terraform destroy"))
    );

    // 3. Untrusted directory disables project hooks -> fail closed Unavailable
    let mut untrusted_in = deny_in.clone();
    untrusted_in.command = Some("git status".to_owned());
    untrusted_in.directory_trusted = Some(false);
    let untrusted_out =
        process_codex_hook(&mut bridge, &untrusted_in, &CodexBridgeOptions::default());
    assert_eq!(untrusted_out.exit_code, 2);
    assert_eq!(untrusted_out.coverage, ExecutionCoverage::Unavailable);

    // 4. PostToolUse -> strictly Observed
    let post_in: CodexHookInput =
        serde_json::from_str(&fixture_str("hook_post_tool_use.json")).unwrap();
    let post_out = process_codex_hook(&mut bridge, &post_in, &CodexBridgeOptions::default());
    assert_eq!(post_out.exit_code, 0);
    assert_eq!(post_out.coverage, ExecutionCoverage::Observed);
    assert_eq!(bridge.host.observed_actions.len(), 1);

    // 5. Bridge failure during PreToolUse -> exit code 2 + Degraded
    bridge.simulate_error = Some(ClientError::TransportClosed);
    let mut allow_in = deny_in;
    allow_in.command = Some("git status".to_owned());
    let crashed_out = process_codex_hook(&mut bridge, &allow_in, &CodexBridgeOptions::default());
    assert_eq!(crashed_out.exit_code, 2);
    assert_eq!(crashed_out.coverage, ExecutionCoverage::Degraded);
}

#[cfg(unix)]
#[test]
fn real_unix_socket_bridge_with_app_server_request() {
    use edda_plugin_sdk::{AdapterClient, AdapterClientConfig, AdapterEndpoint};
    let dir = TempDirGuard::new("uds");
    let sock_path = dir.path.join("codex-bridge.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let token = "d".repeat(64);
    let tok_srv = token.clone();

    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let reader = stream.try_clone().unwrap();
        let mut host = FakeHost::edda_preset();
        host.serve_bridge_once(&tok_srv, reader, stream).unwrap();
    });

    let cfg = AdapterClientConfig::new(AdapterEndpoint::UnixSocket(sock_path), token).unwrap();
    let mut client = AdapterClient::new(cfg).unwrap();
    let cmd_allow = fixture_str("app_server_cmd_approval.jsonl");
    let resp = handle_app_server_line(
        &mut client,
        cmd_allow.trim().as_bytes(),
        &CodexBridgeOptions::default(),
    )
    .unwrap()
    .unwrap();
    let parsed: AppServerApprovalResponse = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(parsed.decision, AppServerDecision::Accept);
    srv.join().unwrap();
}

#[test]
fn plugin_rpc_v11_coverage_and_honest_limitations() {
    let mut host = FakeHost::headless_workspace_preset();
    let mut plugin = CodexPlugin::new();

    let req = fixtures::sample_execution_request(
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        "git status",
        false,
        ExecutionCoverage::Cooperative,
        "headless-workspace-host",
        fixtures::headless_workspace_capabilities(),
    );
    let verdict: ExecutionVerdictResult = host.evaluate_plugin_request(&mut plugin, &req).unwrap();
    assert_eq!(verdict.decision, ExecutionDecision::Allow);

    // Direct execution/coverage check
    let (h2p_r, mut h2p_w) = std::io::pipe().unwrap();
    let (p2h_r, p2h_w) = std::io::pipe().unwrap();
    let mut plugin2 = CodexPlugin::new();
    let t = thread::spawn(move || {
        edda_plugin_sdk::PluginClient::run_io(h2p_r, p2h_w, &mut plugin2).unwrap();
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
            "params": host.initialize_params_v11()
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
            "method": "execution/coverage",
            "params": ExecutionCoverageParams {
                session_id: Some(edda_plugin_sdk::ExecutionSessionId::new("s1")),
                adapter_id: Some(ADAPTER_ID.to_owned()),
                domain: None,
                coverage: None,
                reason: None,
            }
        }),
    );
    let cov = read_resp(&mut reader);
    assert_eq!(
        cov["result"]["snapshot"]["domains"]["command_exec"],
        "cooperative"
    );
    assert_eq!(cov["result"]["aggregate_coverage"], "observed");

    write_frame(
        &mut h2p_w,
        serde_json::json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": {} }),
    );
    let _ = read_resp(&mut reader);
    drop(h2p_w);
    t.join().unwrap();

    let lim = honest_limitations();
    assert_eq!(lim.untrusted_dir_coverage, ExecutionCoverage::Unavailable);
    assert_eq!(lim.plain_tui_coverage, ExecutionCoverage::Observed);
    assert!(
        lim.limitations
            .iter()
            .any(|l| l.contains("approval_policy"))
    );
}

#[test]
fn atomic_consented_hooks_json_and_config_toml_install_uninstall() {
    let dir = TempDirGuard::new("install");
    let hooks_path = dir.path.join("hooks.json");
    let toml_path = dir.path.join("config.toml");
    std::fs::write(&hooks_path, fixture_str("existing_hooks.json")).unwrap();
    std::fs::write(&toml_path, fixture_str("existing_config.toml")).unwrap();

    // Denied without consent
    assert_eq!(
        install_codex_hooks_json(&hooks_path, "/opt/edda/codex", &InstallConsent::denied()),
        Err(InstallError::ConsentRequired)
    );
    assert_eq!(
        install_codex_config_toml_snippet(&toml_path, "/opt/edda/codex", &InstallConsent::denied()),
        Err(InstallError::ConsentRequired)
    );

    // Install hooks.json
    let h_res = install_codex_hooks_json(
        &hooks_path,
        "/opt/edda/codex",
        &InstallConsent::install_only(),
    )
    .unwrap();
    assert!(h_res.modified);
    assert!(h_res.backup_path.as_ref().is_some_and(|p| p.exists()));
    let hooks_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&hooks_path).unwrap()).unwrap();
    assert_eq!(
        hooks_val["hooks"]["PreToolUse"].as_array().unwrap().len(),
        2
    );

    // Install config.toml snippet
    let t_res = install_codex_config_toml_snippet(
        &toml_path,
        "/opt/edda/codex",
        &InstallConsent::install_only(),
    )
    .unwrap();
    assert!(t_res.modified);
    let toml_after = std::fs::read_to_string(&toml_path).unwrap();
    assert!(toml_after.contains("approval_policy = \"on-request\""));
    assert!(toml_after.contains("[hooks.edda]"));
    assert!(toml_after.contains(ADAPTER_ID));

    // Overwrite check
    assert!(matches!(
        install_codex_config_toml_snippet(
            &toml_path,
            "/opt/edda/codex-v2",
            &InstallConsent::install_only()
        ),
        Err(InstallError::OverwriteRequiresConsent(_))
    ));
    let t_upd = install_codex_config_toml_snippet(
        &toml_path,
        "/opt/edda/codex-v2",
        &InstallConsent::allow_update(),
    )
    .unwrap();
    assert!(t_upd.modified);
    assert!(
        std::fs::read_to_string(&toml_path)
            .unwrap()
            .contains("/opt/edda/codex-v2 hook")
    );

    // Clean uninstall preserves user config
    let h_un = uninstall_codex_hooks_json(&hooks_path, &InstallConsent::install_only()).unwrap();
    assert!(h_un.modified);
    let hooks_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&hooks_path).unwrap()).unwrap();
    let pre = hooks_after["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 1);
    assert_eq!(pre[0]["matcher"], "Read");

    let t_un =
        uninstall_codex_config_toml_snippet(&toml_path, &InstallConsent::install_only()).unwrap();
    assert!(t_un.modified);
    let toml_uninstalled = std::fs::read_to_string(&toml_path).unwrap();
    assert!(toml_uninstalled.contains("approval_policy = \"on-request\""));
    assert!(toml_uninstalled.contains("codex_hooks = true"));
    assert!(!toml_uninstalled.contains("[hooks.edda]"));
}

#[path = "integration/session.rs"]
mod session;
