use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use edda_adapter_claude_code::{
    ADAPTER_ID, BridgeRpcCaller, ClaudeCodePlugin, ClaudeHookInput, HookOptions, InstallConsent,
    InstallError, honest_limitations, install_claude_settings, process_claude_hook,
    process_claude_hook_with_env, uninstall_claude_settings,
};
use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, BridgeRequestFrame, ExecutionAction,
    ExecutionCoverage, ExecutionCoverageParams, ExecutionDecision, ExecutionHookKind,
    ExecutionRequest, ExecutionVerdictResult, METHOD_AGENT_AUTHORIZE,
};
use edda_plugin_sdk::testing::{FakeHost, fixtures};
use edda_plugin_sdk::turn::EddaSessionEnv;
use edda_plugin_sdk::{AdapterClient, AdapterClientConfig, AdapterEndpoint, ClientError};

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
            "edda-claude-adapter-test-{label}-{}-{id}",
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
    force_deny_keyword: Option<String>,
    simulate_error: Option<ClientError>,
}

impl MockBridge {
    fn new() -> Self {
        Self {
            host: FakeHost::edda_preset(),
            token: "tok-offline-test-256bit".to_owned(),
            force_deny_keyword: None,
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
        if method == METHOD_AGENT_AUTHORIZE
            && let Some(kw) = &self.force_deny_keyword
        {
            let req: AgentAuthorizeParams = serde_json::from_value(params.clone())
                .map_err(|e| ClientError::Deserialize(e.to_string()))?;
            if req.request.preview.as_deref().unwrap_or("").contains(kw) {
                let res = AgentAuthorizeResult {
                    decision: ExecutionDecision::Deny,
                    authorized: false,
                    authorization_id: None,
                    reason: Some(format!("blocked destructive pattern '{kw}'")),
                    code: Some("aws_shield_deny".to_owned()),
                    coverage: ExecutionCoverage::Cooperative,
                };
                return serde_json::to_value(res)
                    .map_err(|e| ClientError::Serialize(e.to_string()));
            }
        }
        let frame = BridgeRequestFrame::new(
            edda_plugin_sdk::RpcId::Number(1),
            &self.token,
            method,
            params,
        );
        let resp = self.host.handle_bridge_frame(&self.token, frame);
        if let Some(err) = resp.error {
            return Err(ClientError::Remote(err));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }
}

#[test]
fn pre_tool_use_allow_deny_ask_defer_and_permission_request() {
    let mut bridge = MockBridge::new();
    bridge.force_deny_keyword = Some("terminate-instances".to_owned());

    // 1. Allow benign Bash
    let allow_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("pre_tool_use_bash_allow.json")).unwrap();
    let allow_out = process_claude_hook(&mut bridge, &allow_input, &HookOptions::default());
    assert_eq!(allow_out.exit_code, 0);
    assert!(allow_out.stderr_message.is_none());
    assert_eq!(
        allow_out.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
    assert_eq!(allow_out.coverage, ExecutionCoverage::Cooperative);

    // 2. Deny destructive Bash -> exit code 2 + stderr + permissionDecision = "deny"
    let deny_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("pre_tool_use_bash_deny.json")).unwrap();
    let deny_out = process_claude_hook(&mut bridge, &deny_input, &HookOptions::default());
    assert_eq!(deny_out.exit_code, 2);
    assert!(
        deny_out
            .stderr_message
            .as_deref()
            .is_some_and(|s| s.contains("terminate-instances"))
    );
    assert_eq!(
        deny_out.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    // 3. Protected scope Confirm -> "ask" (interactive) or "defer" (headless)
    let write_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("pre_tool_use_write_protected.json")).unwrap();
    let ask_opts = HookOptions {
        protected_scope: true,
        defer_on_confirm: false,
        ..Default::default()
    };
    let ask_out = process_claude_hook(&mut bridge, &write_input, &ask_opts);
    assert_eq!(ask_out.exit_code, 0);
    assert_eq!(
        ask_out.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "ask"
    );

    let defer_opts = HookOptions {
        protected_scope: true,
        defer_on_confirm: true,
        ..Default::default()
    };
    let defer_out = process_claude_hook(&mut bridge, &write_input, &defer_opts);
    assert_eq!(defer_out.exit_code, 0);
    assert_eq!(
        defer_out.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "defer"
    );

    // 4. PermissionRequest maps cleanly
    let perm_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("permission_request_bash.json")).unwrap();
    let perm_out = process_claude_hook(&mut bridge, &perm_input, &ask_opts);
    assert_eq!(perm_out.exit_code, 0);
    assert_eq!(
        perm_out.stdout_json["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    assert_eq!(
        perm_out.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "ask"
    );
    assert_eq!(
        perm_out.stdout_json["hookSpecificOutput"]["decision"]["behavior"],
        "ask"
    );
}

#[test]
fn post_tool_use_and_stop_report_observed_and_record_telemetry() {
    let mut bridge = MockBridge::new();

    let post_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("post_tool_use_bash.json")).unwrap();
    let post_out = process_claude_hook(&mut bridge, &post_input, &HookOptions::default());
    assert_eq!(post_out.exit_code, 0);
    assert_eq!(post_out.coverage, ExecutionCoverage::Observed);
    assert_eq!(bridge.host.observed_actions.len(), 1);
    assert_eq!(
        bridge.host.observed_actions[0].coverage,
        ExecutionCoverage::Observed
    );

    let stop_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("stop_session.json")).unwrap();
    let stop_out = process_claude_hook(&mut bridge, &stop_input, &HookOptions::default());
    assert_eq!(stop_out.exit_code, 0);
    assert_eq!(stop_out.coverage, ExecutionCoverage::Observed);
    assert_eq!(bridge.host.observed_actions.len(), 2);
}

#[test]
fn bridge_timeout_and_crash_fail_closed_with_exit_2() {
    let pre_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("pre_tool_use_bash_allow.json")).unwrap();

    for (err, expected_cov) in [
        (ClientError::Timeout, ExecutionCoverage::Degraded),
        (ClientError::TransportClosed, ExecutionCoverage::Degraded),
        (
            ClientError::Io("connection refused".to_owned()),
            ExecutionCoverage::Unavailable,
        ),
    ] {
        let mut bridge = MockBridge::new();
        bridge.simulate_error = Some(err);
        let out = process_claude_hook(&mut bridge, &pre_input, &HookOptions::default());
        assert_eq!(out.exit_code, 2);
        assert!(out.stderr_message.is_some());
        assert_eq!(
            out.stdout_json["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        assert_eq!(out.coverage, expected_cov);
    }
}

#[test]
fn bridge_io_roundtrip_and_invalid_token_rejection() {
    let mut host = FakeHost::edda_preset();
    let expected_token = "a".repeat(64);
    let pre_input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("pre_tool_use_bash_allow.json")).unwrap();

    // Valid token over in-memory pipe
    let (c_to_s_r, c_to_s_w) = std::io::pipe().unwrap();
    let (s_to_c_r, s_to_c_w) = std::io::pipe().unwrap();

    let server_handle = thread::spawn(move || {
        host.serve_bridge_once(&expected_token, c_to_s_r, s_to_c_w)
            .unwrap();
    });

    let cfg = AdapterClientConfig::new(
        AdapterEndpoint::UnixSocket(PathBuf::from("/tmp/unused-in-call-io.sock")),
        "a".repeat(64),
    )
    .unwrap();
    let client = AdapterClient::new(cfg).unwrap();
    let req =
        edda_adapter_claude_code::build_execution_request(&pre_input, &HookOptions::default());
    let params = serde_json::to_value(AgentAuthorizeParams {
        request: req,
        require_human_confirm: true,
    })
    .unwrap();
    let raw = client
        .call_io(s_to_c_r, c_to_s_w, METHOD_AGENT_AUTHORIZE, params)
        .unwrap();
    let auth: AgentAuthorizeResult = serde_json::from_value(raw).unwrap();
    assert_eq!(auth.decision, ExecutionDecision::Allow);
    server_handle.join().unwrap();

    // Wrong token rejected by bridge -> AdapterClient fails closed
    let mut host2 = FakeHost::edda_preset();
    let (c2s_r, c2s_w) = std::io::pipe().unwrap();
    let (s2c_r, s2c_w) = std::io::pipe().unwrap();
    let srv2 = thread::spawn(move || {
        host2
            .serve_bridge_once(&"b".repeat(64), c2s_r, s2c_w)
            .unwrap();
    });
    let bad_cfg = AdapterClientConfig::new(
        AdapterEndpoint::UnixSocket(PathBuf::from("/tmp/unused-in-call-io.sock")),
        "wrong-token",
    )
    .unwrap();
    let mut bad_client = AdapterClient::new(bad_cfg).unwrap();
    let err = bad_client
        .call_io(s2c_r, c2s_w, METHOD_AGENT_AUTHORIZE, serde_json::json!({}))
        .unwrap_err();
    assert!(matches!(err, ClientError::Remote(_)));
    srv2.join().unwrap();
    let _ = &mut bad_client;
}

#[cfg(unix)]
#[test]
fn real_unix_socket_bridge_roundtrip() {
    let dir = TempDirGuard::new("uds");
    let sock_path = dir.path.join("claude-bridge.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let token = "c".repeat(64);
    let tok_srv = token.clone();

    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let reader = stream.try_clone().unwrap();
        let mut host = FakeHost::edda_preset();
        host.serve_bridge_once(&tok_srv, reader, stream).unwrap();
    });

    let cfg = AdapterClientConfig::new(AdapterEndpoint::UnixSocket(sock_path), token).unwrap();
    let mut client = AdapterClient::new(cfg).unwrap();
    let input: ClaudeHookInput =
        serde_json::from_str(&fixture_str("pre_tool_use_bash_allow.json")).unwrap();
    let out = process_claude_hook(&mut client, &input, &HookOptions::default());
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        out.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
    srv.join().unwrap();
}

#[test]
fn plugin_rpc_v11_lifecycle_coverage_and_limitations() {
    let mut host = FakeHost::edda_preset();
    let mut plugin = ClaudeCodePlugin::new();

    let req: ExecutionRequest = fixtures::sample_execution_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        "git status",
        false,
        ExecutionCoverage::Cooperative,
        "edda",
        fixtures::edda_host_capabilities(),
    );
    let verdict: ExecutionVerdictResult = host.evaluate_plugin_request(&mut plugin, &req).unwrap();
    assert_eq!(verdict.decision, ExecutionDecision::Allow);
    assert_eq!(
        verdict.coverage_at_eval,
        Some(ExecutionCoverage::Cooperative)
    );

    let init_res = host.last_initialize_result.as_ref().unwrap();
    assert_eq!(init_res.protocol_version.as_deref(), Some("1.1"));
    assert!(init_res.capabilities.contains(&"agent.register".to_owned()));
    assert!(
        init_res
            .capabilities
            .contains(&"agent.authorize".to_owned())
    );

    // Coverage insufficient -> Confirm
    let unhooked_req = fixtures::sample_execution_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        "git status",
        false,
        ExecutionCoverage::Observed,
        "edda",
        fixtures::edda_host_capabilities(),
    );
    let unhooked_verdict = host
        .evaluate_plugin_request(&mut plugin, &unhooked_req)
        .unwrap();
    assert_eq!(unhooked_verdict.decision, ExecutionDecision::Confirm);

    // Direct PluginHandler query methods
    let (h2p_r, mut h2p_w) = std::io::pipe().unwrap();
    let (p2h_r, p2h_w) = std::io::pipe().unwrap();
    let mut plugin2 = ClaudeCodePlugin::new();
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
            "method": "command.execute",
            "params": { "command_id": "limitations", "args": {} }
        }),
    );
    let lim_resp = read_resp(&mut reader);
    assert_eq!(lim_resp["result"]["adapter_id"], ADAPTER_ID);
    assert_eq!(lim_resp["result"]["post_tool_coverage"], "observed");

    write_frame(
        &mut h2p_w,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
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
    let cov_resp = read_resp(&mut reader);
    assert_eq!(cov_resp["result"]["aggregate_coverage"], "observed");

    write_frame(
        &mut h2p_w,
        serde_json::json!({ "jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": {} }),
    );
    let _ = read_resp(&mut reader);
    drop(h2p_w);
    t.join().unwrap();

    let lim = honest_limitations();
    assert_eq!(lim.nominal_coverage, ExecutionCoverage::Cooperative);
    assert_eq!(lim.post_tool_coverage, ExecutionCoverage::Observed);
    assert_eq!(lim.unhooked_or_ssh_coverage, ExecutionCoverage::Unknown);
    assert!(lim.limitations.len() >= 4);
}

#[test]
fn atomic_consented_settings_install_and_uninstall_preserve_user_hooks() {
    let dir = TempDirGuard::new("install");
    let settings_path = dir.path.join("settings.json");
    std::fs::write(&settings_path, fixture_str("existing_settings.json")).unwrap();

    // 1. Denied without explicit consent
    assert_eq!(
        install_claude_settings(
            &settings_path,
            "/opt/edda/claude",
            &InstallConsent::denied()
        ),
        Err(InstallError::ConsentRequired)
    );

    // 2. Consented install creates backup and preserves user hooks + permissions
    let res = install_claude_settings(
        &settings_path,
        "/opt/edda/claude",
        &InstallConsent::install_only(),
    )
    .unwrap();
    assert!(res.modified);
    assert!(res.backup_path.as_ref().is_some_and(|p| p.exists()));

    let installed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(installed["permissions"]["deny"][0], "Bash(rm -rf /:*)");
    let pre = installed["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 2);
    assert_eq!(pre[0]["matcher"], "Read");
    assert_eq!(pre[1]["edda_adapter_id"], ADAPTER_ID);

    // 3. Idempotent re-install
    let idem = install_claude_settings(
        &settings_path,
        "/opt/edda/claude",
        &InstallConsent::install_only(),
    )
    .unwrap();
    assert!(!idem.modified);

    // 4. Overwrite without consent rejected
    assert!(matches!(
        install_claude_settings(
            &settings_path,
            "/opt/edda/claude-v2",
            &InstallConsent::install_only()
        ),
        Err(InstallError::OverwriteRequiresConsent(_))
    ));

    // 5. Overwrite with consent succeeds
    let upd = install_claude_settings(
        &settings_path,
        "/opt/edda/claude-v2",
        &InstallConsent::allow_update(),
    )
    .unwrap();
    assert!(upd.modified);

    // 6. Uninstall removes only Edda entries
    let uninst =
        uninstall_claude_settings(&settings_path, &InstallConsent::install_only()).unwrap();
    assert!(uninst.modified);

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
    let remaining_pre = after["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(remaining_pre.len(), 1);
    assert_eq!(remaining_pre[0]["matcher"], "Read");
    assert!(after["hooks"]["PostToolUse"].as_array().unwrap().is_empty());
    assert_eq!(after["permissions"]["deny"][0], "Bash(rm -rf /:*)");

    // 7. Symlink target rejected
    #[cfg(unix)]
    {
        let link_path = dir.path.join("symlink-settings.json");
        std::os::unix::fs::symlink(&settings_path, &link_path).unwrap();
        assert!(matches!(
            install_claude_settings(
                &link_path,
                "/opt/edda/claude",
                &InstallConsent::install_only()
            ),
            Err(InstallError::UnsafeTargetPath(_))
        ));
    }
}

#[path = "integration/session.rs"]
mod session;
