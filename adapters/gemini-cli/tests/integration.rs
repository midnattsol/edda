use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use edda_adapter_gemini_cli::{
    ADAPTER_ID, BridgeRpcCaller, GeminiCliPlugin, GeminiHookInput, GeminiHookOptions,
    InstallConsent, InstallError, honest_limitations, install_gemini_settings, process_gemini_hook,
    uninstall_gemini_settings,
};
use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, BridgeRequestFrame, ExecutionAction,
    ExecutionCoverage, ExecutionCoverageParams, ExecutionDecision, ExecutionHookKind,
    ExecutionVerdictResult, METHOD_AGENT_AUTHORIZE,
};
use edda_plugin_sdk::testing::{FakeHost, fixtures};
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
            "edda-gemini-adapter-test-{label}-{}-{id}",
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
            token: "tok-gemini-test-256bit".to_owned(),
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
                    code: Some("gemini_policy_deny".to_owned()),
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
fn before_tool_allow_deny_ask_and_clean_json_stdout() {
    let mut bridge = MockBridge::new();
    bridge.force_deny_keyword = Some("terminate-instances".to_owned());

    // 1. Allow via `args` alias
    let allow_in: GeminiHookInput =
        serde_json::from_str(&fixture_str("before_tool_allow.json")).unwrap();
    let allow_out = process_gemini_hook(&mut bridge, &allow_in, &GeminiHookOptions::default());
    assert_eq!(allow_out.exit_code, 0);
    assert!(allow_out.stderr_message.is_none());
    assert_eq!(allow_out.stdout_json["decision"], "allow");
    assert!(allow_out.stdout_json["reason"].is_string());

    // 2. Deny -> exit code 2 + stderr + JSON "deny"
    let deny_in: GeminiHookInput =
        serde_json::from_str(&fixture_str("before_tool_deny.json")).unwrap();
    let deny_out = process_gemini_hook(&mut bridge, &deny_in, &GeminiHookOptions::default());
    assert_eq!(deny_out.exit_code, 2);
    assert_eq!(deny_out.stdout_json["decision"], "deny");
    assert!(
        deny_out
            .stderr_message
            .as_deref()
            .is_some_and(|s| s.contains("terminate-instances"))
    );

    // 3. Protected scope -> Confirm -> "ask" (overrides --yolo / allowlists)
    let ask_in: GeminiHookInput =
        serde_json::from_str(&fixture_str("before_tool_ask.json")).unwrap();
    let ask_opts = GeminiHookOptions {
        protected_scope: true,
        ..Default::default()
    };
    let ask_out = process_gemini_hook(&mut bridge, &ask_in, &ask_opts);
    assert_eq!(ask_out.exit_code, 0);
    assert_eq!(ask_out.stdout_json["decision"], "ask");
}

#[test]
fn before_agent_after_tool_after_agent_and_bridge_failure_handling() {
    let mut bridge = MockBridge::new();

    // BeforeAgent -> session start
    let before_agent: GeminiHookInput =
        serde_json::from_str(&fixture_str("before_agent.json")).unwrap();
    let ba_out = process_gemini_hook(&mut bridge, &before_agent, &GeminiHookOptions::default());
    assert_eq!(ba_out.exit_code, 0);
    assert_eq!(ba_out.coverage, ExecutionCoverage::Cooperative);
    assert_eq!(bridge.host.sessions.len(), 1);

    // AfterTool -> strictly Observed + clean JSON {}
    let after_tool: GeminiHookInput =
        serde_json::from_str(&fixture_str("after_tool.json")).unwrap();
    let at_out = process_gemini_hook(&mut bridge, &after_tool, &GeminiHookOptions::default());
    assert_eq!(at_out.exit_code, 0);
    assert_eq!(at_out.coverage, ExecutionCoverage::Observed);
    assert_eq!(at_out.stdout_json, serde_json::json!({}));

    // AfterAgent -> strictly Observed + clean JSON {}
    let after_agent: GeminiHookInput =
        serde_json::from_str(&fixture_str("after_agent.json")).unwrap();
    let aa_out = process_gemini_hook(&mut bridge, &after_agent, &GeminiHookOptions::default());
    assert_eq!(aa_out.exit_code, 0);
    assert_eq!(aa_out.coverage, ExecutionCoverage::Observed);
    assert_eq!(bridge.host.observed_actions.len(), 2);

    // BeforeTool bridge timeout/crash -> fail closed exit 2 + deny
    let allow_in: GeminiHookInput =
        serde_json::from_str(&fixture_str("before_tool_allow.json")).unwrap();
    bridge.simulate_error = Some(ClientError::Timeout);
    let crashed = process_gemini_hook(&mut bridge, &allow_in, &GeminiHookOptions::default());
    assert_eq!(crashed.exit_code, 2);
    assert_eq!(crashed.stdout_json["decision"], "deny");
    assert_eq!(crashed.coverage, ExecutionCoverage::Degraded);
}

#[cfg(unix)]
#[test]
fn real_unix_socket_bridge_roundtrip() {
    use edda_plugin_sdk::{AdapterClient, AdapterClientConfig, AdapterEndpoint};

    let dir = TempDirGuard::new("uds");
    let sock_path = dir.path.join("gemini-bridge.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let token = "e".repeat(64);
    let tok_srv = token.clone();

    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let reader = stream.try_clone().unwrap();
        let mut host = FakeHost::edda_preset();
        host.serve_bridge_once(&tok_srv, reader, stream).unwrap();
    });

    let cfg = AdapterClientConfig::new(AdapterEndpoint::UnixSocket(sock_path), token).unwrap();
    let mut client = AdapterClient::new(cfg).unwrap();
    let input: GeminiHookInput =
        serde_json::from_str(&fixture_str("before_tool_allow.json")).unwrap();
    let out = process_gemini_hook(&mut client, &input, &GeminiHookOptions::default());
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout_json["decision"], "allow");
    srv.join().unwrap();
}

#[test]
fn plugin_rpc_v11_lifecycle_and_limitations() {
    let mut host = FakeHost::edda_preset();
    let mut plugin = GeminiCliPlugin::new();

    let req = fixtures::sample_execution_request(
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

    // Direct execution/coverage + limitations check
    let (h2p_r, mut h2p_w) = std::io::pipe().unwrap();
    let (p2h_r, p2h_w) = std::io::pipe().unwrap();
    let mut plugin2 = GeminiCliPlugin::new();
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
                session_id: Some(edda_plugin_sdk::ExecutionSessionId::new("g1")),
                adapter_id: Some(ADAPTER_ID.to_owned()),
                domain: None,
                coverage: None,
                reason: None,
            }
        }),
    );
    let cov = read_resp(&mut reader);
    assert_eq!(
        cov["result"]["snapshot"]["domains"]["tool_call"],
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
    assert_eq!(lim.post_tool_coverage, ExecutionCoverage::Observed);
    assert!(lim.limitations.iter().any(|l| l.contains("JSON")));
}

#[test]
fn atomic_consented_settings_install_and_uninstall() {
    let dir = TempDirGuard::new("install");
    let settings_path = dir.path.join("settings.json");
    std::fs::write(&settings_path, fixture_str("existing_settings.json")).unwrap();

    assert_eq!(
        install_gemini_settings(
            &settings_path,
            "/opt/edda/gemini",
            &InstallConsent::denied()
        ),
        Err(InstallError::ConsentRequired)
    );

    let res = install_gemini_settings(
        &settings_path,
        "/opt/edda/gemini",
        &InstallConsent::install_only(),
    )
    .unwrap();
    assert!(res.modified);
    assert!(res.backup_path.as_ref().is_some_and(|p| p.exists()));

    let installed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(installed["general"]["vimMode"], true);
    let before_tool = installed["hooks"]["BeforeTool"].as_array().unwrap();
    assert_eq!(before_tool.len(), 2);
    assert_eq!(before_tool[0]["matcher"], "read_file");
    assert_eq!(before_tool[1]["edda_adapter_id"], ADAPTER_ID);

    // Overwrite check
    assert!(matches!(
        install_gemini_settings(
            &settings_path,
            "/opt/edda/gemini-v2",
            &InstallConsent::install_only()
        ),
        Err(InstallError::OverwriteRequiresConsent(_))
    ));
    let upd = install_gemini_settings(
        &settings_path,
        "/opt/edda/gemini-v2",
        &InstallConsent::allow_update(),
    )
    .unwrap();
    assert!(upd.modified);

    // Uninstall removes only Edda entries
    let un = uninstall_gemini_settings(&settings_path, &InstallConsent::install_only()).unwrap();
    assert!(un.modified);
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(after["general"]["vimMode"], true);
    let remaining = after["hooks"]["BeforeTool"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["matcher"], "read_file");
}
