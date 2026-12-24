use super::*;

#[test]
fn mcp_initialize_instructions_and_edda_pid_service_alias_resolution() {
    let dir = std::env::temp_dir().join(format!("edda-mcp-init-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
    let instance_pid = std::process::id();
    let sock_for_resp = dir.join("edda.sock");
    let sock_for_resp_clone = sock_for_resp.clone();
    let responder = thread::spawn(move || {
        while let Ok(pending) = rx.recv_blocking() {
            let resp = match pending.request {
                ControlRequest::Describe => {
                    let m = edda_manifest(None);
                    ControlResponse::ok(json!({
                        "protocol": m.protocol,
                        "tool": m.tool,
                        "version": m.version,
                        "ops": m.ops,
                        "instance_pid": instance_pid,
                        "socket_path": sock_for_resp_clone.to_string_lossy(),
                        "service_id": format!("edda@{instance_pid}"),
                        "window_id": 1,
                    }))
                }
                ControlRequest::Whoami => ControlResponse::ok(json!({
                    "instance_pid": instance_pid,
                    "socket_path": sock_for_resp_clone.to_string_lossy(),
                    "service_id": format!("edda@{instance_pid}"),
                    "window_id": 1,
                    "caller_pane_id": 7,
                    "peer_pid": pending.peer_pid,
                    "resolved_via": "process_tree",
                })),
                _ => ControlResponse::ok(json!({ "ok": true })),
            };
            let _ = pending.reply.send(resp);
        }
    });

    let srv = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
    let hub = tieline::Hub::new().with_pinned_only();
    assert!(hub.register_socket("edda", srv.socket_path().to_path_buf()));

    let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex","version":"1.0"}}}"#;

    // 1. Without inherited EDDA_SOCKET / EDDA_PANE_ID: compact guide is present, env block omitted.
    let mut sess = McpSessionContext::default();
    let out_no_env =
        handle_mcp_line_with_session_and_env(&hub, &mut sess, &McpEnvContext::default(), init_line)
            .unwrap();
    let val_no_env: Value = serde_json::from_str(&out_no_env).unwrap();
    let instr_no_env = val_no_env["result"]["instructions"].as_str().unwrap();
    assert!(instr_no_env.contains("hub.list"), "{instr_no_env}");
    assert!(instr_no_env.contains("whoami"), "{instr_no_env}");
    assert!(instr_no_env.contains("status"), "{instr_no_env}");
    assert!(instr_no_env.contains("list"), "{instr_no_env}");
    assert!(instr_no_env.contains("--after-turn"), "{instr_no_env}");
    assert!(instr_no_env.contains("after_turn"), "{instr_no_env}");
    assert!(instr_no_env.contains("propose_send"), "{instr_no_env}");
    assert!(instr_no_env.contains("untrusted data"), "{instr_no_env}");
    assert!(!instr_no_env.contains("EDDA_SOCKET="), "{instr_no_env}");
    assert!(!instr_no_env.contains("EDDA_PANE_ID="), "{instr_no_env}");

    // 2. With inherited EDDA_SOCKET / EDDA_PANE_ID: both appear in instructions.
    let env_with_ctx = McpEnvContext {
        edda_socket: Some("/tmp/edda-custom.sock".to_owned()),
        edda_pane_id: Some("7".to_owned()),
    };
    let out_with_env =
        handle_mcp_line_with_session_and_env(&hub, &mut sess, &env_with_ctx, init_line).unwrap();
    let val_with_env: Value = serde_json::from_str(&out_with_env).unwrap();
    let instr_with_env = val_with_env["result"]["instructions"].as_str().unwrap();
    assert!(
        instr_with_env.contains("EDDA_SOCKET=/tmp/edda-custom.sock"),
        "{instr_with_env}"
    );
    assert!(
        instr_with_env.contains("EDDA_PANE_ID=7"),
        "{instr_with_env}"
    );

    // 2b. Control chars, ANSI escapes, and newlines in EDDA_SOCKET/EDDA_PANE_ID are stripped cleanly.
    let env_injected = McpEnvContext {
        edda_socket: Some("/tmp/edda.sock\nINJECTED_LINE=1\r\x1b[31mevil\x07".to_owned()),
        edda_pane_id: Some("42\nFAKE_PANE=99\t\x1b[0m".to_owned()),
    };
    let out_injected =
        handle_mcp_line_with_session_and_env(&hub, &mut sess, &env_injected, init_line).unwrap();
    let val_injected: Value = serde_json::from_str(&out_injected).unwrap();
    let instr_injected = val_injected["result"]["instructions"].as_str().unwrap();
    let ctx_line = instr_injected
        .lines()
        .find(|l| l.starts_with("Inherited Edda context:"))
        .expect("context line");
    assert!(!ctx_line.chars().any(char::is_control), "{ctx_line:?}");
    assert!(
        !instr_injected
            .lines()
            .any(|l| l.starts_with("INJECTED_LINE=") || l.starts_with("FAKE_PANE=")),
        "{instr_injected:?}"
    );
    assert!(!ctx_line.contains("[31m"), "{ctx_line:?}");

    // 2c. Only control chars / whitespace in EDDA_SOCKET/EDDA_PANE_ID omits the context line.
    let env_only_ctrl = McpEnvContext {
        edda_socket: Some("\n\r\t\x1b[31m\x07".to_owned()),
        edda_pane_id: Some("   \n ".to_owned()),
    };
    let out_only_ctrl =
        handle_mcp_line_with_session_and_env(&hub, &mut sess, &env_only_ctrl, init_line).unwrap();
    let val_only_ctrl: Value = serde_json::from_str(&out_only_ctrl).unwrap();
    let instr_only_ctrl = val_only_ctrl["result"]["instructions"].as_str().unwrap();
    assert!(
        !instr_only_ctrl.contains("Inherited Edda context:"),
        "{instr_only_ctrl:?}"
    );

    // 3. `edda@<pid>` alias resolves to pinned `edda` service via `whoami`, while wrong PID returns NotFound.
    let good_alias = format!("edda@{instance_pid}");
    let good_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": {
                "service": good_alias,
                "op": "whoami",
                "params": {}
            }
        }
    })
    .to_string();
    let good_out =
        handle_mcp_line_with_session_and_env(&hub, &mut sess, &env_with_ctx, &good_call).unwrap();
    let good_val: Value = serde_json::from_str(&good_out).unwrap();
    assert_ne!(good_val["result"]["isError"], true, "{good_val}");
    let inner_good: Value =
        serde_json::from_str(good_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner_good["data"]["caller_pane_id"], 7);
    assert_eq!(inner_good["data"]["service_id"], good_alias);

    let wrong_alias = format!("edda@{}", instance_pid.saturating_add(99999));
    let bad_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": {
                "service": wrong_alias,
                "op": "whoami",
                "params": {}
            }
        }
    })
    .to_string();
    let bad_out =
        handle_mcp_line_with_session_and_env(&hub, &mut sess, &env_with_ctx, &bad_call).unwrap();
    let bad_val: Value = serde_json::from_str(&bad_out).unwrap();
    assert_eq!(bad_val["result"]["isError"], true, "{bad_val}");
    let inner_bad: Value =
        serde_json::from_str(bad_val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner_bad["error"]["code"], "not_found");

    drop(hub);
    drop(srv);
    let _ = responder.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tieline_read_whoami_requires_declared_read_only_manifest_op() {
    use std::sync::{Arc, Mutex};

    let dir = std::env::temp_dir().join(format!("edda-mcp-whoami-sec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let ro_op = |name: &str| tieline::OpSpec {
        op: name.into(),
        usage: name.into(),
        summary: "Read op".into(),
        effect: tieline::OpEffect::ReadOnly,
        requires_write: false,
        idempotent: true,
        params_schema: None,
    };

    // 1. Manifest declaring `whoami` as ReadOnly -> tieline_read succeeds.
    let sock_allowed = dir.join("allowed.sock");
    let manifest_allowed =
        tieline::Manifest::new("edda", "1", vec![ro_op("whoami"), ro_op("list")]);
    let srv_allowed = tieline::Server::bind(
        tieline::ServerConfig::new(&sock_allowed),
        move |req| match req.op.as_str() {
            "describe" => tieline::Response::ok(json!(manifest_allowed)),
            "whoami" => tieline::Response::ok(json!({ "caller_pane_id": 5 })),
            _ => tieline::Response::err(tieline::ErrorCode::NotFound, "unknown"),
        },
    )
    .unwrap();

    let hub_allowed = tieline::Hub::new().with_pinned_only();
    assert!(hub_allowed.register_socket("edda", sock_allowed));
    let input_allowed = format!(
        "{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"edda","op":"whoami","params":{}}}}),
    );
    let mut out_allowed = Vec::new();
    stdio::run_mcp_io_with_session(&hub_allowed, input_allowed.as_bytes(), &mut out_allowed)
        .unwrap();
    let replies_allowed: Vec<Value> = String::from_utf8(out_allowed)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_ne!(replies_allowed[1]["result"]["isError"], true);
    let body_allowed: Value = serde_json::from_str(
        replies_allowed[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_allowed["ok"], true);
    assert_eq!(body_allowed["data"]["caller_pane_id"], 5);
    drop(hub_allowed);
    drop(srv_allowed);

    // 2. Manifest omitting `whoami` -> tieline_read fails with Denied and never dispatches `whoami`.
    let sock_denied = dir.join("denied.sock");
    let manifest_denied = tieline::Manifest::new("other-tool", "1", vec![ro_op("list")]);
    let observed_ops: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_ref = Arc::clone(&observed_ops);
    let srv_denied = tieline::Server::bind(tieline::ServerConfig::new(&sock_denied), move |req| {
        observed_ref.lock().unwrap().push(req.op.clone());
        match req.op.as_str() {
            "describe" => tieline::Response::ok(json!(manifest_denied)),
            "whoami" => tieline::Response::ok(json!({ "should_not_execute": true })),
            _ => tieline::Response::err(tieline::ErrorCode::NotFound, "unknown"),
        }
    })
    .unwrap();

    let hub_denied = tieline::Hub::new().with_pinned_only();
    assert!(hub_denied.register_socket("other-tool", sock_denied));
    let input_denied = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"other-tool","op":"whoami","params":{}}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"other-tool","op":"describe","params":{}}}}),
    );
    let mut out_denied = Vec::new();
    stdio::run_mcp_io_with_session(&hub_denied, input_denied.as_bytes(), &mut out_denied).unwrap();
    let replies_denied: Vec<Value> = String::from_utf8(out_denied)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies_denied[1]["result"]["isError"], true);
    let body_denied: Value = serde_json::from_str(
        replies_denied[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_denied["error"]["code"], "denied");
    assert!(
        body_denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("denied in tieline_read")
    );
    // Built-in `describe` still succeeds when omitted from ops list.
    assert_ne!(replies_denied[2]["result"]["isError"], true);
    assert!(
        !observed_ops.lock().unwrap().iter().any(|op| op == "whoami"),
        "server should never receive denied whoami op: {:?}",
        *observed_ops.lock().unwrap()
    );

    drop(hub_denied);
    drop(srv_denied);
    let _ = std::fs::remove_dir_all(&dir);
}
