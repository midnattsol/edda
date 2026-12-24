use super::*;

#[test]
fn mcp_initialize_instructions_reflect_inherited_edda_env_and_route_whoami() {
    let tmp = temp_dir("mcp-init");
    let sock_dir = tmp.path().join("tieline");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&sock_dir)
        .expect("create socket dir");
    let instance_pid = std::process::id();
    let sock_path = sock_dir.join(format!("edda-{instance_pid}.sock"));

    let recorded_ops: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ops_ref = Arc::clone(&recorded_ops);
    let sock_str = sock_path.to_string_lossy().into_owned();
    let manifest = Manifest::new("edda", "1", vec![read_op("whoami"), read_op("list")]);
    let _server = Server::bind(ServerConfig::new(&sock_path), move |req| {
        ops_ref.lock().unwrap().push(req.op.clone());
        match req.op.as_str() {
            "describe" => Response::ok(json!(manifest)),
            "whoami" => Response::ok(json!({
                "instance_pid": instance_pid,
                "socket_path": sock_str,
                "service_id": format!("edda@{instance_pid}"),
                "window_id": 3,
                "caller_pane_id": 42,
                "peer_pid": instance_pid,
                "resolved_via": "process_tree",
            })),
            "list" => Response::ok(json!({"panes": []})),
            _ => Response::err(tieline::ErrorCode::NotFound, "unknown op"),
        }
    })
    .expect("bind mock tieline server");

    // 1. With EDDA_SOCKET and EDDA_PANE_ID set: instructions contain Tieline guide + inherited context.
    let mut cmd_with_env = edda_cmd(tmp.path(), None, tmp.path());
    cmd_with_env
        .env("EDDA_SOCKET", &sock_path)
        .env("EDDA_PANE_ID", "42")
        .arg("mcp");
    let mut mcp_with_env = McpBridgeChild::spawn(cmd_with_env);
    let init_with_env = mcp_with_env.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "e2e-test", "version": "1.0" }
        }
    }));
    let instr_with_env = init_with_env["result"]["instructions"]
        .as_str()
        .expect("initialize result.instructions");
    for needle in [
        "hub.list",
        "whoami",
        "status",
        "list",
        "after_turn",
        "--after-turn",
        "propose_send",
        "Inherited Edda context:",
        &format!("EDDA_SOCKET={}", sock_path.display()),
        "EDDA_PANE_ID=42",
    ] {
        assert!(
            instr_with_env.contains(needle),
            "expected '{needle}' in MCP instructions: {instr_with_env}"
        );
    }

    // Also verify `tieline_read` with `service="edda@<pid>"` and `op="whoami"` routes cleanly.
    let whoami_call = mcp_with_env.request(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": {
                "service": format!("edda@{instance_pid}"),
                "op": "whoami",
                "params": {}
            }
        }
    }));
    assert_ne!(whoami_call["result"]["isError"], true, "{whoami_call}");
    let whoami_body: Value = serde_json::from_str(
        whoami_call["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text"),
    )
    .expect("parse whoami tool body");
    assert_eq!(whoami_body["ok"], true);
    assert_eq!(whoami_body["data"]["caller_pane_id"], 42);
    assert_eq!(
        whoami_body["data"]["service_id"],
        format!("edda@{instance_pid}")
    );
    drop(mcp_with_env);

    // 2. With EDDA_SOCKET and EDDA_PANE_ID unset: instructions keep guide, omit Inherited context.
    let mut cmd_no_env = edda_cmd(tmp.path(), None, tmp.path());
    cmd_no_env.arg("mcp").arg("--socket").arg(&sock_path);
    let mut mcp_no_env = McpBridgeChild::spawn(cmd_no_env);
    let init_no_env = mcp_no_env.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
    }));
    let instr_no_env = init_no_env["result"]["instructions"]
        .as_str()
        .expect("initialize result.instructions without env");
    for needle in [
        "hub.list",
        "whoami",
        "status",
        "list",
        "after_turn",
        "--after-turn",
        "propose_send",
    ] {
        assert!(
            instr_no_env.contains(needle),
            "expected '{needle}' in MCP instructions without env: {instr_no_env}"
        );
    }
    assert!(
        !instr_no_env.contains("Inherited Edda context:"),
        "did not expect Inherited Edda context when EDDA_SOCKET/EDDA_PANE_ID are unset: {instr_no_env}"
    );
    drop(mcp_no_env);

    // 3. `edda ctl --socket <sock> id` sends {"op":"whoami"} and formats the JSON payload.
    let ctl_help = edda_cmd(tmp.path(), None, tmp.path())
        .args(["ctl", "--help"])
        .output()
        .expect("run edda ctl --help");
    assert!(ctl_help.status.success());
    assert!(String::from_utf8_lossy(&ctl_help.stdout).contains("id | whoami"));

    let ctl_id = edda_cmd(tmp.path(), None, tmp.path())
        .arg("ctl")
        .arg("--socket")
        .arg(&sock_path)
        .arg("id")
        .output()
        .expect("run edda ctl id");
    assert!(
        ctl_id.status.success(),
        "edda ctl id failed: {}",
        String::from_utf8_lossy(&ctl_id.stderr)
    );
    let ctl_json: Value = serde_json::from_slice(&ctl_id.stdout).expect("parse edda ctl id json");
    assert_eq!(ctl_json["instance_pid"], instance_pid);
    assert_eq!(ctl_json["service_id"], format!("edda@{instance_pid}"));
    assert_eq!(ctl_json["window_id"], 3);
    assert_eq!(ctl_json["caller_pane_id"], 42);
    assert_eq!(ctl_json["resolved_via"], "process_tree");
    assert!(
        recorded_ops.lock().unwrap().iter().any(|op| op == "whoami"),
        "expected server to receive 'whoami' op, got {:?}",
        *recorded_ops.lock().unwrap()
    );
}

#[test]
fn mcp_initialize_sanitizes_control_chars_and_newlines_in_edda_env() {
    let tmp = temp_dir("mcp-sanitize");
    let mut cmd = edda_cmd(tmp.path(), None, tmp.path());
    cmd.env(
        "EDDA_SOCKET",
        "/tmp/edda.sock\nINJECTED_LINE=1\r\x1b[31mevil\x07",
    )
    .env("EDDA_PANE_ID", "42\nFAKE_PANE=99\t\x1b[0m")
    .arg("mcp");

    let mut mcp = McpBridgeChild::spawn(cmd);
    let init = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
    }));
    let instr = init["result"]["instructions"]
        .as_str()
        .expect("initialize result.instructions");
    let ctx_line = instr
        .lines()
        .find(|l| l.starts_with("Inherited Edda context:"))
        .expect("expected Inherited Edda context line");
    assert!(
        !instr
            .lines()
            .any(|l| l.starts_with("INJECTED_LINE=") || l.starts_with("FAKE_PANE=")),
        "newline injection in EDDA_SOCKET/EDDA_PANE_ID leaked extra instruction lines: {instr:?}"
    );
    assert!(
        !ctx_line.chars().any(char::is_control),
        "control characters leaked into Inherited Edda context line: {ctx_line:?}"
    );
}

#[test]
fn mcp_ambiguous_runtime_instances_and_tieline_read_whoami_policy() {
    let runtime = temp_dir("rt");
    let tieline_dir = runtime.path().join("tieline");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&tieline_dir)
        .unwrap();

    // 1. Two live `edda` servers in temp XDG_RUNTIME_DIR/tieline -> `edda mcp` must fail
    // explicitly with ambiguity error listing candidates instead of routing arbitrarily.
    let my_pid = std::process::id();
    let sock1 = tieline_dir.join(format!("edda-{my_pid}.sock"));
    let sock2 = tieline_dir.join("edda.sock");
    let m1 = Manifest::new("edda", "1", vec![read_op("whoami")]);
    let m2 = Manifest::new("edda", "1", vec![read_op("whoami")]);
    let _s1 = Server::bind(ServerConfig::new(&sock1), move |req| {
        match req.op.as_str() {
            "describe" => Response::ok(json!(m1)),
            "whoami" => Response::ok(json!({ "instance_pid": my_pid })),
            _ => Response::err(tieline::ErrorCode::NotFound, "unknown"),
        }
    })
    .unwrap();
    let _s2 = Server::bind(ServerConfig::new(&sock2), move |req| {
        match req.op.as_str() {
            "describe" => Response::ok(json!(m2)),
            "whoami" => Response::ok(json!({ "instance_pid": my_pid })),
            _ => Response::err(tieline::ErrorCode::NotFound, "unknown"),
        }
    })
    .unwrap();

    let mut cmd = edda_cmd(runtime.path(), None, runtime.path());
    cmd.arg("mcp");
    let mut mcp = McpBridgeChild::spawn(cmd);
    let _ = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
    }));
    let ambig = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": { "service": "edda", "op": "whoami", "params": {} }
        }
    }));
    assert_eq!(ambig["result"]["isError"], true, "{ambig}");
    let ambig_body: Value =
        serde_json::from_str(ambig["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ambig_body["error"]["code"], "invalid_request");
    let err_msg = ambig_body["error"]["message"].as_str().unwrap();
    assert!(
        err_msg.contains("ambiguous service 'edda'"),
        "expected ambiguity error, got: {err_msg}"
    );
    assert!(
        err_msg.contains(&format!("edda@{my_pid}")) && err_msg.contains("edda#"),
        "expected candidate list in ambiguity error, got: {err_msg}"
    );
    drop(mcp);

    // 2. Service manifest WITHOUT `whoami` -> `tieline_read(..., op="whoami")` fails with Denied.
    let sock_no_whoami = runtime.path().join("no-whoami.sock");
    let m_no_whoami = Manifest::new("edda", "1", vec![read_op("list")]);
    let _s_no_whoami = Server::bind(ServerConfig::new(&sock_no_whoami), move |req| {
        match req.op.as_str() {
            "describe" => Response::ok(json!(m_no_whoami)),
            "list" => Response::ok(json!({ "panes": [] })),
            _ => Response::err(tieline::ErrorCode::NotFound, "unknown"),
        }
    })
    .unwrap();
    let mut cmd_denied = edda_cmd(runtime.path(), None, runtime.path());
    cmd_denied.arg("mcp").arg("--socket").arg(&sock_no_whoami);
    let mut mcp_denied = McpBridgeChild::spawn(cmd_denied);
    let _ = mcp_denied.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
    }));
    let denied = mcp_denied.request(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": { "service": "edda", "op": "whoami", "params": {} }
        }
    }));
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    let denied_body: Value =
        serde_json::from_str(denied["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(denied_body["error"]["code"], "denied");
    assert!(
        denied_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("denied in tieline_read")
    );
}

#[test]
fn mcp_mid_session_discovery_e2e() {
    let runtime = temp_dir("rt");
    let tieline_dir = runtime.path().join("tieline");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&tieline_dir)
        .unwrap();

    let my_pid = std::process::id();
    let sock1 = tieline_dir.join(format!("edda-{my_pid}.sock"));
    let m1 = Manifest::new("edda", "1", vec![read_op("whoami")]);
    let _s1 = Server::bind(ServerConfig::new(&sock1), move |req| {
        match req.op.as_str() {
            "describe" => Response::ok(json!(m1)),
            "whoami" => Response::ok(json!({ "instance": 1 })),
            _ => Response::err(tieline::ErrorCode::NotFound, "unknown"),
        }
    })
    .unwrap();

    let mut cmd = edda_cmd(runtime.path(), None, runtime.path());
    cmd.arg("mcp");
    let mut mcp = McpBridgeChild::spawn(cmd);

    let init = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05", "capabilities": {} }
    }));
    assert!(init.get("result").is_some(), "{init}");

    // 1. Initially 1 live instance: `hub.list` returns 1 and `service="edda"` routes to instance 1.
    let list1 = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "tieline_read", "arguments": { "service": "hub", "op": "list" } }
    }));
    let list1_body: Value =
        serde_json::from_str(list1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list1_body["services"].as_array().unwrap().len(), 1);

    let who1 = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": { "service": "edda", "op": "whoami", "params": {} }
        }
    }));
    assert_ne!(who1["result"]["isError"], true, "{who1}");
    let who1_body: Value =
        serde_json::from_str(who1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(who1_body["data"]["instance"], 1);

    // 2. Start a 2nd live instance in the same XDG_RUNTIME_DIR mid-session (NO manual op="refresh").
    let sock2 = tieline_dir.join("edda.sock");
    let m2 = Manifest::new("edda", "1", vec![read_op("whoami")]);
    let _s2 = Server::bind(ServerConfig::new(&sock2), move |req| {
        match req.op.as_str() {
            "describe" => Response::ok(json!(m2)),
            "whoami" => Response::ok(json!({ "instance": 2 })),
            _ => Response::err(tieline::ErrorCode::NotFound, "unknown"),
        }
    })
    .unwrap();

    // `hub.list` immediately sees both instances.
    let list2 = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "tieline_read", "arguments": { "service": "hub", "op": "list" } }
    }));
    let list2_body: Value =
        serde_json::from_str(list2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let svcs2 = list2_body["services"].as_array().unwrap();
    assert_eq!(
        svcs2.len(),
        2,
        "expected 2 services in hub.list: {list2_body}"
    );

    let tools2 = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/list",
        "params": {}
    }));
    let read_desc = tools2["result"]["tools"][0]["description"]
        .as_str()
        .unwrap();
    let first_id = format!("edda@{my_pid}");
    let second_id = svcs2
        .iter()
        .filter_map(|s| s["id"].as_str())
        .find(|id| *id != first_id)
        .expect("2nd service id in hub.list")
        .to_owned();
    assert!(read_desc.contains(&first_id), "{read_desc}");
    assert!(read_desc.contains(&second_id), "{read_desc}");

    // `service="edda"` detects ambiguity instead of staying stuck on instance 1.
    let amb = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": { "service": "edda", "op": "whoami", "params": {} }
        }
    }));
    assert_eq!(amb["result"]["isError"], true, "{amb}");
    let amb_body: Value =
        serde_json::from_str(amb["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(amb_body["error"]["code"], "invalid_request", "{amb_body}");
    assert!(
        amb_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ambiguous service 'edda'"),
        "{amb_body}"
    );

    let who2 = mcp.request(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": { "service": second_id, "op": "whoami", "params": {} }
        }
    }));
    assert_ne!(who2["result"]["isError"], true, "{who2}");
    let who2_body: Value =
        serde_json::from_str(who2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(who2_body["data"]["instance"], 2);
}
