use super::*;

#[test]
fn ambiguous_edda_and_edda_pid_routing_fails_explicitly_with_candidates() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = std::env::temp_dir().join(format!("edda-mcp-ambig-test-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&tieline_dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&tieline_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let whoami_calls = std::sync::Arc::new(AtomicUsize::new(0));
    let same_pid = std::process::id();

    let mut servers = Vec::new();
    let mut responders = Vec::new();
    for idx in 1..=2 {
        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let calls = std::sync::Arc::clone(&whoami_calls);
        let resp_thread = thread::spawn(move || {
            while let Ok(pending) = rx.recv_blocking() {
                let resp = match pending.request {
                    ControlRequest::Describe => ControlResponse::ok(json!(edda_manifest(None))),
                    ControlRequest::Whoami => {
                        calls.fetch_add(1, Ordering::SeqCst);
                        ControlResponse::ok(json!({
                            "instance_pid": same_pid,
                            "window_id": idx,
                        }))
                    }
                    _ => ControlResponse::ok(json!({ "ok": true })),
                };
                let _ = pending.reply.send(resp);
            }
        });
        let srv = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
        servers.push(srv);
        responders.push(resp_thread);
    }

    let hub = tieline::Hub::new();
    let discovered_count = hub.refresh_in(&tieline_dir);
    assert_eq!(discovered_count, 2, "expected 2 live edda instances");
    let service_ids: Vec<String> = hub.services().into_iter().map(|s| s.id).collect();
    assert_eq!(service_ids.len(), 2);

    let call_for = |service: &str, id: u64| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "tieline_read",
                "arguments": {
                    "service": service,
                    "op": "whoami",
                    "params": {}
                }
            }
        })
        .to_string()
    };

    // 1. Both `handle_mcp_line_with_session_and_env` and `stdio::run_mcp_io_with_session_and_env`
    //    reject ambiguous `edda` and ambiguous `edda@<pid>` with candidate list.
    let pid_alias = format!("edda@{same_pid}");
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let mut sess = McpSessionContext::default();
    let _ = handle_mcp_line_with_session_and_env(&hub, &mut sess, &McpEnvContext::default(), init)
        .unwrap();

    for target in ["edda", pid_alias.as_str()] {
        let out_line = handle_mcp_line_with_session_and_env(
            &hub,
            &mut sess,
            &McpEnvContext::default(),
            &call_for(target, 10),
        )
        .unwrap();
        let val: Value = serde_json::from_str(&out_line).unwrap();
        assert_eq!(val["result"]["isError"], true, "{val}");
        let body: Value =
            serde_json::from_str(val["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "invalid_request", "{body}");
        let msg = body["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains(&format!("ambiguous service '{target}'")),
            "{msg}"
        );
        for candidate in &service_ids {
            assert!(
                msg.contains(candidate),
                "missing candidate {candidate} in {msg}"
            );
        }
    }

    // Same via stdio worker loop.
    let stdio_in = format!(
        "{init}\n{}\n{}\n",
        call_for("edda", 20),
        call_for(&pid_alias, 21),
    );
    let mut stdio_out = Vec::new();
    stdio::run_mcp_io_with_session(&hub, stdio_in.as_bytes(), &mut stdio_out).unwrap();
    let replies: Vec<Value> = String::from_utf8(stdio_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    for (idx, target) in [(1usize, "edda"), (2usize, pid_alias.as_str())] {
        assert_eq!(
            replies[idx]["result"]["isError"], true,
            "{:?}",
            replies[idx]
        );
        let body: Value = serde_json::from_str(
            replies[idx]["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["error"]["code"], "invalid_request", "{body}");
        let msg = body["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains(&format!("ambiguous service '{target}'")),
            "{msg}"
        );
        for candidate in &service_ids {
            assert!(
                msg.contains(candidate),
                "missing candidate {candidate} in {msg}"
            );
        }
    }

    // Neither server's whoami handler was ever invoked ambiguously.
    assert_eq!(whoami_calls.load(Ordering::SeqCst), 0);

    drop(hub);
    drop(servers);
    for r in responders {
        let _ = r.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pid_alias_resolution_does_not_probe_whoami_on_undeclared_service() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = std::env::temp_dir().join(format!("edda-mcp-no-whoami-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Non-`edda-<pid>.sock` filename ensures `endpoint.pid` is None and filename PID parsing misses.
    let sock_path = dir.join("custom.sock");
    let target_pid = 424_242u32;

    let whoami_calls = std::sync::Arc::new(AtomicUsize::new(0));
    let calls_ref = std::sync::Arc::clone(&whoami_calls);
    let manifest = tieline::Manifest::new(
        "edda",
        "1",
        vec![tieline::OpSpec {
            op: "list".into(),
            usage: "list".into(),
            summary: "list".into(),
            effect: tieline::OpEffect::ReadOnly,
            requires_write: false,
            idempotent: true,
            params_schema: None,
        }],
    );
    let _server =
        tieline::Server::bind(tieline::ServerConfig::new(&sock_path), move |req| match req
            .op
            .as_str()
        {
            "describe" => {
                let mut val = serde_json::to_value(&manifest).unwrap();
                val["instance_pid"] = json!(target_pid);
                tieline::Response::ok(val)
            }
            "whoami" => {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                tieline::Response::ok(json!({ "instance_pid": target_pid }))
            }
            _ => tieline::Response::err(tieline::ErrorCode::NotFound, "unknown"),
        })
        .unwrap();

    let hub = tieline::Hub::new().with_pinned_only();
    assert!(hub.register_socket("edda", sock_path));

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let call_matching_pid = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": {
                "service": format!("edda@{target_pid}"),
                "op": "whoami",
                "params": {}
            }
        }
    })
    .to_string();
    let call_other_pid = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "tieline_read",
            "arguments": {
                "service": "edda@999999",
                "op": "whoami",
                "params": {}
            }
        }
    })
    .to_string();

    let input = format!("{init}\n{call_matching_pid}\n{call_other_pid}\n");
    let mut output = Vec::new();
    stdio::run_mcp_io_with_session(&hub, input.as_bytes(), &mut output).unwrap();
    let replies: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[1]["result"]["isError"], true, "{:?}", replies[1]);
    assert_eq!(replies[2]["result"]["isError"], true, "{:?}", replies[2]);
    assert_eq!(
        whoami_calls.load(Ordering::SeqCst),
        0,
        "PID alias resolution must never send whoami to a service that does not declare it"
    );

    drop(hub);
    drop(_server);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn handle_mcp_line_auto_refresh_discovers_second_instance_and_pinned_mode_stays_isolated() {
    let dir = std::env::temp_dir().join(format!("edda-mcp-auto-refresh-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&tieline_dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&tieline_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
    let r1 = thread::spawn(move || {
        while let Ok(pending) = rx1.recv_blocking() {
            let resp = match pending.request {
                ControlRequest::Describe => ControlResponse::ok(json!(edda_manifest(None))),
                ControlRequest::Whoami => ControlResponse::ok(json!({ "window_id": 1 })),
                ControlRequest::Send { pane_id, .. } => {
                    ControlResponse::ok(json!({ "window_id": 1, "pane_id": pane_id }))
                }
                _ => ControlResponse::ok(json!({ "window_id": 1 })),
            };
            let _ = pending.reply.send(resp);
        }
    });

    let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
    let hub = tieline::Hub::new();
    assert_eq!(hub.refresh_in(&tieline_dir), 1);
    let discovery = Discovery::new(&tieline_dir, &dir.join("edda.sock"));

    let mut sess = McpSessionContext::default();
    let env = McpEnvContext::default();
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    assert!(handle_mcp_line_with_options(&hub, &mut sess, &env, init, Some(&discovery)).is_some());

    let hub_list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "tieline_read", "arguments": { "service": "hub", "op": "list" } }
    })
    .to_string();
    let tools_list_req = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#;
    let edda_whoami_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "edda.whoami", "arguments": {} }
    })
    .to_string();
    let edda_send_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "edda.send", "arguments": { "pane_id": 1, "text": "echo hi" } }
    })
    .to_string();

    // Initially only 1 instance (`edda`).
    let list1: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&hub, &mut sess, &env, &hub_list_req, Some(&discovery))
            .unwrap(),
    )
    .unwrap();
    let list1_body: Value =
        serde_json::from_str(list1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list1_body["services"].as_array().unwrap().len(), 1);
    assert_eq!(list1_body["services"][0]["id"], "edda");

    let who1: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&hub, &mut sess, &env, &edda_whoami_req, Some(&discovery))
            .unwrap(),
    )
    .unwrap();
    let who1_body: Value =
        serde_json::from_str(who1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(who1_body["data"]["window_id"], 1);

    // Also verify pinned mode on the same tieline_dir stays pinned to srv1 even when srv2 appears.
    let pinned_hub = tieline::Hub::new().with_pinned_only();
    assert!(pinned_hub.register_socket("edda", srv1.socket_path().to_path_buf()));

    // Start 2nd instance mid-session (NO manual `op="refresh"`).
    let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();
    let r2 = thread::spawn(move || {
        while let Ok(pending) = rx2.recv_blocking() {
            let resp = match pending.request {
                ControlRequest::Describe => ControlResponse::ok(json!(edda_manifest(None))),
                ControlRequest::Whoami => ControlResponse::ok(json!({ "window_id": 2 })),
                ControlRequest::Send { pane_id, .. } => {
                    ControlResponse::ok(json!({ "window_id": 2, "pane_id": pane_id }))
                }
                _ => ControlResponse::ok(json!({ "window_id": 2 })),
            };
            let _ = pending.reply.send(resp);
        }
    });
    let srv2 = ControlServer::start_in_dir(&dir, &tieline_dir, tx2).unwrap();

    // `hub.list` immediately sees both instances.
    let list2: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&hub, &mut sess, &env, &hub_list_req, Some(&discovery))
            .unwrap(),
    )
    .unwrap();
    let list2_body: Value =
        serde_json::from_str(list2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let svcs2 = list2_body["services"].as_array().unwrap();
    assert_eq!(svcs2.len(), 2, "{list2_body}");

    let srv2_id = tieline::discover_services_in(&tieline_dir)
        .into_iter()
        .find(|ep| ep.socket_path == srv2.socket_path())
        .and_then(|ep| {
            hub.services()
                .into_iter()
                .find(|s| s.endpoint.socket_path == ep.socket_path)
                .map(|s| s.id)
        })
        .expect("srv2 service id");

    // `tools/list` immediately lists both instances.
    let tools2: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&hub, &mut sess, &env, tools_list_req, Some(&discovery))
            .unwrap(),
    )
    .unwrap();
    let read_desc = tools2["result"]["tools"][0]["description"]
        .as_str()
        .unwrap();
    assert!(read_desc.contains(&srv2_id), "{read_desc}");

    // `edda.whoami` and `edda.send` detect ambiguity instead of staying stuck on srv1.
    for req in [&edda_whoami_req, &edda_send_req] {
        let amb: Value = serde_json::from_str(
            &handle_mcp_line_with_options(&hub, &mut sess, &env, req, Some(&discovery)).unwrap(),
        )
        .unwrap();
        assert_eq!(amb["result"]["isError"], true, "{amb}");
        let body: Value =
            serde_json::from_str(amb["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "invalid_request", "{body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ambiguous service 'edda'"),
            "{body}"
        );
    }

    // Direct call targeting `srv2_id` routes immediately to srv2.
    let call_srv2 = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "edda.send",
            "arguments": { "service": srv2_id, "pane_id": 9, "text": "echo 2" }
        }
    })
    .to_string();
    let res2: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&hub, &mut sess, &env, &call_srv2, Some(&discovery)).unwrap(),
    )
    .unwrap();
    assert_ne!(res2["result"]["isError"], true, "{res2}");
    let res2_body: Value =
        serde_json::from_str(res2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(res2_body["data"]["window_id"], 2);
    assert_eq!(res2_body["data"]["pane_id"], 9);

    // Pinned mode (`with_pinned_only()`) remains pinned to srv1.
    let mut pinned_sess = McpSessionContext::default();
    let pinned_list: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&pinned_hub, &mut pinned_sess, &env, &hub_list_req, None)
            .unwrap(),
    )
    .unwrap();
    let pinned_list_body: Value = serde_json::from_str(
        pinned_list["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pinned_list_body["services"].as_array().unwrap().len(), 1);
    let pinned_who: Value = serde_json::from_str(
        &handle_mcp_line_with_options(&pinned_hub, &mut pinned_sess, &env, &edda_whoami_req, None)
            .unwrap(),
    )
    .unwrap();
    let pinned_who_body: Value =
        serde_json::from_str(pinned_who["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(pinned_who_body["data"]["window_id"], 1);

    drop(pinned_hub);
    drop(hub);
    drop(srv2);
    drop(srv1);
    let _ = r2.join();
    let _ = r1.join();
    let _ = std::fs::remove_dir_all(&dir);
}
