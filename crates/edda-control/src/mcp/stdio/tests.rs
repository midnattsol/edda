use super::*;

fn frames(input: &[u8]) -> Vec<Value> {
    let hub = tieline::Hub::new().with_pinned_only();
    let mut output = Vec::new();
    run_mcp_io_with_session(&hub, input, &mut output).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn rejects_invalid_options_before_contacting_a_service() {
    for args in [
        json!({"params":[]}),
        json!({"max_bytes":"wrong"}),
        json!({"timeout_ms":-1}),
        json!({"cursor":1.5}),
        json!({"idempotency_key":12}),
        json!({"service":null}),
    ] {
        let frame = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"edda.list","arguments":args}});
        let replies = frames(format!("{frame}\n").as_bytes());
        assert_eq!(
            replies[0]["error"]["code"], -32602,
            "{frame} => {replies:?}"
        );
    }
}

#[test]
fn stops_after_an_oversized_frame() {
    let mut input = vec![b'x'; tieline::DEFAULT_MAX_LINE_BYTES + 1];
    input.extend_from_slice(b"\n{\"id\":1,\"method\":\"tools/list\"}\n");
    let replies = frames(&input);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["error"]["code"], -32600);
}

#[test]
fn queue_rejects_excess_calls_and_releases_their_ids() {
    let active = ActiveMcpCalls::default();
    let (tx, rx) = mpsc::sync_channel(1);
    assert!(admit(&active, &tx, json!(1), json!({})).unwrap().is_none());
    let reply = admit(&active, &tx, json!(2), json!({})).unwrap().unwrap();
    let resp: Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(resp["error"]["code"], "busy");
    assert_eq!(active.lock().unwrap().len(), 1);
    drop(rx.recv().unwrap());
    assert!(active.lock().unwrap().is_empty());
    assert!(admit(&active, &tx, json!(2), json!({})).unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn stdio_loop_emits_instructions_with_env_and_resolves_edda_pid_whoami() {
    let dir = std::env::temp_dir().join(format!("edda-mcp-stdio-test-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let (tx, rx) = async_channel::unbounded::<crate::PendingControlRequest>();
    let instance_pid = std::process::id();
    let responder = std::thread::spawn(move || {
        while let Ok(pending) = rx.recv_blocking() {
            let resp = match pending.request {
                crate::ControlRequest::Describe => {
                    let m = crate::edda_manifest(None);
                    crate::ControlResponse::ok(json!(m))
                }
                crate::ControlRequest::Whoami => crate::ControlResponse::ok(json!({
                    "instance_pid": instance_pid,
                    "socket_path": "/tmp/edda.sock",
                    "service_id": format!("edda@{instance_pid}"),
                    "window_id": 1,
                    "caller_pane_id": 11,
                    "peer_pid": pending.peer_pid,
                    "resolved_via": "process_tree",
                })),
                _ => crate::ControlResponse::ok(json!({ "ok": true })),
            };
            let _ = pending.reply.send(resp);
        }
    });

    let srv = crate::ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
    let hub = tieline::Hub::new().with_pinned_only();
    assert!(hub.register_socket("edda", srv.socket_path().to_path_buf()));

    let env = McpEnvContext {
        edda_socket: Some(srv.socket_path().to_string_lossy().into_owned()),
        edda_pane_id: Some("11".to_owned()),
    };
    let input = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"edda.whoami","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":format!("edda@{instance_pid}"),"op":"whoami","params":{}}}}),
    );
    let mut output = Vec::new();
    run_mcp_io_with_session_and_env(&hub, input.as_bytes(), &mut output, &env).unwrap();
    let replies: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    let instr = replies[0]["result"]["instructions"].as_str().unwrap();
    assert!(instr.contains("EDDA_PANE_ID=11"), "{instr}");
    assert!(instr.contains("propose_send"), "{instr}");

    for idx in [1usize, 2usize] {
        assert_ne!(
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
        assert_eq!(body["data"]["caller_pane_id"], 11);
    }

    drop(hub);
    drop(srv);
    let _ = responder.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wait_timeout_secs_extends_mcp_socket_timeout_beyond_62s() {
    let req = tieline::Request::new(
        "wait",
        json!({ "pane_id": 1, "until": "agent:completed", "after_turn": 1, "timeout_secs": 120 }),
    );
    assert_eq!(
        effective_mcp_call_timeout("wait", &req, Duration::from_secs(30)),
        Duration::from_secs(122)
    );
    let clamped = tieline::Request::new("wait", json!({ "timeout_secs": 999 }));
    assert_eq!(
        effective_mcp_call_timeout("wait", &clamped, Duration::from_secs(30)),
        Duration::from_secs(302)
    );
    let list_req = tieline::Request::new("list", json!({ "timeout_secs": 200 }));
    assert_eq!(
        effective_mcp_call_timeout("list", &list_req, Duration::from_secs(30)),
        Duration::from_secs(62)
    );
}

#[cfg(unix)]
#[test]
fn mcp_hub_unscoped_only_registers_fallback_edda_sock_when_empty_and_exists() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("edda-mcp-hub-fallback-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&tieline_dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&tieline_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let fallback_sock = dir.join("edda.sock");

    // 1. Empty tieline_dir + missing edda.sock -> no services and NO pin added.
    let hub_missing = discovery::open_hub(None, &tieline_dir, &fallback_sock).0;
    assert!(hub_missing.services().is_empty());

    // Now start a live server at fallback_sock only (not in tieline_dir). Because
    // `open_hub` did not pin the non-existent fallback_sock, refresh stays empty.
    let pid = std::process::id();
    let manifest = crate::edda_manifest(None);
    let fallback_srv = tieline::Server::bind(
        tieline::ServerConfig::new(&fallback_sock),
        move |req| match req.op.as_str() {
            "describe" => tieline::Response::ok(json!(manifest)),
            _ => tieline::Response::ok(json!({ "ok": true })),
        },
    )
    .unwrap();
    assert_eq!(hub_missing.refresh(), 0);

    // 2. Empty tieline_dir + existing edda.sock -> fallback edda.sock IS registered.
    let hub_present = discovery::open_hub(None, &tieline_dir, &fallback_sock).0;
    let services = hub_present.services();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].id, "edda");
    assert_eq!(services[0].endpoint.socket_path, fallback_sock);

    // 3. Non-empty tieline_dir -> fallback edda.sock is not needed/added.
    let tieline_sock = tieline_dir.join(format!("edda-{pid}.sock"));
    let manifest2 = crate::edda_manifest(None);
    let tieline_srv = tieline::Server::bind(
        tieline::ServerConfig::new(&tieline_sock),
        move |req| match req.op.as_str() {
            "describe" => tieline::Response::ok(json!(manifest2)),
            _ => tieline::Response::ok(json!({ "ok": true })),
        },
    )
    .unwrap();
    let hub_discovered = discovery::open_hub(None, &tieline_dir, &fallback_sock).0;
    let services = hub_discovered.services();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].endpoint.socket_path, tieline_sock);

    drop(hub_discovered);
    drop(hub_present);
    drop(hub_missing);
    drop(tieline_srv);
    drop(fallback_srv);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn stdio_mid_session_discovers_second_instance_and_avoids_tools_list_race() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    struct ChannelReader {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl Read for ChannelReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            while self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.buf = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let n = out.len().min(self.buf.len() - self.pos);
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    struct ChannelWriter {
        tx: mpsc::Sender<String>,
        pending: Vec<u8>,
    }

    impl Write for ChannelWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.pending.extend_from_slice(buf);
            while let Some(idx) = self.pending.iter().position(|&b| b == b'\n') {
                let line = String::from_utf8_lossy(&self.pending[..idx]).into_owned();
                self.pending.drain(..=idx);
                let _ = self.tx.send(line);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir =
        std::env::temp_dir().join(format!("edda-mcp-stdio-mid-session-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&tieline_dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&tieline_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let pid1 = std::process::id();
    let sock1 = tieline_dir.join(format!("edda-{pid1}.sock"));
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let manifest1 = crate::edda_manifest(Some("/tmp/ws1".to_owned()));
    let srv1 = tieline::Server::bind(tieline::ServerConfig::new(&sock1), move |req| {
        match req.op.as_str() {
            "describe" => tieline::Response::ok(json!(manifest1)),
            "whoami" => tieline::Response::ok(json!({
                "instance_pid": pid1,
                "window_id": 1,
            })),
            "list" => {
                if req.params.get("hold").and_then(Value::as_bool) == Some(true) {
                    let _ = entered_tx.send(());
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                }
                tieline::Response::ok(json!({ "server": 1 }))
            }
            _ => tieline::Response::ok(json!({ "server": 1 })),
        }
    })
    .unwrap();

    let hub = tieline::Hub::new();
    assert_eq!(hub.refresh_in(&tieline_dir), 1);

    let discovery = Discovery::new(&tieline_dir, &dir.join("edda.sock"));
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
    let (out_tx, out_rx) = mpsc::channel::<String>();
    let reader = ChannelReader {
        rx: in_rx,
        buf: Vec::new(),
        pos: 0,
    };
    let writer = ChannelWriter {
        tx: out_tx,
        pending: Vec::new(),
    };

    std::thread::scope(|scope| {
        let io_handle = scope.spawn(|| {
            run_mcp_io_with_options(
                &hub,
                reader,
                writer,
                &McpEnvContext::default(),
                Some(&discovery),
            )
        });

        let send_and_recv = |msg: Value| -> Value {
            in_tx.send(format!("{msg}\n").into_bytes()).unwrap();
            let line = out_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            serde_json::from_str(&line).unwrap()
        };

        let init_resp =
            send_and_recv(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
        assert!(init_resp["result"]["instructions"].is_string());

        let list1 = send_and_recv(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"tieline_read","arguments":{"service":"hub","op":"list"}}
        }));
        let list1_body: Value =
            serde_json::from_str(list1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(list1_body["services"].as_array().unwrap().len(), 1);
        assert_eq!(list1_body["services"][0]["id"], "edda");

        let who1 = send_and_recv(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"edda.whoami","arguments":{}}
        }));
        let who1_body: Value =
            serde_json::from_str(who1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(who1_body["data"]["window_id"], 1);

        // Spawn a live child process so `discover_services_in` treats `edda-<pid2>.sock` as live.
        let child = ChildGuard(
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let pid2 = child.0.id();
        let sock2 = tieline_dir.join(format!("edda-{pid2}.sock"));
        let manifest2 = crate::edda_manifest(Some("/tmp/ws2".to_owned()));
        let srv2 = tieline::Server::bind(tieline::ServerConfig::new(&sock2), move |req| match req
            .op
            .as_str()
        {
            "describe" => tieline::Response::ok(json!(manifest2)),
            "whoami" => tieline::Response::ok(json!({
                "instance_pid": pid2,
                "window_id": 2,
            })),
            _ => tieline::Response::ok(json!({ "server": 2 })),
        })
        .unwrap();

        // Do NOT call `op="refresh"`. Immediately test `hub.list`, `tools/list`,
        // ambiguous `edda`, and targeted `edda@<pid2>`.
        let list2 = send_and_recv(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"tieline_read","arguments":{"service":"hub","op":"list"}}
        }));
        let list2_body: Value =
            serde_json::from_str(list2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let svcs = list2_body["services"].as_array().unwrap();
        assert_eq!(svcs.len(), 2, "{list2_body}");
        let ids: Vec<&str> = svcs.iter().filter_map(|s| s["id"].as_str()).collect();
        let id1 = format!("edda@{pid1}");
        let id2 = format!("edda@{pid2}");
        assert!(ids.contains(&id1.as_str()), "{ids:?}");
        assert!(ids.contains(&id2.as_str()), "{ids:?}");

        let tools2 =
            send_and_recv(json!({"jsonrpc":"2.0","id":5,"method":"tools/list","params":{}}));
        let read_desc = tools2["result"]["tools"][0]["description"]
            .as_str()
            .unwrap();
        assert!(read_desc.contains(&id1), "{read_desc}");
        assert!(read_desc.contains(&id2), "{read_desc}");

        // Both `tieline_read(service="edda")` and `edda.whoami` must detect ambiguity.
        for (req_id, tool_req) in [
            (
                6,
                json!({
                    "jsonrpc":"2.0","id":6,"method":"tools/call",
                    "params":{"name":"tieline_read","arguments":{"service":"edda","op":"whoami","params":{}}}
                }),
            ),
            (
                7,
                json!({
                    "jsonrpc":"2.0","id":7,"method":"tools/call",
                    "params":{"name":"edda.whoami","arguments":{}}
                }),
            ),
        ] {
            let amb = send_and_recv(tool_req);
            assert_eq!(amb["result"]["isError"], true, "req {req_id}: {amb}");
            let body: Value =
                serde_json::from_str(amb["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(body["error"]["code"], "invalid_request", "{body}");
            let msg = body["error"]["message"].as_str().unwrap();
            assert!(msg.contains("ambiguous service 'edda'"), "{msg}");
            assert!(msg.contains(&id1), "{msg}");
            assert!(msg.contains(&id2), "{msg}");
        }

        // `service="edda@<pid2>"` routes immediately to instance 2.
        let who2 = send_and_recv(json!({
            "jsonrpc":"2.0","id":8,"method":"tools/call",
            "params":{"name":"tieline_read","arguments":{"service":id2,"op":"whoami","params":{}}}
        }));
        assert_ne!(who2["result"]["isError"], true, "{who2}");
        let who2_body: Value =
            serde_json::from_str(who2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(who2_body["data"]["window_id"], 2);
        assert_eq!(who2_body["data"]["instance_pid"], pid2);

        // While an active worker call is in-flight, `tools/list` must NOT refresh and
        // race `call_with_events` (`pool.revision`).
        in_tx
            .send(
                format!(
                    "{}\n",
                    json!({
                        "jsonrpc":"2.0","id":9,"method":"tools/call",
                        "params":{"name":"tieline_read","arguments":{"service":id1,"op":"list","params":{"hold":true}}}
                    })
                )
                .into_bytes(),
            )
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Send `tools/list` while id 9 is blocked inside srv1.
        let tools_while_busy =
            send_and_recv(json!({"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}));
        assert_eq!(tools_while_busy["id"], 10);

        // Unblock id 9 and verify it succeeded cleanly (no `Busy: service catalog changed`).
        release_tx.send(()).unwrap();
        let held_reply: Value =
            serde_json::from_str(&out_rx.recv_timeout(Duration::from_secs(5)).unwrap()).unwrap();
        assert_eq!(held_reply["id"], 9);
        assert_ne!(held_reply["result"]["isError"], true, "{held_reply}");

        // Shut down srv2 mid-session: `hub.list` immediately drops back to 1 instance (`edda`).
        drop(srv2);
        drop(child);
        let list3 = send_and_recv(json!({
            "jsonrpc":"2.0","id":11,"method":"tools/call",
            "params":{"name":"tieline_read","arguments":{"service":"hub","op":"list"}}
        }));
        let list3_body: Value =
            serde_json::from_str(list3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(list3_body["services"].as_array().unwrap().len(), 1);
        assert_eq!(list3_body["services"][0]["id"], "edda");

        drop(in_tx);
        io_handle.join().unwrap().unwrap();
    });

    drop(hub);
    drop(srv1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_socket_retains_only_matching_inherited_context() {
    let mut env = McpEnvContext {
        edda_socket: Some("/tmp/one.sock".into()),
        edda_pane_id: Some("23".into()),
    };
    select_socket(&["--socket".into(), "/tmp/one.sock".into()], &mut env).unwrap();
    assert_eq!(env.edda_pane_id.as_deref(), Some("23"));
    let sock = select_socket(&["--socket".into(), "/tmp/two.sock".into()], &mut env).unwrap();
    assert_eq!(sock, Some("/tmp/two.sock".into()));
    assert_eq!(env, McpEnvContext::default());

    env.edda_pane_id = Some("23".into());
    let sock = select_socket(&["--socket".into(), "/tmp/one.sock".into()], &mut env).unwrap();
    assert_eq!(sock, Some("/tmp/one.sock".into()));
    assert_eq!(env, McpEnvContext::default());
}
