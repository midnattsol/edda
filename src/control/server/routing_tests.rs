use super::*;

#[test]
fn control_router_aggregates_list_and_routes_pane_targeted_requests() {
    let dir = std::env::temp_dir().join(format!("edda-router-test-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
    let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();

    let h1 = std::thread::spawn(move || {
        while let Ok(p) = rx1.recv_blocking() {
            let resp = match p.request {
                ControlRequest::List => ControlResponse::ok(json!({
                    "panes": [{ "pane_id": 1 }],
                    "private_panes": 1,
                })),
                ControlRequest::Read {
                    pane_id: Some(1), ..
                } => ControlResponse::ok(json!({ "pane_id": 1, "text": "from win1" })),
                ControlRequest::Read {
                    pane_id: Some(id), ..
                } => ControlResponse::err(format!("pane {id} not found")),
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    let h2 = std::thread::spawn(move || {
        while let Ok(p) = rx2.recv_blocking() {
            let resp = match p.request {
                ControlRequest::List => ControlResponse::ok(json!({
                    "panes": [{ "pane_id": 2 }],
                    "private_panes": 2,
                })),
                ControlRequest::Read {
                    pane_id: Some(2), ..
                } => ControlResponse::ok(json!({ "pane_id": 2, "text": "from win2" })),
                ControlRequest::Read {
                    pane_id: Some(id), ..
                } => ControlResponse::err(format!("pane {id} not found")),
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
    let srv2 = ControlServer::attach(srv1.shared.clone(), tx2);

    let list = send_request(&dir.join("edda.sock"), &ControlRequest::List).unwrap();
    match list {
        ControlResponse::Ok { data, .. } => {
            assert_eq!(data["panes"].as_array().unwrap().len(), 2);
            assert_eq!(data["private_panes"], 3);
        }
        other => panic!("unexpected list response: {other:?}"),
    }

    let r2 = send_request(
        &dir.join("edda.sock"),
        &ControlRequest::Read {
            pane_id: Some(2),
            lines: 10,
            redact: true,
            cursor: None,
            max_bytes: None,
            forward: false,
        },
    )
    .unwrap();
    match r2 {
        ControlResponse::Ok { data, .. } => assert_eq!(data["text"], "from win2"),
        other => panic!("unexpected read response: {other:?}"),
    }

    // Unregister window 2 and verify List drops to window 1 only.
    drop(srv2);
    let list_after = send_request(&dir.join("edda.sock"), &ControlRequest::List).unwrap();
    match list_after {
        ControlResponse::Ok { data, .. } => {
            assert_eq!(data["panes"].as_array().unwrap().len(), 1);
            assert_eq!(data["private_panes"], 1);
        }
        other => panic!("unexpected list_after: {other:?}"),
    }

    drop(srv1);
    let _ = h1.join();
    let _ = h2.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn control_router_routes_shared_window2_pane_when_window1_uses_shared_grants() {
    let dir = std::env::temp_dir().join(format!("edda-router-shared-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
    let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();

    // Simulate Window 1 owning only pane 1 (unshared) under ControlScope::Shared:
    // foreign pane 2 must return `pane 2 not found` (NOT `is private`), while owned
    // ungranted pane 1 returns `pane 1 is private`.
    let h1 = std::thread::spawn(move || {
        let grants1 = tieline::GrantTable::default();
        let owned1 = 1u64;
        let _ = grants1.scope_for_full("1", tieline::unix_now_secs(), None, None);
        while let Ok(p) = rx1.recv_blocking() {
            let peer = p.peer_pid;
            let resp = match p.request {
                ControlRequest::Read {
                    pane_id: Some(id), ..
                }
                | ControlRequest::Status { pane_id: Some(id) } => {
                    if id != owned1 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else if !grants1
                        .scope_for_full(&id.to_string(), tieline::unix_now_secs(), None, peer)
                        .allows_read()
                    {
                        ControlResponse::err(format!("pane {id} is private"))
                    } else {
                        ControlResponse::ok(json!({ "pane_id": id, "text": "w1" }))
                    }
                }
                ControlRequest::Send { pane_id: id, .. }
                | ControlRequest::ProposeSend { pane_id: id, .. } => {
                    if id != owned1 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else {
                        ControlResponse::err(format!("pane {id} is private"))
                    }
                }
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    // Simulate Window 2 owning pane 2 with a ReadWrite grant.
    let h2 = std::thread::spawn(move || {
        let mut grants2 = tieline::GrantTable::default();
        grants2.set(
            "2".to_owned(),
            tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite),
        );
        let owned2 = 2u64;
        while let Ok(p) = rx2.recv_blocking() {
            let peer = p.peer_pid;
            let resp = match p.request {
                ControlRequest::Read {
                    pane_id: Some(id), ..
                } => {
                    if id != owned2 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else if !grants2
                        .scope_for_full(&id.to_string(), tieline::unix_now_secs(), None, peer)
                        .allows_read()
                    {
                        ControlResponse::err(format!("pane {id} is private"))
                    } else {
                        ControlResponse::ok(json!({ "pane_id": id, "text": "shared win2" }))
                    }
                }
                ControlRequest::Status { pane_id: Some(id) } => {
                    if id != owned2 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else {
                        ControlResponse::ok(json!({ "pane_id": id, "status": "idle", "tail": "" }))
                    }
                }
                ControlRequest::Send { pane_id: id, text } => {
                    if id != owned2 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else if !grants2
                        .scope_for_full(&id.to_string(), tieline::unix_now_secs(), None, peer)
                        .allows_write()
                    {
                        ControlResponse::err(format!("pane {id} is private"))
                    } else {
                        ControlResponse::ok(json!({ "pane_id": id, "bytes": text.len() }))
                    }
                }
                ControlRequest::ProposeSend { pane_id: id, .. } => {
                    if id != owned2 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else {
                        ControlResponse::ok(json!({ "pane_id": id, "proposed": true }))
                    }
                }
                ControlRequest::Notify {
                    pane_id: Some(id), ..
                } => {
                    if id != owned2 {
                        ControlResponse::err(format!("pane {id} not found"))
                    } else {
                        ControlResponse::ok(json!({ "notified": true, "owner": 2 }))
                    }
                }
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
    let srv2 = ControlServer::attach(srv1.shared.clone(), tx2);
    let sock = dir.join("edda.sock");

    // All pane-targeted ops for pane 2 must route past Window 1 to Window 2.
    match send_request(
        &sock,
        &ControlRequest::Read {
            pane_id: Some(2),
            lines: 10,
            redact: true,
            cursor: None,
            max_bytes: None,
            forward: false,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok { data, .. } => assert_eq!(data["text"], "shared win2"),
        other => panic!("expected shared win2 read, got {other:?}"),
    }

    match send_request(
        &sock,
        &ControlRequest::Send {
            pane_id: 2,
            text: "echo ok\r".into(),
        },
    )
    .unwrap()
    {
        ControlResponse::Ok { data, .. } => assert_eq!(data["bytes"], 8),
        other => panic!("expected shared win2 send, got {other:?}"),
    }

    match send_request(
        &sock,
        &ControlRequest::ProposeSend {
            pane_id: 2,
            text: "ls".into(),
            reason: None,
        },
    )
    .unwrap()
    {
        ControlResponse::Ok { data, .. } => assert_eq!(data["proposed"], true),
        other => panic!("expected shared win2 propose, got {other:?}"),
    }

    match send_request(
        &sock,
        &ControlRequest::Notify {
            pane_id: Some(2),
            message: "done".into(),
        },
    )
    .unwrap()
    {
        ControlResponse::Ok { data, .. } => assert_eq!(data["owner"], 2),
        other => panic!("expected shared win2 notify, got {other:?}"),
    }

    // Window 1's ungranted pane 1 still enforces privacy.
    match send_request(
        &sock,
        &ControlRequest::Read {
            pane_id: Some(1),
            lines: 10,
            redact: true,
            cursor: None,
            max_bytes: None,
            forward: false,
        },
    )
    .unwrap()
    {
        ControlResponse::Error { error, .. } => assert!(error.contains("is private")),
        other => panic!("expected pane 1 private error, got {other:?}"),
    }

    drop(srv2);
    drop(srv1);
    let _ = h1.join();
    let _ = h2.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_window_read_without_pane_id_continues_when_window1_returns_not_found() {
    let dir = std::env::temp_dir().join(format!("edda-router-read-none-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
    let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();

    let h1 = std::thread::spawn(move || {
        while let Ok(p) = rx1.recv_blocking() {
            let resp = match p.request {
                ControlRequest::Read { pane_id: None, .. } => {
                    if let Some(&pid) = p.metadata.target_panes.first() {
                        ControlResponse::err(format!("pane {pid} not found"))
                    } else {
                        ControlResponse::err("no active pane")
                    }
                }
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    let h2 = std::thread::spawn(move || {
        while let Ok(p) = rx2.recv_blocking() {
            let resp = match p.request {
                ControlRequest::Read { pane_id: None, .. } => {
                    if p.metadata.target_panes == vec![22] {
                        ControlResponse::ok(json!({ "pane_id": 22, "text": "from win2 via meta" }))
                    } else {
                        ControlResponse::err("pane not found")
                    }
                }
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
    let srv2 = ControlServer::attach(srv1.shared.clone(), tx2);

    let tl_req = tieline::Request::new(
        "read",
        json!({
            "pane_ids": [22],
            "lines": 10,
            "redact": true,
        }),
    )
    .with_id(77);
    let mut session =
        connect_session_retry_eintr(srv1.socket_path(), Duration::from_secs(5)).unwrap();
    let tl_resp = session
        .call_with_events(&tl_req, Duration::from_secs(5), |_| {})
        .unwrap();
    assert!(tl_resp.ok, "expected window 2 read to succeed: {tl_resp:?}");
    assert_eq!(
        tl_resp
            .data
            .as_ref()
            .and_then(|d| d.get("text"))
            .and_then(Value::as_str),
        Some("from win2 via meta")
    );

    drop(session);
    drop(srv2);
    drop(srv1);
    let _ = h1.join();
    let _ = h2.join();
    let _ = std::fs::remove_dir_all(&dir);
}
