#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::thread;

use std::time::Duration;

use serde_json::json;

use super::*;
use crate::control::cli::parse_ctl_request;
use crate::control::protocol::{
    ControlRequest, ControlResponse, PendingControlRequest, edda_manifest,
};
use crate::control::server::{ControlServer, connect_session_retry_eintr, send_request};

#[test]
fn parses_ctl_subcommands() {
    let req = parse_ctl_request(
        "tab",
        &[
            "--group".into(),
            "Agentes".into(),
            "--color".into(),
            "2".into(),
            "--cmd".into(),
            "cargo test".into(),
        ],
    )
    .unwrap();
    assert!(matches!(
        req,
        ControlRequest::SpawnTab {
            group: Some(ref g),
            color: Some(2),
            cmd: Some(ref c),
            share: true,
            ..
        } if g == "Agentes" && c == "cargo test"
    ));

    let read = parse_ctl_request("read", &["42".into(), "--lines".into(), "50".into()]).unwrap();
    assert!(matches!(
        read,
        ControlRequest::Read {
            pane_id: Some(42),
            lines: 50,
            redact: true,
            cursor: None,
            max_bytes: None,
            forward: false,
        }
    ));

    let prop = parse_ctl_request(
        "propose",
        &[
            "7".into(),
            "cargo".into(),
            "test".into(),
            "--reason".into(),
            "Run suite".into(),
        ],
    )
    .unwrap();
    assert!(matches!(
        prop,
        ControlRequest::ProposeSend {
            pane_id: 7,
            ref text,
            reason: Some(ref r),
        } if text == "cargo test" && r == "Run suite"
    ));

    // Out-of-range color, missing args, and escape handling.
    assert!(parse_ctl_request("tab", &["--color".into(), "6".into()]).is_err());
    assert!(parse_ctl_request("notify", &["--pane".into()]).is_err());
    assert!(parse_ctl_request("list", &["extra".into()]).is_err());
    let send = parse_ctl_request("send", &["3".into(), r"echo a\\nb\n".into()]).unwrap();
    assert!(matches!(
        send,
        ControlRequest::Send { pane_id: 3, ref text } if text == "echo a\\nb\n"
    ));
}

#[test]
fn manifest_exposes_propose_and_read_write_effects() {
    let m = edda_manifest(Some("/tmp/ws".to_owned()));
    assert_eq!(m.protocol, "tieline/1");
    let propose = m.ops.iter().find(|o| o.op == "propose_send").unwrap();
    assert_eq!(propose.effective_effect(), tieline::OpEffect::Propose);
    let list = m.ops.iter().find(|o| o.op == "list").unwrap();
    assert_eq!(list.effective_effect(), tieline::OpEffect::ReadOnly);
    let send = m.ops.iter().find(|o| o.op == "send").unwrap();
    assert_eq!(send.effective_effect(), tieline::OpEffect::Write);
}

#[test]
fn unified_tieline_server_supports_discovery_pubsub_progress_and_mcp_bridge() {
    let dir = std::env::temp_dir().join(format!("edda-ctrl-test-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
    let responder = thread::spawn(move || {
        let mut status_polls = 0usize;
        while let Ok(pending) = rx.recv_blocking() {
            let resp = match pending.request {
                ControlRequest::Describe => {
                    let m = edda_manifest(Some("/tmp/demo".to_owned()));
                    ControlResponse::ok(serde_json::to_value(m).unwrap())
                }
                ControlRequest::Status { pane_id } => {
                    status_polls += 1;
                    let st = if status_polls >= 2 { "idle" } else { "working" };
                    ControlResponse::ok(json!({
                        "pane_id": pane_id.unwrap_or(1),
                        "status": st,
                        "tail": format!("poll {status_polls}"),
                    }))
                }
                ControlRequest::List => ControlResponse::ok(json!({
                    "peer_pid": pending.peer_pid,
                })),
                _ => ControlResponse::ok(json!({ "ok": true })),
            };
            let _ = pending.reply.send(resp);
        }
    });

    let server = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
    let sock_path = server.socket_path().to_path_buf();
    let link_path = dir.join("edda.sock");

    #[cfg(unix)]
    {
        // 1. Verify 0600 permissions + atomic symlink + tieline service discovery.
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "control socket must be 0600");
        assert_eq!(std::fs::read_link(&link_path).unwrap(), sock_path);
    }

    let discovered = tieline::discover_services_in(&tieline_dir);
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].tool, "edda");

    // 2. Verify `send_request` (used by `edda ctl`) receives kernel peer_pid.
    let list_resp = send_request(&link_path, &ControlRequest::List).unwrap();
    match list_resp {
        ControlResponse::Ok { data, .. } => {
            assert_eq!(
                data.get("peer_pid").and_then(Value::as_u64),
                Some(std::process::id() as u64)
            );
        }
        ControlResponse::Error { error, .. } => panic!("unexpected error: {error}"),
    }

    // 3. Verify `EventBus` pub-sub fan-out and subscriber_count.
    let mut session = connect_session_retry_eintr(&sock_path, Duration::from_secs(5)).unwrap();
    let sub_id = session.subscribe(&["pane.*"]).unwrap();
    assert!(sub_id > 0);
    assert_eq!(server.subscriber_count(), 1);
    server.sync_event_access(crate::config::ControlScope::All, &Default::default(), None);
    let delivered = server.publish_event("pane.proposal", json!({ "pane_id": 1 }));
    assert_eq!(delivered, 1);
    let frame = session.read_frame().unwrap().unwrap();
    assert!(matches!(
        frame,
        tieline::StreamFrame::Event(ev) if ev.event == "pane.proposal"
    ));

    // 4. Verify `wait` streams live `progress` events before completing.
    let mut saw_progress = false;
    let wait_req = tieline::Request::new(
        "wait",
        json!({ "pane_id": 1, "until": "idle", "timeout_secs": 5 }),
    )
    .with_id(42);
    let wait_resp = session
        .call_with_events(&wait_req, Duration::from_secs(5), |ev| {
            if ev.event == "progress" {
                saw_progress = true;
            }
        })
        .unwrap();
    assert!(wait_resp.ok);
    assert!(saw_progress, "wait should emit at least one progress event");

    // 5. Verify `tieline::mcp_bridge` exposes `tieline_read` / `tieline_write` & enforces redaction.
    let mut hub = tieline::Hub::new();
    assert!(hub.register_socket("edda", sock_path.clone()));
    let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init_out =
        tieline::mcp_bridge::handle_mcp_line(&mut hub, init_line, mcp_authorize).unwrap();
    let init_val: Value = serde_json::from_str(&init_out).unwrap();
    assert!(init_val["result"]["serverInfo"]["name"].is_string());

    let raw_read = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"edda","op":"read","params":{"pane_id":1,"redact":false}}}}"#;
    let raw_out = tieline::mcp_bridge::handle_mcp_line(&mut hub, raw_read, mcp_authorize).unwrap();
    let raw_val: Value = serde_json::from_str(&raw_out).unwrap();
    assert_eq!(raw_val["result"]["isError"], true);

    // Dropping server cleans up socket and symlink.
    drop(session);
    drop(hub);
    drop(server);
    assert!(!sock_path.exists(), "socket should be removed on drop");
    assert!(!link_path.exists(), "symlink should be removed on drop");

    let _ = responder.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifest_includes_color_and_share_for_spawn_tab_and_split() {
    let m = edda_manifest(None);
    let spawn_tab = m.ops.iter().find(|o| o.op == "spawn_tab").unwrap();
    let tab_props = spawn_tab
        .params_schema
        .as_ref()
        .and_then(|s| s.get("properties"))
        .unwrap();
    assert!(tab_props.get("color").is_some(), "spawn_tab missing color");
    assert!(tab_props.get("share").is_some(), "spawn_tab missing share");

    let spawn_split = m.ops.iter().find(|o| o.op == "spawn_split").unwrap();
    let split_props = spawn_split
        .params_schema
        .as_ref()
        .and_then(|s| s.get("properties"))
        .unwrap();
    assert!(
        split_props.get("share").is_some(),
        "spawn_split missing share"
    );
}

#[cfg(unix)]
#[test]
fn dropping_second_control_server_keeps_edda_symlink_reaching_first() {
    let dir = std::env::temp_dir().join(format!("edda-ctrl-multi-test-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
    let r1 = thread::spawn(move || {
        while let Ok(pending) = rx1.recv_blocking() {
            let _ = pending
                .reply
                .send(ControlResponse::ok(json!({ "server": 1 })));
        }
    });

    let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();
    let r2 = thread::spawn(move || {
        while let Ok(pending) = rx2.recv_blocking() {
            let _ = pending
                .reply
                .send(ControlResponse::ok(json!({ "server": 2 })));
        }
    });

    let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
    let srv2 = ControlServer::start_in_dir(&dir, &tieline_dir, tx2).unwrap();
    let link_path = dir.join("edda.sock");

    match send_request(&link_path, &ControlRequest::List).unwrap() {
        ControlResponse::Ok { data, .. } => assert_eq!(data["server"], 2),
        other => panic!("expected server 2 ok, got {other:?}"),
    }

    // Drop the second server; `edda.sock` must be repaired to still reach the first server.
    drop(srv2);
    assert!(
        link_path.exists(),
        "edda.sock should remain alive for surviving server"
    );
    match send_request(&link_path, &ControlRequest::List).unwrap() {
        ControlResponse::Ok { data, .. } => assert_eq!(data["server"], 1),
        other => panic!("expected server 1 ok after srv2 drop, got {other:?}"),
    }

    drop(srv1);
    assert!(
        !link_path.exists(),
        "edda.sock should be removed after last server drops"
    );
    let _ = r1.join();
    let _ = r2.join();
    let _ = std::fs::remove_dir_all(&dir);
}
