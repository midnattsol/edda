use super::*;

#[test]
fn ensure_secure_runtime_dir_creates_0700_and_rejects_symlinks() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = std::env::temp_dir().join(format!("edda-ctrl-dir-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let runtime = root.join("edda-runtime");
    ensure_secure_runtime_dir(&runtime).unwrap();
    let meta = std::fs::symlink_metadata(&runtime).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);

    // Tightens overly permissive existing dir back to 0700.
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    ensure_secure_runtime_dir(&runtime).unwrap();
    let meta2 = std::fs::symlink_metadata(&runtime).unwrap();
    assert_eq!(meta2.permissions().mode() & 0o777, 0o700);

    // Rejects symlinks to prevent /tmp symlink attacks.
    let link = root.join("symlink-runtime");
    std::os::unix::fs::symlink(&runtime, &link).unwrap();
    assert!(ensure_secure_runtime_dir(&link).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wait_confirmed_pending_id_wakes_immediately_on_approval_or_denial() {
    let dir = std::env::temp_dir().join(format!("edda-wait-confirm-{}", std::process::id()));
    let tieline_dir = dir.join("tieline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
    let responder = std::thread::spawn(move || {
        while let Ok(p) = rx.recv_blocking() {
            let resp = match p.request {
                ControlRequest::Send { pane_id: 7, .. } => {
                    ControlResponse::requires_confirmation_with_pending(
                        "confirm needed",
                        "pending-ctrl-1",
                    )
                }
                _ => ControlResponse::ok(json!({})),
            };
            let _ = p.reply.send(resp);
        }
    });

    let srv = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
    let sock = dir.join("edda.sock");

    // 1. Register pending confirmation and verify send_request preserves pending_id + RequiresConfirmation.
    let pid1 = srv.register_pending_confirmation("send to pane 7", Duration::from_secs(30));
    assert_eq!(pid1, "pending-ctrl-1");
    let snapshot = srv.shared.pending_confirmation_status(&pid1).unwrap();
    assert!(snapshot.resolution.is_none());
    let r = send_request(
        &sock,
        &ControlRequest::Send {
            pane_id: 7,
            text: "echo hi".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(r.error_code(), Some(ControlErrorCode::RequiresConfirmation));
    assert_eq!(r.pending_id(), Some("pending-ctrl-1"));

    // 2. Spawn resolver thread that approves after a brief delay; Wait must resolve immediately.
    let shared = Arc::clone(&srv.shared);
    let resolver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        let ok = shared.pending_confirms.lock().unwrap().resolve(
            "pending-ctrl-1",
            ControlConfirmResolution::Approved,
            Some("approved by human".to_owned()),
            Instant::now(),
        );
        assert!(ok);
        shared.notify_state_changed();
    });

    let wait_resp = send_request(
        &sock,
        &ControlRequest::Wait {
            after_turn: None,
            pane_id: None,
            until: "confirmed:pending-ctrl-1".to_owned(),
            timeout_secs: 5,
        },
    )
    .unwrap();
    match wait_resp {
        ControlResponse::Ok { data, .. } => {
            assert_eq!(data["matched"], true);
            assert_eq!(data["status"], "confirmed");
            assert_eq!(data["outcome"], "approved");
            assert_eq!(data["pending_id"], "pending-ctrl-1");
        }
        other => panic!("expected confirmed Ok response, got {other:?}"),
    }
    let _ = resolver.join();

    // 3. Denied pending confirmation surfaces ProtectedDenied, unknown surfaces NotFound.
    let pid2 = srv.register_pending_confirmation("blocked op", Duration::from_secs(30));
    assert!(srv.resolve_pending_confirmation(
        &pid2,
        ControlConfirmResolution::Denied,
        Some("denied by user".to_owned())
    ));
    let denied_wait = send_request(
        &sock,
        &ControlRequest::Wait {
            after_turn: None,
            pane_id: None,
            until: format!("confirmed:{pid2}"),
            timeout_secs: 2,
        },
    )
    .unwrap();
    assert_eq!(
        denied_wait.error_code(),
        Some(ControlErrorCode::ProtectedDenied)
    );

    let missing_wait = send_request(
        &sock,
        &ControlRequest::Wait {
            after_turn: None,
            pane_id: None,
            until: "confirmed:does-not-exist".to_owned(),
            timeout_secs: 2,
        },
    )
    .unwrap();
    assert_eq!(missing_wait.error_code(), Some(ControlErrorCode::NotFound));

    drop(srv);
    let _ = responder.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pane_events_filter_live_and_replay_across_grant_changes() {
    use crate::ControlScope;
    use tieline::{CapabilityScope::ReadOnly, Grant, GrantTable};
    let dir = std::env::temp_dir().join(format!("edda-replay-{}", std::process::id()));
    ensure_secure_runtime_dir(&dir).unwrap();
    let (tx, _rx) = async_channel::unbounded();
    let srv = ControlServer::start_in_dir(&dir, &dir.join("tieline"), tx.clone()).unwrap();
    let other = ControlServer::attach(srv.shared.clone(), tx);
    let open = || connect_session_retry_eintr(srv.socket_path(), Duration::from_secs(3)).unwrap();
    let mut grants = GrantTable::default();
    grants.set("1", Grant::permanent(ReadOnly));
    grants.set("2", Grant::permanent(ReadOnly).with_pid(u32::MAX));
    grants.set("3", Grant::with_ttl_secs(ReadOnly, 0));
    srv.sync_event_access(ControlScope::Shared, &grants, None);
    other.sync_event_access(ControlScope::None, &grants, None);
    let mut live = open();
    let sub = live.subscribe_from(&["*"], 0, None, None).unwrap();
    assert_eq!(sub.replayed, 0);
    let emit = |id: u64| {
        srv.publish_event(
            "pane.proposal",
            json!({
                "pane_id": id, "text": "sk-abcdefghijklmnopqrstuvwxyz"
            }),
        )
    };
    assert_eq!(other.publish_event("pane.failed", json!({"pane_id":1})), 0);
    for id in [2, 3, 4] {
        assert_eq!(emit(id), 0);
    }
    assert_eq!(emit(1), 1);
    let first = live.read_event().unwrap().unwrap();
    assert_eq!(first.data["text"], "[REDACTED_API_KEY]");
    assert_eq!(first.data["pane_id"], 1);
    grants.revoke("1");
    srv.sync_event_access(ControlScope::Shared, &grants, Some(1));
    assert_eq!(emit(1), 0);
    drop(live);
    grants.set("1", Grant::permanent(ReadOnly));
    srv.sync_event_access(ControlScope::Shared, &grants, Some(1));
    emit(1);
    let mut resumed = open();
    let replay = resumed
        .subscribe_from(&["pane.*"], 0, Some(&sub.epoch), None)
        .unwrap();
    assert_eq!(replay.replayed, 1);
    let last = resumed.read_event().unwrap().unwrap();
    assert_eq!(last.seq, Some(replay.head));
    assert_eq!(last.data["text"], "[REDACTED_API_KEY]");
    assert!(
        open()
            .subscribe_from(&["*"], 0, Some("stale"), None)
            .is_err()
    );
    assert_eq!(
        open()
            .subscribe_from(&["*"], replay.head, Some(&sub.epoch), None)
            .unwrap()
            .replayed,
        0
    );
    // A local restriction still applies to an otherwise globally open window.
    srv.sync_restricted_access(
        ControlScope::All,
        &grants,
        Some(3),
        HashMap::from([(3, (true, None)), (1, (false, None))]),
    );
    assert_eq!(emit(3), 0);
    assert_eq!(emit(1), 0);
    assert_eq!(emit(4), 1);
    drop(resumed);
    for _ in 0..257 {
        srv.publish_event("pane.done", json!({"pane_id":1}));
    }
    assert!(
        open()
            .subscribe_from(&["*"], replay.head, Some(&sub.epoch), None)
            .is_err()
    );
    drop(other);
    drop(srv);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn wire_keys_and_forward_mode_reach_dispatch_and_wait_cancels() {
    let dir = std::env::temp_dir().join(format!("edda-retry-{}", std::process::id()));
    ensure_secure_runtime_dir(&dir).unwrap();
    let (tx, rx) = async_channel::unbounded();
    let srv = ControlServer::start_in_dir(&dir, &dir.join("tieline"), tx).unwrap();
    let client = tieline::Client::new(srv.socket_path());
    std::thread::scope(|scope| {
        let handler = scope.spawn(|| {
            while let Ok(pending) = rx.recv_blocking() {
                let data = match pending.request {
                    ControlRequest::Status { .. } => json!({"status":"working","tail":"same"}),
                    ControlRequest::Read { forward, .. } => json!({"forward":forward}),
                    _ => json!({"retry": pending.metadata.retry_key}),
                };
                let _ = pending.reply.send(ControlResponse::ok(data));
            }
        });
        for (op, params) in [
            ("send", json!({"pane_id":1,"text":"hello"})),
            ("propose_send", json!({"pane_id":1,"text":"hello"})),
            ("spawn_tab", json!({})),
            ("spawn_split", json!({"axis":"right","pane_id":1})),
        ] {
            let req = tieline::Request::new(op, params).with_idempotency_key("key");
            let resp = client.call(&req).unwrap();
            assert_eq!(resp.data.unwrap()["retry"], "key");
        }
        let req = tieline::Request::new("read", json!({"pane_id":1,"direction":"forward"}));
        assert_eq!(client.call(&req).unwrap().data.unwrap()["forward"], true);
        let mut session =
            connect_session_retry_eintr(srv.socket_path(), Duration::from_secs(3)).unwrap();
        let req = tieline::Request::new("wait", json!({"pane_id":1,"timeout_secs":10})).with_id(88);
        let mut sent = false;
        let response = session
            .call_with_events(&req, Duration::from_secs(3), |event| {
                if !sent && event.event == "progress" {
                    assert!(client.cancel(88).unwrap().ok);
                    sent = true;
                }
            })
            .unwrap();
        assert!(sent);
        assert_eq!(response.error.unwrap().code, tieline::ErrorCode::Cancelled);
        rx.close();
        handler.join().unwrap();
    });
    drop(srv);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn startup_skips_occupied_names_and_preserves_existing_files_on_failure_and_drop() {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, symlink};
    use std::os::unix::net::UnixListener;

    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("edda-occupied-{pid}"));
    let sockets = dir.join("tieline");
    ensure_secure_runtime_dir(&dir).unwrap();
    ensure_secure_runtime_dir(&sockets).unwrap();
    let alias = dir.join("edda.sock");
    let primary = sockets.join(format!("edda-{pid}.sock"));
    let other = sockets.join(format!("edda-0{pid}.sock"));
    let dangling = sockets.join(format!("edda-00{pid}.sock"));
    drop(UnixListener::bind(&primary).unwrap());
    let _listener = UnixListener::bind(&other).unwrap();
    symlink("missing", &dangling).unwrap();
    let (tx, _rx) = async_channel::unbounded();
    fs::write(&alias, "preserve this").unwrap();
    assert!(ControlServer::start_in_dir(&dir, &sockets, tx.clone()).is_err());
    assert_eq!(fs::read_to_string(&alias).unwrap(), "preserve this");

    fs::remove_file(&alias).unwrap();
    let server = ControlServer::start_in_dir(&dir, &sockets, tx).unwrap();
    assert_eq!(fs::read_link(&alias).unwrap(), server.socket_path());
    assert!(
        tieline::discover_services_in(&sockets)
            .iter()
            .any(|entry| entry.socket_path == server.socket_path()
                && entry.tool == "edda"
                && entry.pid == Some(pid))
    );
    fs::remove_file(&alias).unwrap();
    fs::write(&alias, "new file").unwrap();
    drop(server);
    assert_eq!(fs::read_to_string(&alias).unwrap(), "new file");
    assert!(primary.symlink_metadata().unwrap().file_type().is_socket());
    assert_eq!(dangling.read_link().unwrap(), Path::new("missing"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn confirmation_outcomes_are_final_even_when_a_late_response_arrives() {
    use crate::ControlConfirmResolution::{Approved, Denied, Expired};
    let now = Instant::now();
    let later = now + Duration::from_secs(2);
    let mut registry = PendingConfirmRegistry::default();
    let first = registry.register("user decision", Duration::from_secs(60), now);
    assert!(registry.resolve(&first, Denied, Some("declined".to_owned()), now));
    assert!(!registry.resolve(&first, Approved, None, later));
    let snapshot = registry.snapshot(&first, later).unwrap();
    assert_eq!(snapshot.resolution, Some(Denied));
    assert_eq!(snapshot.detail.as_deref(), Some("declined"));

    let second = registry.register("expiring", Duration::from_secs(1), now);
    assert!(!registry.resolve(&second, Approved, None, later));
    assert_eq!(
        registry.snapshot(&second, later).unwrap().resolution,
        Some(Expired)
    );
}
