use super::attach::finish_attach;
use super::*;
#[cfg(test)]
mod control_reply_tests {
    use super::*;

    #[test]
    fn shutdown_requires_a_positive_acknowledgement() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_json(
            &mut server,
            &DaemonResp::Error {
                message: "timeout".into(),
            },
        )
        .unwrap();
        assert_eq!(
            expect_ok(&mut client, &ClientReq::Shutdown).unwrap_err(),
            "timeout"
        );
        write_json(&mut server, &DaemonResp::Ok).unwrap();
        assert!(expect_ok(&mut client, &ClientReq::Shutdown).is_ok());
        drop(server);
        assert!(expect_ok(&mut client, &ClientReq::Shutdown).is_err());
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;
    use serde_json::json;

    fn stub(pong: serde_json::Value, expect_list: bool) -> (UnixStream, thread::JoinHandle<()>) {
        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || {
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let Frame::Json(raw) = read_frame(&mut server).unwrap() else {
                panic!()
            };
            assert!(matches!(serde_json::from_slice(&raw), Ok(ClientReq::Ping)));
            write_json(&mut server, &pong).unwrap();
            if expect_list {
                let Frame::Json(raw) = read_frame(&mut server).unwrap() else {
                    panic!()
                };
                assert!(matches!(serde_json::from_slice(&raw), Ok(ClientReq::List)));
                write_json(
                    &mut server,
                    &json!({
                        "op":"pane_list", "panes":[{"id":3,"alive":true,"shell_pid":123}]
                    }),
                )
                .unwrap();
            }
            // In particular, never send Kill or Shutdown as a fallback.
            assert_eq!(
                read_frame(&mut server).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        });
        (client, peer)
    }

    #[test]
    fn legacy_inventory_never_treats_unknown_clients_as_zero() {
        let (mut stream, peer) = stub(json!({"op":"pong","version":1,"pid":42}), true);
        let (status, panes) = inventory_on(&mut stream);
        assert_eq!(status, DaemonStatus::UnknownAttachments);
        assert!(!status.can_terminate());
        assert!(panes.is_empty());
        drop(stream);
        peer.join().unwrap();
    }

    #[test]
    fn incompatible_protocol_stops_before_list() {
        let (mut stream, peer) = stub(json!({"op":"pong","version":999,"pid":42}), false);
        assert_eq!(inventory_on(&mut stream).0, DaemonStatus::Incompatible);
        drop(stream);
        peer.join().unwrap();
    }

    #[test]
    fn newer_daemon_and_unknown_features_are_left_alone() {
        let mut info = DaemonInfo::current();
        info.app_version = "999.0.0".into();
        info.capabilities = vec![RETIRE_WHEN_IDLE.into(), "future_feature".into()];
        let (mut stream, peer) = stub(json!({"op":"pong","version":1,"pid":42,"info":info}), false);
        assert_eq!(negotiate(&mut stream), Ok(DaemonStatus::Limited));
        drop(stream);
        peer.join().unwrap();
    }

    #[test]
    fn send_daemon_resize_shuts_down_stream_on_write_error() {
        use std::io::Read;

        let (client, mut peer) = UnixStream::pair().unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let shared = Arc::new(Mutex::new(client));
        {
            let mut guard = shared.lock().unwrap();
            let chunk = [b'x'; 32 * 1024];
            while guard.write(&chunk).is_ok() {}
        }

        // Write fails with WouldBlock/TimedOut; must shut down the socket to avoid partial frames.
        send_daemon_resize(&shared, 120, 40, 960, 640);

        let mut sink = Vec::new();
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        peer.read_to_end(&mut sink).unwrap();
        assert!(write_data(&mut *shared.lock().unwrap(), b"after").is_err());
    }
}

#[test]
fn attach_counts_live_bytes_coalesced_with_history() {
    let (client, mut server) = UnixStream::pair().unwrap();
    write_json(
        &mut server,
        &DaemonResp::Attached {
            id: 1,
            shell_pid: None,
            profile: None,
            direct_command: false,
            alive: true,
            device_replies: true,
            replay_len: 3,
            replay_end: Some(100),
            protection_override: ProtectionOverride::Inherit,
            protection_origin: ProtectionOrigin::None,
            effective_protected: false,
            coverage: None,
            session_id: None,
            sandbox_applied: None,
            process_registration: None,
        },
    )
    .unwrap();
    write_data(&mut server, b"oldlive").unwrap();
    let attached = finish_attach(client).unwrap();
    assert_eq!(attached.replay, b"oldlive");
    assert_eq!(attached.replay_end, Some(104));
}

#[test]
fn protection_metadata_negotiates_cleanly_and_handles_legacy_daemons() {
    use crate::protocol::{CAP_PROTECTION_METADATA, DaemonInfo};
    use serde_json::json;

    // 1. Current DaemonInfo advertises CAP_PROTECTION_METADATA.
    let info = DaemonInfo::current();
    assert!(
        info.capabilities
            .iter()
            .any(|c| c == CAP_PROTECTION_METADATA)
    );

    // 2. Legacy DaemonResp::Attached missing new protection fields deserializes with defaults.
    let legacy_attached_json = json!({
        "op": "attached",
        "id": 7,
        "profile": "demo",
        "shell_pid": 1234,
        "alive": true,
        "direct_command": false,
        "device_replies": true,
        "replay_len": 0,
        "replay_end": 0
    });
    let parsed: DaemonResp = serde_json::from_value(legacy_attached_json).unwrap();
    assert!(matches!(
        parsed,
        DaemonResp::Attached {
            id: 7,
            protection_override: ProtectionOverride::Inherit,
            protection_origin: ProtectionOrigin::None,
            effective_protected: false,
            ..
        }
    ));

    // 3. SetProtection skips RPC cleanly against a daemon that lacks CAP_PROTECTION_METADATA.
    let dir = std::env::temp_dir().join(format!("edda-daemon-legacy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("daemon.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let Frame::Json(raw) = read_frame(&mut s).unwrap() else {
            panic!("expected Ping");
        };
        assert!(matches!(serde_json::from_slice(&raw), Ok(ClientReq::Ping)));
        write_json(
            &mut s,
            &DaemonResp::Pong {
                version: PROTOCOL_VERSION,
                pid: 9999,
                info: Some(DaemonInfo {
                    app_version: edda_platform::AppBuild::current().version.into(),
                    build_id: edda_platform::AppBuild::current().build_id.into(),
                    capabilities: vec!["replay_offsets".to_owned()],
                }),
                retiring: false,
            },
        )
        .unwrap();
        // Legacy peer should NOT receive SetProtection and will see EOF cleanly.
        assert!(read_frame(&mut s).is_err());
    });
    assert!(
        set_pane_protection_on_socket(
            &sock,
            7,
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            true,
        )
        .is_ok()
    );
    peer.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
