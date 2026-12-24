use super::*;

#[test]
fn spawn_reports_a_lost_reply_after_submission() {
    let (client, mut server) = UnixStream::pair().unwrap();
    let peer = thread::spawn(move || {
        let Frame::Json(raw) = read_frame(&mut server).unwrap() else {
            panic!("expected spawn request");
        };
        assert!(matches!(
            serde_json::from_slice(&raw),
            Ok(ClientReq::Spawn { .. })
        ));
        // Simulate disconnect after accepting the request.
    });
    let request = ClientReq::Spawn {
        cwd: std::env::temp_dir(),
        cols: 80,
        rows: 24,
        width_px: 640,
        height_px: 384,
        direct_command: true,
        program: "/bin/true".into(),
        args: vec![],
        env: vec![],
        protection_override: Default::default(),
        protection_origin: Default::default(),
        effective_protected: false,
        coverage: None,
        session_id: None,
        sandbox_policy: None,
        launch_target: None,
    };
    assert!(crate::client::submit_spawn(client, &request).is_err());
    peer.join().unwrap();
}

#[test]
fn daemon_spawn_detach_reattach_replays_output_and_kills_cleanly() {
    let (_profile, sock) = start_test_daemon("lifecycle", Some(Duration::from_secs(3600)));

    let mut s1 = UnixStream::connect(&sock).unwrap();
    let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));
    write_json(
        &mut s1,
        &ClientReq::Spawn {
            cwd: std::env::temp_dir(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf 'EDDA_DAEMON_ALIVE\\n'; sleep 5".to_owned(),
            ],
            env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: false,
            coverage: None,
            session_id: None,
            sandbox_policy: None,
            launch_target: None,
        },
    )
    .unwrap();

    let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
        panic!("expected Attached json");
    };
    let DaemonResp::Attached { id, alive, .. } = serde_json::from_slice(&raw).unwrap() else {
        panic!("expected Attached");
    };
    assert!(alive);

    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("EDDA_DAEMON_ALIVE") {
        if let Frame::Data(chunk) = read_frame(&mut s1).unwrap() {
            seen.extend_from_slice(&chunk);
        }
    }

    write_json(&mut s1, &ClientReq::Detach { id }).unwrap();
    wait_for_ok(&mut s1);
    drop(s1);

    let mut s2 = UnixStream::connect(&sock).unwrap();
    let _ = s2.set_read_timeout(Some(Duration::from_secs(3)));
    let attach_req = ClientReq::Attach {
        shared: false,
        id,
        cols: 80,
        rows: 24,
        width_px: 640,
        height_px: 384,
    };
    write_json(&mut s2, &attach_req).unwrap();

    let Frame::Json(raw2) = read_frame(&mut s2).unwrap() else {
        panic!("expected Attached json on reattach");
    };
    let DaemonResp::Attached {
        alive: alive2,
        direct_command: true,
        replay_len,
        ..
    } = serde_json::from_slice(&raw2).unwrap()
    else {
        panic!("expected Attached on reattach");
    };
    assert!(alive2 && replay_len > 0);
    let Frame::Data(replay) = read_frame(&mut s2).unwrap() else {
        panic!("expected replay data frame");
    };
    assert!(String::from_utf8_lossy(&replay).contains("EDDA_DAEMON_ALIVE"));

    write_json(&mut s2, &ClientReq::Kill { id }).unwrap();
    wait_for_ok(&mut s2);
    drop(s2);

    let mut s3 = UnixStream::connect(&sock).unwrap();
    let _ = s3.set_read_timeout(Some(Duration::from_secs(2)));
    write_json(&mut s3, &attach_req).unwrap();
    let Frame::Json(raw3) = read_frame(&mut s3).unwrap() else {
        panic!("expected Error json after kill");
    };
    assert!(matches!(
        serde_json::from_slice(&raw3).unwrap(),
        DaemonResp::Error { .. }
    ));

    // Shutdown daemon cleanly
    let mut s4 = UnixStream::connect(&sock).unwrap();
    let _ = write_json(&mut s4, &ClientReq::Shutdown);
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn daemon_reaps_detached_pane_after_ttl_expires() {
    let (_profile, sock) = start_test_daemon("ttl", Some(Duration::from_millis(120)));

    let mut s1 = UnixStream::connect(&sock).unwrap();
    let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));
    write_json(
        &mut s1,
        &ClientReq::Spawn {
            cwd: std::env::temp_dir(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "sleep 10".to_owned()],
            env: vec![],
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: false,
            coverage: None,
            session_id: None,
            sandbox_policy: None,
            launch_target: None,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
        panic!("expected Attached");
    };
    let DaemonResp::Attached { id, .. } = serde_json::from_slice(&raw).unwrap() else {
        panic!("expected Attached");
    };

    // Detach -> TTL clock starts ticking
    write_json(&mut s1, &ClientReq::Detach { id }).unwrap();
    wait_for_ok(&mut s1);
    drop(s1);

    // Wait for TTL (120ms) + poll tick (up to 1s) to reap the detached pane
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut reaped = false;
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(150));
        if let Ok(mut s2) = UnixStream::connect(&sock) {
            let _ = s2.set_read_timeout(Some(Duration::from_secs(1)));
            if write_json(&mut s2, &ClientReq::List).is_ok()
                && let Ok(Frame::Json(raw_list)) = read_frame(&mut s2)
                && let Ok(DaemonResp::PaneList { panes }) = serde_json::from_slice(&raw_list)
                && panes.is_empty()
            {
                reaped = true;
                break;
            }
        }
    }
    assert!(reaped, "detached pane must be reaped after TTL expires");

    if let Ok(mut s3) = UnixStream::connect(&sock) {
        let _ = write_json(&mut s3, &ClientReq::Shutdown);
    }
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn detached_termination_respects_reattachment_and_process_identity() {
    let (_profile, sock) = start_test_daemon("filtered", None);
    let mut session = UnixStream::connect(&sock).unwrap();
    write_json(
        &mut session,
        &ClientReq::Spawn {
            cwd: std::env::temp_dir(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "sleep 10".into()],
            env: vec![],
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: false,
            coverage: None,
            session_id: None,
            sandbox_policy: None,
            launch_target: None,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut session).unwrap() else {
        panic!("no session")
    };
    let DaemonResp::Attached { id, shell_pid, .. } = serde_json::from_slice(&raw).unwrap() else {
        panic!("not attached")
    };
    let terminate = |shell_pid| {
        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write_json(&mut client, &ClientReq::KillDetached { id, shell_pid }).unwrap();
        let Frame::Json(raw) = read_frame(&mut client).unwrap() else {
            panic!("no reply")
        };
        serde_json::from_slice::<DaemonResp>(&raw).unwrap()
    };
    assert!(matches!(terminate(shell_pid), DaemonResp::Error { .. }));
    write_json(&mut session, &ClientReq::Detach { id }).unwrap();
    wait_for_ok(&mut session);
    assert!(matches!(terminate(Some(0)), DaemonResp::Error { .. }));
    assert!(matches!(terminate(shell_pid), DaemonResp::Ok));
    assert!(matches!(terminate(shell_pid), DaemonResp::Error { .. }));
    let mut client = UnixStream::connect(&sock).unwrap();
    write_json(&mut client, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut client);
}

#[test]
fn large_paste_is_split_into_valid_frames_without_losing_bytes() {
    use crate::client::DaemonPtyWriter;
    use crate::protocol::MAX_FRAME_LEN;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    let (a, mut b) = UnixStream::pair().unwrap();
    let mut writer = DaemonPtyWriter::new(Arc::new(Mutex::new(a)));
    let send = thread::spawn(move || {
        let mut bytes = vec![b'x'; MAX_FRAME_LEN + 6];
        bytes[MAX_FRAME_LEN..].copy_from_slice(b"\x1b[201~");
        writer.write_all(&bytes).unwrap();
        writer.write_all(b"next").unwrap();
    });
    assert_eq!(
        read_frame(&mut b).unwrap(),
        Frame::Data(vec![b'x'; MAX_FRAME_LEN])
    );
    assert_eq!(
        read_frame(&mut b).unwrap(),
        Frame::Data(b"\x1b[201~".to_vec())
    );
    assert_eq!(read_frame(&mut b).unwrap(), Frame::Data(b"next".to_vec()));
    send.join().unwrap();
}

#[test]
fn immediate_exit_delivers_handshake_then_output_then_exit() {
    let (_profile, sock) = start_test_daemon("immediate", None);
    let mut stream = UnixStream::connect(&sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let spawn = ClientReq::Spawn {
        cwd: std::env::temp_dir(),
        cols: 80,
        rows: 24,
        width_px: 640,
        height_px: 384,
        direct_command: true,
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "printf first".into()],
        env: vec![],
        protection_override: Default::default(),
        protection_origin: Default::default(),
        effective_protected: false,
        coverage: None,
        session_id: None,
        sandbox_policy: None,
        launch_target: None,
    };
    for _ in 0..10 {
        write_json(&mut stream, &spawn).unwrap();
        let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
            panic!("missing handshake")
        };
        let DaemonResp::Attached { id, .. } = serde_json::from_slice(&raw).unwrap() else {
            panic!("expected Attached");
        };
        let mut output = Vec::new();
        loop {
            match read_frame(&mut stream).unwrap() {
                Frame::Data(bytes) => output.extend(bytes),
                Frame::Json(raw) => {
                    assert!(matches!(serde_json::from_slice(&raw).unwrap(),
                        DaemonResp::Exited { id: exited } if exited == id));
                    break;
                }
                Frame::Resize { .. } => panic!("unexpected resize"),
            }
        }
        assert_eq!(output, b"first");
    }
    write_json(&mut stream, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut stream);
}

#[test]
fn reconnect_during_output_receives_each_byte_once() {
    let (_profile, sock) = start_test_daemon("live-replay", None);
    let mut first = UnixStream::connect(&sock).unwrap();
    let mut second = UnixStream::connect(&sock).unwrap();
    for stream in [&first, &second] {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    write_json(&mut first, &ClientReq::Spawn {
        cwd: std::env::temp_dir(),
        cols: 80, rows: 24, width_px: 640, height_px: 384,
        direct_command: true,
        program: "/bin/sh".into(),
        args: vec!["-c".into(),
            "printf start; i=0; while [ $i -lt 10000 ]; do printf '%05d' $i; i=$((i+1)); done; read done; printf end".into()],
        env: vec![],
        protection_override: Default::default(),
        protection_origin: Default::default(),
        effective_protected: false,
        coverage: None,
        session_id: None,
        sandbox_policy: None,
        launch_target: None,
    }).unwrap();
    let Frame::Json(raw) = read_frame(&mut first).unwrap() else {
        panic!("missing handshake")
    };
    let DaemonResp::Attached { id, .. } = serde_json::from_slice(&raw).unwrap() else {
        panic!("expected Attached");
    };
    assert!(matches!(read_frame(&mut first).unwrap(), Frame::Data(_)));
    let drain = thread::spawn(
        move || {
            while let Ok(Frame::Data(_)) = read_frame(&mut first) {}
        },
    );
    write_json(
        &mut second,
        &ClientReq::Attach {
            shared: true,
            id,
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut second).unwrap() else {
        panic!("missing handshake")
    };
    assert!(matches!(
        serde_json::from_slice(&raw).unwrap(),
        DaemonResp::Attached { alive: true, .. }
    ));
    crate::protocol::write_data(&mut second, b"\n").unwrap();
    let mut output = Vec::new();
    while let Frame::Data(bytes) = read_frame(&mut second).unwrap() {
        output.extend(bytes);
    }
    drain.join().unwrap();
    output.retain(|b| !matches!(b, b'\r' | b'\n'));
    let expected = (0..10000).map(|i| format!("{i:05}")).collect::<String>();
    assert_eq!(output.len(), expected.len() + 8);
    assert_eq!(output, format!("start{expected}end").as_bytes());
    write_json(&mut second, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut second);
}
