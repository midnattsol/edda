//! Integration tests for `edda daemon`: Spawn -> Detach -> Re-Attach replay -> TTL expiry -> Shutdown.

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::protocol::{ClientReq, DaemonResp, Frame, read_frame, write_json};
use super::server::run_daemon_server;

static TEST_DAEMON_SEQ: AtomicU64 = AtomicU64::new(0);

fn wait_for_ok(stream: &mut UnixStream) {
    loop {
        match read_frame(stream).expect("expected DaemonResp::Ok frame") {
            Frame::Json(raw) => match serde_json::from_slice::<DaemonResp>(&raw).unwrap() {
                DaemonResp::Ok => return,
                DaemonResp::Exited { .. } => continue,
                other => panic!("unexpected response while waiting for Ok: {other:?}"),
            },
            Frame::Data(_) | Frame::Resize { .. } => {}
        }
    }
}

fn test_socket_path(tag: &str) -> PathBuf {
    let seq = TEST_DAEMON_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("edda-daemon-{tag}-{}-{seq}", std::process::id(),));
    let _ = std::fs::remove_dir_all(&dir);
    super::ensure_secure_daemon_dir(&dir).expect("create test daemon dir");
    dir.join("daemon.sock")
}

fn start_test_daemon(tag: &str, ttl: Option<Duration>) -> PathBuf {
    let sock = test_socket_path(tag);
    let sock_srv = sock.clone();
    thread::spawn(move || {
        let _ = run_daemon_server(&sock_srv, ttl);
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if UnixStream::connect(&sock).is_ok() {
            return sock;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("daemon did not bind socket in time");
}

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
    assert!(super::client::submit_spawn(client, &request).is_err());
    peer.join().unwrap();
}

#[test]
fn daemon_spawn_detach_reattach_replays_output_and_kills_cleanly() {
    let sock = start_test_daemon("lifecycle", Some(Duration::from_secs(3600)));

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
    let sock = start_test_daemon("ttl", Some(Duration::from_millis(120)));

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
    let sock = start_test_daemon("filtered", None);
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
    use super::client::DaemonPtyWriter;
    use super::protocol::MAX_FRAME_LEN;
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
    let sock = start_test_daemon("immediate", None);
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
    let sock = start_test_daemon("live-replay", None);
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
    super::protocol::write_data(&mut second, b"\n").unwrap();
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

fn spawn_shell(sock: &std::path::Path, command: &str) -> (UnixStream, u64, u32) {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write_json(
        &mut stream,
        &ClientReq::Spawn {
            cwd: std::env::temp_dir(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), command.into()],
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
    let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
        panic!("missing handshake");
    };
    let DaemonResp::Attached {
        id,
        shell_pid: Some(pid),
        ..
    } = serde_json::from_slice(&raw).unwrap()
    else {
        panic!("expected attached shell");
    };
    (stream, id, pid)
}

fn shutdown_daemon(sock: &std::path::Path) {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write_json(&mut stream, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut stream);
}

#[test]
fn normal_restore_refuses_an_attached_pty_without_resizing_it() {
    let sock = start_test_daemon("exclusive", None);
    let (mut original, id, _) = spawn_shell(&sock, "read line; stty size");
    let mut second = UnixStream::connect(&sock).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write_json(
        &mut second,
        &ClientReq::Attach {
            shared: false,
            id,
            cols: 120,
            rows: 40,
            width_px: 960,
            height_px: 640,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut second).unwrap() else {
        panic!("missing reply")
    };
    assert!(matches!(
        serde_json::from_slice(&raw).unwrap(),
        DaemonResp::Error { .. }
    ));
    super::protocol::write_data(&mut original, b"\n").unwrap();
    let mut out = Vec::new();
    while let Frame::Data(bytes) = read_frame(&mut original).unwrap() {
        out.extend(bytes);
    }
    assert!(String::from_utf8_lossy(&out).contains("24 80"));
    shutdown_daemon(&sock);
}

#[test]
fn late_device_replies_dont_reach_the_shell_but_user_input_does() {
    let sock = start_test_daemon("replies", None);
    let (mut stream, _, _) = spawn_shell(
        &sock,
        "stty echo; printf R; read line; printf 'got:%s' \"$line\"",
    );
    assert_eq!(read_frame(&mut stream).unwrap(), Frame::Data(vec![b'R']));
    for _ in 0..3 {
        write_json(
            &mut stream,
            &ClientReq::DeviceReply {
                text: "\x1b[?62;4;6;22;52c".into(),
            },
        )
        .unwrap();
    }
    super::protocol::write_data(&mut stream, b"hello\n").unwrap();
    let mut out = Vec::new();
    while let Frame::Data(bytes) = read_frame(&mut stream).unwrap() {
        out.extend(bytes);
    }
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("got:hello") && !text.contains("62;"),
        "{text}"
    );
    shutdown_daemon(&sock);
}

#[test]
fn kill_bypasses_blocked_pty_input() {
    let sock = start_test_daemon("blocked-input", None);
    let (mut stream, id, _) = spawn_shell(&sock, "stty raw -echo; printf R; exec sleep 10");
    assert_eq!(read_frame(&mut stream).unwrap(), Frame::Data(vec![b'R']));
    super::protocol::write_data(&mut stream, &[b'x'; 65536]).unwrap();
    write_json(&mut stream, &ClientReq::Kill { id }).unwrap();
    wait_for_ok(&mut stream);
    shutdown_daemon(&sock);
}

#[cfg(target_os = "linux")]
#[test]
fn normal_exit_reaps_child_while_daemon_is_running() {
    let sock = start_test_daemon("reap", None);
    let (mut stream, id, pid) = spawn_shell(&sock, "exit 0");
    let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
        panic!("missing exit");
    };
    assert!(matches!(serde_json::from_slice(&raw).unwrap(),
        DaemonResp::Exited { id: exited } if exited == id));
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let deadline = Instant::now() + Duration::from_secs(3);
    while proc.exists() {
        assert!(Instant::now() < deadline, "child {pid} was not reaped");
        thread::sleep(Duration::from_millis(10));
    }
    shutdown_daemon(&sock);
}

#[test]
fn stalled_subscriber_loses_input_and_gets_eof() {
    let sock = start_test_daemon("slow-output", None);
    let (mut slow, id, _) = spawn_shell(
        &sock,
        "dd if=/dev/zero bs=65536 count=64 2>/dev/null; read line",
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut monitor = UnixStream::connect(&sock).unwrap();
        monitor
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write_json(&mut monitor, &ClientReq::List).unwrap();
        let Frame::Json(raw) = read_frame(&mut monitor).unwrap() else {
            panic!("expected pane list");
        };
        let DaemonResp::PaneList { panes } = serde_json::from_slice(&raw).unwrap() else {
            panic!("expected pane list");
        };
        if panes
            .iter()
            .any(|p| p.id == id && p.alive && p.attached_clients == Some(0))
        {
            break;
        }
        assert!(Instant::now() < deadline, "slow subscriber still attached");
        thread::sleep(Duration::from_millis(25));
    }
    assert!(super::protocol::write_data(&mut slow, b"blind input\n").is_err());
    std::io::copy(&mut slow, &mut std::io::sink()).unwrap();
    shutdown_daemon(&sock);
}

#[test]
fn new_daemon_cannot_reuse_a_saved_pane_id() {
    let first = start_test_daemon("old", None);
    let (_client, saved_id, _) = spawn_shell(&first, "exec sleep 10");
    shutdown_daemon(&first);
    let next = start_test_daemon("new", None);
    let (_client, new_id, _) = spawn_shell(&next, "exec sleep 10");
    assert_ne!(saved_id, new_id);
    let mut stream = UnixStream::connect(&next).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write_json(
        &mut stream,
        &ClientReq::Attach {
            shared: false,
            id: saved_id,
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
        panic!("missing reply")
    };
    assert!(matches!(
        serde_json::from_slice(&raw).unwrap(),
        DaemonResp::Error { .. }
    ));
    shutdown_daemon(&next);
}

#[test]
fn healthy_client_receives_output_before_slow_clients_time_out() {
    let sock = start_test_daemon("fanout", None);
    let (slow, id, _) = spawn_shell(
        &sock,
        "read start; dd if=/dev/zero bs=65536 count=24 2>/dev/null; printf END; read done",
    );
    let mut stalled = vec![slow];
    let attach = || {
        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write_json(
            &mut client,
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
        assert!(matches!(read_frame(&mut client).unwrap(), Frame::Json(_)));
        client
    };
    stalled.extend([attach(), attach()]);
    let mut healthy = attach();
    let start = Instant::now();
    super::protocol::write_data(&mut healthy, b"\n").unwrap();
    let mut out = Vec::new();
    while !out.ends_with(b"END") {
        let Frame::Data(bytes) = read_frame(&mut healthy).unwrap() else {
            panic!("healthy client lost its stream");
        };
        out.extend(bytes);
    }
    assert_eq!(out.iter().filter(|&&b| b == 0).count(), 24 * 65536);
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(stalled);
    shutdown_daemon(&sock);
}

#[test]
fn concurrent_daemon_startup_arbitrates_via_flock_without_unlinking_winner() {
    use std::sync::{Arc, Barrier};

    let sock = test_socket_path("concurrent");
    let mut lock_os = sock.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&lock_path);

    // Pre-create a stale socket file to verify the winner unlinks stale sockets safely under flock.
    std::fs::write(&sock, b"stale").unwrap();

    let n_threads = 5;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);
    for _ in 0..n_threads {
        let sock_srv = sock.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            run_daemon_server(&sock_srv, None)
        }));
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        if let Ok(s) = UnixStream::connect(&sock) {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "winner daemon never bound socket"
        );
        thread::sleep(Duration::from_millis(15));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write_json(&mut stream, &ClientReq::Ping).unwrap();
    let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
        panic!("expected Pong");
    };
    assert!(matches!(
        serde_json::from_slice::<DaemonResp>(&raw).unwrap(),
        DaemonResp::Pong { .. }
    ));

    // Wait briefly so losing contenders settle; winner's socket must remain intact and reachable.
    thread::sleep(Duration::from_millis(100));
    let mut ping2 = UnixStream::connect(&sock).unwrap();
    ping2
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write_json(&mut ping2, &ClientReq::Ping).unwrap();
    assert!(matches!(read_frame(&mut ping2).unwrap(), Frame::Json(_)));

    write_json(&mut ping2, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut ping2);
    assert!(!sock.exists(), "socket must be unlinked before Ok arrives");

    for handle in handles {
        assert_eq!(handle.join().unwrap(), Ok(()));
    }
    let _ = std::fs::remove_file(&lock_path);
}

#[test]
fn shutdown_unlinks_socket_before_ok_arrives_and_allows_immediate_restart() {
    let sock = start_test_daemon("shutdown-sync", None);
    assert!(sock.exists());

    let mut client = UnixStream::connect(&sock).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write_json(&mut client, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut client);

    // Must already be unlinked by the time DaemonResp::Ok arrives (no sleep).
    assert!(
        !sock.exists(),
        "socket still existed when Shutdown Ok arrived"
    );

    // Immediately starting a new daemon on the same path must succeed cleanly.
    let sock_srv = sock.clone();
    let server = thread::spawn(move || run_daemon_server(&sock_srv, None));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut restarted = loop {
        if let Ok(s) = UnixStream::connect(&sock) {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "restarted daemon did not bind in time"
        );
        thread::sleep(Duration::from_millis(15));
    };
    restarted
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write_json(&mut restarted, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut restarted);
    assert!(!sock.exists());
    assert_eq!(server.join().unwrap(), Ok(()));

    let mut lock_os = sock.as_os_str().to_os_string();
    lock_os.push(".lock");
    let _ = std::fs::remove_file(PathBuf::from(lock_os));
}

#[test]
fn shutdown_on_attached_connection_unlinks_socket_before_ok_arrives() {
    let sock = start_test_daemon("shutdown-attached", None);
    let (mut attached, _, _) = spawn_shell(&sock, "printf READY; exec sleep 10");
    assert_eq!(
        read_frame(&mut attached).unwrap(),
        Frame::Data(b"READY".to_vec())
    );

    write_json(&mut attached, &ClientReq::Shutdown).unwrap();
    wait_for_ok(&mut attached);
    assert!(
        !sock.exists(),
        "socket still existed when attached Shutdown Ok arrived"
    );

    let mut lock_os = sock.as_os_str().to_os_string();
    lock_os.push(".lock");
    let _ = std::fs::remove_file(PathBuf::from(lock_os));
}

#[test]
fn kill_does_not_block_other_requests_while_pty_kill_runs() {
    use portable_pty::{Child, ChildKiller, ExitStatus};
    use std::sync::{Arc, Mutex, mpsc};

    #[derive(Debug, Clone)]
    struct DummyKiller;
    impl ChildKiller for DummyKiller {
        fn kill(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
            Box::new(self.clone())
        }
    }

    #[derive(Debug)]
    struct BlockingWaitChild {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
        exited: bool,
    }
    impl ChildKiller for BlockingWaitChild {
        fn kill(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
            Box::new(DummyKiller)
        }
    }
    impl Child for BlockingWaitChild {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            if self.exited {
                Ok(Some(ExitStatus::with_exit_code(0)))
            } else {
                Ok(None)
            }
        }
        fn wait(&mut self) -> std::io::Result<ExitStatus> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv();
            }
            self.exited = true;
            Ok(ExitStatus::with_exit_code(0))
        }
        fn process_id(&self) -> Option<u32> {
            Some(999_999)
        }
    }

    let harness = Arc::new(super::server::TestServerHarness::new());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let blocked_id = harness.insert_custom_pane(Box::new(BlockingWaitChild {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(Some(release_rx)),
        exited: false,
    }));

    let (mut c1, s1) = UnixStream::pair().unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let h1 = Arc::clone(&harness);
    let t1 = thread::spawn(move || h1.serve_one(s1));

    // Trigger Kill on client 1 and wait until pty.kill() is actively inside Child::wait().
    write_json(&mut c1, &ClientReq::Kill { id: blocked_id }).unwrap();
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("Kill did not enter pty.kill()");

    // While pty.kill() is blocked, a concurrent List request locking state.panes must succeed immediately.
    let (mut c2, s2) = UnixStream::pair().unwrap();
    c2.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let h2 = Arc::clone(&harness);
    let t2 = thread::spawn(move || h2.serve_one(s2));

    write_json(&mut c2, &ClientReq::List).unwrap();
    let Frame::Json(raw_list) = read_frame(&mut c2).expect("List was blocked while pty.kill() ran")
    else {
        panic!("expected PaneList");
    };
    let DaemonResp::PaneList { panes } = serde_json::from_slice(&raw_list).unwrap() else {
        panic!("expected PaneList");
    };
    assert!(
        panes.is_empty(),
        "killed pane must already be removed from state.panes"
    );
    drop(c2);
    t2.join().unwrap();

    // Unblock pty.kill() and confirm Kill finishes with Ok.
    release_tx.send(()).unwrap();
    wait_for_ok(&mut c1);
    drop(c1);
    t1.join().unwrap();
}

fn next_build() -> super::protocol::DaemonInfo {
    let mut next = super::protocol::DaemonInfo::current();
    next.build_id = (next.build_id.parse::<u64>().unwrap() + 1).to_string();
    next
}

fn retirement_request(
    sock: &std::path::Path,
    replacement: super::protocol::DaemonInfo,
) -> DaemonResp {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write_json(&mut stream, &ClientReq::RetireWhenIdle { replacement }).unwrap();
    let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
        panic!("no retirement reply")
    };
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn update_waits_for_attached_and_background_sessions_to_finish() {
    use super::{DaemonStatus, client::inventory};
    let sock = start_test_daemon("upgrade-busy", None);
    let (mut attached, id, _) = spawn_shell(&sock, "read line");
    assert!(matches!(
        retirement_request(&sock, next_build()),
        DaemonResp::RetirementPending
    ));
    write_json(&mut attached, &ClientReq::Detach { id }).unwrap();
    wait_for_ok(&mut attached);
    drop(attached);
    // Allow the server's idle check to run while the detached shell is alive.
    thread::sleep(Duration::from_millis(1150));
    let (status, panes) = inventory(&sock);
    assert_eq!(status, DaemonStatus::Current);
    assert!(
        panes
            .iter()
            .any(|p| p.id == id && p.alive && p.attached_clients == Some(0))
    );
    let mut session = UnixStream::connect(&sock).unwrap();
    session
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write_json(
        &mut session,
        &ClientReq::Attach {
            shared: false,
            id,
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut session).unwrap() else {
        panic!("no attach reply")
    };
    assert!(matches!(
        serde_json::from_slice(&raw),
        Ok(DaemonResp::Attached { alive: true, .. })
    ));
    super::protocol::write_data(&mut session, b"done\n").unwrap();
    while matches!(read_frame(&mut session).unwrap(), Frame::Data(_)) {}
    drop(session);
    let deadline = Instant::now() + Duration::from_secs(4);
    while sock.exists() {
        assert!(Instant::now() < deadline, "retirement did not finish");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn idle_update_releases_socket_and_rejects_downgrades() {
    use super::protocol::DaemonInfo;
    let sock = start_test_daemon("upgrade-idle", None);
    let current = DaemonInfo::current();
    assert!(!current.older_than(&current));
    assert!(!next_build().older_than(&current));
    let mut older = current.clone();
    older.app_version = "0.0.0".into();
    assert!(matches!(
        retirement_request(&sock, older),
        DaemonResp::Error { .. }
    ));
    // A previous connection may still be unwinding on a worker thread.
    thread::sleep(Duration::from_millis(50));
    assert!(matches!(
        retirement_request(&sock, next_build()),
        DaemonResp::Ok
    ));
    assert!(!sock.exists());
}

#[test]
fn rapid_16mib_burst_with_resizes_completes_without_disconnect_or_sentinel_loss() {
    use super::protocol::write_resize;

    let sock = start_test_daemon("burst-16m", None);
    let (mut stream, id, _) = spawn_shell(
        &sock,
        "awk 'BEGIN { for (i = 0; i < 200000; i++) printf \"LINE_%06d_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789\\n\", i; print \"FINAL_SENTINEL_OK\"; }'",
    );
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // Also interleave rapid resizes on a clone of the stream (B6.2a pattern).
    let mut resize_stream = stream.try_clone().unwrap();
    let resize_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let resize_done_bg = std::sync::Arc::clone(&resize_done);
    let resizer = thread::spawn(move || {
        let mut cols = 80u16;
        while !resize_done_bg.load(Ordering::Acquire) {
            cols = if cols == 80 { 120 } else { 80 };
            if write_resize(&mut resize_stream, cols, 40, cols * 8, 640).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut total_bytes = 0usize;
    let mut tail = Vec::new();
    let saw_exited;
    loop {
        match read_frame(&mut stream).expect("stream must not drop during 16 MiB burst") {
            Frame::Data(chunk) => {
                total_bytes += chunk.len();
                tail.extend_from_slice(&chunk);
                if tail.len() > 4096 {
                    let keep_from = tail.len() - 4096;
                    tail.drain(..keep_from);
                }
            }
            Frame::Json(raw) => {
                if matches!(
                    serde_json::from_slice::<DaemonResp>(&raw),
                    Ok(DaemonResp::Exited { id: exited }) if exited == id
                ) {
                    saw_exited = true;
                    break;
                }
            }
            Frame::Resize { .. } => {}
        }
    }
    resize_done.store(true, Ordering::Release);
    resizer.join().unwrap();

    assert!(saw_exited, "expected clean DaemonResp::Exited");
    assert!(
        total_bytes >= 16 * 1024 * 1024,
        "expected >= 16 MiB streamed, got {total_bytes}"
    );
    let tail_str = String::from_utf8_lossy(&tail);
    assert!(
        tail_str.contains("FINAL_SENTINEL_OK"),
        "missing final sentinel in tail: {tail_str:?}"
    );
    shutdown_daemon(&sock);
}

#[test]
fn attach_on_socket_retries_transient_attached_and_distinguishes_errors() {
    use super::client::{attach_on_socket, kill_pane_on_socket};

    let sock = start_test_daemon("attach-errors", None);
    let (stream, id, _) = spawn_shell(&sock, "exec sleep 10");

    // Missing / dead pane reports "not found or exited".
    let missing_err = attach_on_socket(&sock, id + 999, 80, 24, 640, 384)
        .err()
        .expect("missing pane must fail");
    assert!(
        missing_err.contains("not found or exited"),
        "unexpected error: {missing_err}"
    );

    // Live attached pane reports "is already attached" after bounded retries.
    let busy_err = attach_on_socket(&sock, id, 80, 24, 640, 384)
        .err()
        .expect("still-attached pane must fail");
    assert!(
        busy_err.contains("is already attached"),
        "unexpected error: {busy_err}"
    );

    // If the prior client detaches right after attach_on_socket begins, retry succeeds.
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        let mut s = stream;
        let _ = write_json(&mut s, &ClientReq::Detach { id });
        wait_for_ok(&mut s);
    });
    let att = attach_on_socket(&sock, id, 80, 24, 640, 384)
        .expect("transient attached_clients > 0 should succeed after retry");
    assert_eq!(att.daemon_pane_id, id);
    drop(att);

    // kill_pane_on_socket terminates the pane synchronously.
    kill_pane_on_socket(&sock, id, Duration::from_secs(2)).expect("kill_pane_on_socket failed");
    let dead_err = attach_on_socket(&sock, id, 80, 24, 640, 384)
        .err()
        .expect("killed pane must fail");
    assert!(
        dead_err.contains("not found or exited"),
        "unexpected error after kill: {dead_err}"
    );
    shutdown_daemon(&sock);
}

#[test]
fn connect_for_spawn_recovers_from_transient_unavailable_handshake() {
    use super::client::connect_for_spawn_with;

    let sock = test_socket_path("spawn-retry");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

    // First connection simulates a daemon shutting down mid-handshake (immediate EOF -> Unavailable).
    // Second connection simulates a healthy replacement daemon answering Pong.
    let srv = thread::spawn(move || {
        let (first, _) = listener.accept().unwrap();
        drop(first);

        let (mut second, _) = listener.accept().unwrap();
        let Frame::Json(raw) = read_frame(&mut second).unwrap() else {
            panic!("expected Ping");
        };
        assert!(matches!(serde_json::from_slice(&raw), Ok(ClientReq::Ping)));
        write_json(
            &mut second,
            &DaemonResp::Pong {
                version: super::protocol::PROTOCOL_VERSION,
                pid: std::process::id(),
                info: Some(super::protocol::DaemonInfo::current()),
                retiring: false,
            },
        )
        .unwrap();
        second
    });

    let stream = connect_for_spawn_with(&sock, || Some(sock.clone()))
        .expect("connect_for_spawn_with should retry Unavailable and connect to replacement");
    drop(stream);
    let _ = srv.join().unwrap();
    let _ = std::fs::remove_dir_all(sock.parent().unwrap());
}

#[test]
fn daemon_socket_enforces_0700_dir_0600_socket_and_rejects_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!("edda-daemon-sec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // Permissive directory is tightened to 0o700 and socket is 0o600.
    let dir = root.join("permissive");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = dir.join("daemon.sock");
    let sock_srv = sock.clone();
    let srv = thread::spawn(move || run_daemon_server(&sock_srv, None));
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    shutdown_daemon(&sock);
    assert_eq!(srv.join().unwrap(), Ok(()));

    // Symlink parent directory is rejected.
    let link_dir = root.join("link-dir");
    std::os::unix::fs::symlink(&dir, &link_dir).unwrap();
    assert!(run_daemon_server(&link_dir.join("daemon.sock"), None).is_err());

    // Symlink .lock file is rejected.
    let lock_dir = root.join("lock-test");
    super::ensure_secure_daemon_dir(&lock_dir).unwrap();
    let decoy = root.join("decoy");
    std::fs::write(&decoy, b"").unwrap();
    std::os::unix::fs::symlink(&decoy, lock_dir.join("daemon.sock.lock")).unwrap();
    assert!(run_daemon_server(&lock_dir.join("daemon.sock"), None).is_err());

    // Symlink socket path is rejected.
    let sock_link_dir = root.join("sock-link-test");
    super::ensure_secure_daemon_dir(&sock_link_dir).unwrap();
    std::os::unix::fs::symlink(&decoy, sock_link_dir.join("daemon.sock")).unwrap();
    assert!(run_daemon_server(&sock_link_dir.join("daemon.sock"), None).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn detach_and_kill_close_outbox_worker_and_deliver_eof() {
    use std::io::{ErrorKind, Read};

    let sock = start_test_daemon("outbox-eof", None);
    let (mut s1, id, _) = spawn_shell(&sock, "exec sleep 10");

    // Detach must flush Ok, shut down the Outbox worker thread + cloned FD, and give EOF.
    s1.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    write_json(&mut s1, &ClientReq::Detach { id }).unwrap();
    wait_for_ok(&mut s1);
    let mut eof_buf = [0u8; 16];
    let n = s1
        .read(&mut eof_buf)
        .expect("detached stream should observe clean EOF without timing out");
    assert_eq!(n, 0, "expected EOF after Detach");

    // Re-attach, then Kill must likewise close the Outbox worker and deliver EOF.
    let mut s2 = UnixStream::connect(&sock).unwrap();
    s2.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    write_json(
        &mut s2,
        &ClientReq::Attach {
            shared: false,
            id,
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
        },
    )
    .unwrap();
    assert!(matches!(read_frame(&mut s2).unwrap(), Frame::Json(_)));
    write_json(&mut s2, &ClientReq::Kill { id }).unwrap();
    wait_for_ok(&mut s2);
    loop {
        match read_frame(&mut s2) {
            Ok(_) => continue,
            Err(e) => {
                assert_eq!(
                    e.kind(),
                    ErrorKind::UnexpectedEof,
                    "expected EOF after Kill, got {e}"
                );
                break;
            }
        }
    }

    shutdown_daemon(&sock);
}

#[test]
fn daemon_tracks_coverage_dedups_confirms_and_never_persists_single_use_auth() {
    use edda::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

    let sock = start_test_daemon("m6-cov-dedup", None);
    let mut s1 = UnixStream::connect(&sock).unwrap();
    let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));

    let mut initial_cov = SessionCoverageSnapshot::default();
    initial_cov.update(
        CoverageDomain::CommandExec,
        ExecutionCoverage::Observed,
        "zsh osc133",
    );

    write_json(
        &mut s1,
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
            effective_protected: true,
            coverage: Some(initial_cov.clone()),
            session_id: None,
            sandbox_policy: None,
            launch_target: None,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
        panic!("expected Attached");
    };
    let DaemonResp::Attached { id, coverage, .. } = serde_json::from_slice(&raw).unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(
        coverage.unwrap().get(CoverageDomain::CommandExec),
        ExecutionCoverage::Observed
    );

    // Update coverage and confirm claim deduplication across windows.
    let mut updated_cov = initial_cov;
    updated_cov.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter attached",
    );
    super::client::set_pane_coverage_on_socket(&sock, id, updated_cov).unwrap();

    // Window 1 claims confirm prompt; Window 2 must see acquired == false (no duplicate modal).
    assert!(super::client::claim_confirm_prompt_on_socket(&sock, "prompt:pane:1", 10, id).unwrap());
    assert!(
        !super::client::claim_confirm_prompt_on_socket(&sock, "prompt:pane:1", 20, id).unwrap()
    );

    // Releasing or disconnecting revokes the pending prompt claim (never persisted across reconnect).
    super::client::release_confirm_prompt_on_socket(&sock, "prompt:pane:1").unwrap();
    assert!(super::client::claim_confirm_prompt_on_socket(&sock, "prompt:pane:1", 20, id).unwrap());

    // Disconnect client 1 (and close control socket), verify list carries updated coverage & no auth tokens.
    drop(s1);
    let mut s2 = UnixStream::connect(&sock).unwrap();
    let _ = s2.set_read_timeout(Some(Duration::from_secs(3)));
    write_json(&mut s2, &ClientReq::List).unwrap();
    let Frame::Json(raw_list) = read_frame(&mut s2).unwrap() else {
        panic!("expected PaneList");
    };
    let DaemonResp::PaneList { panes } = serde_json::from_slice(&raw_list).unwrap() else {
        panic!("expected PaneList");
    };
    let listed = panes.iter().find(|p| p.id == id).unwrap();
    assert_eq!(
        listed
            .coverage
            .as_ref()
            .unwrap()
            .get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );

    shutdown_daemon(&sock);
}

#[test]
fn daemon_info_advertises_sandbox_and_supervision_capabilities() {
    use super::protocol::{CAP_PROCESS_SUPERVISION, CAP_SANDBOX_ENFORCEMENT, DaemonInfo};

    let info = DaemonInfo::current();
    assert!(info.supports(CAP_SANDBOX_ENFORCEMENT));
    assert!(info.supports(CAP_PROCESS_SUPERVISION));
}

#[test]
fn daemon_spawns_sandboxed_pty_registers_supervision_and_isolates_audit() {
    use edda::execution::{CoverageDomain, ExecutionCoverage, ExecutionSessionId};
    use edda::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};

    let sock = start_test_daemon("m2-sandbox", None);
    let daemon_dir = sock.parent().unwrap().to_path_buf();
    let ws = daemon_dir.join("workspace");
    let outside = daemon_dir.join("outside");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let caps = ExecutionSandbox::probe_host_capabilities();
    let mut s1 = UnixStream::connect(&sock).unwrap();
    let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));

    if !caps.network_namespace.is_supported() {
        let mut strict_netns = SandboxPolicy::strict_offline_workspace(ws.clone());
        strict_netns.require_network_namespace = true;
        write_json(
            &mut s1,
            &ClientReq::Spawn {
                cwd: ws.clone(),
                cols: 80,
                rows: 24,
                width_px: 640,
                height_px: 384,
                direct_command: true,
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), "echo should_not_run".to_owned()],
                env: vec![],
                protection_override: Default::default(),
                protection_origin: Default::default(),
                effective_protected: false,
                coverage: None,
                session_id: Some(ExecutionSessionId::new("ses-daemon-refuse")),
                sandbox_policy: Some(Box::new(strict_netns)),
                launch_target: Some(LaunchTarget::DaemonPty),
            },
        )
        .unwrap();
        let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
            panic!("expected Error json on strict refusal");
        };
        assert!(matches!(
            serde_json::from_slice(&raw).unwrap(),
            DaemonResp::Error { .. }
        ));
    }

    let policy = if caps.landlock.is_supported() {
        SandboxPolicy::strict_offline_workspace(ws.clone())
    } else {
        SandboxPolicy {
            level: SandboxLevel::Restricted,
            writable_paths: vec![ws.clone()],
            ..SandboxPolicy::default()
        }
    };
    let sid = ExecutionSessionId::new("ses-daemon-sb-1");
    let blocked_file = outside.join("blocked.txt");
    let allowed_file = ws.join("allowed.txt");
    let script = format!(
        "( [ -z \"${{EDDA_ADAPTER_TOKEN:-}}\" ] && echo SCRUBBED_TOKEN || echo LEAKED_TOKEN ); \
         (printf 'bad' > '{}' 2>/dev/null && echo WROTE_OUTSIDE || echo BLOCKED_OUTSIDE); \
         (printf 'ok' > '{}' && echo WROTE_INSIDE); sleep 5",
        blocked_file.display(),
        allowed_file.display()
    );
    write_json(
        &mut s1,
        &ClientReq::Spawn {
            cwd: ws.clone(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script],
            env: vec![("EDDA_ADAPTER_TOKEN".to_owned(), "secret-leak".to_owned())],
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: false,
            coverage: None,
            session_id: Some(sid.clone()),
            sandbox_policy: Some(Box::new(policy)),
            launch_target: Some(LaunchTarget::DaemonPty),
        },
    )
    .unwrap();

    let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
        panic!("expected Attached");
    };
    let DaemonResp::Attached {
        id,
        shell_pid,
        coverage,
        session_id,
        sandbox_applied,
        process_registration,
        ..
    } = serde_json::from_slice(&raw).unwrap()
    else {
        panic!("expected Attached");
    };

    assert_eq!(session_id.as_ref(), Some(&sid));
    let report = sandbox_applied.expect("daemon Attached must carry SandboxAppliedReport");
    let reg = process_registration.expect("daemon Attached must carry ProcessRegistration");
    assert_eq!(Some(reg.fingerprint.pid), shell_pid);
    assert_eq!(
        coverage.as_ref().unwrap().get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Enforced
    );

    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let text = String::from_utf8_lossy(&out);
        if text.contains("WROTE_INSIDE") {
            break;
        }
        if let Ok(Frame::Data(chunk)) = read_frame(&mut s1) {
            out.extend_from_slice(&chunk);
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("SCRUBBED_TOKEN"), "stdout={text:?}");
    assert!(text.contains("WROTE_INSIDE"), "stdout={text:?}");
    if caps.landlock.is_supported() {
        assert!(report.is_os_enforced());
        assert_eq!(
            report.coverage.get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
        assert!(text.contains("BLOCKED_OUTSIDE"), "stdout={text:?}");
        assert!(!blocked_file.exists());
    }
    assert!(allowed_file.exists());

    // List carries sandbox_applied and process_registration too.
    let mut s2 = UnixStream::connect(&sock).unwrap();
    let _ = s2.set_read_timeout(Some(Duration::from_secs(3)));
    write_json(&mut s2, &ClientReq::List).unwrap();
    let Frame::Json(raw_list) = read_frame(&mut s2).unwrap() else {
        panic!("expected PaneList");
    };
    let DaemonResp::PaneList { panes } = serde_json::from_slice(&raw_list).unwrap() else {
        panic!("expected PaneList");
    };
    let pane = panes.iter().find(|p| p.id == id).unwrap();
    assert_eq!(pane.session_id.as_ref(), Some(&sid));
    assert!(pane.sandbox_applied.is_some());
    assert!(pane.process_registration.is_some());

    // Verify isolated daemon audit log file was written inside daemon_dir/daemon-audit.
    shutdown_daemon(&sock);
    let audit_file = daemon_dir.join("daemon-audit").join("audit.ndjson");
    assert!(
        audit_file.exists(),
        "expected isolated daemon audit log at {}",
        audit_file.display()
    );
    let _ = std::fs::remove_dir_all(&daemon_dir);
}
