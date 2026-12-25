use super::*;

#[test]
fn normal_restore_refuses_an_attached_pty_without_resizing_it() {
    let (_profile, sock) = start_test_daemon("exclusive", None);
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
    crate::protocol::write_data(&mut original, b"\n").unwrap();
    let mut out = Vec::new();
    while let Frame::Data(bytes) = read_frame(&mut original).unwrap() {
        out.extend(bytes);
    }
    assert!(String::from_utf8_lossy(&out).contains("24 80"));
    shutdown_daemon(&sock);
}

#[test]
fn late_device_replies_dont_reach_the_shell_but_user_input_does() {
    let (_profile, sock) = start_test_daemon("replies", None);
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
    crate::protocol::write_data(&mut stream, b"hello\n").unwrap();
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
    let (_profile, sock) = start_test_daemon("blocked-input", None);
    let (mut stream, id, _) = spawn_shell(&sock, "stty raw -echo; printf R; exec sleep 10");
    assert_eq!(read_frame(&mut stream).unwrap(), Frame::Data(vec![b'R']));
    crate::protocol::write_data(&mut stream, &[b'x'; 65536]).unwrap();
    write_json(&mut stream, &ClientReq::Kill { id }).unwrap();
    wait_for_ok(&mut stream);
    shutdown_daemon(&sock);
}

#[cfg(target_os = "linux")]
#[test]
fn normal_exit_reaps_child_while_daemon_is_running() {
    let (_profile, sock) = start_test_daemon("reap", None);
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
    let (_profile, sock) = start_test_daemon("slow-output", None);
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
    assert!(crate::protocol::write_data(&mut slow, b"blind input\n").is_err());
    std::io::copy(&mut slow, &mut std::io::sink()).unwrap();
    shutdown_daemon(&sock);
}

#[test]
fn new_daemon_cannot_reuse_a_saved_pane_id() {
    let (_first_profile, first) = start_test_daemon("old", None);
    let (_client, saved_id, _) = spawn_shell(&first, "exec sleep 10");
    shutdown_daemon(&first);
    let (_next_profile, next) = start_test_daemon("new", None);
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
    let (_profile, sock) = start_test_daemon("fanout", None);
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
    crate::protocol::write_data(&mut healthy, b"\n").unwrap();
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

    let (_profile, sock) = test_socket_path("concurrent");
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
    let (_profile, sock) = start_test_daemon("shutdown-sync", None);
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
    let (_profile, sock) = start_test_daemon("shutdown-attached", None);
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

    let harness = Arc::new(crate::server::TestServerHarness::new());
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn shutdown_shares_the_grace_period_and_reaps_detached_shells_before_reply() {
    use edda_exec_runtime::process_supervision::ProcessSupervisor;
    let (_profile, sock) = start_test_daemon("shutdown-batch", None);
    let mut shells = Vec::new();
    // Every shell ignores TERM, so per-pane 150 ms waits exceed the protocol's
    // 1.5 s response deadline. Check the real reply instead of a timing budget.
    for _ in 0..12 {
        let (mut attached, _, pid) = spawn_shell(&sock, "trap '' TERM; printf R; read line");
        assert_eq!(read_frame(&mut attached).unwrap(), Frame::Data(vec![b'R']));
        shells.push(ProcessSupervisor::read_fingerprint(pid).unwrap());
    }
    shutdown_daemon(&sock);
    assert!(!sock.exists());
    for fp in shells {
        assert_ne!(ProcessSupervisor::read_fingerprint(fp.pid), Some(fp));
    }
}

#[test]
fn closing_a_window_kills_only_listed_panes_with_matching_shells() {
    let (_profile, sock) = start_test_daemon("close-window", None);
    let mut panes = Vec::new();
    for _ in 0..4 {
        let (mut attached, id, pid) = spawn_shell(&sock, "trap '' TERM; printf R; read line");
        assert_eq!(read_frame(&mut attached).unwrap(), Frame::Data(vec![b'R']));
        panes.push((id, Some(pid)));
    }
    let targets = [panes[0], panes[1], panes[0], (panes[2].0, panes[0].1)];
    crate::client::kill_panes_on_socket(&sock, &targets).unwrap();
    let mut remaining = crate::client::inventory(&sock)
        .1
        .into_iter()
        .filter(|p| p.alive)
        .map(|p| (p.id, p.shell_pid))
        .collect::<Vec<_>>();
    remaining.sort_unstable();
    panes[2..].sort_unstable();
    assert_eq!(remaining, &panes[2..]);
    shutdown_daemon(&sock);
}
