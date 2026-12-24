use super::*;
use std::sync::atomic::Ordering;

fn next_build() -> crate::protocol::DaemonInfo {
    let mut next = crate::protocol::DaemonInfo::current();
    next.build_id = (next.build_id.parse::<u64>().unwrap() + 1).to_string();
    next
}

fn retirement_request(
    sock: &std::path::Path,
    replacement: crate::protocol::DaemonInfo,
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
    use crate::{DaemonStatus, client::inventory};
    let (_profile, sock) = start_test_daemon("upgrade-busy", None);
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
    crate::protocol::write_data(&mut session, b"done\n").unwrap();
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
    use crate::protocol::DaemonInfo;
    let (_profile, sock) = start_test_daemon("upgrade-idle", None);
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
    use crate::protocol::write_resize;

    let (_profile, sock) = start_test_daemon("burst-16m", None);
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
    use crate::client::{attach_on_socket, kill_pane_on_socket};

    let (_profile, sock) = start_test_daemon("attach-errors", None);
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
    use crate::client::connect_for_spawn_with;

    let (_profile, sock) = test_socket_path("spawn-retry");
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
                version: crate::protocol::PROTOCOL_VERSION,
                pid: std::process::id(),
                info: Some(crate::protocol::DaemonInfo::current()),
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
}

#[test]
fn daemon_socket_enforces_0700_dir_0600_socket_and_rejects_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let profile = tempfile::tempdir().unwrap();
    let root = profile.path();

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
    crate::ensure_secure_daemon_dir(&lock_dir).unwrap();
    let decoy = root.join("decoy");
    std::fs::write(&decoy, b"").unwrap();
    std::os::unix::fs::symlink(&decoy, lock_dir.join("daemon.sock.lock")).unwrap();
    assert!(run_daemon_server(&lock_dir.join("daemon.sock"), None).is_err());

    // Symlink socket path is rejected.
    let sock_link_dir = root.join("sock-link-test");
    crate::ensure_secure_daemon_dir(&sock_link_dir).unwrap();
    std::os::unix::fs::symlink(&decoy, sock_link_dir.join("daemon.sock")).unwrap();
    assert!(run_daemon_server(&sock_link_dir.join("daemon.sock"), None).is_err());
}

#[test]
fn detach_and_kill_close_outbox_worker_and_deliver_eof() {
    use std::io::{ErrorKind, Read};

    let (_profile, sock) = start_test_daemon("outbox-eof", None);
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
