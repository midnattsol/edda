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

fn start_test_daemon(tag: &str, ttl: Option<Duration>) -> PathBuf {
    let seq = TEST_DAEMON_SEQ.fetch_add(1, Ordering::Relaxed);
    let sock = std::env::temp_dir().join(format!(
        "edda-daemon-{tag}-{}-{seq}.sock",
        std::process::id(),
    ));
    let _ = std::fs::remove_file(&sock);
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
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "printf 'EDDA_DAEMON_ALIVE\\n'; sleep 5".to_owned()],
            env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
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
    let attach_req = ClientReq::Attach { id, cols: 80, rows: 24, width_px: 640, height_px: 384 };
    write_json(&mut s2, &attach_req).unwrap();

    let Frame::Json(raw2) = read_frame(&mut s2).unwrap() else {
        panic!("expected Attached json on reattach");
    };
    let DaemonResp::Attached { alive: alive2, replay_len, .. } =
        serde_json::from_slice(&raw2).unwrap()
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
    assert!(matches!(serde_json::from_slice(&raw3).unwrap(), DaemonResp::Error { .. }));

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
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "sleep 10".to_owned()],
            env: vec![],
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
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "sleep 10".into()],
            env: vec![],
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
