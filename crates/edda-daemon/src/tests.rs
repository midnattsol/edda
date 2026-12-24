//! Integration tests for `edda daemon`: Spawn -> Detach -> Re-Attach replay -> TTL expiry -> Shutdown.

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use super::protocol::{ClientReq, DaemonResp, Frame, read_frame, write_json};
use super::server;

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

// Keep the directory alive until the test finishes, including daemon restarts.
fn test_socket_path(tag: &str) -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let profile = tempfile::Builder::new()
        .prefix("d")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap_or_else(|e| panic!("temporary {tag} daemon profile: {e}"));
    let sock = profile.path().join("daemon.sock");
    (profile, sock)
}

fn start_test_daemon(tag: &str, ttl: Option<Duration>) -> (tempfile::TempDir, PathBuf) {
    let (profile, sock) = test_socket_path(tag);
    let sock_srv = sock.clone();
    thread::spawn(move || {
        let _ = run_daemon_server(&sock_srv, ttl);
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if UnixStream::connect(&sock).is_ok() {
            return (profile, sock);
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("daemon did not bind socket in time");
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

fn run_daemon_server(path: &std::path::Path, ttl: Option<Duration>) -> Result<(), String> {
    let audit_dir = path.parent().map(|dir| dir.join("daemon-audit"));
    server::run_daemon_server(path, ttl, audit_dir)
}

mod lifecycle;
mod security;
mod streaming;
mod updates;
