//! Client helpers for connecting to, auto-starting, spawning, and re-attaching PTYs on `edda daemon`.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::protocol::{
    CAP_CONFIRM_DEDUP, CAP_COVERAGE_TRACKING, CAP_PROTECTION_METADATA, ClientReq, DaemonInfo,
    DaemonPaneInfo, DaemonResp, Frame, KILL_DETACHED, PROTOCOL_VERSION, RETIRE_WHEN_IDLE,
    read_frame, write_data, write_json, write_resize,
};
use super::{DaemonStatus, daemon_socket_path};
use edda::execution::{ExecutionSessionId, SessionCoverageSnapshot};
use edda::process_supervision::ProcessRegistration;
use edda::protection::{ProtectionOrigin, ProtectionOverride};
use edda::sandbox::SandboxAppliedReport;

/// Active connection to a single daemon-hosted PTY.
pub struct DaemonAttachment {
    pub profile: Option<String>,
    pub daemon_pane_id: u64,
    pub direct_command: bool,
    pub shell_pid: Option<u32>,
    pub alive: bool,
    pub device_replies: bool,
    pub replay: Vec<u8>,
    pub replay_end: Option<u64>,
    pub protection_override: ProtectionOverride,
    pub protection_origin: ProtectionOrigin,
    pub effective_protected: bool,
    pub coverage: Option<SessionCoverageSnapshot>,
    pub session_id: Option<ExecutionSessionId>,
    pub sandbox_applied: Option<SandboxAppliedReport>,
    pub process_registration: Option<ProcessRegistration>,
    pub reader: UnixStream,
    pub writer: Arc<Mutex<UnixStream>>,
}

/// `Write` adapter that frames PTY stdin writes as `TAG_DATA` packets to `edda daemon`.
pub struct DaemonPtyWriter {
    stream: Arc<Mutex<UnixStream>>,
}

impl DaemonPtyWriter {
    pub fn new(stream: Arc<Mutex<UnixStream>>) -> Self {
        Self { stream }
    }
}

impl Write for DaemonPtyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut s = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("daemon writer poisoned"))?;
        for chunk in buf.chunks(super::protocol::MAX_FRAME_LEN) {
            if let Err(error) = write_data(&mut *s, chunk) {
                // A failed frame may be partial. Wake the reader instead of
                // leaving a session that displays output but can never send input.
                let _ = s.shutdown(std::net::Shutdown::Both);
                return Err(error);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sends a binary resize frame to the attached daemon PTY.
pub fn send_daemon_resize(
    stream: &Arc<Mutex<UnixStream>>,
    cols: u16,
    rows: u16,
    width_px: u16,
    height_px: u16,
) {
    if let Ok(mut s) = stream.lock()
        && write_resize(&mut *s, cols, rows, width_px, height_px).is_err()
    {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
}

/// Kills a daemon PTY synchronously over a fresh control socket connection.
pub fn kill_pane_sync(id: u64, timeout: Duration) {
    let _ = kill_pane_on_socket(&daemon_socket_path(), id, timeout);
}

pub(crate) fn kill_pane_on_socket(sock: &Path, id: u64, timeout: Duration) -> Result<(), String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let t = Some(timeout.max(Duration::from_millis(1)));
    let _ = stream.set_read_timeout(t);
    let _ = stream.set_write_timeout(t);
    expect_ok(&mut stream, &ClientReq::Kill { id })
}

/// Detaches from a daemon PTY (leaving the shell/agent alive in the background).
pub fn send_daemon_detach(stream: &Arc<Mutex<UnixStream>>, id: u64) {
    if let Ok(mut s) = stream.lock() {
        let _ = write_json(&mut *s, &ClientReq::Detach { id });
    }
}

/// Kills a daemon PTY (used when the user explicitly closes a pane or tab).
pub fn send_daemon_kill(stream: &Arc<Mutex<UnixStream>>, id: u64) {
    if let Ok(mut s) = stream.lock() {
        let _ = write_json(&mut *s, &ClientReq::Kill { id });
    }
}

fn exchange(stream: &mut UnixStream, request: &ClientReq) -> Result<DaemonResp, String> {
    write_json(stream, request).map_err(|e| e.to_string())?;
    let Frame::Json(raw) = read_frame(stream).map_err(|e| e.to_string())? else {
        return Err("missing daemon reply".into());
    };
    match serde_json::from_slice(&raw).map_err(|e| e.to_string())? {
        DaemonResp::Error { message } => Err(message),
        reply => Ok(reply),
    }
}

/// Read-only diagnostics. Unlike a GUI connection this never requests retirement.
pub fn status_report() -> Result<String, String> {
    let mut stream = UnixStream::connect(daemon_socket_path()).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let DaemonResp::Pong {
        version,
        pid,
        info,
        retiring,
    } = exchange(&mut stream, &ClientReq::Ping)?
    else {
        return Err("unexpected daemon reply".into());
    };
    let local = DaemonInfo::current();
    let mut report = format!(
        "Client {} (build {}, protocol {PROTOCOL_VERSION})\nDaemon PID {pid} (protocol {version})",
        local.app_version, local.build_id
    );
    if let Some(info) = info {
        report.push_str(&format!(
            "\nVersion {} (build {})\nCapabilities: {}",
            info.app_version,
            info.build_id,
            info.capabilities.join(", ")
        ));
        if retiring {
            report.push_str("\nUpdate pending until all sessions finish.");
        } else if info.older_than(&local) {
            report.push_str("\nA newer client is available.");
        }
    } else {
        report.push_str("\nLegacy daemon. Version and capabilities unavailable.");
    }
    if version != PROTOCOL_VERSION {
        report.push_str("\nIncompatible protocol.");
    } else {
        let panes = list_on(&mut stream)?;
        let live = panes.iter().filter(|p| p.alive);
        let total = live.clone().count();
        let unknown = live
            .clone()
            .filter(|p| p.attached_clients.is_none())
            .count();
        let detached = live.filter(|p| p.attached_clients == Some(0)).count();
        report.push_str(&format!(
            "\n{total} live, {detached} confirmed detached, {unknown} unknown attachment status"
        ));
    }
    Ok(report)
}

fn handshake(stream: &mut UnixStream) -> Result<Option<DaemonInfo>, DaemonStatus> {
    let timeout = Some(Duration::from_millis(300));
    stream
        .set_read_timeout(timeout)
        .map_err(|_| DaemonStatus::Unavailable)?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| DaemonStatus::Unavailable)?;
    let reply = exchange(stream, &ClientReq::Ping);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    match reply {
        Ok(DaemonResp::Pong {
            version: PROTOCOL_VERSION,
            info,
            ..
        }) => Ok(info),
        Ok(_) => Err(DaemonStatus::Incompatible),
        Err(_) => Err(DaemonStatus::Unavailable),
    }
}

pub(super) fn ping_daemon(sock: &Path) -> bool {
    UnixStream::connect(sock).is_ok_and(|mut stream| handshake(&mut stream).is_ok())
}

// Keep negotiation and subsequent commands on one socket. A replacement
// listening at the same path must never inherit an earlier capability check.
fn negotiate(stream: &mut UnixStream) -> Result<DaemonStatus, DaemonStatus> {
    let Some(info) = handshake(stream)? else {
        // Legacy v1 daemons already exit on their own after 60 idle seconds.
        // Never send Shutdown based on a non-atomic List result.
        return Ok(DaemonStatus::Limited);
    };
    let current = DaemonInfo::current();
    let pending = info.older_than(&current);
    if pending && info.supports(RETIRE_WHEN_IDLE) {
        match exchange(
            stream,
            &ClientReq::RetireWhenIdle {
                replacement: current,
            },
        ) {
            Ok(DaemonResp::Ok) => return Ok(DaemonStatus::Offline),
            Ok(DaemonResp::RetirementPending) => {}
            _ => return Err(DaemonStatus::Unavailable),
        }
    }
    Ok(if !info.supports(KILL_DETACHED) {
        DaemonStatus::Limited
    } else if pending {
        DaemonStatus::Pending
    } else {
        DaemonStatus::Current
    })
}

/// Ensures `edda daemon` is running and reachable on `daemon.sock`, spawning it detached if needed.
pub fn ensure_daemon_running(detached_ttl_days: u64) -> Option<PathBuf> {
    let sock = daemon_socket_path();
    if ping_daemon(&sock) {
        return Some(sock);
    }

    let exe = std::env::current_exe().ok()?;
    let mut cmd = Command::new(exe);
    cmd.arg("daemon")
        .arg("--ttl-days")
        .arg(detached_ttl_days.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if crate::gpu::edda_set_vk_driver_files() {
        cmd.env_remove("VK_DRIVER_FILES");
    }
    // Detach into its own session so closing the Edda GUI window never sends SIGHUP to the daemon.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().ok()?;
    let _ = thread::Builder::new()
        .name("edda-daemon-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });

    let deadline = Instant::now() + Duration::from_millis(900);
    while Instant::now() < deadline {
        if ping_daemon(&sock) {
            return Some(sock);
        }
        thread::sleep(Duration::from_millis(25));
    }
    None
}

fn list_on(stream: &mut UnixStream) -> Result<Vec<DaemonPaneInfo>, String> {
    match exchange(stream, &ClientReq::List)? {
        DaemonResp::PaneList { panes } => Ok(panes),
        _ => Err("unexpected daemon reply".into()),
    }
}

pub fn list_daemon_panes() -> Result<Vec<DaemonPaneInfo>, String> {
    let mut stream = UnixStream::connect(daemon_socket_path()).map_err(|e| e.to_string())?;
    handshake(&mut stream).map_err(|e| format!("daemon handshake: {e:?}"))?;
    list_on(&mut stream)
}

pub fn inventory(sock: &Path) -> (DaemonStatus, Vec<DaemonPaneInfo>) {
    let mut stream = match UnixStream::connect(sock) {
        Ok(stream) => stream,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return (DaemonStatus::Offline, vec![]);
        }
        Err(_) => return (DaemonStatus::Unavailable, vec![]),
    };
    inventory_on(&mut stream)
}

fn inventory_on(stream: &mut UnixStream) -> (DaemonStatus, Vec<DaemonPaneInfo>) {
    let status = match negotiate(stream) {
        Ok(DaemonStatus::Offline) => return (DaemonStatus::Offline, vec![]),
        Ok(status) => status,
        Err(status) => return (status, vec![]),
    };
    let Ok(panes) = list_on(stream) else {
        return (DaemonStatus::Unavailable, vec![]);
    };
    if panes
        .iter()
        .any(|p| p.alive && p.attached_clients.is_none())
    {
        return (DaemonStatus::UnknownAttachments, vec![]);
    }
    (status, panes)
}

pub fn kill_detached_pane(id: u64, shell_pid: Option<u32>) -> Result<(), String> {
    let mut stream = UnixStream::connect(daemon_socket_path()).map_err(|e| e.to_string())?;
    if !handshake(&mut stream).is_ok_and(|info| info.is_some_and(|i| i.supports(KILL_DETACHED))) {
        return Err("safe termination unavailable".into());
    }
    expect_ok(&mut stream, &ClientReq::KillDetached { id, shell_pid })
}

/// Updates protection metadata for a live daemon PTY when the daemon supports `CAP_PROTECTION_METADATA`.
/// Gracefully no-ops on older daemons so clients remain wire-compatible across upgrades.
pub fn set_pane_protection_sync(
    id: u64,
    protection_override: ProtectionOverride,
    protection_origin: ProtectionOrigin,
    effective_protected: bool,
) -> Result<bool, String> {
    set_pane_protection_on_socket(
        &daemon_socket_path(),
        id,
        protection_override,
        protection_origin,
        effective_protected,
    )
}

pub(crate) fn set_pane_protection_on_socket(
    sock: &Path,
    id: u64,
    protection_override: ProtectionOverride,
    protection_origin: ProtectionOrigin,
    effective_protected: bool,
) -> Result<bool, String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_millis(250));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    if !handshake(&mut stream)
        .is_ok_and(|info| info.is_some_and(|i| i.supports(CAP_PROTECTION_METADATA)))
    {
        return Ok(false);
    }
    expect_ok(
        &mut stream,
        &ClientReq::SetProtection {
            id,
            protection_override,
            protection_origin,
            effective_protected,
        },
    )?;
    Ok(true)
}

/// Updates coverage metadata for a live daemon PTY when the daemon supports `CAP_COVERAGE_TRACKING`.
/// Gracefully no-ops on older daemons so clients remain wire-compatible across upgrades.
pub fn set_pane_coverage_sync(id: u64, coverage: SessionCoverageSnapshot) -> Result<bool, String> {
    set_pane_coverage_on_socket(&daemon_socket_path(), id, coverage)
}

pub(crate) fn set_pane_coverage_on_socket(
    sock: &Path,
    id: u64,
    coverage: SessionCoverageSnapshot,
) -> Result<bool, String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_millis(250));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    if !handshake(&mut stream)
        .is_ok_and(|info| info.is_some_and(|i| i.supports(CAP_COVERAGE_TRACKING)))
    {
        return Ok(false);
    }
    expect_ok(&mut stream, &ClientReq::SetCoverage { id, coverage })?;
    Ok(true)
}

/// Attempts to claim a multi-window confirmation prompt key on the daemon when `CAP_CONFIRM_DEDUP`
/// is supported. Returns `Ok(true)` if this window should display the prompt (or daemon lacks
/// dedup / is unreachable), and `Ok(false)` if another window already owns it.
pub(crate) fn claim_confirm_prompt_on_socket(
    sock: &Path,
    prompt_key: &str,
    window_id: u64,
    pane_id: u64,
) -> Result<bool, String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_millis(250));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    if !handshake(&mut stream).is_ok_and(|info| info.is_some_and(|i| i.supports(CAP_CONFIRM_DEDUP)))
    {
        return Ok(true);
    }
    match exchange(
        &mut stream,
        &ClientReq::ClaimConfirmPrompt {
            prompt_key: prompt_key.to_owned(),
            window_id,
            pane_id,
        },
    )? {
        DaemonResp::ConfirmClaim { accepted, .. } => Ok(accepted),
        _ => Err("unexpected daemon reply".into()),
    }
}

pub(crate) fn release_confirm_prompt_on_socket(
    sock: &Path,
    prompt_key: &str,
) -> Result<(), String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_millis(250));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    if !handshake(&mut stream).is_ok_and(|info| info.is_some_and(|i| i.supports(CAP_CONFIRM_DEDUP)))
    {
        return Ok(());
    }
    expect_ok(
        &mut stream,
        &ClientReq::ReleaseConfirmPrompt {
            prompt_key: prompt_key.to_owned(),
        },
    )
}

fn expect_ok(stream: &mut UnixStream, request: &ClientReq) -> Result<(), String> {
    match exchange(stream, request)? {
        DaemonResp::Ok => Ok(()),
        _ => Err("unexpected daemon reply".into()),
    }
}

/// Stops the running `edda daemon` and terminates all hosted PTYs cleanly.
pub fn stop_daemon() -> Result<(), String> {
    let sock = daemon_socket_path();
    let mut stream = UnixStream::connect(&sock).map_err(|_| "daemon is not running".to_owned())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    expect_ok(&mut stream, &ClientReq::Shutdown)
}

/// A local fallback is safe only while no Spawn frame could have been sent.
pub fn connect_for_spawn(detached_ttl_days: u64) -> Option<UnixStream> {
    let sock = daemon_socket_path();
    connect_for_spawn_with(&sock, || ensure_daemon_running(detached_ttl_days))
}

pub(crate) fn connect_for_spawn_with(
    sock: &Path,
    mut ensure_running: impl FnMut() -> Option<PathBuf>,
) -> Option<UnixStream> {
    // Only retry before submitting Spawn, after a confirmed idle retirement or transient
    // handshake failure while an existing daemon is concurrently shutting down.
    const MAX_ATTEMPTS: usize = 4;
    for attempt in 0..MAX_ATTEMPTS {
        let mut stream = match UnixStream::connect(sock) {
            Ok(s) => s,
            Err(_) => {
                let Some(ensured) = ensure_running() else {
                    if attempt + 1 < MAX_ATTEMPTS {
                        thread::sleep(Duration::from_millis(30));
                        continue;
                    }
                    return None;
                };
                match UnixStream::connect(ensured) {
                    Ok(s) => s,
                    Err(_) => {
                        if attempt + 1 < MAX_ATTEMPTS {
                            thread::sleep(Duration::from_millis(30));
                            continue;
                        }
                        return None;
                    }
                }
            }
        };
        match negotiate(&mut stream) {
            Ok(DaemonStatus::Offline) => continue,
            Ok(_) => return Some(stream),
            Err(_) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    thread::sleep(Duration::from_millis(30));
                }
            }
        }
    }
    None
}

/// A lost reply does not imply the child was never started. Never retry here.
pub(crate) fn submit_spawn(
    mut stream: UnixStream,
    request: &ClientReq,
) -> Result<DaemonAttachment, String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    write_json(&mut stream, request).map_err(|e| format!("send spawn failed: {e}"))?;
    finish_attach(stream)
}

/// Re-attaches to an existing live PTY on `edda daemon`, returning its replay buffer + live stream.
pub fn attach_on_daemon(
    id: u64,
    cols: u16,
    rows: u16,
    width_px: u16,
    height_px: u16,
) -> Result<DaemonAttachment, String> {
    attach_on_socket(&daemon_socket_path(), id, cols, rows, width_px, height_px)
}

pub(crate) fn attach_on_socket(
    sock: &Path,
    id: u64,
    cols: u16,
    rows: u16,
    width_px: u16,
    height_px: u16,
) -> Result<DaemonAttachment, String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    if negotiate(&mut stream).map_err(|e| format!("daemon handshake: {e:?}"))?
        == DaemonStatus::Offline
    {
        return Err("daemon retired".into());
    }
    for attempt in 0..4 {
        let panes = list_on(&mut stream)?;
        match panes.iter().find(|p| p.id == id) {
            None => return Err(format!("pane {id} not found or exited")),
            Some(p) if !p.alive => return Err(format!("pane {id} not found or exited")),
            Some(p) if p.attached_clients == Some(0) => break,
            Some(p) if p.attached_clients > Some(0) => {
                if attempt < 3 {
                    thread::sleep(Duration::from_millis(30));
                    continue;
                }
                return Err(format!("pane {id} is already attached"));
            }
            Some(_) => return Err(format!("pane {id} is not confirmed detached")),
        }
    }
    write_json(
        &mut stream,
        &ClientReq::Attach {
            shared: false,
            id,
            cols,
            rows,
            width_px,
            height_px,
        },
    )
    .map_err(|e| format!("send attach failed: {e}"))?;
    finish_attach(stream)
}

fn finish_attach(mut stream: UnixStream) -> Result<DaemonAttachment, String> {
    let Frame::Json(raw) =
        read_frame(&mut stream).map_err(|e| format!("daemon attach read failed: {e}"))?
    else {
        return Err("unexpected non-json attach reply".to_owned());
    };
    let resp: DaemonResp =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid attach reply: {e}"))?;
    let DaemonResp::Attached {
        id,
        shell_pid,
        profile,
        direct_command,
        alive,
        device_replies,
        replay_len,
        replay_end,
        protection_override,
        protection_origin,
        effective_protected,
        coverage,
        session_id,
        sandbox_applied,
        process_registration,
    } = resp
    else {
        return Err(match resp {
            DaemonResp::Error { message } => message,
            _ => "unexpected daemon response".to_owned(),
        });
    };

    let mut replay_end = replay_end;
    let replay = if replay_len > 0 {
        match read_frame(&mut stream) {
            Ok(Frame::Data(bytes)) if bytes.len() >= replay_len => {
                // Outbox can coalesce the first live bytes with the replay frame.
                replay_end =
                    replay_end.map(|end| end.saturating_add((bytes.len() - replay_len) as u64));
                bytes
            }
            Ok(_) => return Err("invalid daemon replay".into()),
            Err(e) => return Err(format!("daemon replay read failed: {e}")),
        }
    } else {
        Vec::new()
    };

    // Clear handshake read timeout so the background PTY reader blocks cleanly until data/EOF.
    let _ = stream.set_read_timeout(None);
    let write_clone = stream
        .try_clone()
        .map_err(|e| format!("clone daemon socket failed: {e}"))?;
    Ok(DaemonAttachment {
        daemon_pane_id: id,
        shell_pid,
        profile,
        direct_command,
        alive,
        device_replies,
        replay,
        replay_end,
        protection_override,
        protection_origin,
        effective_protected,
        coverage,
        session_id,
        sandbox_applied: sandbox_applied.map(|b| *b),
        process_registration: process_registration.map(|b| *b),
        reader: stream,
        writer: Arc::new(Mutex::new(write_clone)),
    })
}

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
    use super::protocol::{CAP_PROTECTION_METADATA, DaemonInfo};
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
                    app_version: env!("CARGO_PKG_VERSION").into(),
                    build_id: env!("EDDA_BUILD_ID").into(),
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
