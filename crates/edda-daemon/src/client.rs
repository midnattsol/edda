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
    DaemonPaneInfo, DaemonResp, Frame, KILL_DETACHED, KILL_PANES, PROTOCOL_VERSION,
    RETIRE_WHEN_IDLE, read_frame, write_data, write_json, write_resize,
};
use super::{DaemonStatus, daemon_socket_path};
use edda_exec_runtime::process_supervision::ProcessRegistration;
use edda_exec_runtime::sandbox::SandboxAppliedReport;
use edda_security_core::execution::{ExecutionSessionId, SessionCoverageSnapshot};
use edda_security_core::protection::{ProtectionOrigin, ProtectionOverride};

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

pub fn kill_pane_on_socket(sock: &Path, id: u64, timeout: Duration) -> Result<(), String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let t = Some(timeout.max(Duration::from_millis(1)));
    let _ = stream.set_read_timeout(t);
    let _ = stream.set_write_timeout(t);
    expect_ok(&mut stream, &ClientReq::Kill { id })
}

/// Synchronous window close. Existing single-pane daemons still accept Kill.
pub fn kill_panes_sync(targets: &[(u64, Option<u32>)]) -> Result<(), String> {
    kill_panes_on_socket(&daemon_socket_path(), targets)
}

pub(crate) fn kill_panes_on_socket(
    sock: &Path,
    targets: &[(u64, Option<u32>)],
) -> Result<(), String> {
    if targets.is_empty() {
        return Ok(());
    }
    let mut stream = UnixStream::connect(sock).map_err(|e| e.to_string())?;
    let info = handshake(&mut stream).map_err(|e| format!("daemon unavailable ({e:?})"))?;
    if info.is_some_and(|info| info.supports(KILL_PANES)) {
        return expect_ok(
            &mut stream,
            &ClientReq::KillPanes {
                targets: targets.to_vec(),
            },
        );
    }
    drop(stream);
    for &(id, _) in targets {
        kill_pane_on_socket(sock, id, Duration::from_millis(200))?;
    }
    Ok(())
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
    if edda_platform::gpu::edda_set_vk_driver_files() {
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
pub fn claim_confirm_prompt_on_socket(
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

pub fn release_confirm_prompt_on_socket(sock: &Path, prompt_key: &str) -> Result<(), String> {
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

mod attach;
pub use attach::{attach_on_daemon, connect_for_spawn, submit_spawn};
#[cfg(test)]
pub(crate) use attach::{attach_on_socket, connect_for_spawn_with};
#[cfg(test)]
mod tests;
