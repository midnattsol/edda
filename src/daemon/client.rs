//! Client helpers for connecting to, auto-starting, spawning, and re-attaching PTYs on `edda daemon`.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::daemon_socket_path;
use super::protocol::{
    ClientReq, DaemonPaneInfo, DaemonResp, Frame, PROTOCOL_VERSION, read_frame, write_data,
    write_json, write_resize,
};

/// Active connection to a single daemon-hosted PTY.
pub struct DaemonAttachment {
    pub daemon_pane_id: u64,
    pub direct_command: bool,
    pub shell_pid: Option<u32>,
    pub alive: bool,
    pub device_replies: bool,
    pub replay: Vec<u8>,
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
    if let Ok(mut s) = stream.lock() {
        let _ = write_resize(&mut *s, cols, rows, width_px, height_px);
    }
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

pub(super) fn ping_daemon(sock: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(sock) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
    if write_json(&mut stream, &ClientReq::Ping).is_err() {
        return false;
    }
    matches!(
        read_frame(&mut stream),
        Ok(Frame::Json(raw))
            if matches!(
                serde_json::from_slice::<DaemonResp>(&raw),
                Ok(DaemonResp::Pong { version, .. }) if version == PROTOCOL_VERSION
            )
    )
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

/// Lists all live PTYs hosted on the running `edda daemon`.
pub fn list_daemon_panes() -> Result<Vec<DaemonPaneInfo>, String> {
    let sock = daemon_socket_path();
    let mut stream =
        UnixStream::connect(&sock).map_err(|_| "daemon is not running".to_owned())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    write_json(&mut stream, &ClientReq::List).map_err(|e| format!("send list failed: {e}"))?;
    let Frame::Json(raw) =
        read_frame(&mut stream).map_err(|e| format!("read list reply failed: {e}"))?
    else {
        return Err("unexpected daemon reply".to_owned());
    };
    match serde_json::from_slice::<DaemonResp>(&raw) {
        Ok(DaemonResp::PaneList { panes }) => Ok(panes),
        Ok(DaemonResp::Error { message }) => Err(message),
        _ => Err("unexpected daemon reply".to_owned()),
    }
}

/// Kills a single PTY hosted on `edda daemon` by its daemon pane ID.
pub fn kill_detached_pane(id: u64, shell_pid: Option<u32>) -> Result<(), String> {
    let sock = daemon_socket_path();
    let mut stream =
        UnixStream::connect(&sock).map_err(|_| "daemon is not running".to_owned())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    write_json(&mut stream, &ClientReq::KillDetached { id, shell_pid })
        .map_err(|e| format!("send kill failed: {e}"))?;
    read_control_reply(&mut stream)
}

fn read_control_reply(stream: &mut UnixStream) -> Result<(), String> {
    let Frame::Json(raw) = read_frame(stream).map_err(|e| e.to_string())? else {
        return Err("missing daemon reply".into());
    };
    match serde_json::from_slice::<DaemonResp>(&raw) {
        Ok(DaemonResp::Ok) => Ok(()),
        Ok(DaemonResp::Error { message }) => Err(message),
        _ => Err("unexpected daemon reply".into()),
    }
}

/// Stops the running `edda daemon` and terminates all hosted PTYs cleanly.
pub fn stop_daemon() -> Result<(), String> {
    let sock = daemon_socket_path();
    let mut stream =
        UnixStream::connect(&sock).map_err(|_| "daemon is not running".to_owned())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    write_json(&mut stream, &ClientReq::Shutdown)
        .map_err(|e| format!("send shutdown failed: {e}"))?;
    read_control_reply(&mut stream)
}

/// A local fallback is safe only while no Spawn frame could have been sent.
pub fn connect_for_spawn(detached_ttl_days: u64) -> Option<UnixStream> {
    UnixStream::connect(daemon_socket_path()).ok().or_else(|| {
        UnixStream::connect(ensure_daemon_running(detached_ttl_days)?).ok()
    })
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
    // Older daemons allow multiple writers. New daemons repeat this check atomically.
    if list_daemon_panes()?.iter().any(|p| p.id == id && p.attached_clients > 0) {
        return Err(format!("pane {id} is already attached"));
    }
    let sock = daemon_socket_path();
    let mut stream =
        UnixStream::connect(&sock).map_err(|e| format!("connect daemon failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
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
        direct_command,
        alive,
        device_replies,
        replay_len,
    } = resp
    else {
        return Err(match resp {
            DaemonResp::Error { message } => message,
            _ => "unexpected daemon response".to_owned(),
        });
    };

    let replay = if replay_len > 0 {
        match read_frame(&mut stream) {
            Ok(Frame::Data(bytes)) => bytes,
            Ok(_) => Vec::new(),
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
        direct_command,
        alive,
        device_replies,
        replay,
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
        write_json(&mut server, &DaemonResp::Error { message: "timeout".into() }).unwrap();
        assert_eq!(read_control_reply(&mut client).unwrap_err(), "timeout");
        write_json(&mut server, &DaemonResp::Ok).unwrap();
        assert!(read_control_reply(&mut client).is_ok());
        drop(server);
        assert!(read_control_reply(&mut client).is_err());
    }
}
