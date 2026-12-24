//! Establish a PTY over an already negotiated daemon connection.
use super::*;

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
pub fn submit_spawn(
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

pub(super) fn finish_attach(mut stream: UnixStream) -> Result<DaemonAttachment, String> {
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
