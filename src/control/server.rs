//! Active unified `tieline/1` IPC server, `EventBus` pub-sub, streaming wait loop, and client.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::protocol::{
    ControlRequest, ControlResponse, PendingControlRequest, control_request_to_tieline,
    control_to_tieline_response, tieline_to_control_request,
};
use super::{CLIENT_TIMEOUT, MAX_REQUEST_BYTES, WAIT_PROGRESS_INTERVAL, runtime_dir};

pub struct ControlServer {
    server: tieline::Server,
    event_bus: tieline::EventBus,
    wait_signal: Arc<(Mutex<u64>, Condvar)>,
}

// ctl is short lived. Bind its grants to the invoking process, while MCP and
// other persistent clients keep their own identity. Never trust a PID in JSON.
fn grant_owner(pid: u32) -> u32 {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    let mut system = System::new();
    let peer = Pid::from_u32(pid);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[peer]),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    if let Some(process) = system.process(peer)
        && process.cmd().get(1).is_some_and(|arg| arg == "ctl")
        && let Some(exe) = process.exe()
        && std::env::current_exe().is_ok_and(|own| own == exe)
        && let Some(parent) = process.parent()
        && parent.as_u32() > 1
    {
        return parent.as_u32();
    }
    pid
}

impl ControlServer {
    /// Starts the unified `tieline/1` server at `$XDG_RUNTIME_DIR/tieline/edda-<pid>.sock`
    /// with an atomic `$XDG_RUNTIME_DIR/edda.sock` symlink and `EventBus` pub-sub.
    pub fn start(tx: async_channel::Sender<PendingControlRequest>) -> Result<Self, String> {
        let dir = runtime_dir();
        ensure_secure_runtime_dir(&dir)?;
        Self::start_in_dir(&dir, &tieline::tieline_runtime_dir(), tx)
    }

    pub(super) fn start_in_dir(
        symlink_dir: &Path,
        tieline_dir: &Path,
        tx: async_channel::Sender<PendingControlRequest>,
    ) -> Result<Self, String> {
        static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed);
        let socket_path = if seq == 0 {
            tieline_dir.join(format!("edda-{pid}.sock"))
        } else {
            tieline_dir.join(format!("edda-{pid}-{seq}.sock"))
        };
        let latest_symlink = symlink_dir.join("edda.sock");

        let wait_signal = Arc::new((Mutex::new(0u64), Condvar::new()));
        let wait_signal_bg = Arc::clone(&wait_signal);
        let event_bus = tieline::EventBus::new();

        let mut cfg = tieline::ServerConfig::new(socket_path)
            .with_latest_symlink(latest_symlink)
            .with_event_bus(event_bus.clone());
        cfg.max_line_bytes = MAX_REQUEST_BYTES;

        let server = tieline::Server::bind_streaming(cfg, move |req, peer, events| {
            let req_id = req.id;
            match tieline_to_control_request(&req) {
                Ok(request) => {
                    let ctrl_resp = dispatch_to_ui_with_streaming(
                        request,
                        peer.pid.map(grant_owner),
                        &tx,
                        &wait_signal_bg,
                        Some(events),
                    );
                    control_to_tieline_response(ctrl_resp, req_id)
                }
                Err(e) => {
                    tieline::Response::err(tieline::ErrorCode::InvalidRequest, e).with_id(req_id)
                }
            }
        })
        .map_err(|e| format!("failed to bind tieline control server: {e}"))?;

        Ok(Self {
            server,
            event_bus,
            wait_signal,
        })
    }

    /// Returns the bound `tieline/1` socket path.
    pub fn socket_path(&self) -> &Path {
        self.server.socket_path()
    }

    /// Wakes any blocked `wait` clients immediately when pane state or output changes.
    pub fn notify_state_changed(&self) {
        let (lock, cvar) = &*self.wait_signal;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }

    /// Publishes an asynchronous `tieline/1` push event on `topic` to subscribed clients.
    pub fn publish_event(&self, topic: &str, data: Value) -> usize {
        self.event_bus.publish(topic, data)
    }

    /// Returns the number of currently active `EventBus` subscriptions.
    pub fn subscriber_count(&self) -> usize {
        self.event_bus.subscriber_count()
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.notify_state_changed();
    }
}


fn dispatch_single_to_ui(
    request: ControlRequest,
    peer_pid: Option<u32>,
    tx: &async_channel::Sender<PendingControlRequest>,
) -> ControlResponse {
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if tx
        .send_blocking(PendingControlRequest {
            request,
            peer_pid,
            reply: reply_tx,
        })
        .is_err()
    {
        ControlResponse::err("edda window closed")
    } else {
        reply_rx
            .recv_timeout(CLIENT_TIMEOUT)
            .unwrap_or_else(|_| ControlResponse::err("request timed out"))
    }
}

fn dispatch_to_ui_with_streaming(
    request: ControlRequest,
    peer_pid: Option<u32>,
    tx: &async_channel::Sender<PendingControlRequest>,
    wait_signal: &(Mutex<u64>, Condvar),
    events: Option<&tieline::EventSender>,
) -> ControlResponse {
    if let ControlRequest::Wait {
        pane_id,
        until,
        timeout_secs,
    } = request
    {
        return execute_wait_loop(
            pane_id,
            &until,
            timeout_secs.clamp(1, 300),
            peer_pid,
            tx,
            wait_signal,
            events,
        );
    }
    dispatch_single_to_ui(request, peer_pid, tx)
}

fn execute_wait_loop(
    pane_id: Option<u64>,
    until: &str,
    timeout_secs: u64,
    peer_pid: Option<u32>,
    tx: &async_channel::Sender<PendingControlRequest>,
    wait_signal: &(Mutex<u64>, Condvar),
    events: Option<&tieline::EventSender>,
) -> ControlResponse {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs);
    let match_pat = until.strip_prefix("match:").map(str::to_ascii_lowercase);
    let (lock, cvar) = wait_signal;

    let mut last_progress_sent: Option<Instant> = None;
    let mut last_status = String::new();
    let mut last_tail = String::new();

    loop {
        if events.is_some_and(tieline::EventSender::is_cancelled) {
            return ControlResponse::err("wait cancelled");
        }
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let resp = dispatch_single_to_ui(ControlRequest::Status { pane_id }, peer_pid, tx);
        match resp {
            ControlResponse::Error { error, .. } => return ControlResponse::err(error),
            ControlResponse::Ok { data, .. } => {
                let status = data
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("idle");
                let tail = data.get("tail").and_then(Value::as_str).unwrap_or("");
                let matched = if let Some(ref pat) = match_pat {
                    tail.to_ascii_lowercase().contains(pat)
                } else if until.eq_ignore_ascii_case("needs_input") {
                    status == "needs_input"
                } else {
                    status != "working"
                };
                if matched {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": true,
                        "status": status,
                        "tail": tail,
                    }));
                }

                let now = Instant::now();
                if now >= deadline {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": false,
                        "timed_out": true,
                        "status": status,
                        "tail": tail,
                    }));
                }

                // Stream live `progress` events on status/output changes or periodic heartbeat.
                if let Some(ev_tx) = events {
                    let changed = status != last_status || tail != last_tail;
                    let due = last_progress_sent
                        .is_none_or(|prev| now.duration_since(prev) >= WAIT_PROGRESS_INTERVAL);
                    if changed || due {
                        let elapsed_secs = now.duration_since(started).as_secs();
                        let _ = ev_tx.send(&tieline::Event::new(
                            "progress",
                            json!({
                                "pane_id": data.get("pane_id"),
                                "status": status,
                                "elapsed_secs": elapsed_secs,
                                "tail": tail,
                            }),
                        ));
                        last_status.clear();
                        last_status.push_str(status);
                        last_tail.clear();
                        last_tail.push_str(tail);
                        last_progress_sent = Some(now);
                    }
                }

                // Sleep event-driven on `Condvar` (wakes immediately on any PTY output / state update,
                // capped at 200ms so time-based transitions and `CancelToken` resolve promptly).
                let wait_for = (deadline - now).min(Duration::from_millis(200));
                if let Ok(guard) = lock.lock()
                    && *guard == seen_seq
                {
                    let _ = cvar.wait_timeout(guard, wait_for);
                }
            }
        }
    }
}

/// Sends a single `ControlRequest` to a running Edda instance over `tieline/1`.
pub fn send_request(socket: &Path, req: &ControlRequest) -> Result<ControlResponse, String> {
    let tl_req = control_request_to_tieline(req).with_id(1);
    let call_timeout = match req {
        ControlRequest::Wait { timeout_secs, .. } => {
            Duration::from_secs((*timeout_secs).clamp(1, 300) + 5)
        }
        _ => CLIENT_TIMEOUT,
    };
    let mut session = tieline::Client::new(socket)
        .with_timeout(call_timeout)
        .connect_session()
        .map_err(|e| {
            format!(
                "cannot connect to edda control socket ({}): {e}\n\
                 Hint: enable `[control] enabled = true` in ~/.config/edda/config.toml and restart edda.",
                socket.display()
            )
        })?;

    let resp = if matches!(req, ControlRequest::Wait { .. }) {
        session
            .call_with_events(&tl_req, call_timeout, |ev| {
                if ev.event == "progress" {
                    let st = ev
                        .data
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("working");
                    let secs = ev
                        .data
                        .get("elapsed_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    eprintln!("[edda wait] {st} ({secs}s)...");
                }
            })
            .map_err(|e| format!("tieline call error: {e}"))?
    } else {
        session
            .call(&tl_req)
            .map_err(|e| format!("tieline call error: {e}"))?
    };

    if resp.ok {
        Ok(ControlResponse::ok(resp.data.unwrap_or(Value::Null)))
    } else {
        let msg = resp
            .error
            .map_or_else(|| "unknown error".to_owned(), |e| e.message);
        Ok(ControlResponse::err(msg))
    }
}

fn ensure_secure_runtime_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::ErrorKind;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|e| format!("create control runtime dir {}: {e}", dir.display()))?;
            }
            Err(e) => {
                return Err(format!("stat control runtime dir {}: {e}", dir.display()));
            }
            Ok(_) => {}
        }

        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("stat control runtime dir {}: {e}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!(
                "control runtime path {} is not a directory",
                dir.display()
            ));
        }
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(format!(
                "control runtime dir {} owned by uid {} (expected {uid})",
                dir.display(),
                meta.uid()
            ));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("create control runtime dir {}: {e}", dir.display()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn ensure_secure_runtime_dir_creates_0700_and_rejects_symlinks() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("edda-ctrl-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let runtime = root.join("edda-runtime");
        ensure_secure_runtime_dir(&runtime).unwrap();
        let meta = std::fs::symlink_metadata(&runtime).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);

        // Tightens overly permissive existing dir back to 0700.
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_secure_runtime_dir(&runtime).unwrap();
        let meta2 = std::fs::symlink_metadata(&runtime).unwrap();
        assert_eq!(meta2.permissions().mode() & 0o777, 0o700);

        // Rejects symlinks to prevent /tmp symlink attacks.
        let link = root.join("symlink-runtime");
        std::os::unix::fs::symlink(&runtime, &link).unwrap();
        assert!(ensure_secure_runtime_dir(&link).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}

