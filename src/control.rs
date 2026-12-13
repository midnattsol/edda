//! Local `tieline/1` IPC server (`edda ctl`) and `tieline::mcp_bridge` stdio MCP server (`edda mcp`).
//!
//! Security model:
//! - Opt-in via `[control] enabled = true` in `~/.config/edda/config.toml` (disabled by default).
//! - Bound via `tieline::Server` in `$XDG_RUNTIME_DIR/tieline/edda-<pid>.sock` with `0700`/`0600`
//!   permissions and kernel `SO_PEERCRED` peer UID/PID verification.
//! - Pane access is opt-in per pane (`allow_read = "shared"`, `allow_send = "shared"`) with
//!   optional PID binding (`Grant::with_pid`).
//! - `propose_send` (`OpEffect::Propose`) lets read-only agents propose commands for 1-click user
//!   approval in the pane or Mission Control without executing anything automatically.
//! - `edda mcp` enforces Secret Shield redaction on pane reads.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const WAIT_PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Describe,
    List,
    Read {
        pane_id: Option<u64>,
        #[serde(default = "default_read_lines")]
        lines: usize,
        #[serde(default = "default_true")]
        redact: bool,
        #[serde(default)]
        cursor: Option<u64>,
        #[serde(default)]
        max_bytes: Option<usize>,
    },
    /// Queries live pane status (`idle`, `working`, `needs_input`, `failed`) for `wait` loops.
    Status {
        pane_id: Option<u64>,
    },
    /// Blocks on the control worker until `until` (`idle`, `needs_input`, or `match:<text>`) matches
    /// or `timeout_secs` elapses — streams `progress` events and supports cooperative `cancel`.
    Wait {
        pane_id: Option<u64>,
        #[serde(default = "default_wait_until")]
        until: String,
        #[serde(default = "default_wait_timeout")]
        timeout_secs: u64,
    },
    Send {
        pane_id: u64,
        text: String,
    },
    /// Proposes a command on a readable pane for explicit 1-click user approval (`OpEffect::Propose`).
    ProposeSend {
        pane_id: u64,
        text: String,
        #[serde(default)]
        reason: Option<String>,
    },
    SpawnTab {
        group: Option<String>,
        color: Option<u8>,
        cwd: Option<String>,
        cmd: Option<String>,
        #[serde(default = "default_true")]
        share: bool,
    },
    SpawnSplit {
        axis: String,
        pane_id: Option<u64>,
        cwd: Option<String>,
        cmd: Option<String>,
        #[serde(default = "default_true")]
        share: bool,
    },
    Notify {
        pane_id: Option<u64>,
        message: String,
    },
}

/// Compact `tieline/1` manifest describing Edda's local control surface (~80 tokens in compact form,
/// plus optional `params_schema` for MCP/ACP bridges and `workspace` for multi-window matching).
pub fn edda_manifest(workspace: Option<String>) -> tieline::Manifest {
    let mut m = tieline::Manifest::new(
        "edda",
        env!("CARGO_PKG_VERSION"),
        vec![
            tieline::OpSpec {
                op: "describe".to_owned(),
                usage: "describe".to_owned(),
                summary: "Return compact tieline/1 capability manifest".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            tieline::OpSpec {
                op: "list".to_owned(),
                usage: "list".to_owned(),
                summary: "List accessible tabs, panes, cwd, and activity".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            tieline::OpSpec {
                op: "read".to_owned(),
                usage: "read [pane_id] [--lines N] [--cursor C] [--max-bytes B]".to_owned(),
                summary: "Read redacted pane output or incremental delta since cursor".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "lines": { "type": "integer" },
                        "cursor": { "type": "integer" },
                        "max_bytes": { "type": "integer" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "wait".to_owned(),
                usage: "wait [pane_id] [--until idle|needs_input|match:<pat>] [--timeout S]"
                    .to_owned(),
                summary: "Block with live progress events until pane becomes idle, needs input, or matches"
                    .to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "until": { "type": "string" },
                        "timeout_secs": { "type": "integer" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "subscribe".to_owned(),
                usage: "subscribe [topics...]".to_owned(),
                summary: "Subscribe to push events (e.g. pane.*, pane.needs_input, pane.failed, pane.proposal)"
                    .to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "topics": { "type": "array", "items": { "type": "string" } }
                    }
                })),
            },
            tieline::OpSpec {
                op: "propose_send".to_owned(),
                usage: "propose_send <pane_id> <text> [--reason R]".to_owned(),
                summary: "Propose a command on a pane for 1-click user approval (safe in Plan/ReadOnly mode)"
                    .to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Propose,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["pane_id", "text"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "text": { "type": "string" },
                        "reason": { "type": "string" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "send".to_owned(),
                usage: "send <pane_id> <text>".to_owned(),
                summary: "Write text to a shared pane".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["pane_id", "text"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "text": { "type": "string" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "spawn_tab".to_owned(),
                usage: "spawn_tab [--group G] [--cwd D] [--cmd C]".to_owned(),
                summary: "Open a new terminal tab (auto-bound to caller PID)".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string" },
                        "cwd": { "type": "string" },
                        "cmd": { "type": "string" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "spawn_split".to_owned(),
                usage: "spawn_split <right|down> [--pane ID] [--cwd D] [--cmd C]".to_owned(),
                summary: "Split an existing pane (auto-bound to caller PID)".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "axis": { "type": "string", "enum": ["right", "down"] },
                        "pane_id": { "type": "integer" },
                        "cwd": { "type": "string" },
                        "cmd": { "type": "string" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "notify".to_owned(),
                usage: "notify [--pane ID] <message>".to_owned(),
                summary: "Show a toast notification in Edda".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["message"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "message": { "type": "string" }
                    }
                })),
            },
        ],
    );
    if let Some(ws) = workspace {
        m = m.with_workspace(ws);
    }
    m
}

fn default_read_lines() -> usize {
    120
}

fn default_true() -> bool {
    true
}

fn default_wait_until() -> String {
    "idle".to_owned()
}

fn default_wait_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ControlResponse {
    Ok { ok: bool, data: Value },
    Error { ok: bool, error: String },
}

impl ControlResponse {
    pub fn ok(data: Value) -> Self {
        Self::Ok { ok: true, data }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self::Error {
            ok: false,
            error: msg.into(),
        }
    }
}

pub struct PendingControlRequest {
    pub request: ControlRequest,
    pub peer_pid: Option<u32>,
    pub reply: mpsc::SyncSender<ControlResponse>,
}

/// Resolves a human-readable process name for a kernel-verified peer PID (Linux `/proc/<pid>/comm`).
pub fn resolve_peer_name(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Active unified `tieline/1` local IPC server owned by the GUI window.
pub struct ControlServer {
    server: tieline::Server,
    event_bus: tieline::EventBus,
    wait_signal: Arc<(Mutex<u64>, Condvar)>,
}

impl ControlServer {
    /// Starts the unified `tieline/1` server at `$XDG_RUNTIME_DIR/tieline/edda-<pid>.sock`
    /// with an atomic `$XDG_RUNTIME_DIR/edda.sock` symlink and `EventBus` pub-sub.
    pub fn start(tx: async_channel::Sender<PendingControlRequest>) -> Result<Self, String> {
        Self::start_in_dir(&runtime_dir(), &tieline::tieline_runtime_dir(), tx)
    }

    fn start_in_dir(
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
                        peer.pid,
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

fn runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    PathBuf::from("/tmp")
}

pub fn default_socket_path() -> PathBuf {
    if let Some(sock) = std::env::var_os("EDDA_SOCKET").filter(|v| !v.is_empty()) {
        return PathBuf::from(sock);
    }
    runtime_dir().join("edda.sock")
}

fn tieline_to_control_request(req: &tieline::Request) -> Result<ControlRequest, String> {
    let p = &req.params;
    match req.op.as_str() {
        "describe" => Ok(ControlRequest::Describe),
        "list" => Ok(ControlRequest::List),
        "read" => Ok(ControlRequest::Read {
            pane_id: p.get("pane_id").and_then(Value::as_u64),
            lines: p
                .get("lines")
                .and_then(Value::as_u64)
                .map_or(120, |n| n.clamp(1, 500) as usize),
            redact: p.get("redact").and_then(Value::as_bool).unwrap_or(true),
            cursor: req.cursor.or_else(|| p.get("cursor").and_then(Value::as_u64)),
            max_bytes: req
                .max_bytes
                .or_else(|| p.get("max_bytes").and_then(Value::as_u64).map(|n| n as usize)),
        }),
        "status" => Ok(ControlRequest::Status {
            pane_id: p.get("pane_id").and_then(Value::as_u64),
        }),
        "wait" => Ok(ControlRequest::Wait {
            pane_id: p.get("pane_id").and_then(Value::as_u64),
            until: p
                .get("until")
                .and_then(Value::as_str)
                .unwrap_or("idle")
                .to_owned(),
            timeout_secs: p
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 300),
        }),
        "send" => {
            let pane_id = p
                .get("pane_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing integer pane_id".to_owned())?;
            let text = p
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string text".to_owned())?
                .to_owned();
            Ok(ControlRequest::Send { pane_id, text })
        }
        "propose_send" => {
            let pane_id = p
                .get("pane_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing integer pane_id".to_owned())?;
            let text = p
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string text".to_owned())?
                .to_owned();
            let reason = p
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Ok(ControlRequest::ProposeSend {
                pane_id,
                text,
                reason,
            })
        }
        "spawn_tab" => Ok(ControlRequest::SpawnTab {
            group: p.get("group").and_then(Value::as_str).map(str::to_owned),
            color: p.get("color").and_then(Value::as_u64).map(|c| c as u8),
            cwd: p.get("cwd").and_then(Value::as_str).map(str::to_owned),
            cmd: p.get("cmd").and_then(Value::as_str).map(str::to_owned),
            share: p.get("share").and_then(Value::as_bool).unwrap_or(true),
        }),
        "spawn_split" => Ok(ControlRequest::SpawnSplit {
            axis: p
                .get("axis")
                .and_then(Value::as_str)
                .unwrap_or("right")
                .to_owned(),
            pane_id: p.get("pane_id").and_then(Value::as_u64),
            cwd: p.get("cwd").and_then(Value::as_str).map(str::to_owned),
            cmd: p.get("cmd").and_then(Value::as_str).map(str::to_owned),
            share: p.get("share").and_then(Value::as_bool).unwrap_or(true),
        }),
        "notify" => {
            let message = p
                .get("message")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string message".to_owned())?
                .to_owned();
            Ok(ControlRequest::Notify {
                pane_id: p.get("pane_id").and_then(Value::as_u64),
                message,
            })
        }
        other => Err(format!("unknown tieline op: {other}")),
    }
}

fn control_request_to_tieline(req: &ControlRequest) -> tieline::Request {
    match req {
        ControlRequest::Describe => tieline::Request::new("describe", json!({})),
        ControlRequest::List => tieline::Request::new("list", json!({})),
        ControlRequest::Read {
            pane_id,
            lines,
            redact,
            cursor,
            max_bytes,
        } => {
            let mut r = tieline::Request::new(
                "read",
                json!({
                    "pane_id": pane_id,
                    "lines": lines,
                    "redact": redact,
                }),
            );
            r.cursor = *cursor;
            r.max_bytes = *max_bytes;
            r
        }
        ControlRequest::Status { pane_id } => {
            tieline::Request::new("status", json!({ "pane_id": pane_id }))
        }
        ControlRequest::Wait {
            pane_id,
            until,
            timeout_secs,
        } => tieline::Request::new(
            "wait",
            json!({
                "pane_id": pane_id,
                "until": until,
                "timeout_secs": timeout_secs,
            }),
        ),
        ControlRequest::Send { pane_id, text } => {
            tieline::Request::new("send", json!({ "pane_id": pane_id, "text": text }))
        }
        ControlRequest::ProposeSend {
            pane_id,
            text,
            reason,
        } => tieline::Request::new(
            "propose_send",
            json!({ "pane_id": pane_id, "text": text, "reason": reason }),
        ),
        ControlRequest::SpawnTab {
            group,
            color,
            cwd,
            cmd,
            share,
        } => tieline::Request::new(
            "spawn_tab",
            json!({
                "group": group,
                "color": color,
                "cwd": cwd,
                "cmd": cmd,
                "share": share,
            }),
        ),
        ControlRequest::SpawnSplit {
            axis,
            pane_id,
            cwd,
            cmd,
            share,
        } => tieline::Request::new(
            "spawn_split",
            json!({
                "axis": axis,
                "pane_id": pane_id,
                "cwd": cwd,
                "cmd": cmd,
                "share": share,
            }),
        ),
        ControlRequest::Notify { pane_id, message } => tieline::Request::new(
            "notify",
            json!({ "pane_id": pane_id, "message": message }),
        ),
    }
}

fn control_to_tieline_response(resp: ControlResponse, req_id: Option<u64>) -> tieline::Response {
    match resp {
        ControlResponse::Ok { data, .. } => {
            let cursor = data.get("cursor").and_then(Value::as_u64);
            let truncated = data.get("truncated").and_then(Value::as_bool);
            let mut out = tieline::Response::ok(data).with_id(req_id);
            out.cursor = cursor;
            out.truncated = truncated;
            out
        }
        ControlResponse::Error { error, .. } => {
            let code = if error.contains("private") || error.contains("disabled") {
                tieline::ErrorCode::Denied
            } else if error.contains("not found") {
                tieline::ErrorCode::NotFound
            } else if error.contains("cancelled") {
                tieline::ErrorCode::Cancelled
            } else if error.contains("timed out") {
                tieline::ErrorCode::Timeout
            } else {
                tieline::ErrorCode::InvalidRequest
            };
            tieline::Response::err(code, error).with_id(req_id)
        }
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

// ---------------------------------------------------------------------------
// `edda ctl` CLI client
// ---------------------------------------------------------------------------

pub fn run_ctl_cli(args: &[String]) -> i32 {
    let mut socket = default_socket_path();
    let mut idx = 0usize;
    while idx < args.len() {
        if args[idx] == "--socket" {
            let Some(path) = args.get(idx + 1) else {
                eprintln!("edda ctl: --socket requires a path");
                return 2;
            };
            socket = PathBuf::from(path);
            idx += 2;
        } else {
            break;
        }
    }

    let sub = args.get(idx).map(String::as_str).unwrap_or("help");
    let rest = args.get(idx + 1..).unwrap_or(&[]);

    if matches!(sub, "help" | "-h" | "--help") {
        print_ctl_help();
        return 0;
    }

    let req = match parse_ctl_request(sub, rest) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("edda ctl: {msg}");
            return 2;
        }
    };

    match send_request(&socket, &req) {
        Ok(ControlResponse::Ok { data, .. }) => {
            if let Some(text) = data.get("text").and_then(Value::as_str)
                && matches!(req, ControlRequest::Read { .. })
            {
                println!("{text}");
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string())
                );
            }
            0
        }
        Ok(ControlResponse::Error { error, .. }) => {
            eprintln!("edda ctl error: {error}");
            1
        }
        Err(err) => {
            eprintln!("edda ctl error: {err}");
            1
        }
    }
}

fn env_pane_id() -> Option<u64> {
    std::env::var("EDDA_PANE_ID").ok()?.parse::<u64>().ok()
}

fn unescape_ctl_send(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_ctl_request(sub: &str, args: &[String]) -> Result<ControlRequest, String> {
    match sub {
        "describe" => {
            if let Some(extra) = args.first() {
                return Err(format!("unexpected argument for describe: {extra}"));
            }
            Ok(ControlRequest::Describe)
        }
        "list" => {
            if let Some(extra) = args.first() {
                return Err(format!("unexpected argument for list: {extra}"));
            }
            Ok(ControlRequest::List)
        }
        "read" => {
            let mut pane_id = env_pane_id();
            let mut lines = 120usize;
            let mut redact = true;
            let mut cursor = None;
            let mut max_bytes = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--lines" | "-n" => {
                        let val = args.get(i + 1).ok_or("--lines requires a number")?;
                        lines = val.parse().map_err(|_| "invalid --lines number")?;
                        i += 2;
                    }
                    "--cursor" => {
                        let val = args.get(i + 1).ok_or("--cursor requires a number")?;
                        cursor = Some(val.parse().map_err(|_| "invalid --cursor number")?);
                        i += 2;
                    }
                    "--max-bytes" => {
                        let val = args.get(i + 1).ok_or("--max-bytes requires a number")?;
                        max_bytes = Some(val.parse().map_err(|_| "invalid --max-bytes number")?);
                        i += 2;
                    }
                    "--raw" => {
                        redact = false;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag: {other}"));
                    }
                    other => {
                        pane_id = Some(other.parse().map_err(|_| "invalid pane_id")?);
                        i += 1;
                    }
                }
            }
            Ok(ControlRequest::Read {
                pane_id,
                lines,
                redact,
                cursor,
                max_bytes,
            })
        }
        "wait" => {
            let mut pane_id = env_pane_id();
            let mut until = "idle".to_owned();
            let mut timeout_secs = 30u64;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--until" => {
                        until = args.get(i + 1).ok_or("--until requires a condition")?.clone();
                        i += 2;
                    }
                    "--timeout" => {
                        let val = args.get(i + 1).ok_or("--timeout requires seconds")?;
                        timeout_secs = val.parse().map_err(|_| "invalid --timeout seconds")?;
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag: {other}"));
                    }
                    other => {
                        pane_id = Some(other.parse().map_err(|_| "invalid pane_id")?);
                        i += 1;
                    }
                }
            }
            Ok(ControlRequest::Wait {
                pane_id,
                until,
                timeout_secs: timeout_secs.clamp(1, 300),
            })
        }
        "send" => {
            if args.len() < 2 {
                return Err("usage: edda ctl send <pane_id> <text>".to_owned());
            }
            let pane_id = args[0].parse::<u64>().map_err(|_| "invalid pane_id")?;
            let text = unescape_ctl_send(&args[1..].join(" "));
            Ok(ControlRequest::Send { pane_id, text })
        }
        "propose" => {
            if args.len() < 2 {
                return Err("usage: edda ctl propose <pane_id> <text> [--reason <reason>]".to_owned());
            }
            let pane_id = args[0].parse::<u64>().map_err(|_| "invalid pane_id")?;
            let mut reason = None;
            let mut parts = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--reason" {
                    reason = Some(args.get(i + 1).ok_or("--reason requires a value")?.clone());
                    i += 2;
                } else {
                    parts.push(args[i].as_str());
                    i += 1;
                }
            }
            if parts.is_empty() {
                return Err("propose requires a command text".to_owned());
            }
            Ok(ControlRequest::ProposeSend {
                pane_id,
                text: unescape_ctl_send(&parts.join(" ")),
                reason,
            })
        }
        "tab" => {
            let mut group = None;
            let mut color = None;
            let mut cwd = None;
            let mut cmd = None;
            let mut share = true;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--group" => {
                        group = Some(args.get(i + 1).ok_or("--group requires a name")?.clone());
                        i += 2;
                    }
                    "--color" => {
                        let val = args.get(i + 1).ok_or("--color requires 0..5")?;
                        let parsed = val.parse::<u8>().map_err(|_| "invalid --color (0..5)")?;
                        if parsed > 5 {
                            return Err("invalid --color (must be 0..5)".to_owned());
                        }
                        color = Some(parsed);
                        i += 2;
                    }
                    "--cwd" => {
                        cwd = Some(args.get(i + 1).ok_or("--cwd requires a path")?.clone());
                        i += 2;
                    }
                    "--cmd" => {
                        cmd = Some(args.get(i + 1).ok_or("--cmd requires a command")?.clone());
                        i += 2;
                    }
                    "--private" => {
                        share = false;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag for tab: {other}")),
                }
            }
            Ok(ControlRequest::SpawnTab {
                group,
                color,
                cwd,
                cmd,
                share,
            })
        }
        "split" => {
            let mut axis = "right".to_owned();
            let mut pane_id = env_pane_id();
            let mut cwd = None;
            let mut cmd = None;
            let mut share = true;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "right" | "down" => {
                        axis = args[i].clone();
                        i += 1;
                    }
                    "--pane" => {
                        let val = args.get(i + 1).ok_or("--pane requires a pane_id")?;
                        pane_id = Some(val.parse().map_err(|_| "invalid --pane id")?);
                        i += 2;
                    }
                    "--cwd" => {
                        cwd = Some(args.get(i + 1).ok_or("--cwd requires a path")?.clone());
                        i += 2;
                    }
                    "--cmd" => {
                        cmd = Some(args.get(i + 1).ok_or("--cmd requires a command")?.clone());
                        i += 2;
                    }
                    "--private" => {
                        share = false;
                        i += 1;
                    }
                    other => return Err(format!("unknown argument for split: {other}")),
                }
            }
            Ok(ControlRequest::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share,
            })
        }
        "notify" => {
            let mut pane_id = env_pane_id();
            let mut parts = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--pane" {
                    let val = args.get(i + 1).ok_or("--pane requires a pane_id")?;
                    pane_id = Some(val.parse().map_err(|_| "invalid --pane id")?);
                    i += 2;
                } else {
                    parts.push(args[i].as_str());
                    i += 1;
                }
            }
            if parts.is_empty() {
                return Err("usage: edda ctl notify [--pane <id>] <message>".to_owned());
            }
            Ok(ControlRequest::Notify {
                pane_id,
                message: parts.join(" "),
            })
        }
        other => Err(format!("unknown subcommand '{other}' (run 'edda ctl help')")),
    }
}

fn print_ctl_help() {
    println!(
        "edda ctl — local tieline/1 IPC control for Edda\n\
         \n\
         Usage:\n\
         \x20 edda ctl [--socket <path>] describe\n\
         \x20 edda ctl [--socket <path>] list\n\
         \x20 edda ctl [--socket <path>] read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--raw]\n\
         \x20 edda ctl [--socket <path>] wait [pane_id] [--until idle|needs_input|match:<pat>] [--timeout S]\n\
         \x20 edda ctl [--socket <path>] send <pane_id> <text>\n\
         \x20 edda ctl [--socket <path>] propose <pane_id> <text> [--reason <reason>]\n\
         \x20 edda ctl [--socket <path>] tab [--group <name>] [--color 0..5] [--cwd <dir>] [--cmd <cmd>] [--private]\n\
         \x20 edda ctl [--socket <path>] split [right|down] [--pane <id>] [--cwd <dir>] [--cmd <cmd>] [--private]\n\
         \x20 edda ctl [--socket <path>] notify [--pane <id>] <message>"
    );
}

// ---------------------------------------------------------------------------
// `edda mcp` stdio MCP server powered by `tieline::mcp_bridge`
// ---------------------------------------------------------------------------

fn mcp_authorize(
    _svc: &tieline::HubService,
    req: &tieline::Request,
    _spec: Option<&tieline::OpSpec>,
) -> Result<(), String> {
    if req.op == "read" && req.params.get("redact").and_then(Value::as_bool) == Some(false) {
        return Err("edda mcp always requires Secret Shield redaction on read".to_owned());
    }
    Ok(())
}

pub fn run_mcp_stdio(args: &[String]) -> i32 {
    let mut socket = default_socket_path();
    let mut idx = 0usize;
    while idx < args.len() {
        if args[idx] == "--socket" {
            let Some(path) = args.get(idx + 1) else {
                eprintln!("edda mcp: --socket requires a path");
                return 2;
            };
            socket = PathBuf::from(path);
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let mut hub = tieline::Hub::new();
    hub.register_socket("edda", socket);
    if let Err(err) = tieline::mcp_bridge::run_mcp_stdio(&mut hub, mcp_authorize) {
        eprintln!("edda mcp error: {err}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::thread;

    use super::*;

    #[test]
    fn parses_ctl_subcommands() {
        let req = parse_ctl_request(
            "tab",
            &[
                "--group".into(),
                "Agentes".into(),
                "--color".into(),
                "2".into(),
                "--cmd".into(),
                "cargo test".into(),
            ],
        )
        .unwrap();
        assert!(matches!(
            req,
            ControlRequest::SpawnTab {
                group: Some(ref g),
                color: Some(2),
                cmd: Some(ref c),
                share: true,
                ..
            } if g == "Agentes" && c == "cargo test"
        ));

        let read = parse_ctl_request("read", &["42".into(), "--lines".into(), "50".into()]).unwrap();
        assert!(matches!(
            read,
            ControlRequest::Read {
                pane_id: Some(42),
                lines: 50,
                redact: true,
                cursor: None,
                max_bytes: None,
            }
        ));

        let prop = parse_ctl_request(
            "propose",
            &[
                "7".into(),
                "cargo".into(),
                "test".into(),
                "--reason".into(),
                "Run suite".into(),
            ],
        )
        .unwrap();
        assert!(matches!(
            prop,
            ControlRequest::ProposeSend {
                pane_id: 7,
                ref text,
                reason: Some(ref r),
            } if text == "cargo test" && r == "Run suite"
        ));

        // Out-of-range color, missing args, and escape handling.
        assert!(parse_ctl_request("tab", &["--color".into(), "6".into()]).is_err());
        assert!(parse_ctl_request("notify", &["--pane".into()]).is_err());
        assert!(parse_ctl_request("list", &["extra".into()]).is_err());
        let send = parse_ctl_request("send", &["3".into(), r"echo a\\nb\n".into()]).unwrap();
        assert!(matches!(
            send,
            ControlRequest::Send { pane_id: 3, ref text } if text == "echo a\\nb\n"
        ));
    }

    #[test]
    fn manifest_exposes_propose_and_read_write_effects() {
        let m = edda_manifest(Some("/tmp/ws".to_owned()));
        assert_eq!(m.protocol, "tieline/1");
        let propose = m.ops.iter().find(|o| o.op == "propose_send").unwrap();
        assert_eq!(propose.effective_effect(), tieline::OpEffect::Propose);
        let list = m.ops.iter().find(|o| o.op == "list").unwrap();
        assert_eq!(list.effective_effect(), tieline::OpEffect::ReadOnly);
        let send = m.ops.iter().find(|o| o.op == "send").unwrap();
        assert_eq!(send.effective_effect(), tieline::OpEffect::Write);
    }

    #[test]
    fn unified_tieline_server_supports_discovery_pubsub_progress_and_mcp_bridge() {
        let dir = std::env::temp_dir().join(format!("edda-ctrl-test-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = thread::spawn(move || {
            let mut status_polls = 0usize;
            while let Ok(pending) = rx.recv_blocking() {
                let resp = match pending.request {
                    ControlRequest::Describe => {
                        let m = edda_manifest(Some("/tmp/demo".to_owned()));
                        ControlResponse::ok(serde_json::to_value(m).unwrap())
                    }
                    ControlRequest::Status { pane_id } => {
                        status_polls += 1;
                        let st = if status_polls >= 2 { "idle" } else { "working" };
                        ControlResponse::ok(json!({
                            "pane_id": pane_id.unwrap_or(1),
                            "status": st,
                            "tail": format!("poll {status_polls}"),
                        }))
                    }
                    ControlRequest::List => ControlResponse::ok(json!({
                        "peer_pid": pending.peer_pid,
                    })),
                    _ => ControlResponse::ok(json!({ "ok": true })),
                };
                let _ = pending.reply.send(resp);
            }
        });

        let server = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
        let sock_path = server.socket_path().to_path_buf();
        let link_path = dir.join("edda.sock");

        // 1. Verify 0600 permissions + atomic symlink + tieline service discovery.
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "control socket must be 0600");
        assert_eq!(std::fs::read_link(&link_path).unwrap(), sock_path);

        let discovered = tieline::discover_services_in(&tieline_dir);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].tool, "edda");

        // 2. Verify `send_request` (used by `edda ctl`) receives kernel peer_pid.
        let list_resp = send_request(&link_path, &ControlRequest::List).unwrap();
        match list_resp {
            ControlResponse::Ok { data, .. } => {
                assert_eq!(
                    data.get("peer_pid").and_then(Value::as_u64),
                    Some(std::process::id() as u64)
                );
            }
            ControlResponse::Error { error, .. } => panic!("unexpected error: {error}"),
        }

        // 3. Verify `EventBus` pub-sub fan-out and subscriber_count.
        let mut session = tieline::Client::new(&sock_path).connect_session().unwrap();
        let sub_id = session.subscribe(&["pane.*"]).unwrap();
        assert!(sub_id > 0);
        assert_eq!(server.subscriber_count(), 1);
        let delivered = server.publish_event("pane.proposal", json!({ "pane_id": 1 }));
        assert_eq!(delivered, 1);
        let frame = session.read_frame().unwrap().unwrap();
        assert!(matches!(
            frame,
            tieline::StreamFrame::Event(ev) if ev.event == "pane.proposal"
        ));

        // 4. Verify `wait` streams live `progress` events before completing.
        let mut saw_progress = false;
        let wait_resp = session
            .call_with_events(
                &tieline::Request::new("wait", json!({ "pane_id": 1, "until": "idle", "timeout_secs": 5 }))
                    .with_id(42),
                Duration::from_secs(5),
                |ev| {
                    if ev.event == "progress" {
                        saw_progress = true;
                    }
                },
            )
            .unwrap();
        assert!(wait_resp.ok);
        assert!(saw_progress, "wait should emit at least one progress event");

        // 5. Verify `tieline::mcp_bridge` exposes `tieline_read` / `tieline_write` & enforces redaction.
        let mut hub = tieline::Hub::new();
        assert!(hub.register_socket("edda", sock_path.clone()));
        let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let init_out =
            tieline::mcp_bridge::handle_mcp_line(&mut hub, init_line, mcp_authorize).unwrap();
        let init_val: Value = serde_json::from_str(&init_out).unwrap();
        assert!(init_val["result"]["serverInfo"]["name"].is_string());

        let raw_read = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"edda","op":"read","params":{"pane_id":1,"redact":false}}}}"#;
        let raw_out =
            tieline::mcp_bridge::handle_mcp_line(&mut hub, raw_read, mcp_authorize).unwrap();
        let raw_val: Value = serde_json::from_str(&raw_out).unwrap();
        assert_eq!(raw_val["result"]["isError"], true);

        // Dropping server cleans up socket and symlink.
        drop(session);
        drop(hub);
        drop(server);
        assert!(!sock_path.exists(), "socket should be removed on drop");
        assert!(!link_path.exists(), "symlink should be removed on drop");

        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
