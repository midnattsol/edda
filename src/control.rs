//! Local Unix-socket IPC (`edda ctl`) and stdio MCP server (`edda mcp`).
//!
//! Security model:
//! - Opt-in via `[control] enabled = true` in `~/.config/edda/config.toml` (disabled by default).
//! - Socket is created in `$XDG_RUNTIME_DIR` with `0600` owner-only permissions.
//! - Pane access is opt-in per pane (`allow_read = "shared"`, `allow_send = "shared"`).
//! - `edda mcp` ALWAYS forces Secret Shield redaction on pane reads.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_CLIENTS: usize = 16;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// or `timeout_secs` elapses — eliminates agent polling loops.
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

/// Compact `skald/1` manifest describing Edda's local control surface (~70 tokens in compact form,
/// plus optional `params_schema` for MCP/ACP bridges and `workspace` for multi-window matching).
pub fn edda_manifest(workspace: Option<String>) -> skald::Manifest {
    let mut m = skald::Manifest::new(
        "edda",
        env!("CARGO_PKG_VERSION"),
        vec![
            skald::OpSpec {
                op: "describe".to_owned(),
                usage: "describe".to_owned(),
                summary: "Return compact skald/1 capability manifest".to_owned(),
                requires_write: false,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            skald::OpSpec {
                op: "list".to_owned(),
                usage: "list".to_owned(),
                summary: "List accessible tabs, panes, cwd, and activity".to_owned(),
                requires_write: false,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            skald::OpSpec {
                op: "read".to_owned(),
                usage: "read [pane_id] [--lines N] [--cursor C] [--max-bytes B]".to_owned(),
                summary: "Read redacted pane output or incremental delta since cursor".to_owned(),
                requires_write: false,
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
            skald::OpSpec {
                op: "wait".to_owned(),
                usage: "wait [pane_id] [--until idle|needs_input|match:<pat>] [--timeout S]"
                    .to_owned(),
                summary: "Block with 0 tokens until pane becomes idle, needs input, or matches"
                    .to_owned(),
                requires_write: false,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "until": { "type": "string" },
                        "timeout_secs": { "type": "integer" }
                    }
                })),
            },
            skald::OpSpec {
                op: "send".to_owned(),
                usage: "send <pane_id> <text>".to_owned(),
                summary: "Write text to a shared pane".to_owned(),
                requires_write: true,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["pane_id", "text"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "text": { "type": "string" }
                    }
                })),
            },
            skald::OpSpec {
                op: "spawn_tab".to_owned(),
                usage: "spawn_tab [--group G] [--cwd D] [--cmd C]".to_owned(),
                summary: "Open a new terminal tab".to_owned(),
                requires_write: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string" },
                        "cwd": { "type": "string" },
                        "cmd": { "type": "string" }
                    }
                })),
            },
            skald::OpSpec {
                op: "spawn_split".to_owned(),
                usage: "spawn_split <right|down> [--pane ID] [--cwd D] [--cmd C]".to_owned(),
                summary: "Split an existing pane".to_owned(),
                requires_write: true,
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
            skald::OpSpec {
                op: "notify".to_owned(),
                usage: "notify [--pane ID] <message>".to_owned(),
                summary: "Show a toast notification in Edda".to_owned(),
                requires_write: false,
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
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok { data: Value },
    Error { error: String },
}

impl ControlResponse {
    pub fn ok(data: Value) -> Self {
        Self::Ok { data }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self::Error { error: msg.into() }
    }
}

pub struct PendingControlRequest {
    pub request: ControlRequest,
    pub reply: mpsc::SyncSender<ControlResponse>,
}

/// Active local Unix socket listener owned by the GUI window.
pub struct ControlServer {
    pub socket_path: PathBuf,
    symlink_path: Option<PathBuf>,
    discovery_link: Option<PathBuf>,
    wait_signal: Arc<(Mutex<u64>, Condvar)>,
    shutdown: Arc<AtomicBool>,
}

impl ControlServer {
    /// Wakes any blocked `wait` clients immediately when pane state or output changes.
    pub fn notify_state_changed(&self) {
        let (lock, cvar) = &*self.wait_signal;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify_state_changed();
        // Wake the blocking `accept()` call so the listener thread exits promptly.
        let _ = UnixStream::connect(&self.socket_path);
        let _ = std::fs::remove_file(&self.socket_path);
        if let Some(link) = &self.symlink_path
            && std::fs::read_link(link).ok().as_ref() == Some(&self.socket_path)
        {
            let _ = std::fs::remove_file(link);
        }
        if let Some(link) = &self.discovery_link
            && std::fs::read_link(link).ok().as_ref() == Some(&self.socket_path)
        {
            let _ = std::fs::remove_file(link);
        }
    }
}

struct ActiveClientGuard(Arc<AtomicUsize>);

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum BoundedRead {
    Eof,
    Line(String),
    TooLarge,
}

fn read_bounded_line<R: Read>(reader: R, max_bytes: usize) -> std::io::Result<BoundedRead> {
    let mut limited = BufReader::new(reader.take((max_bytes + 1) as u64));
    let mut line = String::new();
    let n = limited.read_line(&mut line)?;
    if n == 0 {
        return Ok(BoundedRead::Eof);
    }
    if line.len() > max_bytes {
        return Ok(BoundedRead::TooLarge);
    }
    Ok(BoundedRead::Line(line))
}

fn write_response(mut stream: &UnixStream, resp: &ControlResponse) {
    if let Ok(mut encoded) = serde_json::to_string(resp) {
        encoded.push('\n');
        let _ = stream.write_all(encoded.as_bytes());
        let _ = stream.flush();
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

impl ControlServer {
    /// Starts the Unix domain socket listener on a lightweight blocking thread (0% CPU when idle).
    pub fn start(tx: async_channel::Sender<PendingControlRequest>) -> Result<Self, String> {
        Self::start_in_dir(&runtime_dir(), tx)
    }

    fn start_in_dir(
        dir: &Path,
        tx: async_channel::Sender<PendingControlRequest>,
    ) -> Result<Self, String> {
        static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed);
        let socket_path = if seq == 0 {
            dir.join(format!("edda-{pid}.sock"))
        } else {
            dir.join(format!("edda-{pid}-{seq}.sock"))
        };
        let _ = std::fs::remove_file(&socket_path);

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| format!("failed to bind {}: {e}", socket_path.display()))?;

        // Restrict socket strictly to the current user (0600); fail closed if chmod fails.
        if let Err(e) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&socket_path);
            return Err(format!(
                "failed to set 0600 permissions on {}: {e}",
                socket_path.display()
            ));
        }

        // Atomically replace `edda.sock` via a temporary symlink + rename so clients never see ENOENT.
        let symlink_path = dir.join("edda.sock");
        let tmp_link = dir.join(format!("edda-{pid}-{seq}.sock.tmp"));
        let _ = std::fs::remove_file(&tmp_link);
        let symlink_ok = std::os::unix::fs::symlink(&socket_path, &tmp_link)
            .and_then(|()| std::fs::rename(&tmp_link, &symlink_path))
            .is_ok();
        if !symlink_ok {
            let _ = std::fs::remove_file(&tmp_link);
        }

        // Also register in `$XDG_RUNTIME_DIR/skald/edda-<pid>.sock` for `skald::discover_services()`.
        let discovery_dir = skald::skald_runtime_dir();
        let discovery_link = if std::fs::create_dir_all(&discovery_dir).is_ok() {
            let _ = std::fs::set_permissions(&discovery_dir, std::fs::Permissions::from_mode(0o700));
            let dlink = discovery_dir.join(format!("edda-{pid}.sock"));
            let _ = std::fs::remove_file(&dlink);
            if std::os::unix::fs::symlink(&socket_path, &dlink).is_ok() {
                Some(dlink)
            } else {
                None
            }
        } else {
            None
        };

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let wait_signal = Arc::new((Mutex::new(0u64), Condvar::new()));
        let wait_signal_bg = Arc::clone(&wait_signal);
        let active_clients = Arc::new(AtomicUsize::new(0));

        thread::Builder::new()
            .name("edda-control".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) || tx.is_closed() {
                        break;
                    }
                    let stream = match incoming {
                        Ok(s) => s,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if shutdown_bg.load(Ordering::Acquire) || tx.is_closed() {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                    };
                    if shutdown_bg.load(Ordering::Acquire) || tx.is_closed() {
                        break;
                    }
                    if active_clients.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CLIENTS {
                        active_clients.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));
                        write_response(
                            &stream,
                            &ControlResponse::err("too many concurrent control clients"),
                        );
                        continue;
                    }
                    let tx_client = tx.clone();
                    let wait_sig = Arc::clone(&wait_signal_bg);
                    let guard = ActiveClientGuard(Arc::clone(&active_clients));
                    let _ = thread::Builder::new()
                        .name("edda-ctl-client".into())
                        .spawn(move || {
                            let _guard = guard;
                            handle_connection(stream, &tx_client, &wait_sig);
                        });
                }
            })
            .map_err(|e| {
                let _ = std::fs::remove_file(&socket_path);
                if symlink_ok
                    && std::fs::read_link(&symlink_path).ok().as_ref() == Some(&socket_path)
                {
                    let _ = std::fs::remove_file(&symlink_path);
                }
                format!("failed to spawn control thread: {e}")
            })?;

        Ok(Self {
            socket_path,
            symlink_path: symlink_ok.then_some(symlink_path),
            discovery_link,
            wait_signal,
            shutdown,
        })
    }
}

fn skald_to_control_request(req: &skald::Request) -> Result<ControlRequest, String> {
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
        other => Err(format!("unknown skald op: {other}")),
    }
}

fn control_to_skald_response(resp: ControlResponse, req_id: Option<u64>) -> skald::Response {
    match resp {
        ControlResponse::Ok { data } => {
            let cursor = data.get("cursor").and_then(Value::as_u64);
            let truncated = data.get("truncated").and_then(Value::as_bool);
            let mut out = skald::Response::ok(data).with_id(req_id);
            out.cursor = cursor;
            out.truncated = truncated;
            out
        }
        ControlResponse::Error { error } => {
            let code = if error.contains("private") || error.contains("disabled") {
                skald::ErrorCode::Denied
            } else if error.contains("not found") {
                skald::ErrorCode::NotFound
            } else if error.contains("timed out") {
                skald::ErrorCode::Timeout
            } else {
                skald::ErrorCode::InvalidRequest
            };
            skald::Response::err(code, error).with_id(req_id)
        }
    }
}

fn dispatch_to_ui(
    request: ControlRequest,
    tx: &async_channel::Sender<PendingControlRequest>,
    wait_signal: &(Mutex<u64>, Condvar),
) -> ControlResponse {
    if let ControlRequest::Wait {
        pane_id,
        until,
        timeout_secs,
    } = request
    {
        return execute_wait_loop(pane_id, &until, timeout_secs.clamp(1, 300), tx, wait_signal);
    }
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if tx
        .send_blocking(PendingControlRequest {
            request,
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

fn execute_wait_loop(
    pane_id: Option<u64>,
    until: &str,
    timeout_secs: u64,
    tx: &async_channel::Sender<PendingControlRequest>,
    wait_signal: &(Mutex<u64>, Condvar),
) -> ControlResponse {
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    let match_pat = until.strip_prefix("match:").map(str::to_ascii_lowercase);
    let (lock, cvar) = wait_signal;
    loop {
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let resp = dispatch_to_ui(ControlRequest::Status { pane_id }, tx, wait_signal);
        match resp {
            ControlResponse::Error { error } => return ControlResponse::err(error),
            ControlResponse::Ok { data } => {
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
                let now = std::time::Instant::now();
                if now >= deadline {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": false,
                        "timed_out": true,
                        "status": status,
                        "tail": tail,
                    }));
                }
                // Sleep event-driven on `Condvar` (wakes immediately on any PTY output / state update,
                // capped at 400ms so time-based `working -> idle` transitions still resolve promptly).
                let wait_for = (deadline - now).min(Duration::from_millis(400));
                if let Ok(guard) = lock.lock()
                    && *guard == seen_seq
                {
                    let _ = cvar.wait_timeout(guard, wait_for);
                }
            }
        }
    }
}

fn handle_connection(
    stream: UnixStream,
    tx: &async_channel::Sender<PendingControlRequest>,
    wait_signal: &(Mutex<u64>, Condvar),
) {
    if let Err(e) = skald::verify_peer_credentials(&stream) {
        write_response(&stream, &ControlResponse::err(format!("peer denied: {e}")));
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(35)));
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));

    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);

    loop {
        let line = match skald::read_bounded_line(&mut reader, MAX_REQUEST_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => return,
            Err(skald::TransportError::FrameTooLarge(_)) => {
                write_response(&writer_stream, &ControlResponse::err("request too large"));
                return;
            }
            Err(_) => return,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Native `skald/1` envelope (has `"params"` field): keep session open for persistent calls!
        if let Ok(raw_val) = serde_json::from_str::<Value>(trimmed)
            && raw_val.get("params").is_some()
            && let Ok(skald_req) = serde_json::from_value::<skald::Request>(raw_val)
        {
            let req_id = skald_req.id;
            let skald_resp = match skald_to_control_request(&skald_req) {
                Ok(request) => {
                    let ctrl_resp = dispatch_to_ui(request, tx, wait_signal);
                    control_to_skald_response(ctrl_resp, req_id)
                }
                Err(e) => {
                    skald::Response::err(skald::ErrorCode::InvalidRequest, e).with_id(req_id)
                }
            };
            let mut s = &writer_stream;
            if skald::write_frame(&mut s, &skald_resp).is_err() {
                return;
            }
            continue;
        }

        // Legacy single-shot `ControlRequest` framing.
        let resp = match serde_json::from_str::<ControlRequest>(trimmed) {
            Ok(request) => dispatch_to_ui(request, tx, wait_signal),
            Err(err) => ControlResponse::err(format!("invalid request: {err}")),
        };
        write_response(&writer_stream, &resp);
        return;
    }
}

/// Sends a single `ControlRequest` to a running Edda instance over its Unix socket.
pub fn send_request(socket: &Path, req: &ControlRequest) -> Result<ControlResponse, String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        format!(
            "cannot connect to edda control socket ({}): {e}\n\
             Hint: enable `[control] enabled = true` in ~/.config/edda/config.toml and restart edda.",
            socket.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));

    let mut payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("write error: {e}"))?;
    stream.flush().map_err(|e| format!("flush error: {e}"))?;

    let line = match read_bounded_line(&stream, MAX_RESPONSE_BYTES)
        .map_err(|e| format!("read error: {e}"))?
    {
        BoundedRead::Eof => return Err("empty response from edda".to_owned()),
        BoundedRead::TooLarge => return Err("response from edda exceeded size limit".to_owned()),
        BoundedRead::Line(line) => line,
    };
    serde_json::from_str::<ControlResponse>(line.trim())
        .map_err(|e| format!("invalid response from edda: {e}"))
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
        Ok(ControlResponse::Ok { data }) => {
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
        Ok(ControlResponse::Error { error }) => {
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
                timeout_secs,
            })
        }
        "send" => {
            if args.len() < 2 {
                return Err("usage: edda ctl send <pane_id> <text>".to_owned());
            }
            let pane_id = args[0].parse().map_err(|_| "invalid pane_id")?;
            let text = unescape_ctl_send(&args[1..].join(" "));
            Ok(ControlRequest::Send { pane_id, text })
        }
        "tab" => {
            let mut group = None;
            let mut color = None;
            let mut cwd = None;
            let mut cmd = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--group" => {
                        group = Some(args.get(i + 1).ok_or("--group requires a name")?.clone());
                        i += 2;
                    }
                    "--color" => {
                        let val = args.get(i + 1).ok_or("--color requires 0..5")?;
                        let parsed: u8 = val.parse().map_err(|_| "invalid --color")?;
                        if parsed > 5 {
                            return Err("--color must be between 0 and 5".to_owned());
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
                    other => return Err(format!("unknown flag: {other}")),
                }
            }
            Ok(ControlRequest::SpawnTab {
                group,
                color,
                cwd,
                cmd,
                share: true,
            })
        }
        "split" => {
            let mut axis = "right".to_owned();
            let mut pane_id = env_pane_id();
            let mut cwd = None;
            let mut cmd = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--right" | "-r" => {
                        axis = "right".to_owned();
                        i += 1;
                    }
                    "--down" | "-d" => {
                        axis = "down".to_owned();
                        i += 1;
                    }
                    "--pane" => {
                        let val = args.get(i + 1).ok_or("--pane requires an id")?;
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
                    other => return Err(format!("unknown flag: {other}")),
                }
            }
            Ok(ControlRequest::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share: true,
            })
        }
        "notify" => {
            let mut pane_id = env_pane_id();
            let mut msg_parts = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--pane" {
                    let val = args.get(i + 1).ok_or("--pane requires an id")?;
                    pane_id = Some(val.parse().map_err(|_| "invalid --pane id")?);
                    i += 2;
                } else {
                    msg_parts.push(args[i].as_str());
                    i += 1;
                }
            }
            if msg_parts.is_empty() {
                return Err("usage: edda ctl notify [--pane ID] <message>".to_owned());
            }
            Ok(ControlRequest::Notify {
                pane_id,
                message: msg_parts.join(" "),
            })
        }
        other => Err(format!("unknown subcommand '{other}'. Run `edda ctl help`.")),
    }
}

fn print_ctl_help() {
    println!(
        "Edda Control CLI (requires `[control] enabled = true` in ~/.config/edda/config.toml)\n\n\
         USAGE:\n  edda ctl [--socket PATH] <COMMAND> [ARGS]\n\n\
         COMMANDS:\n  \
           list                                          List accessible panes & tabs\n  \
           read [pane_id] [--lines N] [--raw]            Read pane output (Secret Shield ON by default)\n  \
           send <pane_id> <text>                         Send input to a shared pane\n  \
           tab [--group NAME] [--color 0-5] [--cwd DIR] [--cmd CMD]\n  \
           split [--right|--down] [--pane ID] [--cwd DIR] [--cmd CMD]\n  \
           notify [--pane ID] <message>                  Trigger Agent Radar + toast"
    );
}

// ---------------------------------------------------------------------------
// `edda mcp` stdio JSON-RPC 2.0 MCP server
// ---------------------------------------------------------------------------

pub fn run_mcp_stdio(args: &[String]) -> i32 {
    let mut socket = default_socket_path();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--socket" {
            let Some(path) = args.get(i + 1) else {
                eprintln!("edda mcp: --socket requires a path");
                return 2;
            };
            socket = PathBuf::from(path);
            i += 2;
        } else {
            i += 1;
        }
    }

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_mcp_line(trimmed, &socket) {
            let _ = writeln!(out, "{reply}");
            let _ = out.flush();
        }
    }
    0
}

fn handle_mcp_line(raw: &str, socket: &Path) -> Option<String> {
    let msg: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {err}") }
                })
                .to_string(),
            );
        }
    };

    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notifications have no `id` and expect no reply.
    let id = id?;

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "edda",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": mcp_tool_schemas() }
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let result = execute_mcp_tool(tool_name, &tool_args, socket);
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
        }),
    };

    Some(response.to_string())
}

fn mcp_tool_schemas() -> Value {
    json!([
        {
            "name": "edda_list_panes",
            "description": "List Edda terminal panes that are shared with agents, including their pane_id, title, cwd, group, and activity state.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "edda_read_pane",
            "description": "Read recent output from a shared Edda pane. Output is always redacted through Secret Shield.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pane_id": { "type": "integer", "description": "Target shared pane ID." },
                    "lines": { "type": "integer", "description": "Number of recent lines to read (default 120, max 500)." }
                },
                "required": ["pane_id"]
            }
        },
        {
            "name": "edda_send_input",
            "description": "Send text or a command (include \\n to execute) to a shared Edda pane.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pane_id": { "type": "integer", "description": "Target shared pane ID." },
                    "text": { "type": "string", "description": "Text to send to the pane." }
                },
                "required": ["pane_id", "text"]
            }
        },
        {
            "name": "edda_open_tab",
            "description": "Open a new visible tab in Edda (automatically shared with agents), optionally placed in a named tab group and running a command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "group": { "type": "string", "description": "Optional tab group name (e.g. 'Agentes')." },
                    "color": { "type": "integer", "description": "Optional group color index 0..5." },
                    "cwd": { "type": "string", "description": "Optional working directory." },
                    "cmd": { "type": "string", "description": "Optional shell command to run inside the new tab." }
                }
            }
        },
        {
            "name": "edda_open_split",
            "description": "Open a new visible split pane in Edda (automatically shared with agents) and optionally run a command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "axis": { "type": "string", "enum": ["right", "down"], "description": "Split direction (default 'right')." },
                    "pane_id": { "type": "integer", "description": "Optional pane to split (defaults to active pane)." },
                    "cwd": { "type": "string", "description": "Optional working directory." },
                    "cmd": { "type": "string", "description": "Optional shell command to run inside the split." }
                }
            }
        },
        {
            "name": "edda_notify",
            "description": "Display a toast notification and trigger the Agent Radar attention indicator on a tab.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pane_id": { "type": "integer", "description": "Optional pane ID to highlight." },
                    "message": { "type": "string", "description": "Short notification message for the user." }
                },
                "required": ["message"]
            }
        }
    ])
}

fn build_mcp_request(name: &str, args: &Value) -> Result<ControlRequest, String> {
    match name {
        "edda_list_panes" => Ok(ControlRequest::List),
        "edda_read_pane" => {
            let pane_id = args
                .get("pane_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing integer pane_id".to_owned())?;
            let lines = args
                .get("lines")
                .and_then(Value::as_u64)
                .map_or(120, |n| n.clamp(1, 500) as usize);
            // MCP ALWAYS enforces Secret Shield redaction regardless of caller arguments.
            Ok(ControlRequest::Read {
                pane_id: Some(pane_id),
                lines,
                redact: true,
                cursor: args.get("cursor").and_then(Value::as_u64),
                max_bytes: args
                    .get("max_bytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize),
            })
        }
        "edda_send_input" => {
            let pane_id = args
                .get("pane_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing integer pane_id".to_owned())?;
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string text".to_owned())?;
            Ok(ControlRequest::Send {
                pane_id,
                text: text.to_owned(),
            })
        }
        "edda_open_tab" => {
            let color = match args.get("color") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let c = v
                        .as_u64()
                        .filter(|&c| c <= 5)
                        .ok_or_else(|| "color must be an integer 0..5".to_owned())?;
                    Some(c as u8)
                }
            };
            Ok(ControlRequest::SpawnTab {
                group: args.get("group").and_then(Value::as_str).map(str::to_owned),
                color,
                cwd: args.get("cwd").and_then(Value::as_str).map(str::to_owned),
                cmd: args.get("cmd").and_then(Value::as_str).map(str::to_owned),
                share: true,
            })
        }
        "edda_open_split" => {
            let axis = args
                .get("axis")
                .and_then(Value::as_str)
                .unwrap_or("right");
            if !matches!(axis, "right" | "down") {
                return Err("axis must be 'right' or 'down'".to_owned());
            }
            Ok(ControlRequest::SpawnSplit {
                axis: axis.to_owned(),
                pane_id: args.get("pane_id").and_then(Value::as_u64),
                cwd: args.get("cwd").and_then(Value::as_str).map(str::to_owned),
                cmd: args.get("cmd").and_then(Value::as_str).map(str::to_owned),
                share: true,
            })
        }
        "edda_notify" => {
            let message = args
                .get("message")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string message".to_owned())?;
            Ok(ControlRequest::Notify {
                pane_id: args.get("pane_id").and_then(Value::as_u64),
                message: message.to_owned(),
            })
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn execute_mcp_tool(name: &str, args: &Value, socket: &Path) -> Value {
    let req = match build_mcp_request(name, args) {
        Ok(r) => r,
        Err(msg) => return mcp_error(&msg),
    };

    match send_request(socket, &req) {
        Ok(ControlResponse::Ok { data }) => {
            let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            })
        }
        Ok(ControlResponse::Error { error }) => mcp_error(&error),
        Err(err) => mcp_error(&err),
    }
}

fn mcp_error(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

#[cfg(test)]
mod tests {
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
    }

    #[test]
    fn mcp_initialize_and_tools_list_return_valid_jsonrpc() {
        let sock = PathBuf::from("/tmp/nonexistent-edda-test.sock");
        let init_raw = handle_mcp_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#, &sock)
            .expect("reply");
        let init: Value = serde_json::from_str(&init_raw).unwrap();
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["serverInfo"]["name"], "edda");

        let list_raw = handle_mcp_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &sock)
            .expect("reply");
        let list: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 6);

        // Notifications must not produce a reply.
        assert!(
            handle_mcp_line(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                &sock
            )
            .is_none()
        );
    }

    #[test]
    fn read_bounded_line_enforces_limit_without_unbounded_alloc() {
        let ok = read_bounded_line(&b"hello\nrest"[..], 16).unwrap();
        assert!(matches!(ok, BoundedRead::Line(ref s) if s == "hello\n"));

        let eof = read_bounded_line(&b""[..], 16).unwrap();
        assert!(matches!(eof, BoundedRead::Eof));

        // Payload larger than limit without any newline must stop at max_bytes + 1.
        let oversized = vec![b'a'; 1024];
        let res = read_bounded_line(&oversized[..], 64).unwrap();
        assert!(matches!(res, BoundedRead::TooLarge));
    }

    #[test]
    fn ctl_and_mcp_enforce_security_and_edge_cases() {
        // MCP read ALWAYS forces Secret Shield redaction even if caller passes redact: false.
        let req = build_mcp_request(
            "edda_read_pane",
            &json!({ "pane_id": 7, "lines": 9999, "redact": false }),
        )
        .unwrap();
        assert!(matches!(
            req,
            ControlRequest::Read {
                pane_id: Some(7),
                lines: 500,
                redact: true,
                cursor: None,
                max_bytes: None,
            }
        ));

        // Out-of-range color and invalid split axis are rejected cleanly.
        assert!(build_mcp_request("edda_open_tab", &json!({ "color": 256 })).is_err());
        assert!(build_mcp_request("edda_open_split", &json!({ "axis": "up" })).is_err());
        assert!(parse_ctl_request("tab", &["--color".into(), "6".into()]).is_err());
        assert!(parse_ctl_request("notify", &["--pane".into()]).is_err());
        assert!(parse_ctl_request("list", &["extra".into()]).is_err());

        // Single-pass escape handling in `ctl send` preserves escaped backslashes.
        let send = parse_ctl_request("send", &["3".into(), r"echo a\\nb\n".into()]).unwrap();
        assert!(matches!(
            send,
            ControlRequest::Send { pane_id: 3, ref text } if text == "echo a\\nb\n"
        ));
    }

    #[test]
    fn control_server_permissions_concurrency_and_cleanup() {
        let dir = std::env::temp_dir().join(format!("edda-ctrl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = thread::spawn(move || {
            while let Ok(pending) = rx.recv_blocking() {
                let _ = pending.reply.send(ControlResponse::ok(json!({ "ok": true })));
            }
        });

        let server = ControlServer::start_in_dir(&dir, tx).unwrap();
        let sock_path = server.socket_path.clone();
        let link_path = dir.join("edda.sock");

        // Verify 0600 owner-only socket permissions.
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "control socket must be 0600");
        assert_eq!(std::fs::read_link(&link_path).unwrap(), sock_path);

        // Hold one slow client open without sending a newline; a second client must still succeed.
        let _slow_client = UnixStream::connect(&link_path).unwrap();
        let resp = send_request(&link_path, &ControlRequest::List).unwrap();
        assert!(matches!(resp, ControlResponse::Ok { .. }));

        // Oversized request (> 64 KiB) must be rejected cleanly with an error response.
        {
            let mut big = UnixStream::connect(&link_path).unwrap();
            let _ = big.set_read_timeout(Some(Duration::from_secs(2)));
            let payload = vec![b'x'; MAX_REQUEST_BYTES + 128];
            let _ = big.write_all(&payload);
            let mut reply = String::new();
            let _ = BufReader::new(&big).read_line(&mut reply);
            let parsed: ControlResponse = serde_json::from_str(reply.trim()).unwrap();
            assert!(
                matches!(parsed, ControlResponse::Error { ref error } if error.contains("too large"))
            );
        }

        // Dropping server must remove both socket and symlink.
        drop(server);
        assert!(!sock_path.exists(), "socket should be removed on drop");
        assert!(!link_path.exists(), "symlink should be removed on drop");

        drop(_slow_client);
        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
