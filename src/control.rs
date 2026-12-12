//! Local Unix-socket IPC (`edda ctl`) and stdio MCP server (`edda mcp`).
//!
//! Security model:
//! - Opt-in via `[control] enabled = true` in `~/.config/edda/config.toml` (disabled by default).
//! - Socket is created in `$XDG_RUNTIME_DIR` with `0600` owner-only permissions.
//! - Pane access is opt-in per pane (`allow_read = "shared"`, `allow_send = "shared"`).
//! - `edda mcp` ALWAYS forces Secret Shield redaction on pane reads.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    List,
    Read {
        pane_id: Option<u64>,
        #[serde(default = "default_read_lines")]
        lines: usize,
        #[serde(default = "default_true")]
        redact: bool,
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

fn default_read_lines() -> usize {
    120
}

fn default_true() -> bool {
    true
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
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
        if let Some(link) = &self.symlink_path
            && std::fs::read_link(link).ok().as_ref() == Some(&self.socket_path)
        {
            let _ = std::fs::remove_file(link);
        }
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
        let dir = runtime_dir();
        let pid = std::process::id();
        let socket_path = dir.join(format!("edda-{pid}.sock"));
        let _ = std::fs::remove_file(&socket_path);

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| format!("failed to bind {}: {e}", socket_path.display()))?;

        // Restrict socket strictly to the current user (0600).
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

        let symlink_path = dir.join("edda.sock");
        let _ = std::fs::remove_file(&symlink_path);
        let symlink_ok = std::os::unix::fs::symlink(&socket_path, &symlink_path).is_ok();

        thread::Builder::new()
            .name("edda-control".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(stream) = incoming else {
                        break;
                    };
                    let tx = tx.clone();
                    handle_connection(stream, &tx);
                }
            })
            .map_err(|e| format!("failed to spawn control thread: {e}"))?;

        Ok(Self {
            socket_path,
            symlink_path: symlink_ok.then_some(symlink_path),
        })
    }
}

fn handle_connection(mut stream: UnixStream, tx: &async_channel::Sender<PendingControlRequest>) {
    let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));

    let mut line = String::new();
    let read_res = {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line)
    };
    let resp = match read_res {
        Ok(0) => return,
        Ok(n) if n > MAX_REQUEST_BYTES => ControlResponse::err("request too large"),
        Ok(_) => match serde_json::from_str::<ControlRequest>(line.trim()) {
            Ok(request) => {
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
            Err(err) => ControlResponse::err(format!("invalid request: {err}")),
        },
        Err(err) => ControlResponse::err(format!("read error: {err}")),
    };

    if let Ok(mut encoded) = serde_json::to_string(&resp) {
        encoded.push('\n');
        let _ = stream.write_all(encoded.as_bytes());
        let _ = stream.flush();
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

    let mut line = String::new();
    BufReader::new(&stream)
        .read_line(&mut line)
        .map_err(|e| format!("read error: {e}"))?;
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
        if args[idx] == "--socket" && idx + 1 < args.len() {
            socket = PathBuf::from(&args[idx + 1]);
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

fn parse_ctl_request(sub: &str, args: &[String]) -> Result<ControlRequest, String> {
    match sub {
        "list" => Ok(ControlRequest::List),
        "read" => {
            let mut pane_id = env_pane_id();
            let mut lines = 120usize;
            let mut redact = true;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--lines" | "-n" => {
                        let val = args.get(i + 1).ok_or("--lines requires a number")?;
                        lines = val.parse().map_err(|_| "invalid --lines number")?;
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
            })
        }
        "send" => {
            if args.len() < 2 {
                return Err("usage: edda ctl send <pane_id> <text>".to_owned());
            }
            let pane_id = args[0].parse().map_err(|_| "invalid pane_id")?;
            let text = args[1..].join(" ").replace("\\n", "\n").replace("\\r", "\r");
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
                        color = Some(val.parse().map_err(|_| "invalid --color")?);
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
                if args[i] == "--pane" && i + 1 < args.len() {
                    pane_id = Some(args[i + 1].parse().map_err(|_| "invalid --pane id")?);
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
        if args[i] == "--socket" && i + 1 < args.len() {
            socket = PathBuf::from(&args[i + 1]);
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

fn execute_mcp_tool(name: &str, args: &Value, socket: &Path) -> Value {
    let req = match name {
        "edda_list_panes" => ControlRequest::List,
        "edda_read_pane" => {
            let Some(pane_id) = args.get("pane_id").and_then(Value::as_u64) else {
                return mcp_error("missing integer pane_id");
            };
            let lines = args
                .get("lines")
                .and_then(Value::as_u64)
                .map_or(120, |n| (n as usize).clamp(1, 500));
            // MCP ALWAYS enforces Secret Shield redaction.
            ControlRequest::Read {
                pane_id: Some(pane_id),
                lines,
                redact: true,
            }
        }
        "edda_send_input" => {
            let Some(pane_id) = args.get("pane_id").and_then(Value::as_u64) else {
                return mcp_error("missing integer pane_id");
            };
            let Some(text) = args.get("text").and_then(Value::as_str) else {
                return mcp_error("missing string text");
            };
            ControlRequest::Send {
                pane_id,
                text: text.to_owned(),
            }
        }
        "edda_open_tab" => ControlRequest::SpawnTab {
            group: args.get("group").and_then(Value::as_str).map(str::to_owned),
            color: args
                .get("color")
                .and_then(Value::as_u64)
                .map(|c| c as u8),
            cwd: args.get("cwd").and_then(Value::as_str).map(str::to_owned),
            cmd: args.get("cmd").and_then(Value::as_str).map(str::to_owned),
            share: true,
        },
        "edda_open_split" => ControlRequest::SpawnSplit {
            axis: args
                .get("axis")
                .and_then(Value::as_str)
                .unwrap_or("right")
                .to_owned(),
            pane_id: args.get("pane_id").and_then(Value::as_u64),
            cwd: args.get("cwd").and_then(Value::as_str).map(str::to_owned),
            cmd: args.get("cmd").and_then(Value::as_str).map(str::to_owned),
            share: true,
        },
        "edda_notify" => {
            let Some(message) = args.get("message").and_then(Value::as_str) else {
                return mcp_error("missing string message");
            };
            ControlRequest::Notify {
                pane_id: args.get("pane_id").and_then(Value::as_u64),
                message: message.to_owned(),
            }
        }
        other => return mcp_error(&format!("unknown tool: {other}")),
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
                redact: true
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
}
