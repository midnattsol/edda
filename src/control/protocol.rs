//! `tieline/1` manifest, `ControlRequest`/`ControlResponse` schema, and wire conversions.

use std::sync::mpsc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
                usage: "spawn_tab [--group G] [--color 0..5] [--cwd D] [--cmd C] [--private]"
                    .to_owned(),
                summary: "Open a new terminal tab (auto-bound to caller PID)".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string" },
                        "color": { "type": "integer", "minimum": 0, "maximum": 5 },
                        "cwd": { "type": "string" },
                        "cmd": { "type": "string" },
                        "share": { "type": "boolean" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "spawn_split".to_owned(),
                usage: "spawn_split <right|down> [--pane ID] [--cwd D] [--cmd C] [--private]"
                    .to_owned(),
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
                        "cmd": { "type": "string" },
                        "share": { "type": "boolean" }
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

/// Resolves a human-readable process name for a kernel-verified peer PID.
pub fn resolve_peer_name(pid: u32) -> Option<String> {
    crate::platform::process_name(pid)
}

pub(super) fn tieline_to_control_request(req: &tieline::Request) -> Result<ControlRequest, String> {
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
            cursor: req
                .cursor
                .or_else(|| p.get("cursor").and_then(Value::as_u64)),
            max_bytes: req.max_bytes.or_else(|| {
                p.get("max_bytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
            }),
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
            let reason = p.get("reason").and_then(Value::as_str).map(str::to_owned);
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

pub(super) fn control_request_to_tieline(req: &ControlRequest) -> tieline::Request {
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
        ControlRequest::Notify { pane_id, message } => {
            tieline::Request::new("notify", json!({ "pane_id": pane_id, "message": message }))
        }
    }
}

pub(super) fn control_to_tieline_response(
    resp: ControlResponse,
    req_id: Option<u64>,
) -> tieline::Response {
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
