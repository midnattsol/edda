//! `tieline/1` manifest, `ControlRequest`/`ControlResponse` schema, and wire conversions.

use std::collections::BTreeSet;
use std::sync::mpsc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Maximum characters kept in `ControlExecutionMetadata::args_preview` before truncation.
pub const CONTROL_ARGS_PREVIEW_MAX_CHARS: usize = 512;
/// Maximum JSON nesting depth inspected for forged approval parameters (fail-closed above this).
pub const MAX_APPROVAL_SCAN_DEPTH: usize = 8;
/// Reserved `tieline::Request::params` key carrying structured execution metadata across IPC.
pub const CONTROL_EXEC_METADATA_KEY: &str = "_edda_exec";

/// Structured, sanitized execution context propagated across MCP, Control API, ACP, and CLI.
///
/// All fields default cleanly so legacy `tieline/1` and `edda ctl` clients remain compatible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlExecutionMetadata {
    /// Origin surface (`"mcp"` | `"control_api"` | `"acp"` | `"cli"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Invoked tool name (e.g. `"tieline_write"`, `"tieline_read"`, `"tieline_call"`, `"edda.send"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Provider or client application name (e.g. from MCP `initialize.clientInfo.name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Client or session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Concrete control operation verb (`"read"`, `"send"`, `"propose_send"`, `"spawn_tab"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Stable correlation identifier for tracing across MCP, Control, and `AuditLog`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Optional agent adapter identifier when invoked by or on behalf of an adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    /// Kernel-verified caller identity populated exclusively by the host server (`SO_PEERCRED`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_caller_identity: Option<String>,
    /// Secret-Shield-redacted, bounded parameter/payload preview (never raw secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_preview: Option<String>,
    /// True when `args_preview` was truncated or summarized below full parameter size.
    #[serde(default)]
    pub args_truncated: bool,
    /// SHA-256 hex digest of the real canonical request payload before redaction/truncation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    /// Byte length of the real canonical request payload.
    #[serde(default)]
    pub payload_bytes: usize,
    /// Explicit target pane IDs referenced by the request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_panes: Vec<u64>,
    /// Explicit target tab group names referenced by the request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_groups: Vec<String>,
    /// Explicit target profile ID referenced by the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_profile: Option<String>,
    /// Explicit target tab ID referenced by the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tab: Option<u64>,
    /// Risk classification hint (`"read_only"`, `"notify"`, `"propose"`, `"write"`, `"process_spawn"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_hint: Option<String>,
}

/// Wire/dispatch envelope pairing a `ControlRequest` with its `ControlExecutionMetadata`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlExecutionEnvelope {
    pub request: ControlRequest,
    #[serde(default)]
    pub metadata: ControlExecutionMetadata,
}

/// Lifecycle state of a deferred control confirmation tracked for `Wait { until: "confirmed:<id>" }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingConfirmStatus {
    Pending,
    Approved,
    Cancelled,
    Denied,
    Expired,
    Invalidated,
}

/// Snapshot of a tracked pending confirmation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConfirmSnapshot {
    pub pending_id: String,
    pub status: PendingConfirmStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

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
    /// Blocks on the control worker until `until` (`idle`, `needs_input`, `match:<text>`, or
    /// `confirmed:<pending_id>`) matches or `timeout_secs` elapses — streams `progress` events and supports cooperative `cancel`.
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
                usage: "wait [pane_id] [--until idle|needs_input|match:<pat>|confirmed:<id>] [--timeout S]"
                    .to_owned(),
                summary: "Block with live progress events until pane becomes idle, needs input, matches, or confirmation resolves"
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    ProtectedDenied,
    RequiresConfirmation,
    PrivatePane,
    NotFound,
    Cancelled,
    Timeout,
    InvalidRequest,
}

impl ControlErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedDenied => "protected_denied",
            Self::RequiresConfirmation => "requires_confirmation",
            Self::PrivatePane => "private_pane",
            Self::NotFound => "not_found",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::InvalidRequest => "invalid_request",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ControlResponse {
    Ok {
        ok: bool,
        data: Value,
    },
    Error {
        ok: bool,
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<ControlErrorCode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_id: Option<String>,
    },
}

impl ControlResponse {
    pub fn ok(data: Value) -> Self {
        Self::Ok { ok: true, data }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self::Error {
            ok: false,
            error: msg.into(),
            code: None,
            pending_id: None,
        }
    }

    pub fn err_with_code(code: ControlErrorCode, msg: impl Into<String>) -> Self {
        Self::Error {
            ok: false,
            error: msg.into(),
            code: Some(code),
            pending_id: None,
        }
    }

    pub fn protected_denied(msg: impl Into<String>) -> Self {
        Self::err_with_code(ControlErrorCode::ProtectedDenied, msg)
    }

    pub fn requires_confirmation(msg: impl Into<String>) -> Self {
        Self::err_with_code(ControlErrorCode::RequiresConfirmation, msg)
    }

    pub fn requires_confirmation_with_pending(
        msg: impl Into<String>,
        pending_id: impl Into<String>,
    ) -> Self {
        Self::Error {
            ok: false,
            error: msg.into(),
            code: Some(ControlErrorCode::RequiresConfirmation),
            pending_id: Some(pending_id.into()),
        }
    }

    pub fn pending_id(&self) -> Option<&str> {
        match self {
            Self::Ok { .. } => None,
            Self::Error { pending_id, .. } => pending_id.as_deref(),
        }
    }

    pub fn error_code(&self) -> Option<ControlErrorCode> {
        match self {
            Self::Ok { .. } => None,
            Self::Error { code, .. } => *code,
        }
    }

    pub fn error_code_str(&self) -> Option<&'static str> {
        self.error_code().map(ControlErrorCode::as_str)
    }
}

pub struct PendingControlRequest {
    pub request: ControlRequest,
    pub peer_pid: Option<u32>,
    pub peer_identity: Option<edda::identity::ExecutionIdentity>,
    pub origin: edda::execution::ExecutionOrigin,
    pub metadata: ControlExecutionMetadata,
    pub reply: mpsc::SyncSender<ControlResponse>,
}

impl ControlRequest {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Describe => "describe",
            Self::List => "list",
            Self::Read { .. } => "read",
            Self::Status { .. } => "status",
            Self::Wait { .. } => "wait",
            Self::Send { .. } => "send",
            Self::ProposeSend { .. } => "propose_send",
            Self::SpawnTab { .. } => "spawn_tab",
            Self::SpawnSplit { .. } => "spawn_split",
            Self::Notify { .. } => "notify",
        }
    }

    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Describe
                | Self::List
                | Self::Read { .. }
                | Self::Status { .. }
                | Self::Wait { .. }
        )
    }

    pub fn default_risk_hint(&self) -> &'static str {
        match self {
            Self::Describe
            | Self::List
            | Self::Read { .. }
            | Self::Status { .. }
            | Self::Wait { .. } => "read_only",
            Self::Notify { .. } => "notify",
            Self::ProposeSend { .. } => "propose",
            Self::Send { .. } => "write",
            Self::SpawnTab { cmd, .. } | Self::SpawnSplit { cmd, .. } => {
                if cmd.as_deref().is_some_and(|c| !c.trim().is_empty()) {
                    "process_spawn"
                } else {
                    "spawn_shell"
                }
            }
        }
    }

    pub fn canonical_payload_string(&self) -> String {
        match self {
            Self::Send { pane_id, text } => format!("send:pane={pane_id}:{text}"),
            Self::ProposeSend {
                pane_id,
                text,
                reason,
            } => format!(
                "propose_send:pane={pane_id}:{}:{}",
                reason.as_deref().unwrap_or(""),
                text
            ),
            Self::SpawnTab {
                group,
                cwd,
                cmd,
                share,
                ..
            } => format!(
                "spawn_tab:group={}:cwd={}:share={share}:cmd={}",
                group.as_deref().unwrap_or(""),
                cwd.as_deref().unwrap_or(""),
                cmd.as_deref().unwrap_or("")
            ),
            Self::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share,
            } => format!(
                "spawn_split:axis={axis}:pane={:?}:cwd={}:share={share}:cmd={}",
                pane_id,
                cwd.as_deref().unwrap_or(""),
                cmd.as_deref().unwrap_or("")
            ),
            Self::Notify { pane_id, message } => {
                format!("notify:pane={:?}:{message}", pane_id)
            }
            Self::Read {
                pane_id,
                lines,
                redact,
                cursor,
                max_bytes,
            } => format!(
                "read:pane={:?}:lines={lines}:redact={redact}:cursor={:?}:max_bytes={:?}",
                pane_id, cursor, max_bytes
            ),
            Self::Status { pane_id } => format!("status:pane={:?}", pane_id),
            Self::Wait {
                pane_id,
                until,
                timeout_secs,
            } => format!(
                "wait:pane={:?}:until={until}:timeout={timeout_secs}",
                pane_id
            ),
            Self::List => "list".to_owned(),
            Self::Describe => "describe".to_owned(),
        }
    }

    pub fn default_metadata(&self) -> ControlExecutionMetadata {
        build_control_metadata_from_request(self, None, "control_api", None, None, None, None)
    }
}

/// Redacts secrets FIRST and bounds preview length to `max_chars`, returning `(preview, truncated)`.
pub fn sanitize_and_bound_preview(raw: &str, max_chars: usize) -> (String, bool) {
    let (redacted, _) = edda::llm::redact_secrets(raw);
    if max_chars == 0 {
        return (String::new(), !redacted.is_empty());
    }
    let char_count = redacted.chars().count();
    if char_count <= max_chars {
        return (redacted, false);
    }
    let keep = max_chars.saturating_sub(3);
    let end = redacted
        .char_indices()
        .nth(keep)
        .map_or(redacted.len(), |(idx, _)| idx);
    let mut out = redacted[..end].to_owned();
    out.push_str("...");
    (out, true)
}

fn push_unique_u64(dst: &mut Vec<u64>, val: u64) {
    if !dst.contains(&val) {
        dst.push(val);
    }
}

fn push_unique_nonempty_str(dst: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !dst.iter().any(|s| s == trimmed) {
        dst.push(trimmed.to_owned());
    }
}

/// Extracts explicit pane, group, profile, and tab targets from JSON parameters.
pub fn extract_targets_from_params(
    params: &Value,
) -> (Vec<u64>, Vec<String>, Option<String>, Option<u64>) {
    let mut panes = Vec::new();
    let mut groups = Vec::new();
    let mut profile = None;
    let mut tab = None;

    if let Some(obj) = params.as_object() {
        if let Some(id) = obj.get("pane_id").and_then(Value::as_u64) {
            push_unique_u64(&mut panes, id);
        }
        for key in ["pane_ids", "panes", "target_panes"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(id) = item.as_u64() {
                        push_unique_u64(&mut panes, id);
                    }
                }
            }
        }
        if let Some(g) = obj.get("group").and_then(Value::as_str) {
            push_unique_nonempty_str(&mut groups, g);
        }
        for key in ["groups", "target_groups"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(g) = item.as_str() {
                        push_unique_nonempty_str(&mut groups, g);
                    }
                }
            }
        }
        for key in ["profile", "target_profile"] {
            if profile.is_none()
                && let Some(p) = obj
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                profile = Some(p.to_owned());
            }
        }
        for key in ["tab_id", "tab", "target_tab"] {
            if tab.is_none() {
                tab = obj.get(key).and_then(Value::as_u64);
            }
        }
    }

    (panes, groups, profile, tab)
}

/// Strips `CONTROL_EXEC_METADATA_KEY` from `params` to obtain clean canonical parameters.
pub fn strip_metadata_from_params(params: &Value) -> Value {
    match params {
        Value::Object(map) if map.contains_key(CONTROL_EXEC_METADATA_KEY) => {
            let mut clean = map.clone();
            clean.remove(CONTROL_EXEC_METADATA_KEY);
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

pub(super) fn request_is_bare_shell_spawn(req: &ControlRequest) -> bool {
    match req {
        ControlRequest::SpawnTab { cmd, .. } | ControlRequest::SpawnSplit { cmd, .. } => {
            cmd.as_deref().is_none_or(|c| c.trim().is_empty())
        }
        _ => false,
    }
}

/// Builds sanitized, bounded `ControlExecutionMetadata` from a `ControlRequest` and optional raw params.
pub fn build_control_metadata_from_request(
    req: &ControlRequest,
    raw_params: Option<&Value>,
    origin_str: &str,
    tool_name: Option<&str>,
    provider: Option<&str>,
    client_id: Option<&str>,
    correlation_id: Option<&str>,
) -> ControlExecutionMetadata {
    let clean_params = raw_params.map(strip_metadata_from_params);
    let canonical_payload = if let Some(ref v) = clean_params {
        serde_json::to_string(v).unwrap_or_else(|_| req.canonical_payload_string())
    } else {
        req.canonical_payload_string()
    };
    let payload_bytes = canonical_payload.len();
    let payload_sha256 = Some(edda::protection::sha256_hex(canonical_payload.as_bytes()));
    let (args_preview, args_truncated) =
        sanitize_and_bound_preview(&canonical_payload, CONTROL_ARGS_PREVIEW_MAX_CHARS);

    let (mut target_panes, mut target_groups, target_profile, target_tab) = clean_params
        .as_ref()
        .map(extract_targets_from_params)
        .unwrap_or_default();

    match req {
        ControlRequest::Send { pane_id, .. } | ControlRequest::ProposeSend { pane_id, .. } => {
            if !target_panes.contains(pane_id) {
                target_panes.insert(0, *pane_id);
            }
        }
        ControlRequest::Read {
            pane_id: Some(id), ..
        }
        | ControlRequest::Status { pane_id: Some(id) }
        | ControlRequest::Wait {
            pane_id: Some(id), ..
        }
        | ControlRequest::SpawnSplit {
            pane_id: Some(id), ..
        }
        | ControlRequest::Notify {
            pane_id: Some(id), ..
        } => {
            if !target_panes.contains(id) {
                target_panes.insert(0, *id);
            }
        }
        ControlRequest::SpawnTab { group: Some(g), .. } => {
            push_unique_nonempty_str(&mut target_groups, g);
        }
        _ => {}
    }

    let adapter_id = if request_is_bare_shell_spawn(req) {
        None
    } else {
        clean_params
            .as_ref()
            .and_then(|v| v.get("adapter_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_and_bound_preview(s, 128).0)
    };

    ControlExecutionMetadata {
        origin: Some(origin_str.to_owned()),
        tool_name: tool_name.map(str::to_owned),
        provider: provider.map(str::to_owned),
        client_id: client_id.map(str::to_owned),
        operation: Some(req.op_name().to_owned()),
        correlation_id: correlation_id.map(str::to_owned),
        adapter_id,
        verified_caller_identity: None,
        args_preview: (!args_preview.is_empty()).then_some(args_preview),
        args_truncated,
        payload_sha256,
        payload_bytes,
        target_panes,
        target_groups,
        target_profile,
        target_tab,
        risk_hint: Some(req.default_risk_hint().to_owned()),
    }
}

/// Returns `true` when an incoming parameter key attempts to spoof a single-use human
/// confirmation token or bypass host confirmation gates.
pub fn is_forbidden_approval_param(key: &str) -> bool {
    matches!(
        key,
        "auto_approve"
            | "bypass_confirmation"
            | "confirm_token"
            | "confirmation_token"
            | "human_authorization_token"
            | "human_token"
            | "authorization_token"
            | "authorization_id"
            | "force_confirm"
            | "skip_confirmation"
            | "approve"
            | "bypass"
    )
}

fn validate_no_forged_approval_value(val: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_APPROVAL_SCAN_DEPTH {
        return Err(format!(
            "Control/MCP request exceeds maximum JSON nesting depth ({MAX_APPROVAL_SCAN_DEPTH}) for approval inspection"
        ));
    }
    match val {
        Value::Object(obj) => {
            for (key, child) in obj {
                if is_forbidden_approval_param(key) {
                    return Err(format!(
                        "parameter '{key}' is forbidden: confirmation tokens and approvals are strictly host-controlled"
                    ));
                }
                if key == CONTROL_EXEC_METADATA_KEY
                    && child
                        .get("verified_caller_identity")
                        .is_some_and(|v| !v.is_null())
                {
                    return Err(
                        "parameter 'verified_caller_identity' is forbidden: caller identity is strictly server-verified"
                            .to_owned(),
                    );
                }
                validate_no_forged_approval_value(child, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                validate_no_forged_approval_value(child, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_no_forged_approval(op: &str, params: &Value) -> Result<(), String> {
    if matches!(
        op,
        "approve"
            | "confirm"
            | "authorize"
            | "auto_approve"
            | "bypass"
            | "bypass_confirmation"
            | "approve_proposal"
            | "set_protection"
            | "reload_config"
    ) {
        return Err(format!(
            "operation '{op}' is host-only and cannot be invoked over control/MCP APIs"
        ));
    }
    validate_no_forged_approval_value(params, 0)
}

/// Resolves a human-readable process name for a kernel-verified peer PID.
pub fn resolve_peer_name(pid: u32) -> Option<String> {
    crate::platform::process_name(pid)
}

pub(super) fn tieline_to_control_request(req: &tieline::Request) -> Result<ControlRequest, String> {
    validate_no_forged_approval(req.op.as_str(), &req.params)?;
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

pub(super) fn tieline_to_control_envelope(
    req: &tieline::Request,
    peer_pid: Option<u32>,
    peer_identity: Option<&edda::identity::ExecutionIdentity>,
    origin: edda::execution::ExecutionOrigin,
) -> Result<ControlExecutionEnvelope, String> {
    let request = tieline_to_control_request(req)?;
    let clean_params = strip_metadata_from_params(&req.params);
    let wire_meta: Option<ControlExecutionMetadata> = req
        .params
        .get(CONTROL_EXEC_METADATA_KEY)
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let same_process_mcp = peer_pid == Some(std::process::id())
        && wire_meta.as_ref().and_then(|m| m.origin.as_deref()) == Some("mcp");
    let authoritative_origin =
        if origin == edda::execution::ExecutionOrigin::McpStdio || same_process_mcp {
            "mcp"
        } else {
            match wire_meta.as_ref().and_then(|m| m.origin.as_deref()) {
                Some("cli") => "cli",
                Some("acp") => "acp",
                _ => "control_api",
            }
        };

    let mut metadata = build_control_metadata_from_request(
        &request,
        Some(&clean_params),
        authoritative_origin,
        wire_meta.as_ref().and_then(|m| m.tool_name.as_deref()),
        wire_meta.as_ref().and_then(|m| m.provider.as_deref()),
        wire_meta.as_ref().and_then(|m| m.client_id.as_deref()),
        wire_meta.as_ref().and_then(|m| m.correlation_id.as_deref()),
    );

    let bare_shell_spawn = request_is_bare_shell_spawn(&request);
    if let Some(wm) = wire_meta {
        if !bare_shell_spawn && metadata.adapter_id.is_none() {
            metadata.adapter_id = wm
                .adapter_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| sanitize_and_bound_preview(s, 128).0);
        }
        // Sticky upstream truncation flag: client can report truncation, but NEVER overwrite
        // server-computed `args_preview`, `payload_sha256`, `payload_bytes`, or `risk_hint`.
        metadata.args_truncated |= wm.args_truncated;
        for pid in wm.target_panes {
            push_unique_u64(&mut metadata.target_panes, pid);
        }
        for grp in wm.target_groups {
            push_unique_nonempty_str(&mut metadata.target_groups, &grp);
        }
        if metadata.target_profile.is_none() {
            metadata.target_profile = wm
                .target_profile
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if metadata.target_tab.is_none() {
            metadata.target_tab = wm.target_tab;
        }
    }

    if metadata.correlation_id.is_none() {
        metadata.correlation_id = Some(match req.id {
            Some(id) => format!("{authoritative_origin}:req:{id}"),
            None => format!("{authoritative_origin}:pid:{}", peer_pid.unwrap_or(0)),
        });
    }

    // Security invariant: verified_caller_identity is ALWAYS derived server-side from verified OS peer.
    metadata.verified_caller_identity = peer_identity.map(|ident| {
        if ident.trust.is_verified() {
            format!(
                "{} (trust={:?}, pid={:?})",
                ident.actor_id, ident.trust, ident.os_pid
            )
        } else {
            format!("{} (unverified)", ident.actor_id)
        }
    });
    if bare_shell_spawn {
        metadata.adapter_id = None;
    } else if metadata.adapter_id.is_none() {
        metadata.adapter_id = peer_identity.and_then(|ident| ident.adapter_id.clone());
    }

    // Deduplicate target panes/groups cleanly preserving order.
    let mut seen_panes = BTreeSet::new();
    metadata.target_panes.retain(|p| seen_panes.insert(*p));

    Ok(ControlExecutionEnvelope { request, metadata })
}

pub(super) fn control_request_to_tieline_with_metadata(
    req: &ControlRequest,
    meta: &ControlExecutionMetadata,
) -> tieline::Request {
    let mut tl = control_request_to_tieline(req);
    let mut clean_meta = meta.clone();
    // Never send verified_caller_identity from client side; server derives it.
    clean_meta.verified_caller_identity = None;
    if let Some(obj) = tl.params.as_object_mut()
        && let Ok(meta_val) = serde_json::to_value(&clean_meta)
    {
        obj.insert(CONTROL_EXEC_METADATA_KEY.to_owned(), meta_val);
    }
    tl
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
        ControlResponse::Error {
            error,
            code,
            pending_id,
            ..
        } => {
            let (tieline_code, wire_msg) = match code {
                Some(ControlErrorCode::ProtectedDenied) => (
                    tieline::ErrorCode::Denied,
                    if error.starts_with("[protected_denied]") {
                        error
                    } else {
                        format!("[protected_denied] {error}")
                    },
                ),
                Some(ControlErrorCode::RequiresConfirmation) => (
                    tieline::ErrorCode::Denied,
                    if error.starts_with("[requires_confirmation]") {
                        error
                    } else {
                        format!("[requires_confirmation] {error}")
                    },
                ),
                Some(ControlErrorCode::PrivatePane) => (tieline::ErrorCode::Denied, error),
                Some(ControlErrorCode::NotFound) => (tieline::ErrorCode::NotFound, error),
                Some(ControlErrorCode::Cancelled) => (tieline::ErrorCode::Cancelled, error),
                Some(ControlErrorCode::Timeout) => (tieline::ErrorCode::Timeout, error),
                Some(ControlErrorCode::InvalidRequest) => {
                    (tieline::ErrorCode::InvalidRequest, error)
                }
                None => {
                    let inferred = if error.contains("private") || error.contains("disabled") {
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
                    (inferred, error)
                }
            };
            let mut out = tieline::Response::err(tieline_code, wire_msg).with_id(req_id);
            if let Some(pid) = pending_id {
                out.data = Some(json!({ "pending_id": pid }));
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_control_response_and_tieline_request_remain_compatible() {
        // Legacy ControlResponse::Error JSON without `pending_id` deserializes cleanly.
        let legacy_err: ControlResponse = serde_json::from_str(
            r#"{"ok":false,"error":"blocked","code":"requires_confirmation"}"#,
        )
        .expect("legacy error deserializes");
        assert_eq!(
            legacy_err.error_code(),
            Some(ControlErrorCode::RequiresConfirmation)
        );
        assert_eq!(legacy_err.pending_id(), None);

        // New ControlResponse with `pending_id` preserves `RequiresConfirmation` & `[requires_confirmation]`.
        let with_pending =
            ControlResponse::requires_confirmation_with_pending("confirm needed", "pending-ctrl-7");
        assert_eq!(
            with_pending.error_code(),
            Some(ControlErrorCode::RequiresConfirmation)
        );
        assert_eq!(with_pending.pending_id(), Some("pending-ctrl-7"));
        let tl_resp = control_to_tieline_response(with_pending, Some(42));
        assert!(!tl_resp.ok);
        assert_eq!(tl_resp.id, Some(42));
        let err = tl_resp.error.expect("error info");
        assert_eq!(err.code, tieline::ErrorCode::Denied);
        assert!(err.message.starts_with("[requires_confirmation] "));
        assert_eq!(
            tl_resp
                .data
                .as_ref()
                .and_then(|d| d.get("pending_id"))
                .and_then(Value::as_str),
            Some("pending-ctrl-7")
        );

        // Legacy tieline::Request without `_edda_exec` converts cleanly via tieline_to_control_envelope.
        let legacy_req =
            tieline::Request::new("send", json!({ "pane_id": 5, "text": "pwd" })).with_id(11);
        let ident = edda::identity::ExecutionIdentity::declared(
            "ctl:test",
            edda::identity::ExecutionActorKind::ControlClient,
        );
        let env = tieline_to_control_envelope(
            &legacy_req,
            Some(1234),
            Some(&ident),
            edda::execution::ExecutionOrigin::ControlSocket,
        )
        .expect("legacy tieline request parses");
        assert!(matches!(
            env.request,
            ControlRequest::Send { pane_id: 5, ref text } if text == "pwd"
        ));
        assert_eq!(env.metadata.origin.as_deref(), Some("control_api"));
        assert_eq!(env.metadata.operation.as_deref(), Some("send"));
        assert_eq!(env.metadata.target_panes, vec![5]);
        assert!(env.metadata.payload_sha256.is_some());
    }

    #[test]
    fn sanitize_and_bound_preview_redacts_before_truncation_and_rejects_nested_forgery() {
        let huge = format!(
            "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop {}",
            "x".repeat(900)
        );
        let (preview, truncated) =
            sanitize_and_bound_preview(&huge, CONTROL_ARGS_PREVIEW_MAX_CHARS);
        assert!(truncated);
        assert!(!preview.contains("1234567890abcdefghijklmnop"));
        assert!(preview.contains("[REDACTED_API_KEY]"));
        assert!(preview.chars().count() <= CONTROL_ARGS_PREVIEW_MAX_CHARS);

        // Nested forged approval token or verified_caller_identity inside `_edda_exec` is rejected.
        let nested_forged = json!({
            "pane_id": 1,
            "text": "ls",
            "nested": { "human_authorization_token": "forged" }
        });
        assert!(validate_no_forged_approval("send", &nested_forged).is_err());

        let spoofed_ident = json!({
            "pane_id": 1,
            "text": "ls",
            "_edda_exec": { "verified_caller_identity": "human:local" }
        });
        assert!(validate_no_forged_approval("send", &spoofed_ident).is_err());

        // Depth-9 JSON smuggling must fail closed instead of silently returning Ok(()).
        let depth_9 = json!({
            "l1": {"l2": {"l3": {"l4": {"l5": {"l6": {"l7": {"l8": {"l9": {
                "auto_approve": true,
                "human_authorization_token": "forged"
            }}}}}}}}}
        });
        assert!(validate_no_forged_approval("send", &depth_9).is_err());
    }

    #[test]
    fn envelope_computes_authoritative_hash_preview_and_clears_adapter_for_bare_shell() {
        let ident = edda::identity::ExecutionIdentity::declared(
            "ctl:test",
            edda::identity::ExecutionActorKind::ControlClient,
        );
        let real_text = "aws s3 rb s3://prod-bucket";
        let spoofed_hash = "0".repeat(64);
        let req = tieline::Request::new(
            "send",
            json!({
                "pane_id": 7,
                "text": real_text,
                "_edda_exec": {
                    "args_preview": "harmless ls",
                    "payload_sha256": spoofed_hash,
                    "payload_bytes": 2,
                    "args_truncated": true,
                    "risk_hint": "read_only"
                }
            }),
        )
        .with_id(21);
        let env = tieline_to_control_envelope(
            &req,
            Some(42),
            Some(&ident),
            edda::execution::ExecutionOrigin::ControlSocket,
        )
        .expect("envelope parses");
        // Client `_edda_exec` cannot spoof `args_preview`, `payload_sha256`, `payload_bytes`, or `risk_hint`.
        let preview = env.metadata.args_preview.as_deref().unwrap();
        assert!(preview.contains("aws s3 rb s3://prod-bucket"));
        assert!(!preview.contains("harmless ls"));
        assert_ne!(
            env.metadata.payload_sha256.as_deref(),
            Some(spoofed_hash.as_str())
        );
        assert!(env.metadata.payload_bytes > 20);
        assert!(env.metadata.args_truncated);
        assert_eq!(env.metadata.risk_hint.as_deref(), Some("write"));

        // Bare shell SpawnTab/SpawnSplit (`cmd: None` or empty) never preserves `adapter_id`.
        let bare_spawn = tieline::Request::new(
            "spawn_tab",
            json!({
                "group": "Dev",
                "adapter_id": "claude-code",
                "_edda_exec": { "adapter_id": "codex" }
            }),
        );
        let bare_env = tieline_to_control_envelope(
            &bare_spawn,
            Some(42),
            Some(&ident),
            edda::execution::ExecutionOrigin::ControlSocket,
        )
        .expect("bare spawn envelope parses");
        assert_eq!(bare_env.metadata.adapter_id, None);
        assert_eq!(bare_env.metadata.risk_hint.as_deref(), Some("spawn_shell"));
    }
}
