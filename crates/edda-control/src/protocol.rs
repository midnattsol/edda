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
    #[serde(skip)]
    pub fields: Option<Vec<String>>,
    #[serde(skip)]
    pub retry_key: Option<String>,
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

/// Final outcome of a confirmation requested by a control operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlConfirmResolution {
    Approved,
    Cancelled,
    Denied,
    Expired,
    Invalidated,
}

/// Snapshot for a caller waiting on a confirmation. Unresolved entries
/// report progress until a final result or expiry.
pub(crate) struct PendingConfirmSnapshot {
    pub pending_id: String,
    pub resolution: Option<ControlConfirmResolution>,
    pub summary: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Describe,
    Whoami,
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
        #[serde(default)]
        forward: bool,
    },
    /// Queries live pane status (`idle`, `working`, `needs_input`, `failed`) for `wait` loops.
    Status {
        pane_id: Option<u64>,
    },
    /// Blocks on the control worker until `until` (`idle`, `needs_input`, `agent:<state>`, `match:<text>`, or
    /// `confirmed:<pending_id>`) matches or `timeout_secs` elapses — streams `progress` events and supports cooperative `cancel`.
    Wait {
        pane_id: Option<u64>,
        #[serde(default = "default_wait_until")]
        until: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_turn: Option<u64>,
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

mod manifest;
mod metadata;
mod wire;
pub use manifest::edda_manifest;
pub(super) use manifest::{KEYED, PROJECTABLE};
pub(super) use metadata::*;
pub(super) use wire::*;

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
    Busy,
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
            Self::Busy => "busy",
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
    pub peer_identity: Option<edda_security_core::identity::ExecutionIdentity>,
    pub origin: edda_security_core::execution::ExecutionOrigin,
    pub metadata: ControlExecutionMetadata,
    pub reply: mpsc::SyncSender<ControlResponse>,
}

impl ControlRequest {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Describe => "describe",
            Self::Whoami => "whoami",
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
                | Self::Whoami
                | Self::List
                | Self::Read { .. }
                | Self::Status { .. }
                | Self::Wait { .. }
        )
    }

    pub fn default_risk_hint(&self) -> &'static str {
        match self {
            Self::Describe
            | Self::Whoami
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
                forward,
            } => format!(
                "read:forward={forward}:pane={:?}:lines={lines}:redact={redact}:cursor={:?}:max_bytes={:?}",
                pane_id, cursor, max_bytes
            ),
            Self::Status { pane_id } => format!("status:pane={:?}", pane_id),
            Self::Wait {
                pane_id,
                until,
                after_turn,
                timeout_secs,
            } => format!(
                "wait:pane={:?}:until={until}:after_turn={after_turn:?}:timeout={timeout_secs}",
                pane_id
            ),
            Self::List => "list".to_owned(),
            Self::Describe => "describe".to_owned(),
            Self::Whoami => "whoami".to_owned(),
        }
    }

    pub fn default_metadata(&self) -> ControlExecutionMetadata {
        build_control_metadata_from_request(self, None, "control_api", None, None, None, None)
    }
}

/// Resolves a human-readable process name for a kernel-verified peer PID.
pub fn resolve_peer_name(pid: u32) -> Option<String> {
    edda_platform::process_name(pid)
}

#[cfg(test)]
mod tests;
