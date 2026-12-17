//! Core application state types for Edda.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use edda::audit::{AuditFilter, AuditQueryResult, AuditRecord};
use edda::execution::{ExecutionCoverage, ExecutionSessionId, HumanAuthorizationToken};
use edda::policy::{ConfirmationToken, WriteSource};
use edda::protection::{ProtectionOrigin, ProtectionOverride, ProtectionTargetDigest};
use edda::security_runtime::{PendingSecretLaunchRequest, PendingSpawnRequest};

use crate::control::ControlRequest;
use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::{DetectedLink, ProgressStatus};
use crate::ui::text_input::TextInput;

pub type TabGroupId = u64;

pub struct TabGroup {
    pub profile: Option<String>,
    pub id: TabGroupId,
    pub name: String,
    pub color_idx: u8,
    pub collapsed: bool,
    pub default_protected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameTarget {
    Tab(u64),
    Group(TabGroupId),
}

impl Tab {
    pub(crate) fn index_by_id(tabs: &[Self], id: u64) -> Option<usize> {
        tabs.iter().position(|tab| tab.id == id)
    }
}

pub struct Tab {
    pub keep_alive: bool,
    pub id: u64,
    pub root: PaneNode,
    pub focused_pane: PaneId,
    pub zoomed: bool,
    pub is_working: bool,
    pub(crate) title_activity: crate::pty::TitleActivity,
    pub needs_attention: bool,
    pub progress: Option<ProgressStatus>,
    pub custom_title: Option<String>,
    pub active_process: Option<String>,
    pub group_id: Option<TabGroupId>,
    pub protection_override: ProtectionOverride,
    pub protection_origin_hint: ProtectionOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoveredLink {
    pub pane_id: PaneId,
    pub row: usize,
    pub start_col: usize,
    pub end_col: usize,
    pub link: DetectedLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastMode {
    Off,
    Tab,
    Group(u8),
    All,
}

#[derive(Debug, Clone, Default)]
pub struct LaunchArgs {
    pub working_dir: Option<PathBuf>,
    pub command: Option<(String, Vec<String>)>,
    pub workspace: Option<String>,
    pub profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffRow {
    Same(String),
    Removed(String),
    Added(String),
}

pub const DIFF_MODAL_VISIBLE_ROWS: usize = 26;

#[derive(Debug, Clone)]
pub struct DiffModalState {
    pub title: String,
    pub rows: Vec<DiffRow>,
    pub added: usize,
    pub removed: usize,
    pub visible_rows: usize,
    pub scroll_offset: usize,
}

impl DiffModalState {
    pub fn max_scroll(&self) -> usize {
        self.rows.len().saturating_sub(self.visible_rows)
    }

    pub fn scroll_by(&mut self, delta: isize) -> bool {
        let max = self.max_scroll();
        let next = if delta < 0 {
            self.scroll_offset.saturating_sub(delta.unsigned_abs())
        } else {
            self.scroll_offset.saturating_add(delta as usize).min(max)
        };
        if next != self.scroll_offset {
            self.scroll_offset = next;
            true
        } else {
            false
        }
    }

    pub fn to_unified_text(&self) -> String {
        let mut out = String::new();
        for row in &self.rows {
            match row {
                DiffRow::Removed(s) => {
                    out.push_str("- ");
                    out.push_str(s);
                }
                DiffRow::Added(s) => {
                    out.push_str("+ ");
                    out.push_str(s);
                }
                DiffRow::Same(s) => {
                    out.push_str("  ");
                    out.push_str(s);
                }
            }
            out.push('\n');
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct PaneProposal {
    pub text: String,
    pub reason: Option<String>,
    pub agent_name: Option<String>,
    pub is_protected: bool,
    pub protection_origin: ProtectionOrigin,
    pub target_digest: ProtectionTargetDigest,
    pub payload_hash: String,
}

#[derive(Debug, Clone)]
pub enum PendingClose {
    Window(Vec<PaneId>),
    Detached(Vec<(u64, Option<u32>)>),
    Pane(PaneId),
    Tab(u64),
    Group(TabGroupId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCloseProtectionInfo {
    pub any_protected: bool,
    pub protected_tab_count: usize,
    pub primary_origin: ProtectionOrigin,
    pub has_running_processes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingProtectionKind {
    PasteConfirm,
    BroadcastOptIn,
    BroadcastWrite,
    MissionControlStop,
    PolicyConfirm,
}

#[derive(Debug)]
pub enum ProtectionChangeAction {
    SetTabOverride {
        tab_id: u64,
        override_mode: ProtectionOverride,
        origin_hint: ProtectionOrigin,
    },
    SetGroupDefault {
        group_id: TabGroupId,
        enabled: bool,
    },
    UnprotectGroupAndInherited {
        group_id: TabGroupId,
    },
}

#[derive(Debug)]
pub enum PendingProtectionAction {
    WriteBytes {
        panes: Vec<PaneId>,
        payload: Vec<u8>,
        as_paste: bool,
        send_cr: bool,
        source: WriteSource,
        on_success_toast: Option<String>,
        on_success_audit: Option<(&'static str, String)>,
        focus_tab_pane: Option<(usize, PaneId)>,
    },
    EnableBroadcastProtected {
        mode: BroadcastMode,
        protected_panes: Vec<PaneId>,
    },
    EnableMcBroadcastProtected {
        protected_panes: Vec<PaneId>,
    },
    MissionControlStop {
        panes: Vec<PaneId>,
        include_protected: bool,
    },
    ApplyProtectionChange {
        change: ProtectionChangeAction,
    },
}

pub struct AuditHistoryOverlayState {
    pub query: TextInput,
    pub selected: usize,
    pub filter: AuditFilter,
    pub records: Vec<AuditRecord>,
    pub dropped_count: u64,
    pub loading: bool,
}

impl AuditHistoryOverlayState {
    pub fn loading() -> Self {
        Self {
            query: TextInput::default(),
            selected: 0,
            filter: AuditFilter {
                newest_first: true,
                limit: Some(200),
                ..Default::default()
            },
            records: Vec::new(),
            dropped_count: 0,
            loading: true,
        }
    }

    pub fn set_result(&mut self, result: AuditQueryResult) {
        self.loading = false;
        self.records = result.records;
        self.dropped_count = result.dropped_events_count;
        if self.selected >= self.records.len() {
            self.selected = self.records.len().saturating_sub(1);
        }
    }

    pub fn move_selection(&mut self, delta: isize, wrap: bool) -> bool {
        let count = self.records.len();
        if count == 0 || delta == 0 {
            return false;
        }
        let next = if wrap {
            (self.selected as isize + delta).rem_euclid(count as isize) as usize
        } else {
            (self.selected as isize + delta).clamp(0, (count - 1) as isize) as usize
        };
        if next != self.selected {
            self.selected = next;
            true
        } else {
            false
        }
    }

    pub fn selected_record(&self) -> Option<&AuditRecord> {
        self.records.get(self.selected)
    }
}

#[derive(Debug)]
pub struct PendingProtectionConfirm {
    pub kind: PendingProtectionKind,
    pub title: String,
    pub summary: String,
    pub reasons: Vec<String>,
    pub policy_reasons: Vec<edda::policy::PolicyVerdictReason>,
    pub line_count: usize,
    pub byte_len: usize,
    pub has_control_chars: bool,
    pub preview: String,
    pub target_panes: Vec<PaneId>,
    pub protected_targets: Vec<(PaneId, ProtectionOrigin)>,
    pub target_digest: ProtectionTargetDigest,
    pub token: Option<ConfirmationToken>,
    pub action: PendingProtectionAction,
    pub session_id: Option<ExecutionSessionId>,
    pub actor_display: String,
    pub coverage: ExecutionCoverage,
    pub expires_at: Instant,
    pub opened_at: Instant,
    pub confirm_focused: bool,
    pub human_token: Option<HumanAuthorizationToken>,
    pub daemon_confirm_key: Option<String>,
}

impl PendingProtectionConfirm {
    pub fn default_ttl() -> Duration {
        Duration::from_secs(120)
    }
    pub fn toast_summary(&self) -> String {
        let kind_tag = match self.kind {
            PendingProtectionKind::PasteConfirm => "paste",
            PendingProtectionKind::BroadcastOptIn => "broadcast-opt-in",
            PendingProtectionKind::BroadcastWrite => "broadcast",
            PendingProtectionKind::MissionControlStop => "mc-stop",
            PendingProtectionKind::PolicyConfirm => "policy",
        };
        let reason_str = self
            .policy_reasons
            .first()
            .map(|r| format!("[{}] {}", r.source_label, r.reason))
            .or_else(|| self.reasons.first().cloned())
            .unwrap_or_else(|| "confirmation required".to_owned());
        let ctrl_tag = if self.has_control_chars {
            " [ctrl]"
        } else {
            ""
        };
        format!(
            "{} [{kind_tag} · {} · {}]: {} ({}L/{}B{ctrl_tag}, {} protected) · {} — Tab/Right+Enter to confirm, Esc to cancel",
            self.title,
            self.actor_display,
            self.coverage,
            self.summary,
            self.line_count,
            self.byte_len,
            self.protected_targets.len(),
            if self.preview.is_empty() {
                &reason_str
            } else {
                &self.preview
            }
        )
    }
}

#[derive(Debug, Clone)]
pub struct ClosedTabRecord {
    pub group_id: Option<TabGroupId>,
    pub profile: Option<String>,
    pub cwd: PathBuf,
    pub wsl_cwd: Option<String>,
    pub custom_title: Option<String>,
    pub protection_override: ProtectionOverride,
    pub protection_origin_hint: ProtectionOrigin,
    pub was_effectively_protected: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SplitDragState {
    pub split_id: SplitId,
    pub axis: SplitAxis,
}

#[derive(Debug, Clone, Copy)]
pub struct ScrollbarDragState {
    pub pane_id: PaneId,
    pub grab_offset_px: f32,
    pub current_top_px: f32,
}

#[derive(Debug, Clone)]
pub(super) enum TmuxPendingCmd {
    Ignore,
    ListWindows,
    CapturePane(u64),
}

pub(super) struct TmuxGatewayState {
    pub(super) group_id: TabGroupId,
    pub(super) window_to_tab_id: HashMap<u64, u64>,
    pub(super) tmux_pane_to_edda: HashMap<u64, PaneId>,
    pub(super) pending_cmds: VecDeque<TmuxPendingCmd>,
    /// tmux emits one initial `%begin ... %end` guard block right after `\x1bP1000p`.
    pub(super) saw_initial_guard: bool,
}

/// Metadata for a live detached PTY hosted on `edda daemon` that can be reattached on demand.
#[derive(Debug, Clone)]
pub struct DetachedSessionInfo {
    pub daemon_pane_id: u64,
    pub shell_pid: Option<u32>,
    pub cwd: Option<String>,
    pub process_name: Option<String>,
    pub detached_secs: Option<u64>,
    pub memory_bytes: u64,
}

/// Exact painted layout metrics captured from GPUI's prepaint pass for a terminal pane,
/// ensuring pixel-accurate mouse-to-cell hit testing even under fractional HiDPI scaling.
#[derive(Debug, Clone, Copy, Default)]
pub struct PanePaintedLayout {
    pub origin_x: f32,
    pub origin_y: f32,
    pub cell_w: Option<f32>,
    pub line_h: f32,
    pub row_count: usize,
}

impl PanePaintedLayout {
    pub fn contains_y(&self, y: f32) -> bool {
        self.row_count > 0
            && self.line_h > 0.0
            && y >= self.origin_y
            && y < self.origin_y + self.row_count as f32 * self.line_h
    }

    pub fn row_at_y(&self, y: f32) -> Option<usize> {
        if self.row_count == 0 || self.line_h <= 0.0 {
            return None;
        }
        if y <= self.origin_y {
            return Some(0);
        }
        let idx = ((y - self.origin_y) / self.line_h).floor() as usize;
        Some(idx.min(self.row_count - 1))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnPlacement {
    NewTab,
    Split {
        target_pane: PaneId,
        axis: SplitAxis,
    },
    TabInGroup(TabGroupId),
    Plugin {
        pane_id: Option<PaneId>,
    },
    SshReconnect {
        pane_id: PaneId,
    },
}

#[derive(Debug, Clone)]
pub enum ProfileLaunchContinuation {
    NewTab {
        profile_id: String,
    },
    NewTabInGroup {
        profile_id: String,
        group_id: TabGroupId,
    },
    Workspace,
}

#[derive(Debug, Clone)]
pub enum NetworkConfirmTarget {
    SshHost {
        target: String,
        auto_tmux: bool,
    },
    SshReconnect {
        pane_id: PaneId,
        target: String,
        auto_tmux: bool,
    },
    UpdateCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlConfirmResolution {
    Approved,
    Cancelled,
    Denied,
    Expired,
    Invalidated,
}

#[derive(Debug, Clone)]
pub struct ControlOperationSource {
    pub peer_pid: Option<u32>,
    pub identity: edda::identity::ExecutionIdentity,
    pub origin: edda::execution::ExecutionOrigin,
    pub(super) meta: super::control_handler::ControlMetaContext,
}

pub(crate) type PolicyMutationApply =
    Box<dyn FnOnce(&mut super::EddaApp, &mut gpui::Context<super::EddaApp>)>;

pub enum PendingOperationKind {
    ProcessSpawn {
        spawn: Box<PendingSpawnRequest>,
        placement: SpawnPlacement,
    },
    SecretAccess {
        launch: Box<PendingSecretLaunchRequest>,
        secret_ids: Vec<edda::credential_broker::SecretRefId>,
        continuation: Box<ProfileLaunchContinuation>,
    },
    PolicyReload,
    PolicyMutation {
        summary: String,
        apply: PolicyMutationApply,
    },
    LegacyConfirm,
    AgentProposalApprove {
        pane_id: PaneId,
        raw_text: String,
        payload: String,
        is_protected: bool,
        protection_origin: ProtectionOrigin,
    },
    PrivilegeGrantChange {
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        ttl_secs: Option<u64>,
        allow_protected: bool,
    },
    NetworkConnect {
        target: NetworkConfirmTarget,
    },
    AuditExport {
        export_path: PathBuf,
        filter: Box<AuditFilter>,
    },
    AuditClear,
    SessionRestore {
        state_path: PathBuf,
    },
    ControlOperation {
        pending_id: String,
        request: Box<ControlRequest>,
        source: Box<ControlOperationSource>,
    },
    AdapterToolCall {
        pending_id: String,
        eval_policy_rev: u64,
    },
}

impl std::fmt::Debug for PendingOperationKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProcessSpawn { spawn, placement } => f
                .debug_struct("ProcessSpawn")
                .field("spawn", spawn)
                .field("placement", placement)
                .finish(),
            Self::SecretAccess {
                launch,
                secret_ids,
                continuation,
            } => f
                .debug_struct("SecretAccess")
                .field("launch", launch)
                .field("secret_ids", secret_ids)
                .field("continuation", continuation)
                .finish(),
            Self::PolicyReload => f.write_str("PolicyReload"),
            Self::PolicyMutation { summary, .. } => f
                .debug_struct("PolicyMutation")
                .field("summary", summary)
                .finish(),
            Self::LegacyConfirm => f.write_str("LegacyConfirm"),
            Self::AgentProposalApprove {
                pane_id,
                is_protected,
                ..
            } => f
                .debug_struct("AgentProposalApprove")
                .field("pane_id", pane_id)
                .field("is_protected", is_protected)
                .finish(),
            Self::PrivilegeGrantChange {
                pane_id,
                scope,
                ttl_secs,
                allow_protected,
            } => f
                .debug_struct("PrivilegeGrantChange")
                .field("pane_id", pane_id)
                .field("scope", scope)
                .field("ttl_secs", ttl_secs)
                .field("allow_protected", allow_protected)
                .finish(),
            Self::NetworkConnect { target } => f
                .debug_struct("NetworkConnect")
                .field("target", target)
                .finish(),
            Self::AuditExport { export_path, .. } => f
                .debug_struct("AuditExport")
                .field("export_path", export_path)
                .finish(),
            Self::AuditClear => f.write_str("AuditClear"),
            Self::SessionRestore { state_path } => f
                .debug_struct("SessionRestore")
                .field("state_path", state_path)
                .finish(),
            Self::ControlOperation { pending_id, .. } => f
                .debug_struct("ControlOperation")
                .field("pending_id", pending_id)
                .finish(),
            Self::AdapterToolCall {
                pending_id,
                eval_policy_rev,
            } => f
                .debug_struct("AdapterToolCall")
                .field("pending_id", pending_id)
                .field("eval_policy_rev", eval_policy_rev)
                .finish(),
        }
    }
}

pub type PendingOperation = edda::security_runtime::PendingOperation<PendingOperationKind>;
