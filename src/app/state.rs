//! Core application state types for Edda.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::{DetectedLink, ProgressStatus};

pub type TabGroupId = u64;

pub struct TabGroup {
    pub profile: Option<String>,
    pub id: TabGroupId,
    pub name: String,
    pub color_idx: u8,
    pub collapsed: bool,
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
}

#[derive(Debug, Clone)]
pub enum PendingClose {
    Window(Vec<PaneId>),
    Detached(Vec<(u64, Option<u32>)>),
    Pane(PaneId),
    Tab(u64),
    Group(TabGroupId),
}

#[derive(Debug, Clone)]
pub struct ClosedTabRecord {
    pub group_id: Option<TabGroupId>,
    pub profile: Option<String>,
    pub cwd: PathBuf,
    pub wsl_cwd: Option<String>,
    pub custom_title: Option<String>,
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
