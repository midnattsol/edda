//! PTY session, `rio-vt` terminal state machine, OSC 133/7/9;4 tracking, links, and snapshots.

#[cfg(unix)]
mod daemon_pty;
mod extract;
mod input;
mod links;
#[cfg(test)]
mod load_tests;
mod osc133;
mod osc7;
mod query;
mod radar;
mod reader;

pub(crate) use osc133::PtyTelemetryEvent;

/// Ordered by display priority when panes share a tab or a folded group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TitleActivity {
    #[default]
    Idle,
    Done,
    Working,
    Waiting,
    Failed,
}
mod session;
mod shell_integration;
#[cfg(not(target_os = "linux"))]
pub(crate) use shell_integration::is_shell_helper;
pub(crate) use shell_integration::profile_shell_with;
pub use shell_integration::{
    ShellCapabilityMatrix, ShellTransport, TelemetryFidelity, resolve_shell_capability_matrix,
};
mod spawn;
mod writer;
#[cfg(unix)]
pub(crate) use writer::PtyWriter;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_osc;

use std::sync::Arc;

use gpui::RenderImage;

use crate::theme::TermColor;

pub use extract::extract_line as extract_line_for_bench;
#[cfg(test)]
pub use links::find_url_at_col;
#[cfg(target_os = "linux")]
pub use query::linux_foreground_child;
pub(crate) use query::{DirtyTail, FilterCache};
pub(crate) use session::PtyIoHandle;
pub use session::PtySession;

/// Quiet window after a PTY write burst before publishing a snapshot (coalesces split ANSI frames).
const BURST_SETTLE_MS: u64 = 4;
/// Maximum time to hold a snapshot during a continuous stream (keeps 60fps smooth).
const MAX_COALESCE_MS: u64 = 16;
/// Grace window after `SIGWINCH` / `Ctrl+L` so the shell finishes redrawing before we repaint.
const REDRAW_GRACE_MS: u64 = 35;
/// Bound the extra wait only for a blank or mostly erased viewport.
const ERASE_GRACE_MS: u64 = 70;
/// Output within this window counts as actively streaming/working.
const WORKING_WINDOW_MS: u64 = 600;
/// Minimum continuous output duration to treat a burst without a foreground child as "working"
/// (ignores brief shell prompt redraws on tab creation / resize).
const MIN_WORKING_BURST_MS: u64 = 300;
/// Minimum sustained activity before going quiet triggers "needs attention" on background tabs.
const SUBSTANTIAL_WORK_MS: u64 = 1_200;
/// Short TTL for `/proc/.../children` checks inside `activity_state()` to avoid per-keystroke syscalls.
const CHILD_CHECK_CACHE_MS: u64 = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneActivity {
    Idle,
    Working,
    NeedsAttention,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TermCursorShape {
    #[default]
    Block,
    Underline,
    Beam,
    Hidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TermUnderline {
    #[default]
    None,
    Single,
    Double,
    Curly,
    Dotted,
    Dashed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc7Location {
    pub host: Option<String>,
    pub path: String,
    pub is_remote: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressStatus {
    Set(u8),
    Error(u8),
    Indeterminate,
    Pause(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedLink {
    Url {
        url: String,
        start_col: usize,
        end_col: usize,
    },
    FileLine {
        path: String,
        line: usize,
        col: Option<usize>,
        start_col: usize,
        end_col: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TermSpan {
    pub text: String,
    pub fg: TermColor,
    pub bg: Option<TermColor>,
    pub bold: bool,
    pub italic: bool,
    pub underline: TermUnderline,
    pub underline_color: Option<TermColor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermLine {
    pub spans: Vec<TermSpan>,
}

impl TermLine {
    pub fn plain_text(&self) -> String {
        let cap: usize = self.spans.iter().map(|s| s.text.len()).sum();
        let mut out = String::with_capacity(cap);
        for span in &self.spans {
            out.push_str(&span.text);
        }
        out
    }
}

/// A visible Kitty / Sixel / iTerm2 image placement ready for GPUI rendering.
#[derive(Clone)]
pub struct TermImagePlacement {
    pub image: Arc<RenderImage>,
    pub col: usize,
    pub vis_row: f32,
    pub cols: f32,
    pub rows: f32,
    pub z_index: i32,
}

/// A search match in stable absolute row space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    pub abs_row: i64,
    pub start_col: usize,
    pub end_col: usize,
}

static NEXT_SNAPSHOT_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(super) fn next_snapshot_generation() -> u64 {
    NEXT_SNAPSHOT_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone)]
pub struct TermSnapshot {
    pub generation: u64,
    pub title: String,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub cursor_shape: TermCursorShape,
    pub cursor_blinking: bool,
    pub display_offset: usize,
    pub history_size: usize,
    pub viewport_top_abs: i64,
    pub exited: bool,
    pub progress: Option<ProgressStatus>,
    pub last_exit_code: Option<i32>,
    pub osc7: Option<Osc7Location>,
    pub lines: Vec<TermLine>,
    pub images: Vec<TermImagePlacement>,
}

/// High-level live status for Mission Control and status indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaneLiveStatus {
    Working { elapsed_secs: u64 },
    NeedsInput { hint: &'static str },
    Failed { exit_code: i32 },
    Done,
    Idle,
}

pub(crate) struct TerminalSize {
    pub(crate) cols: u16,
    pub(crate) rows: u16,
    pub(crate) cell_w: u16,
    pub(crate) cell_h: u16,
}

pub(crate) struct ShellOptions<'a> {
    pub(crate) shell_integration: bool,
    pub(crate) wsl_cwd: Option<&'a str>,
    pub(crate) shell_override: Option<&'a str>,
    pub(crate) command: Option<(&'a str, &'a [String])>,
    pub(crate) extra_env: &'a [(&'a str, &'a str)],
}

pub(crate) struct MouseModifiers {
    pub(crate) shift: bool,
    pub(crate) alt: bool,
    pub(crate) ctrl: bool,
}
