//! PTY session, `rio-vt` terminal state machine, OSC 133/7/9;4 tracking, links, and snapshots.

#[cfg(unix)]
mod daemon_pty;
mod device;
pub use device::{PtyEvents, TerminalDefaults, TerminalPalette};
mod extract;
mod frame;
pub use frame::trace_frame;
mod input;
mod links;
mod listener;
#[cfg(test)]
mod load_tests;
mod osc133;
mod osc7;
mod query;
mod radar;
mod reader;
mod viewport;
#[doc(hidden)]
pub use viewport::Viewport as BenchViewport;

pub use osc133::PtyTelemetryEvent;

/// Ordered by display priority when panes share a tab or a folded group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum TitleActivity {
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
pub use shell_integration::is_shell_helper;
pub use shell_integration::profile_shell_with;
pub use shell_integration::{
    ShellCapabilityMatrix, ShellTransport, TelemetryFidelity, resolve_shell_capability_matrix,
};
mod spawn;
use edda_daemon::writer;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_osc;
#[cfg(test)]
mod writer_tests;

use std::sync::Arc;

mod graphics;
pub use graphics::TerminalImage;

/// Active Kitty Keyboard Protocol progressive-enhancement flags (synced from `rio-vt` `Mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KittyKeyboardFlags(pub u8);

impl KittyKeyboardFlags {
    pub const NONE: Self = Self(0);
    pub const DISAMBIGUATE_ESC_CODES: u8 = 1 << 0;
    pub const REPORT_EVENT_TYPES: u8 = 1 << 1;
    pub const REPORT_ALTERNATE_KEYS: u8 = 1 << 2;
    pub const REPORT_ALL_KEYS_AS_ESC: u8 = 1 << 3;
    pub const REPORT_ASSOCIATED_TEXT: u8 = 1 << 4;

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }
}

/// Color value stored in a terminal cell snapshot.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TermColor {
    #[default]
    DefaultFg,
    DefaultBg,
    Ansi(u8),
    Rgb(u8, u8, u8),
}

pub use extract::extract_line as extract_line_for_bench;
#[cfg(test)]
pub use links::find_url_at_col;
#[cfg(target_os = "linux")]
pub use query::linux_foreground_child;
pub use query::{DirtyTail, FilterCache};
pub use session::{PtyIoHandle, PtySession, PtyTermHandle};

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
pub struct CwdLocation {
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

#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub struct TermSpan {
    pub text: String,
    pub fg: TermColor,
    pub bg: Option<TermColor>,
    pub bold: bool,
    pub italic: bool,
    pub dim: bool,
    pub strikeout: bool,
    pub underline: TermUnderline,
    pub underline_color: Option<TermColor>,
}

/// Immutable spans let successive viewport snapshots share unchanged rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TermLine {
    pub spans: Arc<[TermSpan]>,
    /// The terminal continued this logical line on the next display row.
    pub wrapped: bool,
}

impl TermLine {
    pub fn plain_text(&self) -> String {
        let cap: usize = self.spans.iter().map(|s| s.text.len()).sum();
        let mut out = String::with_capacity(cap);
        for span in self.spans.iter() {
            out.push_str(&span.text);
        }
        out
    }
}

/// A visible Kitty / Sixel / iTerm2 image placement ready for rendering.
#[derive(Clone)]
pub struct TermImagePlacement {
    pub image: Arc<TerminalImage>,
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
    pub columns: usize,
    pub alternate_screen: bool,
    pub history_epoch: u64,
    pub colors: TerminalDefaults,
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
    /// OSC 7 location or the local process directory when no location was reported.
    pub cwd: Option<CwdLocation>,
    pub lines: Vec<TermLine>,
    pub images: Vec<TermImagePlacement>,
}

impl TermSnapshot {
    /// Absolute rows displayed by this frame, including any scrolled-back lines.
    pub fn viewport_rows(&self) -> std::ops::Range<usize> {
        let top = self.viewport_top_abs.max(0) as usize;
        top..top + self.lines.len()
    }
}

/// The action a terminal is waiting for. Display text belongs to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputHint {
    Input,
    Password,
    Confirmation,
    Custom(&'static str),
}

/// High-level activity of a terminal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaneLiveStatus {
    Working { elapsed_secs: u64 },
    NeedsInput { hint: InputHint },
    Failed { exit_code: i32 },
    Done,
    Idle,
}

impl PaneLiveStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Working { .. } => "working",
            Self::NeedsInput { .. } => "needs_input",
            Self::Failed { .. } => "failed",
            Self::Done => "done",
            Self::Idle => "idle",
        }
    }
}

pub struct TerminalSize {
    pub cols: u16,
    pub rows: u16,
    pub cell_w: u16,
    pub cell_h: u16,
}

pub struct ShellOptions<'a> {
    pub shell_integration: bool,
    pub wsl_cwd: Option<&'a str>,
    pub shell_override: Option<&'a str>,
    pub command: Option<(&'a str, &'a [String])>,
    pub extra_env: &'a [(&'a str, &'a str)],
}

pub struct MouseModifiers {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}
