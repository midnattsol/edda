//! Mission Control state, filtering, sorting, card collection, and preview extraction.

use gpui::{Hsla, Pixels, Point, ScrollDelta};

use crate::app::{EddaApp, PaneProposal, TabGroupId};
use crate::pane::PaneId;
use crate::pty::{PaneLiveStatus, ProgressStatus, PtySession, TermLine, TermSnapshot};
use crate::theme::Theme;
use crate::ui::text_input::TextInput;

const PREVIEW_LINES_NORMAL: usize = 18;
const PREVIEW_LINES_COMPACT: usize = 10;
const PREVIEW_LINES_FOCUS: usize = 34;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusFilter {
    #[default]
    All,
    Working,
    NeedsInput,
    Failed,
    Done,
    Shared,
    Proposals,
    Detached,
}

impl StatusFilter {
    pub fn toggle(&mut self, target: Self) {
        if *self == target {
            *self = Self::All;
        } else {
            *self = target;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortMode {
    #[default]
    TabOrder,
    Urgency,
}

impl SortMode {
    pub fn toggle(&mut self) {
        *self = match self {
            Self::TabOrder => Self::Urgency,
            Self::Urgency => Self::TabOrder,
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GridDensity {
    #[default]
    Normal,
    Compact,
}

impl GridDensity {
    pub fn toggle(&mut self) {
        *self = match self {
            Self::Normal => Self::Compact,
            Self::Compact => Self::Normal,
        };
    }

    pub fn visible_rows(self) -> usize {
        match self {
            Self::Normal => 2,
            Self::Compact => 3,
        }
    }

    pub fn preview_lines(self) -> usize {
        match self {
            Self::Normal => PREVIEW_LINES_NORMAL,
            Self::Compact => PREVIEW_LINES_COMPACT,
        }
    }
}

/// Chooses an adaptive column count based on total cards and selected grid density.
pub fn adaptive_grid_cols(total: usize, density: GridDensity) -> usize {
    match density {
        GridDensity::Normal => match total {
            0..=1 => 1,
            2 | 4 => 2,
            _ => 3,
        },
        GridDensity::Compact => match total {
            0..=1 => 1,
            2 | 4 => 2,
            3 | 5 | 6 => 3,
            _ => 4,
        },
    }
}

/// Returns urgency priority rank (lower = more urgent).
pub fn urgency_rank(status: &PaneLiveStatus) -> u8 {
    match status {
        PaneLiveStatus::NeedsInput { .. } => 0,
        PaneLiveStatus::Failed { .. } => 1,
        PaneLiveStatus::Working { .. } => 2,
        PaneLiveStatus::Done => 3,
        PaneLiveStatus::Idle => 4,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MissionCardMenu {
    pub pane_id: PaneId,
    pub tab_idx: usize,
    pub position: Point<Pixels>,
}

#[derive(Default)]
pub(super) struct Wheel {
    target: Option<PaneId>,
    remainder: f32,
}

impl Wheel {
    pub(super) fn steps(
        &mut self,
        target: Option<PaneId>,
        delta: ScrollDelta,
        shift: bool,
    ) -> isize {
        let (x, y, pixels) = match delta {
            ScrollDelta::Lines(p) => (p.x, p.y, false),
            ScrollDelta::Pixels(p) => (f32::from(p.x), f32::from(p.y), true),
        };
        let distance = if shift && y == 0. { x } else { y };
        if distance == 0. {
            return 0;
        }
        if self.target != target || self.remainder.signum() != distance.signum() {
            self.remainder = 0.;
        }
        self.target = target;
        if !pixels {
            self.remainder = 0.;
            return distance.signum() as isize * if target.is_some() { 3 } else { 1 };
        }
        let stride = if target.is_some() { 16. } else { 96. };
        self.remainder += distance;
        let steps = (self.remainder / stride).trunc();
        self.remainder -= steps * stride;
        steps as isize
    }
}

pub(crate) struct PreviewHistory {
    end: i64,
    pub(super) lines: Vec<TermLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreviewShapeKey {
    pub generation: u64,
    pub history_end: Option<i64>,
    pub compact: bool,
    pub theme_id: &'static str,
    pub font_family: gpui::SharedString,
    pub ligatures: bool,
    pub width_bits: u32,
    pub rows: usize,
    pub cursor: Option<(usize, usize)>,
}

pub(crate) struct PreviewShapeCache {
    pub key: PreviewShapeKey,
    pub shaped: std::rc::Rc<Vec<Option<(gpui::ShapedLine, gpui::Pixels)>>>,
}

#[derive(Default)]
pub struct MissionControlState {
    pub coordinating: bool,
    pub preview_panes: Vec<PaneId>,
    pub(crate) history: std::collections::HashMap<PaneId, PreviewHistory>,
    pub(crate) home_dir: std::cell::OnceCell<Option<String>>,
    pub(crate) shape_cache:
        std::rc::Rc<std::cell::RefCell<std::collections::HashMap<PaneId, PreviewShapeCache>>>,
    pub(super) wheel: Wheel,
    pub filter: TextInput,
    pub filter_focused: bool,
    pub reply_input: TextInput,
    pub replying_pane: Option<PaneId>,
    pub broadcast_mode: bool,
    pub broadcast_targets: Vec<PaneId>,
    pub width: f32,
    pub height: f32,
    pub more_open: bool,
    pub menu_scroll: gpui::ScrollHandle,
    pub broadcast_input: TextInput,
    pub interactive_pane: Option<PaneId>,
    pub(crate) last_edit: Option<(PaneId, std::time::Instant)>,
    pub pinned_panes: Vec<PaneId>,
    pub focus_mode: bool,
    pub card_menu: Option<MissionCardMenu>,
    pub status_filter: StatusFilter,
    pub group_filter: Option<TabGroupId>,
    pub sort_mode: SortMode,
    pub density: GridDensity,
    pub selected: usize,
    pub scroll_row: usize,
    pub show_shortcuts: bool,
    pub pane_telemetry: std::collections::HashMap<PaneId, (Option<(String, bool)>, u64)>,
}

impl MissionControlState {
    pub fn focus_search(&mut self) {
        self.more_open = false;
        self.filter_focused = true;
        self.interactive_pane = None;
        self.replying_pane = None;
        self.broadcast_mode = false;
        self.card_menu = None;
    }

    pub fn set_viewport(&mut self, width: f32, height: f32, total: usize) {
        if self.width != width || self.height != height {
            self.width = width;
            self.height = height;
            self.more_open = false;
            if self.status_filter != StatusFilter::Detached {
                self.clamp_selection(total);
            }
        }
    }

    pub fn grid(&self, total: usize) -> (usize, usize) {
        let compact = self.density == GridDensity::Compact;
        let width = if self.width > 0. { self.width } else { 1180. };
        let height = if self.height > 0. { self.height } else { 760. };
        let max_cols = ((width - 32.) / if compact { 190. } else { 240. }) as usize;
        let reserved = 205. + if self.broadcast_mode { 48. } else { 0. };
        let max_rows = ((height - reserved) / if compact { 116. } else { 140. }) as usize;
        (
            adaptive_grid_cols(total, self.density).min(max_cols.max(1)),
            self.density.visible_rows().min(max_rows.max(1)),
        )
    }

    pub fn visible_range(&self, total: usize) -> std::ops::Range<usize> {
        let (cols, rows) = self.grid(total);
        let start = self
            .scroll_row
            .min(total.div_ceil(cols).saturating_sub(rows))
            * cols;
        start..(start + rows * cols).min(total)
    }

    pub fn start_broadcast(&mut self, targets: Vec<PaneId>) {
        self.broadcast_targets = targets;
        self.broadcast_mode = !self.broadcast_targets.is_empty();
        self.interactive_pane = None;
        self.replying_pane = None;
        self.filter_focused = false;
        self.more_open = false;
        self.broadcast_input.clear();
    }

    pub fn targets_changed(&self, targets: &[PaneId]) -> bool {
        self.broadcast_targets.len() != targets.len()
            || targets
                .iter()
                .any(|id| !self.broadcast_targets.contains(id))
    }

    pub fn is_pinned(&self, pane_id: PaneId) -> bool {
        self.pinned_panes.contains(&pane_id)
    }

    pub fn toggle_pin(&mut self, pane_id: PaneId) {
        if let Some(pos) = self.pinned_panes.iter().position(|&id| id == pane_id) {
            self.pinned_panes.remove(pos);
            if self.pinned_panes.is_empty() {
                self.focus_mode = false;
            }
        } else {
            self.pinned_panes.push(pane_id);
        }
    }

    pub fn toggle_focus_mode(&mut self, fallback_pane: Option<PaneId>) {
        if self.focus_mode {
            self.focus_mode = false;
        } else {
            if self.pinned_panes.is_empty()
                && let Some(pid) = fallback_pane
            {
                self.pinned_panes.push(pid);
            }
            if !self.pinned_panes.is_empty() {
                self.focus_mode = true;
                self.reset_view();
            }
        }
    }

    pub(crate) fn cached_home_dir(&self) -> Option<&str> {
        self.home_dir
            .get_or_init(|| crate::platform::home_dir().and_then(|p| p.to_str().map(str::to_owned)))
            .as_deref()
    }

    pub(crate) fn remove_pane(&mut self, pane: PaneId) {
        self.pane_telemetry.remove(&pane);
        self.history.remove(&pane);
        self.shape_cache.borrow_mut().remove(&pane);
        self.preview_panes.retain(|id| *id != pane);
        self.pinned_panes.retain(|id| *id != pane);
        self.focus_mode &= !self.pinned_panes.is_empty();
        self.card_menu = None;
        if self.interactive_pane == Some(pane) {
            self.exit_live();
        }
        if self.replying_pane == Some(pane) {
            self.replying_pane = None;
            self.reply_input.clear();
        }
        // Keep broadcast_targets intact so Enter detects changed recipients.
    }

    pub fn enter_live(&mut self, pane_id: PaneId) {
        self.interactive_pane = Some(pane_id);
        self.filter_focused = false;
        self.broadcast_mode = false;
        self.replying_pane = None;
        self.card_menu = None;
    }

    pub fn exit_live(&mut self) {
        self.interactive_pane = None;
    }
    pub fn clamp_selection(&mut self, total: usize) {
        if total == 0 {
            self.selected = 0;
            self.scroll_row = 0;
            return;
        }
        self.selected = self.selected.min(total - 1);
        self.fit_selected_row(self.grid(total));
    }

    fn fit_selected_row(&mut self, (cols, vis_rows): (usize, usize)) {
        let sel_row = self.selected / cols;
        if sel_row < self.scroll_row {
            self.scroll_row = sel_row;
        } else if sel_row >= self.scroll_row + vis_rows {
            self.scroll_row = sel_row + 1 - vis_rows;
        }
    }

    pub fn move_selection(&mut self, delta: isize, total: usize) -> bool {
        if total == 0 {
            return false;
        }
        let next = if delta < 0 {
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            (self.selected + delta as usize).min(total - 1)
        };
        let changed = next != self.selected;
        self.selected = next;
        self.clamp_selection(total);
        changed
    }

    pub(crate) fn preview_for_copy<'a>(
        &'a self,
        id: PaneId,
        snap: &'a TermSnapshot,
    ) -> &'a [TermLine] {
        let rows = self.shape_cache.borrow().get(&id).map_or_else(
            || self.density.preview_lines(),
            |cache| cache.key.rows.min(cache.shaped.len()),
        );
        // A scrolled card has its own view, independent of the live terminal.
        if let Some(history) = self.history.get(&id) {
            return &history.lines[history.lines.len().saturating_sub(rows)..];
        }
        let cursor = snap
            .cursor_visible
            .then_some((snap.cursor_row, snap.cursor_col));
        let end = preview_end(&snap.lines, cursor);
        let start = preview_start(end, rows, cursor);
        &snap.lines[start..end.min(start + rows)]
    }

    pub(super) fn scroll_preview(
        &mut self,
        pane: PaneId,
        session: &PtySession,
        snap: &TermSnapshot,
        rows: usize,
        delta: isize,
    ) -> bool {
        let cursor = snap
            .cursor_visible
            .then_some((snap.cursor_row, snap.cursor_col));
        let live_end = snap.viewport_top_abs + preview_end(&snap.lines, cursor) as i64;
        let oldest = snap.viewport_top_abs + snap.display_offset as i64 - snap.history_size as i64;
        let first_end = (oldest + rows as i64).min(live_end);
        let current = self.history.get(&pane).map_or(live_end, |h| h.end);
        let end = current
            .clamp(first_end, live_end)
            .saturating_sub(delta as i64)
            .clamp(first_end, live_end);
        if end == live_end {
            return self.history.remove(&pane).is_some();
        }
        if end == current {
            return false;
        }
        let Some(lines) = session.preview_before(end, rows) else {
            return false;
        };
        self.history.insert(pane, PreviewHistory { end, lines });
        true
    }

    pub fn scroll_rows(&mut self, delta: isize, total: usize) -> bool {
        let (cols, vis_rows) = self.grid(total);
        let total_rows = total.div_ceil(cols);
        let max_scroll = total_rows.saturating_sub(vis_rows);
        let next = self
            .scroll_row
            .min(max_scroll)
            .saturating_add_signed(delta)
            .min(max_scroll);
        if next != self.scroll_row {
            self.scroll_row = next;
            // Keep Enter and other keyboard actions on a visible card.
            let visible = self.visible_range(total);
            if !visible.contains(&self.selected) && !visible.is_empty() {
                let col = self.selected % cols;
                let row = (self.selected / cols).clamp(next, next + vis_rows - 1);
                self.selected = (row * cols + col).min(visible.end - 1);
            }
            true
        } else {
            false
        }
    }

    pub fn reset_view(&mut self) {
        self.exit_live();

        self.selected = 0;
        self.scroll_row = 0;
    }
}

mod cards;
pub use cards::*;
