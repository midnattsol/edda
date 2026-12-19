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

/// Cycles MCP/control capability grants for a pane: `None` -> `ReadOnly` -> `ReadWrite` -> `None`.
pub fn next_grant_scope(current: tieline::CapabilityScope) -> tieline::CapabilityScope {
    match current {
        tieline::CapabilityScope::None => tieline::CapabilityScope::ReadOnly,
        tieline::CapabilityScope::ReadOnly => tieline::CapabilityScope::ReadWrite,
        tieline::CapabilityScope::ReadWrite => tieline::CapabilityScope::None,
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

#[derive(Default, Clone, Copy)]
pub struct MissionCounts {
    pub total: usize,
    pub working: usize,
    pub needs_input: usize,
    pub failed: usize,
    pub done: usize,
    pub shared: usize,
    pub proposals: usize,
}

pub struct MissionCard {
    pub participant: Option<String>,
    pub tab_idx: usize,
    pub pane_id: PaneId,
    pub title: String,
    pub cwd: Option<String>,
    pub group_name: Option<String>,
    pub group_color: Option<gpui::Hsla>,
    pub is_tmux: bool,
    pub is_active: bool,
    pub grant_scope: tieline::CapabilityScope,
    pub owner_name: Option<String>,
    pub proposal: Option<PaneProposal>,
    pub has_diff_baseline: bool,
    pub status: PaneLiveStatus,
    pub progress: Option<ProgressStatus>,
    pub preview: Vec<TermLine>,
    pub cursor: Option<(usize, usize)>,
    pub generation: u64,
    pub history_end: Option<i64>,
    pub process_badge: Option<(String, bool)>,
    pub memory_bytes: u64,
    pub is_protected: bool,
    pub protection_origin: edda::protection::ProtectionOrigin,
    pub coverage: edda::execution::ExecutionCoverage,
    pub coverage_tooltip: Option<String>,
}

fn shorten_path_tail(display: &str) -> String {
    let parts: Vec<&str> = display
        .split(['/', '\\'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() <= 3 {
        display.to_owned()
    } else {
        let prefix = if display.starts_with("~/") || display.starts_with("~\\") {
            "~/…/"
        } else {
            "…/"
        };
        format!(
            "{prefix}{}/{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    }
}

pub(super) fn shorten_cwd_with_home(path: &std::path::Path, home: Option<&str>) -> String {
    let raw = path.to_string_lossy();
    let display = if let Some(h) = home
        && !h.is_empty()
        && let Some(rest) = raw.strip_prefix(h)
    {
        if rest.is_empty() {
            "~".to_owned()
        } else if rest.starts_with('/') || rest.starts_with('\\') {
            format!("~{rest}")
        } else {
            raw.into_owned()
        }
    } else {
        raw.into_owned()
    };

    shorten_path_tail(&display)
}

/// Shortens an absolute directory path for compact display inside a Mission Control card.
#[cfg(test)]
pub fn shorten_cwd(path: &std::path::Path) -> String {
    let home = crate::platform::home_dir().and_then(|p| p.to_str().map(str::to_owned));
    shorten_cwd_with_home(path, home.as_deref())
}

pub(super) fn shorten_display_cwd_with_home(raw: &str, home: Option<&str>) -> String {
    if let Some((host, path)) = raw.split_once(':')
        && !host.is_empty()
        && !host.contains(['/', '\\'])
        && !(host.len() == 1 && host.as_bytes()[0].is_ascii_alphabetic())
    {
        return format!("{host}:{}", shorten_path_tail(path));
    }
    shorten_cwd_with_home(std::path::Path::new(raw), home)
}

/// Shortens a local path or remote `host:path` string (from `PtySession::display_cwd`)
/// while preserving any remote host prefix.
#[cfg(test)]
pub fn shorten_display_cwd(raw: &str) -> String {
    let home = crate::platform::home_dir().and_then(|p| p.to_str().map(str::to_owned));
    shorten_display_cwd_with_home(raw, home.as_deref())
}

pub(super) fn resolve_card_progress(
    session: Option<&PtySession>,
    snap: Option<&TermSnapshot>,
) -> Option<ProgressStatus> {
    if snap.is_some_and(|s| s.exited) {
        return None;
    }
    session
        .and_then(PtySession::progress)
        .or_else(|| snap.and_then(|s| s.progress))
}

fn card_matches_status(card: &MissionCard, filter: StatusFilter) -> bool {
    match filter {
        StatusFilter::All => true,
        StatusFilter::Working => matches!(card.status, PaneLiveStatus::Working { .. }),
        StatusFilter::NeedsInput => matches!(card.status, PaneLiveStatus::NeedsInput { .. }),
        StatusFilter::Failed => matches!(card.status, PaneLiveStatus::Failed { .. }),
        StatusFilter::Done => matches!(card.status, PaneLiveStatus::Done),
        StatusFilter::Shared => card.grant_scope != tieline::CapabilityScope::None,
        StatusFilter::Proposals => card.proposal.is_some(),
        StatusFilter::Detached => false,
    }
}

pub(super) fn format_detached_age(secs: u64, en: bool) -> String {
    if secs < 60 {
        if en {
            format!("{secs}s ago")
        } else {
            format!("hace {secs}s")
        }
    } else if secs < 3600 {
        let m = secs / 60;
        if en {
            format!("{m}m ago")
        } else {
            format!("hace {m}m")
        }
    } else if secs < 86_400 {
        let h = secs / 3600;
        if en {
            format!("{h}h ago")
        } else {
            format!("hace {h}h")
        }
    } else {
        let d = secs / 86_400;
        if en {
            format!("{d}d ago")
        } else {
            format!("hace {d}d")
        }
    }
}

/// Sorts detached daemon sessions deterministically: most recently detached first,
/// breaking ties by `daemon_pane_id`.
#[cfg(any(unix, test))]
pub fn sort_detached_sessions(sessions: &mut [crate::app::DetachedSessionInfo]) {
    sessions.sort_by_key(|d| (d.detached_secs.unwrap_or(u64::MAX), d.daemon_pane_id));
}

/// Filters detached daemon sessions against the Mission Control search query (shared by render and input).
pub fn filter_detached_sessions<'a>(
    sessions: &'a [crate::app::DetachedSessionInfo],
    query: &str,
) -> Vec<&'a crate::app::DetachedSessionInfo> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return sessions.iter().collect();
    }
    sessions
        .iter()
        .filter(|det| {
            if let Some(id) = q.strip_prefix('#') {
                return id.parse::<u64>() == Ok(det.daemon_pane_id);
            }
            det.process_name
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                || det
                    .cwd
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
        })
        .collect()
}

fn preview_max_lines(app: &EddaApp, state: &MissionControlState) -> usize {
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    if state.focus_mode && (1..=3).contains(&active_pins) {
        PREVIEW_LINES_FOCUS
    } else {
        state.density.preview_lines()
    }
}

/// Collects all panes matching the Mission Control query, group filter, and status filter,
/// returning both the filtered/sorted cards and the pre-status-filter summary counts.
pub fn collect_mission_cards_with_counts(
    app: &EddaApp,
    state: &MissionControlState,
    t: Theme,
) -> (Vec<MissionCard>, MissionCounts) {
    let s = crate::i18n::strings(app.language());
    let q = state.filter.text.trim().to_ascii_lowercase();
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    let effective_focus = state.focus_mode && active_pins > 0;
    let max_lines = preview_max_lines(app, state);
    let home = state.cached_home_dir();
    let mut base_cards = Vec::new();
    let mut counts = MissionCounts::default();

    for (tab_idx, tab) in app.tabs.iter().enumerate() {
        if let Some(gf) = state.group_filter
            && tab.group_id != Some(gf)
        {
            continue;
        }

        let group = tab
            .group_id
            .and_then(|gid| app.tab_groups.iter().find(|g| g.id == gid));
        let group_name = group.map(|g| {
            if g.name.is_empty() {
                s.mc_group_default.to_owned()
            } else {
                g.name.clone()
            }
        });
        let group_color = group.map(|g| app.group_color(g, t));

        let mut leaf_ids = Vec::new();
        tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));

        let leaf_count = leaf_ids.len();
        for (split_idx, pane_id) in leaf_ids.into_iter().enumerate() {
            let snap = app.snapshots.get(&pane_id).map(|s| s.as_ref());
            let session = app.panes.get(&pane_id);
            let base_title = tab
                .custom_title
                .clone()
                .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "shell".to_owned());
            let base_title = if let Some(id) = app.profile_of(pane_id) {
                format!("{} · {base_title}", app.profile_label(id))
            } else {
                base_title
            };
            let title = if leaf_count > 1 {
                format!("{base_title} · {} {}", s.mc_pane_sg, split_idx + 1)
            } else {
                base_title
            };

            let status = session.map_or(PaneLiveStatus::Idle, |s| {
                let edit = state
                    .last_edit
                    .filter(|(id, _)| *id == pane_id)
                    .map(|(_, at)| at);
                s.live_status_after_edit(snap, edit)
            });
            let progress = resolve_card_progress(session, snap);
            let is_tmux = session.is_some_and(|s| s.is_virtual());
            let cwd = session
                .and_then(PtySession::display_cwd)
                .map(|raw| shorten_display_cwd_with_home(&raw, home));
            let grant_scope = app.pane_grant_scope(pane_id);
            let owner_name = app.pane_owner_name(pane_id).map(str::to_owned);
            let proposal = app.pending_proposals.get(&pane_id).cloned();
            let has_diff_baseline = app.pane_diff_baselines.contains_key(&pane_id);
            let (preview, cursor) = (Vec::new(), None);

            let (process_badge, memory_bytes) = state
                .pane_telemetry
                .get(&pane_id)
                .cloned()
                .unwrap_or((None, 0));

            if !q.is_empty() {
                let title_match = title.to_ascii_lowercase().contains(&q);
                let proc_match = process_badge
                    .as_ref()
                    .is_some_and(|(p, _)| p.to_ascii_lowercase().contains(&q));
                let group_match = group_name
                    .as_deref()
                    .is_some_and(|g| g.to_ascii_lowercase().contains(&q));
                let cwd_match = cwd
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&q));
                let preview_match = if let Some(crate::pty::DirtyTail::Dirty(lines)) =
                    session.map(|s| s.dirty_screen_tail(max_lines))
                {
                    lines
                        .iter()
                        .any(|line| line.to_ascii_lowercase().contains(&q))
                } else {
                    snap.is_some_and(|s| {
                        let last_non_empty = s
                            .lines
                            .iter()
                            .rposition(|l| l.spans.iter().any(|sp| !sp.text.trim().is_empty()));
                        let cursor_row = s
                            .cursor_visible
                            .then_some(s.cursor_row)
                            .filter(|&r| r < s.lines.len());
                        let end_idx = match (last_non_empty, cursor_row) {
                            (Some(a), Some(b)) => a.max(b),
                            (Some(a), None) => a,
                            (None, Some(b)) => b,
                            (None, None) => return false,
                        };
                        let end = end_idx + 1;
                        let start = preview_start(end, max_lines, cursor);
                        let end = end.min(start.saturating_add(max_lines));
                        s.lines[start..end]
                            .iter()
                            .any(|l| l.plain_text().to_ascii_lowercase().contains(&q))
                    })
                };
                if !title_match && !proc_match && !group_match && !cwd_match && !preview_match {
                    continue;
                }
            }

            counts.total += 1;
            match status {
                PaneLiveStatus::Working { .. } => counts.working += 1,
                PaneLiveStatus::NeedsInput { .. } => counts.needs_input += 1,
                PaneLiveStatus::Failed { .. } => counts.failed += 1,
                PaneLiveStatus::Done => counts.done += 1,
                PaneLiveStatus::Idle => {}
            }
            if grant_scope != tieline::CapabilityScope::None {
                counts.shared += 1;
            }
            if proposal.is_some() {
                counts.proposals += 1;
            }

            let prot = app.pane_protection(pane_id);
            let cov = crate::ui::titlebar::pane_coverage_summary(app, Some(pane_id));
            let coverage_tooltip = (prot.protected
                || app.config.security.sandbox.mode != crate::config::SandboxModeConfig::Off)
                .then(|| {
                    crate::ui::titlebar::execution_coverage_tooltip(
                        prot,
                        group_name.as_deref(),
                        &cov,
                        app.language(),
                    )
                });
            let participant = app.participant_for(pane_id);
            base_cards.push(MissionCard {
                participant,
                tab_idx,
                pane_id,
                title,
                cwd,
                group_name: group_name.clone(),
                group_color,
                is_tmux,
                is_active: tab_idx == app.active_tab && pane_id == tab.focused_pane,
                grant_scope,
                owner_name,
                proposal,
                has_diff_baseline,
                status,
                progress,
                preview,
                cursor,
                generation: 0,
                history_end: None,
                process_badge,
                memory_bytes,
                is_protected: prot.protected,
                protection_origin: prot.origin,
                coverage: cov.headline,
                coverage_tooltip,
            });
        }
    }

    let mut cards: Vec<MissionCard> = base_cards
        .into_iter()
        .filter(|c| !effective_focus || state.is_pinned(c.pane_id))
        .filter(|c| card_matches_status(c, state.status_filter))
        .collect();

    if state.sort_mode == SortMode::Urgency {
        cards.sort_by_key(|c| {
            if c.proposal.is_some() {
                0
            } else {
                urgency_rank(&c.status)
            }
        });
    }

    (cards, counts)
}

/// Lazily populates preview lines & relative cursor only for the currently visible Mission Control cards.
pub(super) fn populate_card_previews(
    cards: &mut [MissionCard],
    app: &EddaApp,
    state: &MissionControlState,
) {
    let max_lines = preview_max_lines(app, state);
    for card in cards {
        if let Some(history) = state.history.get(&card.pane_id) {
            card.preview = history.lines.clone();
            card.cursor = None;
            card.generation = 0;
            card.history_end = Some(history.end);
            continue;
        }
        let snap = app.snapshots.get(&card.pane_id).map(|s| s.as_ref());
        let (preview, cursor) = extract_preview_lines_with_cursor(
            snap.map(|s| s.lines.as_slice()).unwrap_or(&[]),
            snap.filter(|s| s.cursor_visible)
                .map(|s| (s.cursor_row, s.cursor_col)),
            max_lines,
        );
        card.preview = preview;
        card.cursor = cursor;
        card.generation = snap.map_or(0, |s| s.generation);
        card.history_end = None;
    }
}

fn preview_end(lines: &[TermLine], cursor: Option<(usize, usize)>) -> usize {
    let last_non_empty = lines
        .iter()
        .rposition(|l| l.spans.iter().any(|s| !s.text.trim().is_empty()));
    let cursor_row = cursor.map(|(r, _)| r).filter(|&r| r < lines.len());
    (match (last_non_empty, cursor_row) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return 0,
    }) + 1
}

pub(super) fn preview_start(end: usize, rows: usize, cursor: Option<(usize, usize)>) -> usize {
    let tail = end.saturating_sub(rows);
    cursor.map_or(tail, |(row, _)| tail.min(row))
}

pub(super) fn extract_preview_lines_with_cursor(
    lines: &[TermLine],
    cursor: Option<(usize, usize)>,
    max_lines: usize,
) -> (Vec<TermLine>, Option<(usize, usize)>) {
    let end = preview_end(lines, cursor);
    let start = preview_start(end, max_lines, cursor);
    let end = end.min(start.saturating_add(max_lines));
    let rel_cursor = cursor.and_then(|(r, c)| {
        if r >= start && r < end {
            Some((r - start, c))
        } else {
            None
        }
    });
    (lines[start..end].to_vec(), rel_cursor)
}

pub(super) fn adjust_lightness(mut color: Hsla, delta: f32) -> Hsla {
    color.l = (color.l + delta).clamp(0.0, 1.0);
    color
}
