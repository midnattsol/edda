//! Live Mission Control (full-viewport GPU Exposé & operations center) for all tabs & panes.
//!
//! Renders an adaptive grid of live mini-terminals with real-time status (`Working`, `NeedsInput`,
//! `Failed`, `Done`, `Idle`), interactive status/group filters, urgency sorting, density toggle,
//! MCP agent grant badges, LLM Secret-Shield copy, Diff triggers, pane lifecycle controls,
//! batch broadcast commands, and full keyboard navigation.

use gpui::{
    BoxShadow, Context, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton,
    ParentElement, Pixels, Point, ScrollEvent, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::{EddaApp, PaneProposal, TITLEBAR_HEIGHT, TabGroupId, tab_group_color};
use crate::pane::PaneId;
use crate::pty::{PaneLiveStatus, PtySession, TermLine};
use crate::theme::Theme;
use crate::ui::scroll_delta_steps;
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
pub struct MissionControlState {
    pub filter: TextInput,
    pub filter_focused: bool,
    pub reply_input: TextInput,
    pub replying_pane: Option<PaneId>,
    pub broadcast_mode: bool,
    pub broadcast_input: TextInput,
    pub interactive_pane: Option<PaneId>,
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
}

impl MissionControlState {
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
        let cols = adaptive_grid_cols(total, self.density);
        let vis_rows = self.density.visible_rows();
        if self.selected >= total {
            self.selected = total - 1;
        }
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

    pub fn scroll_rows(&mut self, delta: isize, total: usize) -> bool {
        let cols = adaptive_grid_cols(total, self.density);
        let vis_rows = self.density.visible_rows();
        let total_rows = total.div_ceil(cols);
        let max_scroll = total_rows.saturating_sub(vis_rows);
        let next = if delta < 0 {
            self.scroll_row.saturating_sub(delta.unsigned_abs())
        } else {
            self.scroll_row.saturating_add(delta as usize).min(max_scroll)
        };
        if next != self.scroll_row {
            self.scroll_row = next;
            true
        } else {
            false
        }
    }

    pub fn reset_view(&mut self) {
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
    pub preview: Vec<TermLine>,
    pub cursor: Option<(usize, usize)>,
}

/// Shortens an absolute directory path for compact display inside a Mission Control card.
pub fn shorten_cwd(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let home = std::env::var("HOME").ok();
    let display = if let Some(h) = home.as_deref()
        && !h.is_empty()
        && let Some(rest) = raw.strip_prefix(h)
    {
        if rest.is_empty() {
            "~".to_owned()
        } else if rest.starts_with('/') {
            format!("~{rest}")
        } else {
            raw.into_owned()
        }
    } else {
        raw.into_owned()
    };

    let parts: Vec<&str> = display.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        display
    } else {
        let prefix = if display.starts_with("~/") {
            "~/…/"
        } else {
            "…/"
        };
        format!("{prefix}{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    }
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
    }
}

/// Collects all panes matching the Mission Control query, group filter, and status filter,
/// returning both the filtered/sorted cards and the pre-status-filter summary counts.
pub fn collect_mission_cards_with_counts(
    app: &EddaApp,
    state: &MissionControlState,
    t: Theme,
) -> (Vec<MissionCard>, MissionCounts) {
    let q = state.filter.text.trim().to_ascii_lowercase();
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    let effective_focus = state.focus_mode && active_pins > 0;
    let max_lines = if effective_focus && active_pins <= 3 {
        PREVIEW_LINES_FOCUS
    } else {
        state.density.preview_lines()
    };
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
                "Grupo".to_owned()
            } else {
                g.name.clone()
            }
        });
        let group_color = group.map(|g| tab_group_color(g.color_idx, t));

        let mut leaf_ids = Vec::new();
        tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));

        let leaf_count = leaf_ids.len();
        for (split_idx, pane_id) in leaf_ids.into_iter().enumerate() {
            let snap = app.snapshots.get(&pane_id);
            let session = app.panes.get(&pane_id);
            let base_title = tab
                .custom_title
                .clone()
                .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "shell".to_owned());
            let title = if leaf_count > 1 {
                format!("{base_title} · panel {}", split_idx + 1)
            } else {
                base_title
            };

            let status = session.map_or(PaneLiveStatus::Idle, |s| {
                s.live_status(snap, tab.needs_attention)
            });
            let is_tmux = session.is_some_and(|s| s.is_virtual());
            let cwd = session
                .and_then(PtySession::current_cwd)
                .map(|p| shorten_cwd(&p));
            let grant_scope = app.pane_grant_scope(pane_id);
            let owner_name = app.pane_owner_name(pane_id).map(str::to_owned);
            let proposal = app.pending_proposals.get(&pane_id).cloned();
            let has_diff_baseline = app.pane_diff_baselines.contains_key(&pane_id);
            let (preview, cursor) = extract_preview_lines_with_cursor(
                snap.map(|s| s.lines.as_slice()).unwrap_or(&[]),
                snap.filter(|s| s.cursor_visible)
                    .map(|s| (s.cursor_row, s.cursor_col)),
                max_lines,
            );

            if !q.is_empty() {
                let title_match = title.to_ascii_lowercase().contains(&q);
                let group_match = group_name
                    .as_deref()
                    .is_some_and(|g| g.to_ascii_lowercase().contains(&q));
                let cwd_match = cwd
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&q));
                let preview_match = preview
                    .iter()
                    .any(|l| l.plain_text().to_ascii_lowercase().contains(&q));
                if !title_match && !group_match && !cwd_match && !preview_match {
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

            base_cards.push(MissionCard {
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
                preview,
                cursor,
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

fn extract_preview_lines_with_cursor(
    lines: &[TermLine],
    cursor: Option<(usize, usize)>,
    max_lines: usize,
) -> (Vec<TermLine>, Option<(usize, usize)>) {
    let last_non_empty = lines
        .iter()
        .rposition(|l| !l.spans.is_empty() && !l.plain_text().trim().is_empty());
    let cursor_row = cursor.map(|(r, _)| r).filter(|&r| r < lines.len());
    let end_idx = match (last_non_empty, cursor_row) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return (Vec::new(), None),
    };
    let end = end_idx + 1;
    let start = end.saturating_sub(max_lines);
    let rel_cursor = cursor.and_then(|(r, c)| {
        if r >= start && r < end {
            Some((r - start, c))
        } else {
            None
        }
    });
    (lines[start..end].to_vec(), rel_cursor)
}

fn adjust_lightness(mut color: Hsla, delta: f32) -> Hsla {
    color.l = (color.l + delta).clamp(0.0, 1.0);
    color
}

pub fn render_mission_control(
    app: &EddaApp,
    state: &MissionControlState,
    mono_font: SharedString,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let (cards, counts) = collect_mission_cards_with_counts(app, state, t);
    let total = cards.len();
    let cols = adaptive_grid_cols(total, state.density);
    let vis_rows = state.density.visible_rows();
    let selected = if total == 0 {
        0
    } else {
        state.selected.min(total - 1)
    };
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    let focus_active = state.focus_mode && active_pins > 0;
    let is_live_any = state
        .interactive_pane
        .is_some_and(|pid| app.panes.contains_key(&pid));

    let green: Hsla = gpui::rgb(t.ansi[2]).into();
    let amber: Hsla = gpui::rgb(t.ansi[3]).into();
    let red: Hsla = gpui::rgb(t.ansi[1]).into();
    let cyan: Hsla = gpui::rgb(t.ansi[6]).into();

    let canvas_bg = adjust_lightness(t.bar_hsla(), -0.04).opacity(0.97);
    let terminal_bg = adjust_lightness(t.bg_hsla(), -0.025);
    let control_bg = t.bar_hsla().opacity(0.8);

    let mut summary_pills = div().flex().items_center().gap(px(5.0));
    summary_pills = summary_pills.child(filter_pill(
        "mc-sf-all",
        format!(
            "{} {}",
            counts.total,
            if counts.total == 1 { "panel" } else { "paneles" }
        ),
        None,
        t.fg_hsla(),
        state.status_filter == StatusFilter::All && !focus_active,
        cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            if let Some(mc) = this.mission_control.as_mut() {
                mc.status_filter = StatusFilter::All;
                mc.focus_mode = false;
                mc.card_menu = None;
                mc.reset_view();
                cx.notify();
            }
        }),
    ));
    if active_pins > 0 {
        summary_pills = summary_pills.child(
            div()
                .flex()
                .items_center()
                .gap(px(2.0))
                .child(filter_pill(
                    "mc-focus-toggle",
                    format!("◎ Focus ({active_pins})"),
                    None,
                    t.accent_hsla(),
                    focus_active,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.focus_mode = !mc.focus_mode;
                            mc.card_menu = None;
                            mc.reset_view();
                            cx.notify();
                        }
                    }),
                ))
                .child(
                    div()
                        .id("mc-focus-clear")
                        .w(px(18.0))
                        .h(px(18.0))
                        .rounded_full()
                        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(10.5))
                        .text_color(t.muted_hsla())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                if let Some(mc) = this.mission_control.as_mut() {
                                    mc.pinned_panes.clear();
                                    mc.focus_mode = false;
                                    mc.card_menu = None;
                                    mc.reset_view();
                                    cx.notify();
                                }
                            }),
                        )
                        .child("×"),
                ),
        );
    }
    if counts.working > 0 || state.status_filter == StatusFilter::Working {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-working",
            format!("{} trabajando", counts.working),
            Some(green),
            green,
            state.status_filter == StatusFilter::Working,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Working);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.needs_input > 0 || state.status_filter == StatusFilter::NeedsInput {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-input",
            format!("{} esperando", counts.needs_input),
            Some(amber),
            amber,
            state.status_filter == StatusFilter::NeedsInput,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::NeedsInput);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.failed > 0 || state.status_filter == StatusFilter::Failed {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-failed",
            format!("{} error", counts.failed),
            Some(red),
            red,
            state.status_filter == StatusFilter::Failed,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Failed);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.done > 0 || state.status_filter == StatusFilter::Done {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-done",
            format!("{} listo", counts.done),
            Some(t.accent_hsla()),
            t.accent_hsla(),
            state.status_filter == StatusFilter::Done,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Done);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.shared > 0 || state.status_filter == StatusFilter::Shared {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-shared",
            format!("{} MCP", counts.shared),
            Some(cyan),
            cyan,
            state.status_filter == StatusFilter::Shared,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Shared);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.proposals > 0 || state.status_filter == StatusFilter::Proposals {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-proposals",
            format!(
                "{} {}",
                counts.proposals,
                if counts.proposals == 1 {
                    "propuesta"
                } else {
                    "propuestas"
                }
            ),
            Some(amber),
            amber,
            state.status_filter == StatusFilter::Proposals,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Proposals);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    let subscribers = app.control_subscriber_count();
    if subscribers > 0 {
        summary_pills = summary_pills.child(status_badge(
            format!(
                "{subscribers} {}",
                if subscribers == 1 {
                    "suscriptor"
                } else {
                    "suscriptores"
                }
            ),
            cyan,
        ));
    }

    let view_controls = div()
        .flex()
        .items_center()
        .gap(px(2.0))
        .p(px(2.0))
        .rounded(px(7.0))
        .bg(control_bg)
        .border_1()
        .border_color(t.border_hsla().opacity(0.55))
        .child(toolbar_toggle(
            "mc-sort-toggle",
            match state.sort_mode {
                SortMode::Urgency => "↕ Urgencia".to_owned(),
                SortMode::TabOrder => "↕ Pestañas".to_owned(),
            },
            state.sort_mode == SortMode::Urgency,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.sort_mode.toggle();
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ))
        .child(toolbar_toggle(
            "mc-density-toggle",
            match state.density {
                GridDensity::Normal => "⊞ 3×2".to_owned(),
                GridDensity::Compact => "⊞ 4×3".to_owned(),
            },
            state.density == GridDensity::Compact,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.density.toggle();
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));

    let active_pane_ids: Vec<PaneId> = cards
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                PaneLiveStatus::Working { .. } | PaneLiveStatus::NeedsInput { .. }
            )
        })
        .map(|c| c.pane_id)
        .collect();
    let done_pane_ids: Vec<PaneId> = cards
        .iter()
        .filter(|c| matches!(c.status, PaneLiveStatus::Done))
        .map(|c| c.pane_id)
        .collect();

    let mut fleet_actions = div().flex().items_center().gap(px(5.0));
    if total > 0 {
        let broadcast_active = state.broadcast_mode;
        let accent = t.accent_hsla();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-broadcast-toggle")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(if broadcast_active {
                    accent.opacity(0.22)
                } else {
                    t.fg_hsla().opacity(0.04)
                })
                .border_1()
                .border_color(if broadcast_active {
                    accent.opacity(0.65)
                } else {
                    t.border_hsla().opacity(0.55)
                })
                .hover(move |s| {
                    s.bg(if broadcast_active {
                        accent.opacity(0.28)
                    } else {
                        t.fg_hsla().opacity(0.09)
                    })
                })
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if broadcast_active {
                    accent
                } else {
                    t.fg_hsla().opacity(0.85)
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.broadcast_mode = !mc.broadcast_mode;
                            mc.replying_pane = None;
                            if mc.broadcast_mode {
                                mc.broadcast_input.clear();
                            }
                            cx.notify();
                        }
                    }),
                )
                .child(SharedString::from(format!("⌘ Broadcast ({total})"))),
        );
    }
    if !active_pane_ids.is_empty() {
        let stop_ids = active_pane_ids;
        let count = stop_ids.len();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-stop-all")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(red.opacity(0.11))
                .border_1()
                .border_color(red.opacity(0.35))
                .hover(move |s| s.bg(red.opacity(0.20)).border_color(red.opacity(0.6)))
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(red)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        for pid in &stop_ids {
                            if let Some(session) = this.panes.get(pid) {
                                session.write_input(b"\x03");
                            }
                        }
                        this.show_toast(format!("^C enviado a {count} panel(es)"), cx);
                    }),
                )
                .child(SharedString::from(format!("^C ({count})"))),
        );
    }
    if !done_pane_ids.is_empty() {
        let close_ids = done_pane_ids;
        let count = close_ids.len();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-clean-done")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(t.fg_hsla().opacity(0.04))
                .border_1()
                .border_color(t.border_hsla().opacity(0.55))
                .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)))
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla().opacity(0.85))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        let mut closed = 0usize;
                        for pid in &close_ids {
                            if this.panes.len() <= 1 {
                                break;
                            }
                            if this.panes.contains_key(pid) {
                                this.close_pane(*pid, window, cx);
                                closed += 1;
                            }
                        }
                        if closed > 0 {
                            this.show_toast(
                                format!("Cerrado(s) {closed} panel(es) terminado(s)"),
                                cx,
                            );
                        }
                    }),
                )
                .child(SharedString::from(format!("Limpiar ({count})"))),
        );
    }

    let filter_active = state.filter_focused && state.replying_pane.is_none() && !state.broadcast_mode;
    let filter_box = div()
        .w(px(210.0))
        .h(px(28.0))
        .px(px(9.0))
        .rounded(px(7.0))
        .bg(terminal_bg)
        .border_1()
        .border_color(if filter_active {
            t.accent_hsla().opacity(0.75)
        } else if !state.filter.text.is_empty() {
            t.accent_hsla().opacity(0.45)
        } else {
            t.border_hsla().opacity(0.55)
        })
        .flex()
        .items_center()
        .gap(px(6.0))
        .text_size(px(11.5))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.filter_focused = true;
                    mc.interactive_pane = None;
                    mc.replying_pane = None;
                    mc.broadcast_mode = false;
                    mc.card_menu = None;
                    cx.notify();
                }
            }),
        )
        .child(
            div()
                .text_size(px(12.0))
                .text_color(if filter_active {
                    t.accent_hsla()
                } else {
                    t.muted_hsla().opacity(0.75)
                })
                .child("⌕"),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .overflow_hidden()
                .child(state.filter.render_styled(
                    Some("Filtrar (/)…"),
                    false,
                    t,
                )),
        );

    let group_for_new = state.group_filter;
    let accent = t.accent_hsla();
    let new_tab_btn = div()
        .id("mc-new-tab")
        .h(px(28.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .bg(accent.opacity(0.18))
        .border_1()
        .border_color(accent.opacity(0.48))
        .hover(move |s| s.bg(accent.opacity(0.28)).border_color(accent.opacity(0.75)))
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(px(11.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(accent)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                if let Some(gid) = group_for_new {
                    this.new_tab_in_group(gid, window, cx);
                } else {
                    this.new_tab(window, cx);
                }
                cx.notify();
            }),
        )
        .child("+ Nuevo");

    let close_mc_btn = div()
        .id("mc-close")
        .h(px(28.0))
        .px(px(9.0))
        .rounded(px(7.0))
        .bg(t.fg_hsla().opacity(0.04))
        .border_1()
        .border_color(t.border_hsla().opacity(0.55))
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(11.0))
        .text_color(t.muted_hsla())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.mission_control = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child("Esc");

    let header = div()
        .flex_shrink_0()
        .pb(px(10.0))
        .border_b_1()
        .border_color(t.border_hsla().opacity(0.35))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div()
                        .text_size(px(15.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.fg_hsla())
                        .child("Mission Control"),
                )
                .child(
                    div()
                        .w(px(1.0))
                        .h(px(15.0))
                        .bg(t.border_hsla().opacity(0.6)),
                )
                .child(summary_pills),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(7.0))
                .child(view_controls)
                .child(fleet_actions)
                .child(filter_box)
                .child(new_tab_btn)
                .child(close_mc_btn),
        );

    let group_bar = if !app.tab_groups.is_empty() {
        let mut bar = div().flex_shrink_0().flex().items_center().gap(px(6.0));
        bar = bar.child(filter_pill(
            "mc-gf-all",
            "Todos los grupos".to_owned(),
            None,
            t.fg_hsla(),
            state.group_filter.is_none(),
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.group_filter = None;
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
        for group in &app.tab_groups {
            let gid = group.id;
            let gcol = tab_group_color(group.color_idx, t);
            let label = if group.name.is_empty() {
                "Grupo".to_owned()
            } else {
                group.name.clone()
            };
            bar = bar.child(filter_pill(
                ("mc-gf", gid),
                label,
                Some(gcol),
                gcol,
                state.group_filter == Some(gid),
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        if mc.group_filter == Some(gid) {
                            mc.group_filter = None;
                        } else {
                            mc.group_filter = Some(gid);
                        }
                        mc.reset_view();
                        cx.notify();
                    }
                }),
            ));
        }
        Some(bar)
    } else {
        None
    };

    let broadcast_bar = if state.broadcast_mode {
        Some(
            div()
                .flex_shrink_0()
                .h(px(36.0))
                .px(px(12.0))
                .rounded(px(9.0))
                .bg(terminal_bg)
                .border_1()
                .border_color(t.accent_hsla().opacity(0.85))
                .shadow(vec![BoxShadow {
                    color: t.accent_hsla().opacity(0.18),
                    offset: point(px(0.0), px(0.0)),
                    blur_radius: px(12.0),
                    spread_radius: px(0.0),
                    inset: false,
                }])
                .flex()
                .items_center()
                .gap(px(10.0))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(5.0))
                        .bg(t.accent_hsla().opacity(0.2))
                        .text_size(px(10.5))
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.accent_hsla())
                        .child(SharedString::from(format!("BROADCAST → {total} paneles"))),
                )
                .child(div().flex_1().text_size(px(12.0)).child(
                    state.broadcast_input.render_styled(
                        Some("Escribe un comando y pulsa Enter para enviarlo a todos los paneles visibles..."),
                        false,
                        t,
                    ),
                )),
        )
    } else {
        None
    };

    let mut grid = div()
        .flex()
        .flex_col()
        .gap(px(if state.density == GridDensity::Compact {
            10.0
        } else {
            14.0
        }))
        .flex_1()
        .min_h(px(0.0))
        .overflow_hidden();

    let has_groups = !app.tab_groups.is_empty();
    let show_ghost_new = state.filter.text.trim().is_empty()
        && state.status_filter == StatusFilter::All
        && !focus_active;

    if cards.is_empty() {
        grid = grid.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.5))
                .text_color(t.muted_hsla())
                .child("No hay paneles que coincidan con los filtros activos."),
        );
    } else {
        let start_idx = state.scroll_row * cols;
        let visible_slice = &cards[start_idx.min(cards.len())..];
        let total_rows = total.div_ceil(cols);
        let rows_to_show = total_rows.min(vis_rows);
        let row_gap = if state.density == GridDensity::Compact {
            10.0
        } else {
            14.0
        };
        let mut ghost_placed = false;

        for (row_offset, chunk) in visible_slice.chunks(cols).take(rows_to_show).enumerate() {
            let mut row_el = div()
                .flex()
                .flex_row()
                .gap(px(row_gap))
                .w_full()
                .flex_1()
                .min_h(px(0.0));
            for (col_idx, card) in chunk.iter().enumerate() {
                let global_idx = start_idx + row_offset * cols + col_idx;
                let is_selected = global_idx == selected;
                let is_live = state.interactive_pane == Some(card.pane_id);
                let is_pinned = state.is_pinned(card.pane_id);
                let is_replying = state.replying_pane == Some(card.pane_id);
                row_el = row_el.child(render_pane_card(
                    card,
                    global_idx,
                    is_selected,
                    is_live,
                    is_pinned,
                    is_replying,
                    state.density,
                    has_groups,
                    &state.reply_input,
                    mono_font.clone(),
                    terminal_bg,
                    t,
                    cx,
                ));
            }
            for _ in chunk.len()..cols {
                if show_ghost_new && !ghost_placed {
                    ghost_placed = true;
                    row_el = row_el.child(render_new_pane_ghost_card(
                        group_for_new,
                        mono_font.clone(),
                        t,
                        cx,
                    ));
                } else {
                    row_el = row_el.child(div().flex_1());
                }
            }
            grid = grid.child(row_el);
        }
    }

    let total_rows = total.div_ceil(cols);
    let shortcuts_drawer = if state.show_shortcuts {
        let items: &[(&str, &str)] = &[
            ("i", "live"),
            ("Space", "fijar"),
            ("F", "focus"),
            ("/", "filtrar"),
            ("^B", "broadcast"),
            ("^S", "orden"),
            ("^G", "densidad"),
            ("^M", "MCP"),
            ("^L", "copiar LLM"),
            ("^D", "diff"),
            ("^Y", "aprobar sí"),
            ("^K", "enviar ^C"),
            ("^W", "cerrar"),
            ("^N", "nuevo"),
            ("Alt+0–6", "filtros"),
        ];
        let mut row = div()
            .flex_shrink_0()
            .px(px(12.0))
            .py(px(7.0))
            .rounded(px(8.0))
            .bg(t.tab_active_hsla().opacity(0.92))
            .border_1()
            .border_color(t.border_hsla().opacity(0.65))
            .flex()
            .items_center()
            .flex_wrap()
            .gap(px(14.0));
        for &(k, desc) in items {
            row = row.child(shortcut_hint(k, desc, mono_font.clone(), t));
        }
        Some(row)
    } else {
        None
    };

    let mut left_hints = div().flex().items_center().gap(px(12.0));
    if is_live_any {
        left_hints = left_hints
            .child(
                div()
                    .px(px(6.5))
                    .py(px(1.5))
                    .rounded(px(999.0))
                    .bg(green.opacity(0.18))
                    .border_1()
                    .border_color(green.opacity(0.5))
                    .flex()
                    .items_center()
                    .gap(px(4.5))
                    .text_size(px(10.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(green)
                    .child(div().w(px(5.0)).h(px(5.0)).rounded_full().bg(green))
                    .child("LIVE"),
            )
            .child(shortcut_hint("Esc", "salir de live", mono_font.clone(), t))
            .child(shortcut_hint(
                "Shift+Esc",
                "enviar Esc",
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint(
                "Click otro",
                "cambiar panel",
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("⤢", "pantalla completa", mono_font.clone(), t));
    } else if state.filter_focused {
        left_hints = left_hints
            .child(shortcut_hint("Enter", "abrir", mono_font.clone(), t))
            .child(shortcut_hint("Esc", "salir del filtro", mono_font.clone(), t));
    } else if state.broadcast_mode {
        left_hints = left_hints
            .child(shortcut_hint(
                "Enter",
                "enviar a visibles",
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("Esc", "cancelar", mono_font.clone(), t));
    } else if state.replying_pane.is_some() {
        left_hints = left_hints
            .child(shortcut_hint("Enter", "enviar", mono_font.clone(), t))
            .child(shortcut_hint("Esc", "cancelar", mono_font.clone(), t));
    } else {
        left_hints = left_hints
            .child(shortcut_hint("Click / i", "live", mono_font.clone(), t))
            .child(shortcut_hint("2× / Enter", "abrir", mono_font.clone(), t))
            .child(shortcut_hint("Space", "fijar", mono_font.clone(), t))
            .child(shortcut_hint("F", "focus", mono_font.clone(), t))
            .child(shortcut_hint("/", "filtrar", mono_font.clone(), t))
            .child(shortcut_hint("Click der.", "menú", mono_font.clone(), t));
        if total_rows > vis_rows {
            left_hints = left_hints.child(shortcut_hint("Rueda", "scroll", mono_font.clone(), t));
        }
    }

    let shortcuts_open = state.show_shortcuts;
    let help_toggle = div()
        .id("mc-shortcuts-toggle")
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(6.0))
        .bg(if shortcuts_open {
            t.accent_hsla().opacity(0.18)
        } else {
            t.fg_hsla().opacity(0.04)
        })
        .border_1()
        .border_color(if shortcuts_open {
            t.accent_hsla().opacity(0.5)
        } else {
            t.border_hsla().opacity(0.45)
        })
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.09)))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(10.5))
        .text_color(if shortcuts_open {
            t.accent_hsla()
        } else {
            t.muted_hsla()
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.show_shortcuts = !mc.show_shortcuts;
                    cx.notify();
                }
            }),
        )
        .child(kbd_chip("?", mono_font.clone(), t))
        .child(if shortcuts_open {
            "Ocultar atajos"
        } else {
            "Más atajos"
        });

    let footer_bar = div()
        .flex_shrink_0()
        .pt(px(2.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(left_hints)
        .child(help_toggle);

    let mut container = div()
        .id("edda-mission-control-backdrop")
        .occlude()
        .absolute()
        .top(px(TITLEBAR_HEIGHT))
        .left_0()
        .right_0()
        .bottom_0()
        .bg(canvas_bg)
        .px(px(22.0))
        .py(px(14.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    if mc.card_menu.take().is_some() {
                        cx.notify();
                        return;
                    }
                    if mc.interactive_pane.take().is_some() || mc.filter_focused {
                        mc.filter_focused = false;
                        cx.notify();
                        return;
                    }
                }
                this.mission_control = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut()
                    && mc.card_menu.take().is_some()
                {
                    cx.notify();
                }
            }),
        )
        .on_scroll(cx.listener(move |this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(mc) = this.mission_control.as_mut()
                && mc.scroll_rows(delta, total)
            {
                cx.notify();
            }
        }))
        .child(header);

    if let Some(gbar) = group_bar {
        container = container.child(gbar);
    }
    if let Some(bar) = broadcast_bar {
        container = container.child(bar);
    }

    container = container.child(grid);

    if let Some(drawer) = shortcuts_drawer {
        container = container.child(drawer);
    }

    container = container.child(footer_bar);

    if let Some(menu) = state.card_menu {
        container = container.child(render_card_context_menu(
            app,
            state,
            menu,
            mono_font,
            t,
            window,
            cx,
        ));
    }

    container
}

fn kbd_chip(key: &'static str, mono_font: SharedString, t: Theme) -> impl IntoElement {
    div()
        .px(px(5.0))
        .py(px(1.5))
        .rounded(px(4.0))
        .bg(t.tab_active_hsla().opacity(0.95))
        .border_1()
        .border_color(t.border_hsla().opacity(0.75))
        .font_family(mono_font)
        .text_size(px(10.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_hsla().opacity(0.82))
        .child(key)
}

fn shortcut_hint(
    key: &'static str,
    label: &'static str,
    mono_font: SharedString,
    t: Theme,
) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap(px(5.0))
        .child(kbd_chip(key, mono_font, t))
        .child(
            div()
                .text_size(px(10.5))
                .text_color(t.muted_hsla().opacity(0.9))
                .child(label),
        )
}

fn toolbar_toggle(
    id: impl Into<gpui::ElementId>,
    label: String,
    active: bool,
    t: Theme,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let accent = t.accent_hsla();
    div()
        .id(id)
        .h(px(22.0))
        .px(px(8.0))
        .rounded(px(5.0))
        .bg(if active {
            accent.opacity(0.20)
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .hover(move |s| {
            s.bg(if active {
                accent.opacity(0.26)
            } else {
                t.fg_hsla().opacity(0.08)
            })
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(px(10.5))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active {
            accent
        } else {
            t.muted_hsla()
        })
        .on_mouse_down(MouseButton::Left, on_click)
        .child(SharedString::from(label))
}

fn filter_pill(
    id: impl Into<gpui::ElementId>,
    label: String,
    dot_color: Option<Hsla>,
    color: Hsla,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let mut pill = div()
        .id(id)
        .px(px(8.5))
        .py(px(3.0))
        .rounded(px(999.0))
        .bg(if active {
            color.opacity(0.20)
        } else {
            color.opacity(0.08)
        })
        .border_1()
        .border_color(if active {
            color.opacity(0.65)
        } else {
            color.opacity(0.22)
        })
        .hover(move |s| {
            s.bg(color.opacity(if active { 0.25 } else { 0.15 }))
                .border_color(color.opacity(if active { 0.80 } else { 0.42 }))
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(10.5))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active { color } else { color.opacity(0.9) })
        .on_mouse_down(MouseButton::Left, on_click);

    if let Some(dot) = dot_color {
        pill = pill.child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(dot));
    }

    pill.child(SharedString::from(label))
}

fn status_badge(label: String, color: Hsla) -> impl IntoElement {
    div()
        .px(px(7.5))
        .py(px(2.0))
        .rounded(px(999.0))
        .bg(color.opacity(0.15))
        .border_1()
        .border_color(color.opacity(0.45))
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(10.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(div().w(px(5.5)).h(px(5.5)).rounded_full().bg(color))
        .child(SharedString::from(label))
}

fn render_new_pane_ghost_card(
    group_for_new: Option<TabGroupId>,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let accent = t.accent_hsla();
    div()
        .id("mc-ghost-new-card")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla().opacity(0.28))
        .border_1()
        .border_color(t.border_hsla().opacity(0.42))
        .hover(move |s| {
            s.bg(t.tab_active_hsla().opacity(0.55))
                .border_color(accent.opacity(0.55))
        })
        .cursor_pointer()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(10.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                if let Some(gid) = group_for_new {
                    this.new_tab_in_group(gid, window, cx);
                } else {
                    this.new_tab(window, cx);
                }
                cx.notify();
            }),
        )
        .child(
            div()
                .w(px(36.0))
                .h(px(36.0))
                .rounded_full()
                .bg(t.fg_hsla().opacity(0.06))
                .border_1()
                .border_color(t.border_hsla().opacity(0.6))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(18.0))
                .text_color(t.muted_hsla())
                .child("+"),
        )
        .child(
            div()
                .text_size(px(12.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.muted_hsla())
                .child("Nuevo panel"),
        )
        .child(kbd_chip("^N", mono_font, t))
}

#[allow(clippy::too_many_arguments)]
fn render_pane_card(
    card: &MissionCard,
    global_idx: usize,
    is_selected: bool,
    is_live: bool,
    is_pinned: bool,
    is_replying: bool,
    density: GridDensity,
    has_groups: bool,
    reply_input: &TextInput,
    mono_font: SharedString,
    terminal_bg: Hsla,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let card_num = global_idx + 1;
    let green: Hsla = gpui::rgb(t.ansi[2]).into();
    let amber: Hsla = gpui::rgb(t.ansi[3]).into();
    let red: Hsla = gpui::rgb(t.ansi[1]).into();
    let cyan: Hsla = gpui::rgb(t.ansi[6]).into();

    let compact = density == GridDensity::Compact;
    let needs_attention =
        card.proposal.is_some() || matches!(card.status, PaneLiveStatus::NeedsInput { .. });
    let is_failed = matches!(card.status, PaneLiveStatus::Failed { .. });

    let status_pill: Option<(String, Hsla)> = match &card.status {
        PaneLiveStatus::Working { elapsed_secs } => {
            let lbl = if *elapsed_secs > 0 {
                format!("{elapsed_secs}s")
            } else {
                "Trabajando".to_owned()
            };
            Some((lbl, green))
        }
        PaneLiveStatus::NeedsInput { hint } => Some(((*hint).to_owned(), amber)),
        PaneLiveStatus::Failed { exit_code } => Some((format!("Exit {exit_code}"), red)),
        PaneLiveStatus::Done => Some(("Listo".to_owned(), t.accent_hsla())),
        PaneLiveStatus::Idle => None,
    };

    let top_strip_col = if is_live {
        green
    } else if needs_attention {
        amber
    } else if is_failed {
        red
    } else if matches!(card.status, PaneLiveStatus::Working { .. }) {
        green.opacity(0.8)
    } else if is_pinned {
        t.accent_hsla().opacity(0.85)
    } else if matches!(card.status, PaneLiveStatus::Done) {
        t.accent_hsla().opacity(0.6)
    } else {
        hsla(0.0, 0.0, 0.0, 0.0)
    };

    let header_tint = if is_live {
        green.opacity(0.08)
    } else if needs_attention {
        amber.opacity(0.07)
    } else if is_failed {
        red.opacity(0.07)
    } else if is_pinned {
        t.accent_hsla().opacity(0.05)
    } else {
        hsla(0.0, 0.0, 0.0, 0.0)
    };

    let border_col = if is_live {
        green
    } else if is_selected {
        t.accent_hsla()
    } else if is_pinned {
        t.accent_hsla().opacity(0.65)
    } else if needs_attention {
        amber.opacity(0.55)
    } else if is_failed {
        red.opacity(0.55)
    } else {
        t.border_hsla().opacity(0.75)
    };

    let card_shadows = if is_live {
        vec![
            BoxShadow {
                color: green.opacity(0.32),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(16.0),
                spread_radius: px(1.5),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.40),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(22.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    } else if is_selected {
        vec![
            BoxShadow {
                color: t.accent_hsla().opacity(0.28),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(14.0),
                spread_radius: px(1.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.36),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(20.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    } else {
        vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.24),
            offset: point(px(0.0), px(4.0)),
            blur_radius: px(12.0),
            spread_radius: px(0.0),
            inset: false,
        }]
    };

    let pane_id = card.pane_id;
    let tab_idx = card.tab_idx;

    let mut title_row = div()
        .flex_1()
        .min_w(px(0.0))
        .flex()
        .items_center()
        .gap(px(6.0))
        .overflow_hidden();

    title_row = title_row.child(
        div()
            .flex_shrink_0()
            .w(px(19.0))
            .h(px(19.0))
            .rounded(px(5.0))
            .bg(if is_live {
                green.opacity(0.24)
            } else if is_selected {
                t.accent_hsla().opacity(0.24)
            } else {
                t.fg_hsla().opacity(0.07)
            })
            .border_1()
            .border_color(if is_live {
                green.opacity(0.6)
            } else if is_selected {
                t.accent_hsla().opacity(0.55)
            } else {
                t.border_hsla().opacity(0.5)
            })
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(10.0))
            .font_weight(FontWeight::BOLD)
            .text_color(if is_live {
                green
            } else if is_selected {
                t.accent_hsla()
            } else {
                t.muted_hsla()
            })
            .child(SharedString::from(card_num.to_string())),
    );
    if let (Some(gname), Some(gcol)) = (&card.group_name, card.group_color) {
        title_row = title_row.child(
            div()
                .id(("mc-card-group", pane_id.0))
                .flex_shrink_0()
                .px(px(5.5))
                .py(px(1.5))
                .rounded(px(4.0))
                .bg(gcol.opacity(0.18))
                .cursor_pointer()
                .text_size(px(9.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(gcol)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.cycle_tab_group(tab_idx, cx);
                    }),
                )
                .child(SharedString::from(gname.clone())),
        );
    } else if has_groups {
        title_row = title_row.child(
            div()
                .id(("mc-card-add-group", pane_id.0))
                .flex_shrink_0()
                .px(px(4.5))
                .py(px(1.0))
                .rounded(px(4.0))
                .bg(t.fg_hsla().opacity(0.05))
                .hover(move |s| s.bg(t.fg_hsla().opacity(0.11)))
                .cursor_pointer()
                .text_size(px(9.5))
                .text_color(t.muted_hsla().opacity(0.7))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.cycle_tab_group(tab_idx, cx);
                    }),
                )
                .child("+grp"),
        );
    }
    if card.is_tmux {
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .px(px(5.0))
                .py(px(1.5))
                .rounded(px(4.0))
                .bg(green.opacity(0.18))
                .text_size(px(9.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(green)
                .child("tmux"),
        );
    }
    title_row = title_row.child(
        div()
            .flex_shrink_0()
            .text_size(px(if compact { 11.5 } else { 12.5 }))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.fg_hsla())
            .whitespace_nowrap()
            .child(SharedString::from(card.title.clone())),
    );
    if let Some(cwd) = card.cwd.as_deref().filter(|c| !c.is_empty() && *c != "-") {
        title_row = title_row.child(
            div()
                .min_w(px(0.0))
                .text_size(px(if compact { 10.0 } else { 11.0 }))
                .text_color(t.muted_hsla().opacity(0.85))
                .whitespace_nowrap()
                .overflow_hidden()
                .child(SharedString::from(format!("· {cwd}"))),
        );
    }

    // Active MCP badge (shown inline only when granted; toggleable via right-click or ^M).
    let active_grant = match card.grant_scope {
        tieline::CapabilityScope::None => None,
        tieline::CapabilityScope::ReadOnly => {
            let lbl = match card.owner_name.as_deref() {
                Some(owner) => format!("⚡ R · {owner}"),
                None => "⚡ R".to_owned(),
            };
            Some((lbl, cyan))
        }
        tieline::CapabilityScope::ReadWrite => {
            let lbl = match card.owner_name.as_deref() {
                Some(owner) => format!("⚡ RW · {owner}"),
                None => "⚡ RW".to_owned(),
            };
            Some((lbl, green))
        }
    };
    let current_scope = card.grant_scope;

    let accent = t.accent_hsla();
    let pin_btn = div()
        .id(("mc-card-pin", pane_id.0))
        .w(px(20.0))
        .h(px(20.0))
        .rounded(px(5.0))
        .bg(if is_pinned {
            accent.opacity(0.20)
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .border_1()
        .border_color(if is_pinned {
            accent.opacity(0.55)
        } else {
            hsla(0.0, 0.0, 0.0, 0.0)
        })
        .hover(move |s| {
            s.bg(if is_pinned {
                accent.opacity(0.28)
            } else {
                t.fg_hsla().opacity(0.10)
            })
            .text_color(if is_pinned { accent } else { t.fg_hsla() })
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(11.0))
        .text_color(if is_pinned {
            accent
        } else {
            t.muted_hsla().opacity(0.55)
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.toggle_pin(pane_id);
                    mc.card_menu = None;
                    cx.notify();
                }
            }),
        )
        .child(if is_pinned { "◉" } else { "◎" });

    let expand_btn = div()
        .id(("mc-card-expand", pane_id.0))
        .w(px(20.0))
        .h(px(20.0))
        .rounded(px(5.0))
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(11.5))
        .text_color(t.muted_hsla().opacity(0.6))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.mission_control = None;
                this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                cx.notify();
            }),
        )
        .child("⤢");

    let mut right_header = div().flex_shrink_0().flex().items_center().gap(px(4.5));
    if is_live {
        right_header = right_header.child(status_badge("LIVE".to_owned(), green));
    } else if card.is_active && !compact {
        right_header = right_header.child(
            div()
                .px(px(6.5))
                .py(px(1.5))
                .rounded(px(999.0))
                .bg(t.fg_hsla().opacity(0.07))
                .border_1()
                .border_color(t.fg_hsla().opacity(0.14))
                .flex()
                .items_center()
                .gap(px(4.5))
                .text_size(px(9.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla().opacity(0.82))
                .child(div().w(px(5.0)).h(px(5.0)).rounded_full().bg(green))
                .child("Actual"),
        );
    }
    if let Some((lbl, col)) = status_pill {
        right_header = right_header.child(status_badge(lbl, col));
    }
    if let Some((grant_label, grant_color)) = active_grant {
        right_header = right_header.child(
            div()
                .id(("mc-grant", pane_id.0))
                .px(px(6.0))
                .py(px(1.5))
                .rounded(px(5.0))
                .bg(grant_color.opacity(0.18))
                .border_1()
                .border_color(grant_color.opacity(0.50))
                .hover(move |s| s.bg(grant_color.opacity(0.28)))
                .cursor_pointer()
                .text_size(px(9.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(grant_color)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.set_pane_grant(pane_id, next_grant_scope(current_scope), None, cx);
                    }),
                )
                .child(SharedString::from(grant_label)),
        );
    }
    if card.has_diff_baseline {
        right_header = right_header.child(
            div()
                .id(("mc-diff-badge", pane_id.0))
                .px(px(6.0))
                .py(px(1.5))
                .rounded(px(5.0))
                .bg(amber.opacity(0.16))
                .border_1()
                .border_color(amber.opacity(0.45))
                .hover(move |s| s.bg(amber.opacity(0.26)))
                .cursor_pointer()
                .text_size(px(9.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(amber)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.toggle_pane_diff_baseline(pane_id, cx);
                    }),
                )
                .child("± Diff"),
        );
    }
    right_header = right_header.child(pin_btn).child(expand_btn);

    let card_header = div()
        .id(("mc-card-hdr", pane_id.0))
        .flex_shrink_0()
        .px(px(if compact { 9.0 } else { 11.0 }))
        .py(px(if compact { 6.0 } else { 8.0 }))
        .bg(header_tint)
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, event: &gpui::MouseDownEvent, window, cx| {
                cx.stop_propagation();
                if event.modifiers.control || event.modifiers.shift {
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.toggle_pin(pane_id);
                        mc.selected = global_idx;
                        mc.card_menu = None;
                        cx.notify();
                    }
                    return;
                }
                if event.click_count >= 2 {
                    this.mission_control = None;
                    this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                    cx.notify();
                    return;
                }
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.selected = global_idx;
                    mc.exit_live();
                    mc.filter_focused = false;
                    mc.card_menu = None;
                    cx.notify();
                }
            }),
        )
        .child(title_row)
        .child(right_header);

    let line_h = if compact { 14.0 } else { 15.5 };
    let mut preview_box = div()
        .id(("mc-card-term", pane_id.0))
        .flex_1()
        .min_h(px(if compact { 92.0 } else { 145.0 }))
        .px(px(if compact { 9.0 } else { 12.0 }))
        .py(px(if compact { 7.0 } else { 10.0 }))
        .rounded(px(8.0))
        .bg(terminal_bg)
        .border_1()
        .border_color(if is_live {
            green.opacity(0.45)
        } else {
            t.bar_hsla().opacity(0.9)
        })
        .cursor_text()
        .overflow_hidden()
        .flex()
        .flex_col()
        .justify_start()
        .gap(px(1.0))
        .font_family(mono_font)
        .text_size(px(if compact { 10.5 } else { 11.5 }))
        .line_height(px(line_h))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    if event.modifiers.control || event.modifiers.shift {
                        mc.toggle_pin(pane_id);
                        mc.selected = global_idx;
                        mc.card_menu = None;
                    } else {
                        mc.selected = global_idx;
                        mc.enter_live(pane_id);
                    }
                    cx.notify();
                }
            }),
        );

    if card.preview.is_empty() {
        if is_live {
            preview_box = preview_box.child(
                div()
                    .flex()
                    .flex_row()
                    .h(px(line_h))
                    .child(div().bg(t.cursor_hsla()).text_color(t.bg_hsla()).child(" ")),
            );
        } else {
            preview_box = preview_box.child(
                div()
                    .text_color(t.muted_hsla().opacity(0.55))
                    .child("(panel vacío)"),
            );
        }
    } else {
        for (row_idx, line) in card.preview.iter().enumerate() {
            let cursor_col = if is_live {
                card.cursor.and_then(|(cr, cc)| (cr == row_idx).then_some(cc))
            } else {
                None
            };
            preview_box = preview_box.child(render_preview_line(line, cursor_col, line_h, t));
        }
    }

    let quick_btn = |id_tag: &'static str,
                     label: &'static str,
                     bytes: &'static [u8],
                     color: Hsla,
                     subtle: bool| {
        div()
            .id((id_tag, pane_id.0))
            .px(px(7.5))
            .py(px(2.5))
            .rounded(px(6.0))
            .bg(if subtle {
                t.fg_hsla().opacity(0.05)
            } else {
                color.opacity(0.14)
            })
            .border_1()
            .border_color(if subtle {
                t.border_hsla().opacity(0.45)
            } else {
                color.opacity(0.38)
            })
            .hover(move |s| {
                s.bg(if subtle {
                    t.fg_hsla().opacity(0.11)
                } else {
                    color.opacity(0.24)
                })
                .border_color(if subtle {
                    t.border_hsla().opacity(0.75)
                } else {
                    color.opacity(0.65)
                })
            })
            .cursor_pointer()
            .text_size(px(10.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(if subtle {
                t.fg_hsla().opacity(0.85)
            } else {
                color
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(session) = this.panes.get(&pane_id) {
                        session.write_input(bytes);
                    }
                    cx.notify();
                }),
            )
            .child(label)
    };

    let llm_btn = |accent: Hsla, label: &'static str| {
        div()
            .id(("mc-llm", pane_id.0))
            .px(px(8.0))
            .py(px(2.5))
            .rounded(px(6.0))
            .bg(accent.opacity(0.12))
            .border_1()
            .border_color(accent.opacity(0.32))
            .hover(move |s| s.bg(accent.opacity(0.22)).border_color(accent.opacity(0.6)))
            .cursor_pointer()
            .text_size(px(10.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(accent)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.copy_pane_for_llm(pane_id, cx);
                }),
            )
            .child(label)
    };

    // Only show a contextual footer when the card has an active prompt, proposal, running job,
    // failure, or inline reply box. Idle/Done cards keep 100% clean terminal space (actions live
    // in the right-click context menu).
    let footer = if is_replying {
        Some(
            div()
                .flex_shrink_0()
                .h(px(27.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(terminal_bg)
                .border_1()
                .border_color(t.accent_hsla())
                .flex()
                .items_center()
                .text_size(px(11.0))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(reply_input.render_styled(
                    Some("Escribe comando o respuesta y Enter..."),
                    false,
                    t,
                )),
        )
    } else if let Some(proposal) = &card.proposal {
        let who = proposal.agent_name.as_deref().unwrap_or("agente");
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .px(px(8.0))
                .py(px(4.0))
                .rounded(px(7.0))
                .bg(amber.opacity(0.11))
                .border_1()
                .border_color(amber.opacity(0.45))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .text_size(px(10.5))
                        .text_color(t.fg_hsla())
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(SharedString::from(format!(
                            "⚡ {who}: {}",
                            proposal.text.trim()
                        ))),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            div()
                                .id(("mc-prop-ok", pane_id.0))
                                .px(px(8.0))
                                .py(px(2.0))
                                .rounded(px(5.0))
                                .bg(green.opacity(0.20))
                                .border_1()
                                .border_color(green.opacity(0.55))
                                .hover(move |s| s.bg(green.opacity(0.30)))
                                .cursor_pointer()
                                .text_size(px(10.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(green)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.approve_pane_proposal(pane_id, cx);
                                    }),
                                )
                                .child("Ejecutar ↵"),
                        )
                        .child(
                            div()
                                .id(("mc-prop-no", pane_id.0))
                                .px(px(6.5))
                                .py(px(2.0))
                                .rounded(px(5.0))
                                .bg(red.opacity(0.12))
                                .border_1()
                                .border_color(red.opacity(0.40))
                                .hover(move |s| s.bg(red.opacity(0.24)))
                                .cursor_pointer()
                                .text_size(px(10.0))
                                .text_color(red)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.reject_pane_proposal(pane_id, cx);
                                    }),
                                )
                                .child("×"),
                        ),
                ),
        )
    } else if matches!(card.status, PaneLiveStatus::NeedsInput { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(quick_btn("mc-yes", "y ↵", b"y\r", green, false))
                .child(quick_btn("mc-no", "n ↵", b"n\r", amber, false))
                .child(quick_btn("mc-enter", "↵", b"\r", t.fg_hsla(), true))
                .child(quick_btn("mc-ctrlc", "^C", b"\x03", red, false)),
        )
    } else if matches!(card.status, PaneLiveStatus::Working { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(quick_btn("mc-ctrlc", "^C Detener", b"\x03", red, false)),
        )
    } else if matches!(card.status, PaneLiveStatus::Failed { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(llm_btn(red, "Copiar error LLM")),
        )
    } else {
        None
    };

    let mut body = div()
        .flex_1()
        .min_h(px(0.0))
        .px(px(if compact { 8.0 } else { 10.0 }))
        .pb(px(if compact { 8.0 } else { 10.0 }))
        .flex()
        .flex_col()
        .gap(px(if compact { 6.0 } else { 8.0 }))
        .child(preview_box);

    if let Some(footer_el) = footer {
        body = body.child(footer_el);
    }

    div()
        .id(("mc-card", pane_id.0))
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .rounded(px(12.0))
        .overflow_hidden()
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(border_col)
        .shadow(card_shadows)
        .hover(move |s| {
            s.border_color(if is_live {
                green
            } else if is_selected {
                t.accent_hsla()
            } else if needs_attention {
                amber.opacity(0.85)
            } else if is_failed {
                red.opacity(0.85)
            } else {
                t.fg_hsla().opacity(0.32)
            })
        })
        .flex()
        .flex_col()
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.selected = global_idx;
                    mc.card_menu = Some(MissionCardMenu {
                        pane_id,
                        tab_idx,
                        position: event.position,
                    });
                    cx.notify();
                }
            }),
        )
        .child(div().flex_shrink_0().w_full().h(px(2.5)).bg(top_strip_col))
        .child(card_header)
        .child(body)
}

fn render_preview_line(
    line: &TermLine,
    cursor_col: Option<usize>,
    line_h: f32,
    t: Theme,
) -> impl IntoElement {
    use unicode_width::UnicodeWidthChar;

    let mut row_el = div()
        .flex()
        .flex_row()
        .whitespace_nowrap()
        .overflow_x_hidden()
        .flex_shrink_0();

    let Some(target_col) = cursor_col else {
        if line.spans.is_empty() {
            return row_el.h(px(line_h));
        }
        for span in &line.spans {
            let (fg, _) = t.resolve_span_colors(span.fg, span.bg);
            row_el = row_el.child(
                div()
                    .text_color(fg)
                    .child(SharedString::from(span.text.clone())),
            );
        }
        return row_el;
    };

    let mut col = 0usize;
    let mut cursor_drawn = false;
    for span in &line.spans {
        let (fg, _) = t.resolve_span_colors(span.fg, span.bg);
        if cursor_drawn {
            row_el = row_el.child(
                div()
                    .text_color(fg)
                    .child(SharedString::from(span.text.clone())),
            );
            continue;
        }
        let mut before = String::new();
        let mut cursor_ch = None;
        let mut after = String::new();
        for ch in span.text.chars() {
            let w = ch.width().unwrap_or(1).max(1);
            if !cursor_drawn && col <= target_col && target_col < col + w {
                cursor_ch = Some(ch);
                cursor_drawn = true;
            } else if !cursor_drawn {
                before.push(ch);
            } else {
                after.push(ch);
            }
            col += w;
        }
        if !before.is_empty() {
            row_el = row_el.child(div().text_color(fg).child(SharedString::from(before)));
        }
        if let Some(ch) = cursor_ch {
            row_el = row_el.child(
                div()
                    .bg(t.cursor_hsla())
                    .text_color(t.bg_hsla())
                    .child(SharedString::from(ch.to_string())),
            );
        }
        if !after.is_empty() {
            row_el = row_el.child(div().text_color(fg).child(SharedString::from(after)));
        }
    }

    if !cursor_drawn {
        let pad = target_col.saturating_sub(col).min(80);
        if pad > 0 {
            row_el = row_el.child(div().child(SharedString::from(" ".repeat(pad))));
        }
        row_el = row_el.child(div().bg(t.cursor_hsla()).text_color(t.bg_hsla()).child(" "));
    }

    row_el
}

fn render_card_context_menu(
    app: &EddaApp,
    state: &MissionControlState,
    menu: MissionCardMenu,
    mono_font: SharedString,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let pane_id = menu.pane_id;
    let tab_idx = menu.tab_idx;
    let is_pinned = state.is_pinned(pane_id);
    let has_diff = app.pane_diff_baselines.contains_key(&pane_id);
    let grant_scope = app.pane_grant_scope(pane_id);
    let has_groups = !app.tab_groups.is_empty();
    let mcp_label = match grant_scope {
        tieline::CapabilityScope::None => "MCP: Activar (Solo lectura)",
        tieline::CapabilityScope::ReadOnly => "MCP: Cambiar a Lectura/Escritura",
        tieline::CapabilityScope::ReadWrite => "MCP: Desactivar acceso",
    };

    let vp = window.viewport_size();
    let menu_w = 248.0f32;
    let menu_h = if has_groups { 324.0f32 } else { 292.0f32 };
    let max_x = (f32::from(vp.width) - menu_w - 12.0).max(12.0);
    let max_y = (f32::from(vp.height) - TITLEBAR_HEIGHT - menu_h - 12.0).max(8.0);
    let x = f32::from(menu.position.x).clamp(12.0, max_x);
    let y = (f32::from(menu.position.y) - TITLEBAR_HEIGHT).clamp(8.0, max_y);

    let divider = || {
        div()
            .my(px(4.0))
            .mx(px(6.0))
            .h(px(1.0))
            .bg(t.border_hsla().opacity(0.75))
    };

    type CardMenuAction = Box<dyn Fn(&mut EddaApp, &mut Window, &mut Context<EddaApp>)>;

    let row_item = |id: &'static str,
                    label: &'static str,
                    key: &'static str,
                    danger: bool,
                    on_click: CardMenuAction| {
        let fg = if danger { t.danger_hsla() } else { t.fg_hsla() };
        let mut r = div()
            .id(id)
            .h(px(29.0))
            .px(px(9.0))
            .rounded(px(6.0))
            .cursor_pointer()
            .hover(move |s| {
                if danger {
                    s.bg(t.danger_hsla()).text_color(t.bar_hsla())
                } else {
                    s.bg(t.accent_hsla().opacity(0.22)).text_color(t.fg_hsla())
                }
            })
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .text_size(px(12.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.card_menu = None;
                    }
                    on_click(this, window, cx);
                    cx.notify();
                }),
            )
            .child(label);
        if !key.is_empty() {
            r = r.child(kbd_chip(key, mono_font.clone(), t));
        }
        r
    };

    let mut panel = div()
        .id("mc-card-context-menu")
        .occlude()
        .absolute()
        .left(px(x))
        .top(px(y))
        .w(px(menu_w))
        .p(px(5.0))
        .rounded(px(10.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.50),
                offset: point(px(0.0), px(12.0)),
                blur_radius: px(28.0),
                spread_radius: px(0.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.25),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ])
        .flex()
        .flex_col()
        .gap(px(1.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(row_item(
            "mc-cm-open",
            "⤢ Abrir en pantalla completa",
            "Enter",
            false,
            Box::new(move |this, window, cx| {
                this.mission_control = None;
                this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-live",
            "⌨ Interactuar en vivo",
            "i",
            false,
            Box::new(move |this, _, _| {
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.enter_live(pane_id);
                }
            }),
        ))
        .child(row_item(
            "mc-cm-pin",
            if is_pinned {
                "◎ Quitar de Focus"
            } else {
                "◎ Fijar en Focus"
            },
            "Space",
            false,
            Box::new(move |this, _, _| {
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.toggle_pin(pane_id);
                }
            }),
        ))
        .child(divider())
        .child(row_item(
            "mc-cm-llm",
            "Copiar para LLM",
            "^L",
            false,
            Box::new(move |this, _, cx| {
                this.copy_pane_for_llm(pane_id, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-diff",
            if has_diff {
                "± Ver Diff"
            } else {
                "± Diff Antes / Después"
            },
            "^D",
            false,
            Box::new(move |this, _, cx| {
                this.toggle_pane_diff_baseline(pane_id, cx);
            }),
        ))
        .child(row_item(
            "mc-cm-mcp",
            mcp_label,
            "^M",
            false,
            Box::new(move |this, _, cx| {
                this.set_pane_grant(pane_id, next_grant_scope(grant_scope), None, cx);
            }),
        ));

    if has_groups {
        panel = panel.child(row_item(
            "mc-cm-group",
            "Cambiar grupo",
            "",
            false,
            Box::new(move |this, _, cx| {
                this.cycle_tab_group(tab_idx, cx);
            }),
        ));
    }

    panel
        .child(divider())
        .child(row_item(
            "mc-cm-ctrlc",
            "Enviar ^C",
            "^K",
            false,
            Box::new(move |this, _, cx| {
                if let Some(session) = this.panes.get(&pane_id) {
                    session.write_input(b"\x03");
                    this.show_toast("^C enviado al panel".to_owned(), cx);
                }
            }),
        ))
        .child(row_item(
            "mc-cm-close",
            "Cerrar panel",
            "^W",
            true,
            Box::new(move |this, window, cx| {
                this.close_pane(pane_id, window, cx);
            }),
        ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn adaptive_grid_cols_scales_for_normal_and_compact() {
        assert_eq!(adaptive_grid_cols(1, GridDensity::Normal), 1);
        assert_eq!(adaptive_grid_cols(2, GridDensity::Normal), 2);
        assert_eq!(adaptive_grid_cols(4, GridDensity::Normal), 2);
        assert_eq!(adaptive_grid_cols(6, GridDensity::Normal), 3);
        assert_eq!(adaptive_grid_cols(9, GridDensity::Normal), 3);

        assert_eq!(adaptive_grid_cols(1, GridDensity::Compact), 1);
        assert_eq!(adaptive_grid_cols(4, GridDensity::Compact), 2);
        assert_eq!(adaptive_grid_cols(6, GridDensity::Compact), 3);
        assert_eq!(adaptive_grid_cols(7, GridDensity::Compact), 4);
        assert_eq!(adaptive_grid_cols(12, GridDensity::Compact), 4);
    }

    #[test]
    fn urgency_rank_prioritizes_needs_input_then_failed_then_working() {
        let ranks = [
            urgency_rank(&PaneLiveStatus::NeedsInput { hint: "Confirmar" }),
            urgency_rank(&PaneLiveStatus::Failed { exit_code: 1 }),
            urgency_rank(&PaneLiveStatus::Working { elapsed_secs: 5 }),
            urgency_rank(&PaneLiveStatus::Done),
            urgency_rank(&PaneLiveStatus::Idle),
        ];
        assert!(ranks.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn status_filter_and_grant_scope_cycle_cleanly() {
        let mut f = StatusFilter::All;
        f.toggle(StatusFilter::Failed);
        assert_eq!(f, StatusFilter::Failed);
        f.toggle(StatusFilter::Failed);
        assert_eq!(f, StatusFilter::All);

        assert_eq!(
            next_grant_scope(tieline::CapabilityScope::None),
            tieline::CapabilityScope::ReadOnly
        );
        assert_eq!(
            next_grant_scope(tieline::CapabilityScope::ReadOnly),
            tieline::CapabilityScope::ReadWrite
        );
        assert_eq!(
            next_grant_scope(tieline::CapabilityScope::ReadWrite),
            tieline::CapabilityScope::None
        );
    }

    #[test]
    fn state_scrolling_and_clamping_respects_density() {
        let mut mc = MissionControlState {
            density: GridDensity::Compact,
            ..Default::default()
        };
        // 16 cards in Compact => 4 cols x 4 rows, 3 visible rows => max_scroll = 1
        assert!(mc.scroll_rows(1, 16));
        assert_eq!(mc.scroll_row, 1);
        assert!(!mc.scroll_rows(1, 16));
        assert!(mc.move_selection(15, 16));
        assert_eq!(mc.selected, 15);
        assert_eq!(mc.scroll_row, 1);
    }

    #[test]
    fn shorten_cwd_trims_deep_paths() {
        assert_eq!(
            shorten_cwd(Path::new("/var/log/nginx/sites/edda")),
            "…/sites/edda"
        );
        assert_eq!(shorten_cwd(Path::new("/tmp/edda")), "/tmp/edda");
    }

    #[test]
    fn focus_mode_and_pins_toggle_cleanly() {
        let mut mc = MissionControlState::default();
        let p1 = PaneId(1);
        let p2 = PaneId(2);

        // Toggling focus with no pins pins the fallback pane and enables focus mode.
        mc.toggle_focus_mode(Some(p1));
        assert!(mc.focus_mode);
        assert!(mc.is_pinned(p1));

        // Adding a second pin keeps focus mode active.
        mc.toggle_pin(p2);
        assert!(mc.is_pinned(p2));
        assert_eq!(mc.pinned_panes.len(), 2);

        // Removing all pins automatically turns off focus mode.
        mc.toggle_pin(p1);
        assert!(mc.focus_mode);
        mc.toggle_pin(p2);
        assert!(!mc.focus_mode);
        assert!(mc.pinned_panes.is_empty());
    }

    #[test]
    fn enter_live_clears_transient_modes() {
        let mut mc = MissionControlState {
            filter_focused: true,
            broadcast_mode: true,
            replying_pane: Some(PaneId(3)),
            ..Default::default()
        };
        mc.enter_live(PaneId(7));
        assert_eq!(mc.interactive_pane, Some(PaneId(7)));
        assert!(!mc.filter_focused);
        assert!(!mc.broadcast_mode);
        assert_eq!(mc.replying_pane, None);
        mc.exit_live();
        assert_eq!(mc.interactive_pane, None);
    }

    #[test]
    fn preview_cursor_includes_blank_prompt_line() {
        let lines = vec![
            TermLine {
                spans: vec![crate::pty::TermSpan {
                    text: "hello".to_owned(),
                    fg: crate::theme::TermColor::DefaultFg,
                    bg: None,
                    bold: false,
                    italic: false,
                    underline: false,
                }],
            },
            TermLine { spans: Vec::new() },
        ];
        let (preview, cursor) = extract_preview_lines_with_cursor(&lines, Some((1, 4)), 10);
        assert_eq!(preview.len(), 2);
        assert_eq!(cursor, Some((1, 4)));
    }
}
