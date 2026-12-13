//! Core Edda application state and centralized actions (tabs, splits, broadcast, zoom, search,
//! inline tab rename, clipboard, shortcuts, layout).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use gpui::{
    App, BoxShadow, ClipboardItem, Context, ExternalPaths, FocusHandle, FontWeight,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseMoveEvent, MouseUpEvent,
    ParentElement, Pixels, Point, Render, ScrollEvent, SharedString, Styled, Window, div, font,
    hsla, point, px,
};

use crate::config::{ControlScope, EddaConfig, matches_shortcut};
use crate::control::{ControlRequest, ControlResponse, ControlServer, PendingControlRequest};
use crate::keys::key_event_to_bytes;
use crate::llm::{format_for_llm, redact_secrets};
use crate::pane::{Direction, PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::{PaneActivity, PtySession, TermSnapshot};
use crate::selection::TextSelection;
use crate::theme::{THEMES, Theme};
use crate::tmux::{TmuxEvent, TmuxLayoutNode, TmuxPaneWriter, parse_tmux_layout};
use crate::ui::context_menu::{ContextMenuState, ContextMenuTarget};
use crate::ui::history::HistoryOverlayState;
use crate::ui::mission_control::{
    MissionControlState, StatusFilter, adaptive_grid_cols, collect_mission_cards_with_counts,
    next_grant_scope, render_mission_control,
};
use crate::ui::palette::{PaletteState, execute_action};
use crate::ui::search_bar::{LiveFilterState, SearchState};
use crate::ui::ssh::{SshOverlayState, build_ssh_command, render_ssh_overlay};
use crate::ui::text_input::{TextInput, TextInputOutcome};

pub const TITLEBAR_HEIGHT: f32 = 36.0;
const TITLEBAR_DRAG_SLOP: f32 = 4.0;
const COALESCE_TICK_MS: u64 = 4;
const LIVE_FILTER_MAX_LINES: usize = 400;

pub type TabGroupId = u64;

pub const TAB_GROUP_COLOR_COUNT: u8 = 6;

#[derive(Debug, Clone)]
pub struct TabGroup {
    pub id: TabGroupId,
    pub name: String,
    pub color_idx: u8,
    pub collapsed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameTarget {
    Tab(usize),
    Group(TabGroupId),
}

pub struct Tab {
    pub id: u64,
    pub root: PaneNode,
    pub focused_pane: PaneId,
    pub zoomed: bool,
    pub is_working: bool,
    pub needs_attention: bool,
    pub custom_title: Option<String>,
    pub group_id: Option<TabGroupId>,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffRow {
    Same(String),
    Removed(String),
    Added(String),
}

const DIFF_MODAL_VISIBLE_ROWS: usize = 26;

#[derive(Debug, Clone)]
pub struct DiffModalState {
    pub title: String,
    pub rows: Vec<DiffRow>,
    pub added: usize,
    pub removed: usize,
    pub scroll_offset: usize,
}

impl DiffModalState {
    pub fn max_scroll(&self) -> usize {
        self.rows.len().saturating_sub(DIFF_MODAL_VISIBLE_ROWS)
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

#[derive(Debug, Clone, Copy)]
pub enum PendingClose {
    Pane(PaneId),
    Tab(usize),
    Group(TabGroupId),
}

#[derive(Debug, Clone, Copy)]
pub struct SplitDragState {
    pub split_id: SplitId,
    pub axis: SplitAxis,
}

#[derive(Debug, Clone)]
enum TmuxPendingCmd {
    Ignore,
    ListWindows,
    CapturePane(u64),
}

struct TmuxGatewayState {
    group_id: TabGroupId,
    window_to_tab_id: HashMap<u64, u64>,
    tmux_pane_to_edda: HashMap<u64, PaneId>,
    pending_cmds: VecDeque<TmuxPendingCmd>,
    /// tmux emits one initial `%begin ... %end` guard block right after `\x1bP1000p`.
    saw_initial_guard: bool,
}

/// Exact painted layout metrics captured from GPUI's prepaint pass for a terminal pane,
/// ensuring pixel-accurate mouse-to-cell hit testing even under fractional HiDPI scaling.
#[derive(Debug, Clone, Default)]
pub struct PanePaintedLayout {
    pub origin_x: f32,
    pub cell_w: Option<f32>,
    /// `(top_y, bottom_y)` in window logical pixels for each rendered row.
    pub row_bounds: Vec<(f32, f32)>,
}

impl PanePaintedLayout {
    pub fn row_at_y(&self, y: f32) -> Option<usize> {
        if self.row_bounds.is_empty() {
            return None;
        }
        let idx = self.row_bounds.partition_point(|&(_, bottom)| bottom <= y);
        Some(idx.min(self.row_bounds.len() - 1))
    }
}

pub struct EddaApp {
    pub config: EddaConfig,
    pub font_family: SharedString,
    theme_idx: usize,
    pub font_size: f32,
    cell_width: f32,
    pub tabs: Vec<Tab>,
    pub tab_groups: Vec<TabGroup>,
    pub active_tab: usize,
    pub panes: HashMap<PaneId, PtySession>,
    pub snapshots: HashMap<PaneId, TermSnapshot>,
    pub pane_groups: HashMap<PaneId, u8>,
    pub pane_grants: tieline::GrantTable,
    pub pane_owners: HashMap<PaneId, (u32, String)>,
    pub pending_proposals: HashMap<PaneId, PaneProposal>,
    pub pane_diff_baselines: HashMap<PaneId, Vec<String>>,
    last_published_status: HashMap<PaneId, &'static str>,
    control_server: Option<ControlServer>,
    pub broadcast: BroadcastMode,
    pane_rects: HashMap<PaneId, (f32, f32, f32, f32)>,
    pub painted_layouts: Rc<RefCell<HashMap<PaneId, PanePaintedLayout>>>,
    split_rects: HashMap<SplitId, (f32, f32, f32, f32)>,
    layout_version: u64,
    last_synced_layout: Option<(u64, u32, u32, bool)>,
    pub split_drag: Option<SplitDragState>,
    pub tui_mouse_down: Option<(PaneId, u8)>,
    pub selection: Option<TextSelection>,
    pub context_menu: Option<ContextMenuState>,
    pub search: Option<SearchState>,
    pub live_filter: Option<LiveFilterState>,
    pub history: Option<HistoryOverlayState>,
    pub palette: Option<PaletteState>,
    pub diff_modal: Option<DiffModalState>,
    pub mission_control: Option<MissionControlState>,
    pub ssh_overlay: Option<SshOverlayState>,
    recent_ssh_hosts: Vec<String>,
    pub pending_close: Option<PendingClose>,
    tmux_gateways: HashMap<PaneId, TmuxGatewayState>,
    tmux_pane_map: HashMap<PaneId, (PaneId, u64)>,
    last_tmux_client_size: (u16, u16),
    pub toast: Option<(String, Instant)>,
    pub renaming: Option<(RenameTarget, TextInput)>,
    last_primary: Option<String>,
    wake_tx: async_channel::Sender<()>,
    next_id: u64,
    pub focus: FocusHandle,
    pub titlebar_drag_origin: Option<Point<Pixels>>,
}

/// Returns the theme-matched accent color for broadcast group `1..=4`.
pub fn group_color(group: u8, t: Theme) -> gpui::Hsla {
    let idx = match group {
        1 => 4, // blue
        2 => 2, // green
        3 => 3, // yellow
        _ => 5, // magenta
    };
    gpui::rgb(t.ansi[idx]).into()
}

/// Returns the theme-matched color for Chrome-style tab group color index `0..6`.
pub fn tab_group_color(color_idx: u8, t: Theme) -> gpui::Hsla {
    let ansi_idx = match color_idx % TAB_GROUP_COLOR_COUNT {
        0 => 4, // blue
        1 => 2, // green
        2 => 3, // yellow
        3 => 5, // magenta
        4 => 6, // cyan
        _ => 1, // red
    };
    gpui::rgb(t.ansi[ansi_idx]).into()
}

const PT_TO_PX: f32 = 96.0 / 72.0;

fn measure_cell_width(family: &str, size_px: f32, cx: &App) -> f32 {
    let font_id = cx
        .text_system()
        .resolve_font(&font(SharedString::from(family.to_owned())));
    cx.text_system()
        .advance(font_id, px(size_px), 'M')
        .ok()
        .map(|sz| f32::from(sz.width))
        .filter(|&w| w > 3.0 && w < 60.0)
        .unwrap_or(size_px * 0.6)
}

impl EddaApp {
    pub fn new(config: EddaConfig, launch: LaunchArgs, cx: &mut Context<Self>) -> Self {
        let saved_theme = config.load_saved_theme();
        let theme_idx = Theme::index_by_name(&saved_theme);
        let font_family: SharedString = config.font.family.clone().into();
        let font_size = config.font.size;
        let cell_width = measure_cell_width(&config.font.family, (font_size * PT_TO_PX).round(), cx);
        let focus = cx.focus_handle();
        let (wake_tx, wake_rx) = async_channel::bounded::<()>(1);

        let mut app = Self {
            config,
            font_family,
            theme_idx,
            font_size,
            cell_width,
            tabs: Vec::new(),
            tab_groups: Vec::new(),
            active_tab: 0,
            panes: HashMap::new(),
            snapshots: HashMap::new(),
            pane_groups: HashMap::new(),
            pane_grants: tieline::GrantTable::default(),
            pane_owners: HashMap::new(),
            pending_proposals: HashMap::new(),
            pane_diff_baselines: HashMap::new(),
            last_published_status: HashMap::new(),
            control_server: None,
            broadcast: BroadcastMode::Off,
            pane_rects: HashMap::new(),
            painted_layouts: Rc::new(RefCell::new(HashMap::new())),
            split_rects: HashMap::new(),
            layout_version: 1,
            last_synced_layout: None,
            split_drag: None,
            tui_mouse_down: None,
            selection: None,
            context_menu: None,
            search: None,
            live_filter: None,
            history: None,
            palette: None,
            diff_modal: None,
            mission_control: None,
            ssh_overlay: None,
            recent_ssh_hosts: Vec::new(),
            pending_close: None,
            tmux_gateways: HashMap::new(),
            tmux_pane_map: HashMap::new(),
            last_tmux_client_size: (0, 0),
            toast: None,
            renaming: None,
            last_primary: None,
            wake_tx,
            next_id: 1,
            focus,
            titlebar_drag_origin: None,
        };

        if app.config.control.enabled {
            app.start_control_server(cx);
        }

        let start_dir = launch
            .working_dir
            .filter(|p| p.is_dir())
            .or_else(|| std::env::current_dir().ok())
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"));
        let cmd_ref = launch
            .command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        app.spawn_tab_with_command(&start_dir, cmd_ref);

        let (radar_tx, radar_rx) = async_channel::bounded::<()>(1);

        // Task 1: Instant event-driven PTY wakeup (NEVER blocks on slow timers -> 0ms typing latency).
        let radar_kick = radar_tx.clone();
        cx.spawn(async move |this, cx| {
            while wake_rx.recv().await.is_ok() {
                loop {
                    let res = this.update(cx, |app, cx| {
                        let (published, still_pending, radar_active) =
                            app.publish_ready_snapshots(cx);
                        if published {
                            cx.notify();
                        }
                        if radar_active {
                            let _ = radar_kick.try_send(());
                        }
                        still_pending
                    });
                    match res {
                        Ok(true) => {
                            cx.background_executor()
                                .timer(Duration::from_millis(COALESCE_TICK_MS))
                                .await;
                        }
                        Ok(false) => break,
                        Err(_) => return,
                    }
                }
            }
        })
        .detach();

        // Task 2: Independent low-frequency housekeeping for Agent Radar transitions & toast expiry.
        // Sleeps indefinitely when idle (0 wakeups / 0% CPU) and never delays PTY frames.
        cx.spawn(async move |this, cx| {
            while radar_rx.recv().await.is_ok() {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(400))
                        .await;
                    let res = this.update(cx, |app, cx| {
                        let (published, _, radar_active) = app.publish_ready_snapshots(cx);
                        if published {
                            cx.notify();
                        }
                        radar_active
                    });
                    match res {
                        Ok(true) => continue,
                        Ok(false) => break,
                        Err(_) => return,
                    }
                }
            }
        })
        .detach();

        app
    }

    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    pub fn theme(&self) -> Theme {
        THEMES[self.theme_idx]
    }

    /// Terminal font size converted from typographic points (`pt`, matching Ghostty/Alacritty)
    /// into integer CSS pixels (`px` at 96 DPI) for crisp pixel-snapped GPUI glyph rendering.
    pub fn font_size_px(&self) -> f32 {
        (self.font_size * PT_TO_PX).round().max(8.0)
    }

    pub fn line_height_px(&self) -> f32 {
        (self.font_size_px() * self.config.font.line_height)
            .round()
            .max(10.0)
    }

    pub fn cell_width_px(&self) -> f32 {
        self.cell_width.max(4.0)
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn update_cell_width(&mut self, cx: &App) {
        self.cell_width = measure_cell_width(&self.config.font.family, self.font_size_px(), cx);
    }

    fn bump_layout_version(&mut self) {
        self.layout_version = self.layout_version.wrapping_add(1);
    }

    pub fn active_pane_id(&self) -> Option<PaneId> {
        self.tabs.get(self.active_tab).map(|t| t.focused_pane)
    }

    pub fn set_theme_index(&mut self, idx: usize, cx: &mut Context<Self>) {
        if idx < THEMES.len() {
            self.theme_idx = idx;
            EddaConfig::save_theme(THEMES[idx].id);
            cx.notify();
        }
    }

    pub fn move_active_tab(&mut self, delta: isize, cx: &mut Context<Self>) {
        if move_tab_with_groups(&mut self.tabs, &mut self.active_tab, delta) {
            self.renaming = None;
            cx.notify();
        }
    }

    /// Inserts tab `from` at gap index `insert_before` (`0..=tabs.len()`), Zed/VS Code style.
    /// Automatically adopts or leaves a Chrome-style tab group based on the drop target.
    pub fn insert_tab_at(&mut self, from: usize, insert_before: usize, cx: &mut Context<Self>) {
        let len = self.tabs.len();
        if from >= len || insert_before > len || from == insert_before || from + 1 == insert_before {
            return;
        }
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let mut tab = self.tabs.remove(from);
        let target = if from < insert_before {
            insert_before - 1
        } else {
            insert_before
        };

        // Determine target group from neighboring tabs at the insertion point:
        // dropping strictly inside a group adopts it; dropping at a boundary between ungrouped tabs leaves it.
        let prev_group = target.checked_sub(1).and_then(|i| self.tabs.get(i)?.group_id);
        let next_group = self.tabs.get(target).and_then(|t| t.group_id);
        tab.group_id = match (prev_group, next_group) {
            (Some(a), Some(b)) if a == b => Some(a),
            (Some(a), _) if tab.group_id == Some(a) => Some(a),
            (_, Some(b)) if tab.group_id == Some(b) => Some(b),
            _ => None,
        };

        self.tabs.insert(target, tab);
        if let Some(aid) = active_id
            && let Some(pos) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = pos;
        }
        self.renaming = None;
        self.prune_empty_tab_groups();
        self.normalize_tab_group_contiguity();
        cx.notify();
    }

    pub fn tab_group(&self, id: TabGroupId) -> Option<&TabGroup> {
        self.tab_groups.iter().find(|g| g.id == id)
    }

    pub fn is_tab_collapsed(&self, idx: usize) -> bool {
        self.tabs
            .get(idx)
            .and_then(|tab| tab.group_id)
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.collapsed)
    }

    pub fn create_tab_group_for_tab(
        &mut self,
        tab_idx: usize,
        start_rename: bool,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let id = self.alloc_id();
        let color_idx = (self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT;
        self.tab_groups.push(TabGroup {
            id,
            name: String::new(),
            color_idx,
            collapsed: false,
        });
        self.assign_tab_to_group(tab_idx, Some(id), cx);
        if start_rename {
            self.renaming = Some((RenameTarget::Group(id), TextInput::new("", false)));
            cx.notify();
        }
    }

    pub fn assign_tab_to_group(
        &mut self,
        tab_idx: usize,
        group_id: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let old_group = self.tabs[tab_idx].group_id;
        if old_group == group_id {
            return;
        }
        self.tabs[tab_idx].group_id = group_id;

        if let Some(gid) = group_id {
            if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid) {
                g.collapsed = false;
            }
            // Move tab next to the last existing member of `gid` (if any other exists).
            let tab = self.tabs.remove(tab_idx);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(gid))
                .map_or(tab_idx.min(self.tabs.len()), |last| last + 1);
            self.tabs.insert(insert_at, tab);
        } else if let Some(prev_gid) = old_group {
            // Move ungrouped tab right after its former group so the group stays contiguous.
            let tab = self.tabs.remove(tab_idx);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(prev_gid))
                .map_or(tab_idx.min(self.tabs.len()), |last| last + 1);
            self.tabs.insert(insert_at, tab);
        }

        if let Some(aid) = active_id
            && let Some(pos) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = pos;
        }
        self.renaming = None;
        self.prune_empty_tab_groups();
        cx.notify();
    }

    /// Cycles a tab through existing tab groups (`None` -> group 1 -> ... -> `None`).
    pub fn cycle_tab_group(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() || self.tab_groups.is_empty() {
            return;
        }
        let current = self.tabs[tab_idx].group_id;
        let next = match current {
            None => self.tab_groups.first().map(|g| g.id),
            Some(gid) => {
                let pos = self.tab_groups.iter().position(|g| g.id == gid);
                pos.and_then(|i| self.tab_groups.get(i + 1).map(|g| g.id))
            }
        };
        self.assign_tab_to_group(tab_idx, next, cx);
    }

    pub fn toggle_tab_group_collapsed(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(group) = self.tab_groups.iter_mut().find(|g| g.id == group_id) else {
            return;
        };
        group.collapsed = !group.collapsed;
        let now_collapsed = group.collapsed;

        // If we just collapsed the group containing the active tab, switch to a visible tab if one exists.
        if now_collapsed
            && self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.group_id == Some(group_id))
            && let Some(visible_idx) = (0..self.tabs.len()).find(|&i| !self.is_tab_collapsed(i))
        {
            self.select_tab(visible_idx, window, cx);
            return;
        }
        cx.notify();
    }

    pub fn set_tab_group_color(
        &mut self,
        group_id: TabGroupId,
        color_idx: u8,
        cx: &mut Context<Self>,
    ) {
        if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
            g.color_idx = color_idx % TAB_GROUP_COLOR_COUNT;
            cx.notify();
        }
    }

    pub fn start_group_rename(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        if let Some(g) = self.tab_group(group_id) {
            self.renaming = Some((RenameTarget::Group(group_id), TextInput::new(g.name.clone(), true)));
            cx.notify();
        }
    }

    pub fn new_tab_in_group(
        &mut self,
        group_id: TabGroupId,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let cwd = self.active_cwd();
        let Some(pane_id) = self.spawn_pane(&cwd, None) else {
            return;
        };
        if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
            g.collapsed = false;
        }
        let tab_id = self.alloc_id();
        let insert_at = self
            .tabs
            .iter()
            .rposition(|t| t.group_id == Some(group_id))
            .map_or(self.tabs.len(), |last| last + 1);
        self.tabs.insert(
            insert_at,
            Tab {
                id: tab_id,
                root: PaneNode::Leaf(pane_id),
                focused_pane: pane_id,
                zoomed: false,
                is_working: false,
                needs_attention: false,
                custom_title: None,
                group_id: Some(group_id),
            },
        );
        self.active_tab = insert_at;
        self.commit_layout_change(window, cx);
    }

    pub fn ungroup_tab_group(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        for tab in &mut self.tabs {
            if tab.group_id == Some(group_id) {
                tab.group_id = None;
            }
        }
        self.tab_groups.retain(|g| g.id != group_id);
        if matches!(self.renaming, Some((RenameTarget::Group(id), _)) if id == group_id) {
            self.renaming = None;
        }
        cx.notify();
    }

    pub fn close_tab_group(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.config.window.confirm_close_running {
            let mut has_active = false;
            for tab in self.tabs.iter().filter(|t| t.group_id == Some(group_id)) {
                tab.root.for_each_leaf(&mut |id| {
                    if !has_active
                        && self
                            .panes
                            .get(&id)
                            .is_some_and(PtySession::has_running_child)
                    {
                        has_active = true;
                    }
                });
            }
            if has_active {
                self.pending_close = Some(PendingClose::Group(group_id));
                cx.notify();
                return;
            }
        }
        self.force_close_tab_group(group_id, window, cx);
    }

    fn force_close_tab_group(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let mut removed_active = false;
        let mut idx = self.tabs.len();
        while idx > 0 {
            idx -= 1;
            if self.tabs[idx].group_id == Some(group_id) {
                let removed = self.tabs.remove(idx);
                if Some(removed.id) == active_id {
                    removed_active = true;
                }
                self.cleanup_tab_panes(&removed);
            }
        }
        if !removed_active
            && let Some(aid) = active_id
            && let Some(pos) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = pos;
        }
        self.finalize_after_tab_removal(removed_active, window, cx);
    }

    fn cleanup_pane(&mut self, pane_id: PaneId) {
        if self.selection.is_some_and(|s| s.pane_id == pane_id) {
            self.selection = None;
        }
        if self.tui_mouse_down.is_some_and(|(id, _)| id == pane_id) {
            self.tui_mouse_down = None;
        }
        self.pane_groups.remove(&pane_id);
        if self.can_read_pane(pane_id)
            && let Some(srv) = &self.control_server
        {
            srv.publish_event("pane.closed", serde_json::json!({ "pane_id": pane_id.0 }));
        }
        self.last_published_status.remove(&pane_id);
        self.pane_owners.remove(&pane_id);
        self.pending_proposals.remove(&pane_id);
        self.pane_grants.revoke(&pane_id.0.to_string());
        self.pane_diff_baselines.remove(&pane_id);
        if self.live_filter.as_ref().is_some_and(|f| f.pane_id == pane_id) {
            self.live_filter = None;
        }
        self.panes.remove(&pane_id);
        self.snapshots.remove(&pane_id);
    }

    fn cleanup_tab_panes(&mut self, tab: &Tab) {
        tab.root.for_each_leaf(&mut |pane_id| {
            self.cleanup_pane(pane_id);
        });
    }

    fn finalize_after_tab_removal(
        &mut self,
        removed_active: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty() {
            window.remove_window();
            return;
        }
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.renaming = None;
        self.prune_empty_tab_groups();

        if removed_active {
            self.close_overlays();
            if self.is_tab_collapsed(self.active_tab) {
                if let Some(vis) = (0..self.tabs.len()).find(|&i| !self.is_tab_collapsed(i)) {
                    self.active_tab = vis;
                } else if let Some(gid) = self.tabs[self.active_tab].group_id
                    && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
                {
                    g.collapsed = false;
                }
            }
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                tab.needs_attention = false;
                let panes = &self.panes;
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = panes.get(&id) {
                        session.acknowledge_attention();
                    }
                });
            }
            self.refresh_visible_snapshots();
        }
        self.commit_layout_change(window, cx);
    }

    fn prune_empty_tab_groups(&mut self) {
        let tabs = &self.tabs;
        self.tab_groups
            .retain(|g| tabs.iter().any(|t| t.group_id == Some(g.id)));
        if let Some((RenameTarget::Group(gid), _)) = &self.renaming
            && !self.tab_groups.iter().any(|g| g.id == *gid)
        {
            self.renaming = None;
        }
    }

    /// Ensures every group's tabs remain contiguous after keyboard tab swaps.
    fn normalize_tab_group_contiguity(&mut self) {
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let group_ids: Vec<TabGroupId> = self.tab_groups.iter().map(|g| g.id).collect();
        for gid in group_ids {
            let first = self.tabs.iter().position(|t| t.group_id == Some(gid));
            let Some(first) = first else {
                continue;
            };
            let mut insert_at = first + 1;
            let mut i = first + 1;
            while i < self.tabs.len() {
                if self.tabs[i].group_id == Some(gid) {
                    if i != insert_at {
                        let tab = self.tabs.remove(i);
                        self.tabs.insert(insert_at, tab);
                    }
                    insert_at += 1;
                }
                i += 1;
            }
        }
        if let Some(aid) = active_id
            && let Some(pos) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = pos;
        }
    }

    fn active_cwd(&self) -> PathBuf {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::current_cwd)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    fn spawn_pane(
        &mut self,
        cwd: &Path,
        command: Option<(&str, &[String])>,
    ) -> Option<PaneId> {
        let pane_id = PaneId(self.alloc_id());
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let mut owned_env: Vec<(&'static str, String)> = Vec::new();
        if let Some(server) = &self.control_server {
            owned_env.push(("EDDA_SOCKET", server.socket_path().to_string_lossy().into_owned()));
            owned_env.push(("EDDA_PANE_ID", pane_id.0.to_string()));
        }
        let extra_env: Vec<(&str, &str)> = owned_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        match PtySession::spawn(
            cwd,
            100,
            30,
            cell_w,
            cell_h,
            self.config.terminal.scrollback_lines,
            self.config.terminal.shell.as_deref(),
            command,
            &extra_env,
            self.wake_tx.clone(),
        ) {
            Ok(session) => {
                let snap = session.snapshot();
                self.panes.insert(pane_id, session);
                self.snapshots.insert(pane_id, snap);
                Some(pane_id)
            }
            Err(err) => {
                eprintln!("edda: failed to spawn PTY: {err}");
                None
            }
        }
    }

    fn spawn_tab_at(&mut self, cwd: &Path) {
        self.spawn_tab_with_command(cwd, None);
    }

    fn spawn_tab_with_command(&mut self, cwd: &Path, command: Option<(&str, &[String])>) {
        let Some(pane_id) = self.spawn_pane(cwd, command) else {
            return;
        };
        let tab_id = self.alloc_id();
        self.tabs.push(Tab {
            id: tab_id,
            root: PaneNode::Leaf(pane_id),
            focused_pane: pane_id,
            zoomed: false,
            is_working: false,
            needs_attention: false,
            custom_title: None,
            group_id: None,
        });
        self.active_tab = self.tabs.len() - 1;
    }

    pub fn new_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(active_id) = self.active_pane_id()
            && let Some(&(gw_id, _)) = self.tmux_pane_map.get(&active_id)
        {
            self.send_tmux_cmd(gw_id, "new-window\n", TmuxPendingCmd::Ignore);
            return;
        }
        let cwd = self.active_cwd();
        self.spawn_tab_at(&cwd);
        self.commit_layout_change(window, cx);
    }

    pub fn focus_tab_and_pane(
        &mut self,
        tab_idx: usize,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.get_mut(tab_idx)
            && tab.root.contains(pane_id)
        {
            tab.focused_pane = pane_id;
        }
        self.select_tab(tab_idx, window, cx);
        cx.notify();
    }

    pub fn select_tab_relative(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(target) = next_tab_index(&self.tabs, &self.tab_groups, self.active_tab, delta) {
            self.select_tab(target, window, cx);
        }
    }

    pub fn select_tab(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if idx < self.tabs.len() {
            self.active_tab = idx;
            if let Some(tab) = self.tabs.get_mut(idx) {
                tab.needs_attention = false;
                let gid = tab.group_id;
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = self.panes.get(&id) {
                        session.acknowledge_attention();
                    }
                });
                if let Some(gid) = gid
                    && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
                {
                    g.collapsed = false;
                }
            }
            self.selection = None;
            self.close_overlays();
            self.commit_rename(cx);
            self.refresh_visible_snapshots();
            window.focus(&self.focus, cx);
            self.commit_layout_change(window, cx);
        }
    }

    /// Jumps to the next background tab that needs attention (Agent Radar).
    pub fn jump_to_next_attention(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let len = self.tabs.len();
        if len < 2 {
            return;
        }
        for step in 1..len {
            let idx = (self.active_tab + step) % len;
            if self.tabs[idx].needs_attention {
                self.select_tab(idx, window, cx);
                return;
            }
        }
    }

    pub fn show_toast(&mut self, message: String, cx: &mut Context<Self>) {
        self.toast = Some((message, Instant::now() + Duration::from_millis(2_400)));
        let _ = self.wake_tx.try_send(());
        cx.notify();
    }

    /// Copies the active selection (or the last command + output block) formatted as Markdown
    /// with Secret Shield redaction, ready to paste into an LLM.
    pub fn copy_for_llm(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        if let Some(sel) = self.selected_text() {
            self.selection = None;
            self.write_llm_clipboard(pane_id, &sel, cx);
            return;
        }
        self.copy_pane_for_llm(pane_id, cx);
    }

    /// Copies the last command + output block of any specific `pane_id` formatted as Markdown
    /// with Secret Shield redaction.
    pub fn copy_pane_for_llm(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(raw) = self
            .panes
            .get(&pane_id)
            .map(PtySession::capture_last_command_block)
        else {
            return;
        };
        self.write_llm_clipboard(pane_id, &raw, cx);
    }

    fn write_llm_clipboard(&mut self, pane_id: PaneId, raw: &str, cx: &mut Context<Self>) {
        if raw.trim().is_empty() {
            self.show_toast("Nada que copiar en este panel".to_owned(), cx);
            return;
        }
        let cwd = self.panes.get(&pane_id).and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), raw);
        cx.write_to_clipboard(ClipboardItem::new_string(md));
        let msg = if redacted > 0 {
            format!("Copiado para LLM · {line_count} líneas · {redacted} secreto(s) redactado(s)")
        } else {
            format!("Copiado para LLM · {line_count} líneas")
        };
        self.show_toast(msg, cx);
    }

    pub fn scroll_pane_lines(&mut self, pane_id: PaneId, delta: i32, cx: &mut Context<Self>) {
        if let Some(session) = self.panes.get(&pane_id) {
            let snap = session.scroll_lines(delta);
            self.snapshots.insert(pane_id, snap);
            cx.notify();
        }
    }

    pub fn scroll_pane_page(&mut self, pane_id: PaneId, up: bool, cx: &mut Context<Self>) {
        if let Some(session) = self.panes.get(&pane_id) {
            let snap = session.scroll_page(up);
            self.snapshots.insert(pane_id, snap);
            cx.notify();
        }
    }

    pub fn start_tab_rename(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(idx) else {
            return;
        };
        let current = tab
            .custom_title
            .clone()
            .or_else(|| self.snapshots.get(&tab.focused_pane).map(|s| s.title.clone()))
            .unwrap_or_default();
        self.close_overlays();
        self.renaming = Some((RenameTarget::Tab(idx), TextInput::new(current, true)));
        cx.notify();
    }

    pub fn commit_rename(&mut self, cx: &mut Context<Self>) {
        let Some((target, input)) = self.renaming.take() else {
            return;
        };
        let trimmed = input.text.trim().to_owned();
        match target {
            RenameTarget::Tab(idx) => {
                if let Some(tab) = self.tabs.get_mut(idx) {
                    tab.custom_title = (!trimmed.is_empty()).then_some(trimmed);
                }
            }
            RenameTarget::Group(gid) => {
                if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid) {
                    g.name = trimmed;
                }
            }
        }
        cx.notify();
    }

    pub fn focus_pane(&mut self, pane_id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        let changed = self.active_pane_id() != Some(pane_id);
        if self.live_filter.as_ref().is_some_and(|f| f.pane_id != pane_id) {
            self.live_filter = None;
        }
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.focused_pane = pane_id;
        }
        if changed && self.search.is_some() {
            self.refresh_search(cx);
        }
        window.focus(&self.focus, cx);
    }

    /// Single centralized commit point for all layout mutations (`new_tab`, `select_tab`,
    /// `split_active`, `close_pane`, `close_tab`, `toggle_zoom`, `reload_config`, `set_font_size`).
    /// Resizes PTYs immediately (`SIGWINCH`); if any PTY resized, defers the repaint to the
    /// centralized `publish_ready_snapshots()` loop so the new layout and the shell's redrawn
    /// prompt land in the exact same frame with zero blink.
    pub fn commit_layout_change(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.bump_layout_version();
        if !self.sync_pane_sizes(window) {
            cx.notify();
        }
    }

    pub fn split_active(&mut self, axis: SplitAxis, window: &Window, cx: &mut Context<Self>) {
        let Some(target) = self.active_pane_id() else {
            return;
        };
        if let Some(&(gw_id, tmux_pane_id)) = self.tmux_pane_map.get(&target) {
            let flag = match axis {
                SplitAxis::Horizontal => "-h",
                SplitAxis::Vertical => "-v",
            };
            self.send_tmux_cmd(
                gw_id,
                &format!("split-window {flag} -t %{tmux_pane_id}\n"),
                TmuxPendingCmd::Ignore,
            );
            return;
        }
        let cwd = self.active_cwd();
        let split_id = SplitId(self.alloc_id());
        let Some(new_pane) = self.spawn_pane(&cwd, None) else {
            return;
        };
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && tab.root.split(target, axis, split_id, new_pane)
        {
            tab.focused_pane = new_pane;
            tab.zoomed = false;
        }
        self.commit_layout_change(window, cx);
    }

    pub fn toggle_zoom(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            if matches!(tab.root, PaneNode::Split { .. }) {
                tab.zoomed = !tab.zoomed;
            } else {
                tab.zoomed = false;
            }
            if tab.zoomed
                && self
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| f.pane_id != tab.focused_pane)
            {
                self.live_filter = None;
            }
        }
        self.commit_layout_change(window, cx);
    }

    pub fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
            cx.notify();
            return;
        }
        if let Some(id) = self.active_pane_id()
            && let Some(&group) = self.pane_groups.get(&id)
        {
            self.broadcast = BroadcastMode::Group(group);
        } else {
            self.broadcast = BroadcastMode::Tab;
        }
        cx.notify();
    }

    pub fn toggle_broadcast_all(&mut self, cx: &mut Context<Self>) {
        self.broadcast = if self.broadcast == BroadcastMode::All {
            BroadcastMode::Off
        } else {
            BroadcastMode::All
        };
        cx.notify();
    }

    pub fn disable_broadcast(&mut self, cx: &mut Context<Self>) {
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
            cx.notify();
        }
    }

    pub fn pane_grant_scope(&self, pane_id: PaneId) -> tieline::CapabilityScope {
        let owner_pid = self.pane_owners.get(&pane_id).map(|(pid, _)| *pid);
        self.pane_grants.scope_for_full(
            &pane_id.0.to_string(),
            tieline::unix_now_secs(),
            None,
            owner_pid,
        )
    }

    pub fn pane_owner_name(&self, pane_id: PaneId) -> Option<&str> {
        self.pane_owners.get(&pane_id).map(|(_, name)| name.as_str())
    }

    pub fn control_subscriber_count(&self) -> usize {
        self.control_server
            .as_ref()
            .map_or(0, ControlServer::subscriber_count)
    }

    pub fn approve_pane_proposal(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(proposal) = self.pending_proposals.remove(&pane_id) else {
            return;
        };
        if let Some(session) = self.panes.get(&pane_id) {
            let mut payload = proposal.text.clone();
            if !payload.ends_with('\n') && !payload.ends_with('\r') {
                payload.push('\r');
            }
            session.write_input(payload.as_bytes());
        }
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal_approved",
                serde_json::json!({
                    "pane_id": pane_id.0,
                    "text": proposal.text,
                }),
            );
            srv.notify_state_changed();
        }
        self.show_toast(format!("Ejecutado: {}", proposal.text.trim()), cx);
    }

    pub fn reject_pane_proposal(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(proposal) = self.pending_proposals.remove(&pane_id) else {
            return;
        };
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal_rejected",
                serde_json::json!({
                    "pane_id": pane_id.0,
                    "text": proposal.text,
                }),
            );
            srv.notify_state_changed();
        }
        self.show_toast("Propuesta descartada".to_owned(), cx);
    }

    pub fn set_pane_grant(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        ttl_secs: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let key = pane_id.0.to_string();
        self.pane_owners.remove(&pane_id);
        match scope {
            tieline::CapabilityScope::None => {
                self.pane_grants.revoke(&key);
                self.show_toast("Panel privado (acceso revocado)".to_owned(), cx);
            }
            tieline::CapabilityScope::ReadOnly => {
                let grant = match ttl_secs {
                    Some(secs) => tieline::Grant::with_ttl_secs(scope, secs),
                    None => tieline::Grant::permanent(scope),
                };
                self.pane_grants.set(key, grant);
                let msg = match ttl_secs {
                    Some(secs) => format!("Panel compartido · Solo lectura ({} min)", secs / 60),
                    None => "Panel compartido · Solo lectura".to_owned(),
                };
                self.show_toast(msg, cx);
            }
            tieline::CapabilityScope::ReadWrite => {
                let grant = match ttl_secs {
                    Some(secs) => tieline::Grant::with_ttl_secs(scope, secs),
                    None => tieline::Grant::permanent(scope),
                };
                self.pane_grants.set(key, grant);
                self.show_toast("Panel compartido · Lectura y escritura".to_owned(), cx);
            }
        }
    }

    fn start_control_server(&mut self, cx: &mut Context<Self>) {
        if self.control_server.is_some() {
            return;
        }
        let (ctrl_tx, ctrl_rx) = async_channel::bounded::<PendingControlRequest>(32);
        match ControlServer::start(ctrl_tx) {
            Ok(server) => {
                self.control_server = Some(server);
                cx.spawn(async move |this, cx| {
                    while let Ok(pending) = ctrl_rx.recv().await {
                        let resp = this
                            .update(cx, |app, cx| {
                                app.handle_control_request(pending.request, pending.peer_pid, cx)
                            })
                            .unwrap_or_else(|_| ControlResponse::err("edda window closed"));
                        let _ = pending.reply.send(resp);
                    }
                })
                .detach();
            }
            Err(err) => eprintln!("edda: control server disabled: {err}"),
        }
    }

    fn can_read_pane(&self, pane_id: PaneId) -> bool {
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self.pane_grant_scope(pane_id).allows_read(),
            ControlScope::All => true,
        }
    }

    fn can_read_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_read(),
            ControlScope::All => true,
        }
    }

    fn can_send_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        match self.config.control.allow_send {
            ControlScope::None => false,
            ControlScope::Shared => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_write(),
            ControlScope::All => true,
        }
    }

    fn handle_control_request(
        &mut self,
        req: ControlRequest,
        peer_pid: Option<u32>,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        use serde_json::json;

        match req {
            ControlRequest::Describe => {
                let ws = self.active_cwd().to_string_lossy().into_owned();
                let manifest = crate::control::edda_manifest(Some(ws));
                ControlResponse::ok(json!({
                    "manifest": manifest,
                    "compact": manifest.to_compact_text(),
                }))
            }
            ControlRequest::List => {
                let mut accessible = Vec::new();
                let mut private_count = 0usize;
                for (tab_idx, tab) in self.tabs.iter().enumerate() {
                    let group_name = tab
                        .group_id
                        .and_then(|gid| self.tab_group(gid))
                        .map(|g| g.name.clone());
                    let mut pane_ids = Vec::new();
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                    for pane_id in pane_ids {
                        if !self.can_read_pane_for(pane_id, peer_pid)
                            && !self.can_send_pane_for(pane_id, peer_pid)
                        {
                            private_count += 1;
                            continue;
                        }
                        let title = self
                            .snapshots
                            .get(&pane_id)
                            .map(|s| s.title.clone())
                            .unwrap_or_default();
                        let cwd = self
                            .panes
                            .get(&pane_id)
                            .and_then(PtySession::current_cwd)
                            .map(|p| p.to_string_lossy().into_owned());
                        let activity = self.panes.get(&pane_id).map_or("idle", |s| {
                            match s.activity_state() {
                                PaneActivity::Idle => "idle",
                                PaneActivity::Working => "working",
                                PaneActivity::NeedsAttention => "needs_attention",
                            }
                        });
                        accessible.push(json!({
                            "pane_id": pane_id.0,
                            "tab_index": tab_idx,
                            "active": tab_idx == self.active_tab && tab.focused_pane == pane_id,
                            "title": title,
                            "cwd": cwd,
                            "group": group_name,
                            "shared": self.pane_grant_scope(pane_id) != tieline::CapabilityScope::None,
                            "scope": self.pane_grant_scope(pane_id),
                            "activity": activity,
                        }));
                    }
                }
                ControlResponse::ok(json!({
                    "panes": accessible,
                    "private_panes": private_count,
                }))
            }
            ControlRequest::Read {
                pane_id,
                lines,
                redact,
                cursor,
                max_bytes,
            } => {
                let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
                    return ControlResponse::err("no active pane");
                };
                if !self.can_read_pane_for(target, peer_pid) {
                    return ControlResponse::err(format!(
                        "pane {} is private (right-click pane -> 'Compartir con agentes (MCP)' to grant access)",
                        target.0
                    ));
                }
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                let raw = session.recent_plain_text(lines);
                let raw_lines: Vec<String> = raw.lines().map(str::to_owned).collect();
                let total_hist = self
                    .snapshots
                    .get(&target)
                    .map_or(0, |s| s.history_size as u64);
                let base_cursor = total_hist.saturating_sub(raw_lines.len() as u64);
                let delta = tieline::slice_delta_lines(
                    &raw_lines,
                    base_cursor,
                    cursor,
                    max_bytes.unwrap_or(0),
                );
                let (text, redacted_count) = if redact {
                    redact_secrets(&delta.text)
                } else {
                    (delta.text, 0)
                };
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "text": text,
                    "cursor": delta.next_cursor,
                    "truncated": delta.truncated,
                    "redacted_secrets": redacted_count,
                }))
            }
            ControlRequest::Status { pane_id } => {
                let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
                    return ControlResponse::err("no active pane");
                };
                if !self.can_read_pane_for(target, peer_pid) {
                    return ControlResponse::err(format!("pane {} is private", target.0));
                }
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                let snap = self.snapshots.get(&target);
                let live = session.live_status(snap, false);
                let status_str = match live {
                    crate::pty::PaneLiveStatus::Working { .. } => "working",
                    crate::pty::PaneLiveStatus::NeedsInput { .. } => "needs_input",
                    crate::pty::PaneLiveStatus::Failed { .. } => "failed",
                    crate::pty::PaneLiveStatus::Done => "done",
                    crate::pty::PaneLiveStatus::Idle => "idle",
                };
                let (tail, _) = redact_secrets(&session.recent_plain_text(12));
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "status": status_str,
                    "tail": tail,
                }))
            }
            ControlRequest::Wait { .. } => {
                ControlResponse::err("wait is handled on the control worker")
            }
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(pane_id);
                if !self.can_send_pane_for(target, peer_pid) {
                    return ControlResponse::err(format!(
                        "pane {} is private (right-click pane -> 'Compartir con agentes (MCP)' to grant input)",
                        target.0
                    ));
                }
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                session.write_input(text.as_bytes());
                ControlResponse::ok(json!({ "pane_id": target.0, "bytes": text.len() }))
            }
            ControlRequest::ProposeSend {
                pane_id,
                text,
                reason,
            } => {
                let target = PaneId(pane_id);
                if !self.can_read_pane_for(target, peer_pid)
                    && !self.can_send_pane_for(target, peer_pid)
                {
                    return ControlResponse::err(format!(
                        "pane {} is private (share pane as ReadOnly or ReadWrite to propose commands)",
                        target.0
                    ));
                }
                if !self.panes.contains_key(&target) {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                }
                let agent_name = peer_pid.and_then(crate::control::resolve_peer_name);
                let preview = text.trim().to_owned();
                self.pending_proposals.insert(
                    target,
                    PaneProposal {
                        text: text.clone(),
                        reason: reason.clone(),
                        agent_name: agent_name.clone(),
                    },
                );
                if let Some((tab_idx, tab)) = self
                    .tabs
                    .iter_mut()
                    .enumerate()
                    .find(|(_, t)| t.root.contains(target))
                    && tab_idx != self.active_tab
                {
                    tab.needs_attention = true;
                }
                if let Some(srv) = &self.control_server {
                    srv.publish_event(
                        "pane.proposal",
                        json!({
                            "pane_id": target.0,
                            "text": text,
                            "reason": reason,
                            "agent": agent_name,
                        }),
                    );
                }
                let who = agent_name.as_deref().unwrap_or("agente");
                self.show_toast(format!("⚡ Propuesta ({who}): {preview}"), cx);
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "proposed": true,
                    "pending_approval": true,
                }))
            }
            ControlRequest::SpawnTab {
                group,
                color,
                cwd,
                cmd,
                share,
            } => {
                if !self.config.control.allow_spawn {
                    return ControlResponse::err("spawning tabs is disabled in [control]");
                }
                let dir = cwd
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| self.active_cwd());
                let Some(pane_id) = self.spawn_pane(&dir, None) else {
                    return ControlResponse::err("failed to spawn PTY");
                };
                if share {
                    let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
                    if let Some(pid) = peer_pid {
                        grant = grant.with_pid(pid);
                        let name = crate::control::resolve_peer_name(pid)
                            .unwrap_or_else(|| format!("pid:{pid}"));
                        self.pane_owners.insert(pane_id, (pid, name));
                    }
                    self.pane_grants.set(pane_id.0.to_string(), grant);
                }
                let group = group
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty());
                let group_id = group.map(|name| {
                    if let Some(existing) = self.tab_groups.iter().find(|g| g.name == name) {
                        existing.id
                    } else {
                        let gid = self.alloc_id();
                        let color_idx = color
                            .unwrap_or((self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT)
                            % TAB_GROUP_COLOR_COUNT;
                        self.tab_groups.push(TabGroup {
                            id: gid,
                            name,
                            color_idx,
                            collapsed: false,
                        });
                        gid
                    }
                });
                if let Some(gid) = group_id
                    && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
                {
                    g.collapsed = false;
                }
                self.commit_rename(cx);
                let tab_id = self.alloc_id();
                let insert_at = group_id
                    .and_then(|gid| self.tabs.iter().rposition(|t| t.group_id == Some(gid)))
                    .map_or(self.tabs.len(), |last| last + 1);
                if let Some(PendingClose::Tab(ref mut idx)) = self.pending_close
                    && *idx >= insert_at
                {
                    *idx += 1;
                }
                self.tabs.insert(
                    insert_at,
                    Tab {
                        id: tab_id,
                        root: PaneNode::Leaf(pane_id),
                        focused_pane: pane_id,
                        zoomed: false,
                        is_working: false,
                        needs_attention: false,
                        custom_title: None,
                        group_id,
                    },
                );
                self.active_tab = insert_at;
                self.selection = None;
                self.close_overlays();
                if let Some(cmd_str) = cmd
                    && !cmd_str.trim().is_empty()
                    && let Some(session) = self.panes.get(&pane_id)
                {
                    let mut line = cmd_str;
                    if !line.ends_with('\n') && !line.ends_with('\r') {
                        line.push('\r');
                    }
                    session.write_input(line.as_bytes());
                }
                self.bump_layout_version();
                cx.notify();
                ControlResponse::ok(json!({
                    "pane_id": pane_id.0,
                    "tab_index": insert_at,
                    "shared": share,
                }))
            }
            ControlRequest::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share,
            } => {
                if !self.config.control.allow_spawn {
                    return ControlResponse::err("spawning splits is disabled in [control]");
                }
                let split_axis = match axis.as_str() {
                    "down" | "vertical" => SplitAxis::Vertical,
                    _ => SplitAxis::Horizontal,
                };
                let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
                    return ControlResponse::err("no active pane to split");
                };
                let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains(target)) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                let dir = cwd
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .or_else(|| self.panes.get(&target).and_then(PtySession::current_cwd))
                    .unwrap_or_else(|| self.active_cwd());
                let split_id = SplitId(self.alloc_id());
                let Some(new_pane) = self.spawn_pane(&dir, None) else {
                    return ControlResponse::err("failed to spawn PTY");
                };
                if share {
                    let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
                    if let Some(pid) = peer_pid {
                        grant = grant.with_pid(pid);
                        let name = crate::control::resolve_peer_name(pid)
                            .unwrap_or_else(|| format!("pid:{pid}"));
                        self.pane_owners.insert(new_pane, (pid, name));
                    }
                    self.pane_grants.set(new_pane.0.to_string(), grant);
                }
                let split_ok = self
                    .tabs
                    .get_mut(tab_idx)
                    .is_some_and(|tab| {
                        if tab.root.split(target, split_axis, split_id, new_pane) {
                            tab.focused_pane = new_pane;
                            tab.zoomed = false;
                            true
                        } else {
                            false
                        }
                    });
                if !split_ok {
                    self.panes.remove(&new_pane);
                    self.snapshots.remove(&new_pane);
                    self.pane_grants.revoke(&new_pane.0.to_string());
                    return ControlResponse::err(format!("failed to split pane {}", target.0));
                }
                if let Some(cmd_str) = cmd
                    && !cmd_str.trim().is_empty()
                    && let Some(session) = self.panes.get(&new_pane)
                {
                    let mut line = cmd_str;
                    if !line.ends_with('\n') && !line.ends_with('\r') {
                        line.push('\r');
                    }
                    session.write_input(line.as_bytes());
                }
                self.bump_layout_version();
                cx.notify();
                ControlResponse::ok(json!({
                    "pane_id": new_pane.0,
                    "tab_index": tab_idx,
                    "shared": share,
                }))
            }
            ControlRequest::Notify { pane_id, message } => {
                if let Some(pid) = pane_id.map(PaneId)
                    && let Some((idx, tab)) = self
                        .tabs
                        .iter_mut()
                        .enumerate()
                        .find(|(_, t)| t.root.contains(pid))
                    && idx != self.active_tab
                {
                    tab.needs_attention = true;
                }
                self.show_toast(message, cx);
                ControlResponse::ok(json!({ "notified": true }))
            }
        }
    }

    pub fn set_pane_group(&mut self, pane_id: PaneId, group: Option<u8>) {
        match group {
            Some(g) => {
                self.pane_groups.insert(pane_id, g.clamp(1, 4));
            }
            None => {
                self.pane_groups.remove(&pane_id);
            }
        }
    }

    /// Single source of truth: returns `true` if `pane_id` will receive broadcast input right now.
    pub fn is_pane_broadcast_target(&self, pane_id: PaneId) -> bool {
        match self.broadcast {
            BroadcastMode::Off => false,
            BroadcastMode::All => true,
            BroadcastMode::Tab => self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.root.contains(pane_id)),
            BroadcastMode::Group(g) => self.pane_groups.get(&pane_id) == Some(&g),
        }
    }

    /// Closes all transient UI overlays (`context_menu`, `search`, `live_filter`, `history`, `palette`, `diff_modal`, `mission_control`).
    pub fn close_overlays(&mut self) {
        self.context_menu = None;
        self.search = None;
        self.live_filter = None;
        self.history = None;
        self.palette = None;
        self.diff_modal = None;
        self.mission_control = None;
        self.ssh_overlay = None;
    }

    pub fn open_ssh_overlay(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.ssh_overlay.is_some() {
            self.ssh_overlay = None;
        } else {
            self.close_overlays();
            self.ssh_overlay = Some(SshOverlayState::load(&self.recent_ssh_hosts));
        }
        cx.notify();
    }

    pub fn connect_ssh_target(
        &mut self,
        target: &str,
        auto_tmux: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = target.trim();
        if target.is_empty() {
            return;
        }
        self.recent_ssh_hosts
            .retain(|h| !h.eq_ignore_ascii_case(target));
        self.recent_ssh_hosts.push(target.to_owned());
        if self.recent_ssh_hosts.len() > 16 {
            self.recent_ssh_hosts.remove(0);
        }

        let (prog, args) = build_ssh_command(target, auto_tmux);
        let cwd = self.active_cwd();
        self.close_overlays();
        self.spawn_tab_with_command(&cwd, Some((&prog, &args)));
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            let short = target.split_whitespace().next().unwrap_or(target);
            tab.custom_title = Some(format!("ssh:{short}"));
        }
        self.commit_layout_change(window, cx);
        window.focus(&self.focus, cx);
    }

    pub fn toggle_mission_control(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.mission_control.is_some() {
            self.mission_control = None;
        } else {
            self.close_overlays();
            // Refresh snapshots for all panes immediately so every card starts up to date.
            for (&pane_id, session) in &self.panes {
                if let Some(snap) = session.take_ready_snapshot() {
                    self.snapshots.insert(pane_id, snap);
                } else {
                    self.snapshots
                        .entry(pane_id)
                        .or_insert_with(|| session.snapshot());
                }
            }
            self.mission_control = Some(MissionControlState::default());
        }
        cx.notify();
    }

    /// Detaches the active `tmux -CC` control-mode session cleanly (remote session stays alive).
    pub fn detach_active_tmux(&mut self, cx: &mut Context<Self>) {
        let gw_id = self
            .active_pane_id()
            .and_then(|id| {
                self.tmux_pane_map
                    .get(&id)
                    .map(|&(gw, _)| gw)
                    .or_else(|| self.tmux_gateways.contains_key(&id).then_some(id))
            })
            .or_else(|| self.tmux_gateways.keys().next().copied());
        let Some(gw_id) = gw_id else {
            self.show_toast("No hay ninguna sesión tmux -CC activa".to_owned(), cx);
            return;
        };
        self.send_tmux_cmd(gw_id, "detach-client\n", TmuxPendingCmd::Ignore);
    }

    fn send_tmux_cmd(&mut self, gateway_id: PaneId, cmd: &str, pending: TmuxPendingCmd) {
        if let Some(gw) = self.tmux_gateways.get_mut(&gateway_id) {
            gw.pending_cmds.push_back(pending);
        }
        if let Some(session) = self.panes.get(&gateway_id) {
            session.write_input(cmd.as_bytes());
        }
    }

    fn process_tmux_events(&mut self, cx: &mut Context<Self>) -> bool {
        let pane_ids: Vec<PaneId> = self.panes.keys().copied().collect();
        let mut any_changed = false;

        for gw_id in pane_ids {
            let events = self
                .panes
                .get(&gw_id)
                .map(PtySession::drain_tmux_events)
                .unwrap_or_default();
            if events.is_empty() {
                continue;
            }
            any_changed = true;
            for ev in events {
                match ev {
                    TmuxEvent::Entered => {
                        let group_id = self.alloc_id();
                        self.tab_groups.push(TabGroup {
                            id: group_id,
                            name: "tmux".to_owned(),
                            color_idx: 2, // green
                            collapsed: false,
                        });
                        self.tmux_gateways.insert(
                            gw_id,
                            TmuxGatewayState {
                                group_id,
                                window_to_tab_id: HashMap::new(),
                                tmux_pane_to_edda: HashMap::new(),
                                pending_cmds: VecDeque::new(),
                                saw_initial_guard: false,
                            },
                        );
                        let (cols, rows) = self.last_tmux_client_size;
                        let (c, r) = if cols > 10 && rows > 4 {
                            (cols, rows)
                        } else {
                            (120, 36)
                        };
                        self.send_tmux_cmd(
                            gw_id,
                            &format!("refresh-client -C {c}x{r}\n"),
                            TmuxPendingCmd::Ignore,
                        );
                        self.send_tmux_cmd(
                            gw_id,
                            "list-windows -F \"#{window_id}\t#{window_name}\t#{window_layout}\t#{window_active}\"\n",
                            TmuxPendingCmd::ListWindows,
                        );
                        self.show_toast(
                            "tmux -CC conectado · ventanas sincronizadas como pestañas nativas"
                                .to_owned(),
                            cx,
                        );
                    }
                    TmuxEvent::Output { tmux_pane_id, data } => {
                        let edda_id = self
                            .tmux_gateways
                            .get(&gw_id)
                            .and_then(|gw| gw.tmux_pane_to_edda.get(&tmux_pane_id).copied());
                        if let Some(pane_id) = edda_id
                            && let Some(session) = self.panes.get(&pane_id)
                        {
                            session.feed_output(&data);
                        }
                    }
                    TmuxEvent::WindowAdd { window_id: _ } => {
                        self.send_tmux_cmd(
                            gw_id,
                            "list-windows -F \"#{window_id}\t#{window_name}\t#{window_layout}\t#{window_active}\"\n",
                            TmuxPendingCmd::ListWindows,
                        );
                    }
                    TmuxEvent::WindowClose { window_id } => {
                        let tab_id = self
                            .tmux_gateways
                            .get_mut(&gw_id)
                            .and_then(|gw| gw.window_to_tab_id.remove(&window_id));
                        if let Some(tab_id) = tab_id
                            && let Some(pos) = self.tabs.iter().position(|t| t.id == tab_id)
                        {
                            let removed = self.tabs.remove(pos);
                            let mut leaves = Vec::new();
                            removed.root.for_each_leaf(&mut |id| leaves.push(id));
                            for leaf in leaves {
                                self.cleanup_pane(leaf);
                                if let Some((_, tmux_pid)) = self.tmux_pane_map.remove(&leaf)
                                    && let Some(gw) = self.tmux_gateways.get_mut(&gw_id)
                                {
                                    gw.tmux_pane_to_edda.remove(&tmux_pid);
                                }
                            }
                            if self.active_tab >= self.tabs.len() && !self.tabs.is_empty() {
                                self.active_tab = self.tabs.len() - 1;
                            }
                            self.bump_layout_version();
                        }
                    }
                    TmuxEvent::WindowRenamed { window_id, name } => {
                        let tab_id = self
                            .tmux_gateways
                            .get(&gw_id)
                            .and_then(|gw| gw.window_to_tab_id.get(&window_id).copied());
                        if let Some(tab_id) = tab_id
                            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
                        {
                            tab.custom_title = Some(name);
                        }
                    }
                    TmuxEvent::LayoutChange { window_id, layout } => {
                        self.apply_tmux_window_layout(gw_id, window_id, None, &layout, false);
                    }
                    TmuxEvent::Response { ok, lines, .. } => {
                        let cmd = if let Some(gw) = self.tmux_gateways.get_mut(&gw_id) {
                            if !gw.saw_initial_guard && lines.is_empty() {
                                gw.saw_initial_guard = true;
                                None
                            } else {
                                gw.saw_initial_guard = true;
                                gw.pending_cmds.pop_front()
                            }
                        } else {
                            None
                        };
                        if ok && let Some(cmd) = cmd {
                            match cmd {
                                TmuxPendingCmd::Ignore => {}
                                TmuxPendingCmd::ListWindows => {
                                    for line in lines {
                                        let mut parts = line.split('\t');
                                        let Some(win_str) = parts.next() else {
                                            continue;
                                        };
                                        let Some(win_id) = win_str
                                            .strip_prefix('@')
                                            .and_then(|s| s.parse::<u64>().ok())
                                        else {
                                            continue;
                                        };
                                        let name = parts.next().unwrap_or("tmux").to_owned();
                                        let layout = parts.next().unwrap_or("").to_owned();
                                        let is_active = parts.next() == Some("1");
                                        if !layout.is_empty() {
                                            self.apply_tmux_window_layout(
                                                gw_id,
                                                win_id,
                                                Some(name),
                                                &layout,
                                                is_active,
                                            );
                                        }
                                    }
                                }
                                TmuxPendingCmd::CapturePane(tmux_pane_id) => {
                                    let edda_id = self
                                        .tmux_gateways
                                        .get(&gw_id)
                                        .and_then(|gw| gw.tmux_pane_to_edda.get(&tmux_pane_id).copied());
                                    if let Some(pane_id) = edda_id
                                        && let Some(session) = self.panes.get(&pane_id)
                                        && !lines.is_empty()
                                    {
                                        let mut buf = Vec::new();
                                        let last_non_empty = lines
                                            .iter()
                                            .rposition(|l| !l.trim().is_empty())
                                            .map_or(0, |i| i + 1);
                                        for (i, line) in lines[..last_non_empty].iter().enumerate() {
                                            if i > 0 {
                                                buf.extend_from_slice(b"\r\n");
                                            }
                                            buf.extend_from_slice(line.as_bytes());
                                        }
                                        if !buf.is_empty() {
                                            session.feed_output(&buf);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    TmuxEvent::Exit { reason } => {
                        self.teardown_tmux_gateway(gw_id, reason, cx);
                    }
                }
            }
        }
        any_changed
    }

    fn apply_tmux_window_layout(
        &mut self,
        gateway_id: PaneId,
        window_id: u64,
        title: Option<String>,
        layout: &str,
        select_if_new: bool,
    ) {
        let Some(tree) = parse_tmux_layout(layout) else {
            return;
        };
        let Some(gw_writer) = self.panes.get(&gateway_id).map(PtySession::writer_handle) else {
            return;
        };

        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);
        if leaves.is_empty() {
            return;
        }

        let mut newly_created_tmux_panes = Vec::new();
        let scrollback = self.config.terminal.scrollback_lines;
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;

        for (tmux_pid, w, h) in &leaves {
            let exists = self
                .tmux_gateways
                .get(&gateway_id)
                .is_some_and(|gw| gw.tmux_pane_to_edda.contains_key(tmux_pid));
            if !exists {
                let edda_pid = PaneId(self.alloc_id());
                let writer = Box::new(TmuxPaneWriter::new(*tmux_pid, std::sync::Arc::clone(&gw_writer)));
                let session = PtySession::spawn_virtual(
                    title.clone().unwrap_or_else(|| format!("tmux %{tmux_pid}")),
                    *w,
                    *h,
                    cell_w,
                    cell_h,
                    scrollback,
                    writer,
                    self.wake_tx.clone(),
                );
                let snap = session.snapshot();
                self.panes.insert(edda_pid, session);
                self.snapshots.insert(edda_pid, snap);
                self.tmux_pane_map.insert(edda_pid, (gateway_id, *tmux_pid));
                if let Some(gw) = self.tmux_gateways.get_mut(&gateway_id) {
                    gw.tmux_pane_to_edda.insert(*tmux_pid, edda_pid);
                }
                newly_created_tmux_panes.push(*tmux_pid);
            }
        }

        let pane_map: HashMap<u64, PaneId> = self
            .tmux_gateways
            .get(&gateway_id)
            .map(|gw| gw.tmux_pane_to_edda.clone())
            .unwrap_or_default();
        let new_root = self.tmux_layout_to_pane_node(&tree, &pane_map);

        let existing_tab_id = self
            .tmux_gateways
            .get(&gateway_id)
            .and_then(|gw| gw.window_to_tab_id.get(&window_id).copied());

        if let Some(tab_id) = existing_tab_id
            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
        {
            let mut old_leaves = Vec::new();
            tab.root.for_each_leaf(&mut |id| old_leaves.push(id));
            tab.root = new_root;
            if !tab.root.contains(tab.focused_pane) {
                tab.focused_pane = tab.root.first_leaf();
            }
            if let Some(t) = title {
                tab.custom_title = Some(t);
            }
            let stale_leaves: Vec<PaneId> = old_leaves
                .into_iter()
                .filter(|id| !tab.root.contains(*id))
                .collect();
            for old_leaf in stale_leaves {
                self.cleanup_pane(old_leaf);
                if let Some((_, tmux_pid)) = self.tmux_pane_map.remove(&old_leaf)
                    && let Some(gw) = self.tmux_gateways.get_mut(&gateway_id)
                {
                    gw.tmux_pane_to_edda.remove(&tmux_pid);
                }
            }
        } else if let Some(group_id) = self.tmux_gateways.get(&gateway_id).map(|g| g.group_id) {
            let tab_id = self.alloc_id();
            let first_leaf = new_root.first_leaf();
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(group_id))
                .map_or(self.tabs.len(), |i| i + 1);
            self.tabs.insert(
                insert_at,
                Tab {
                    id: tab_id,
                    root: new_root,
                    focused_pane: first_leaf,
                    zoomed: false,
                    is_working: false,
                    needs_attention: false,
                    custom_title: Some(title.unwrap_or_else(|| format!("tmux @{window_id}"))),
                    group_id: Some(group_id),
                },
            );
            if let Some(gw) = self.tmux_gateways.get_mut(&gateway_id) {
                gw.window_to_tab_id.insert(window_id, tab_id);
            }
            if select_if_new {
                self.active_tab = insert_at;
            }
        }

        for tmux_pid in newly_created_tmux_panes {
            self.send_tmux_cmd(
                gateway_id,
                &format!("capture-pane -p -e -t %{tmux_pid}\n"),
                TmuxPendingCmd::CapturePane(tmux_pid),
            );
        }
        self.bump_layout_version();
    }

    fn tmux_layout_to_pane_node(
        &mut self,
        node: &TmuxLayoutNode,
        pane_map: &HashMap<u64, PaneId>,
    ) -> PaneNode {
        match node {
            TmuxLayoutNode::Leaf { tmux_pane_id, .. } => {
                PaneNode::Leaf(pane_map.get(tmux_pane_id).copied().unwrap_or(PaneId(0)))
            }
            TmuxLayoutNode::Horizontal { children, .. } => {
                self.tmux_children_to_split(SplitAxis::Horizontal, children, pane_map)
            }
            TmuxLayoutNode::Vertical { children, .. } => {
                self.tmux_children_to_split(SplitAxis::Vertical, children, pane_map)
            }
        }
    }

    fn tmux_children_to_split(
        &mut self,
        axis: SplitAxis,
        children: &[TmuxLayoutNode],
        pane_map: &HashMap<u64, PaneId>,
    ) -> PaneNode {
        if children.len() == 1 {
            return self.tmux_layout_to_pane_node(&children[0], pane_map);
        }
        let first = self.tmux_layout_to_pane_node(&children[0], pane_map);
        let rest = &children[1..];
        let first_dim = match axis {
            SplitAxis::Horizontal => children[0].width() as f32,
            SplitAxis::Vertical => children[0].height() as f32,
        };
        let rest_dim: f32 = rest
            .iter()
            .map(|c| match axis {
                SplitAxis::Horizontal => c.width() as f32,
                SplitAxis::Vertical => c.height() as f32,
            })
            .sum();
        let total = (first_dim + rest_dim).max(1.0);
        let ratio = (first_dim / total).clamp(0.15, 0.85);
        let second = self.tmux_children_to_split(axis, rest, pane_map);
        PaneNode::Split {
            id: SplitId(self.alloc_id()),
            axis,
            ratio,
            first: Box::new(first),
            second: Box::new(second),
        }
    }

    fn teardown_tmux_gateway(
        &mut self,
        gateway_id: PaneId,
        reason: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(gw) = self.tmux_gateways.remove(&gateway_id) else {
            return;
        };
        let tab_ids: HashSet<u64> = gw.window_to_tab_id.values().copied().collect();
        self.tabs.retain(|t| !tab_ids.contains(&t.id));
        for edda_pid in gw.tmux_pane_to_edda.values().copied() {
            self.cleanup_pane(edda_pid);
            self.tmux_pane_map.remove(&edda_pid);
        }
        if !self.tabs.iter().any(|t| t.group_id == Some(gw.group_id)) {
            self.tab_groups.retain(|g| g.id != gw.group_id);
        }
        if let Some(gw_tab_idx) = self.tabs.iter().position(|t| t.root.contains(gateway_id)) {
            self.active_tab = gw_tab_idx;
        } else if self.active_tab >= self.tabs.len() && !self.tabs.is_empty() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.bump_layout_version();
        let msg = match reason {
            Some(r) => format!("tmux -CC desconectado ({r})"),
            None => "tmux -CC desconectado".to_owned(),
        };
        self.show_toast(msg, cx);
    }

    pub fn open_context_menu(
        &mut self,
        target: ContextMenuTarget,
        position: Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        self.commit_rename(cx);
        self.palette = None;
        self.history = None;
        self.context_menu = Some(ContextMenuState { target, position });
        cx.notify();
    }

    pub fn open_live_filter(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        self.commit_rename(cx);
        self.close_overlays();
        self.live_filter = Some(LiveFilterState::new(pane_id));
        cx.notify();
    }

    pub fn toggle_live_filter_regex(&mut self, cx: &mut Context<Self>) {
        if let Some(state) = self.live_filter.as_mut() {
            state.use_regex = !state.use_regex;
        }
        self.refresh_live_filter(cx);
    }

    pub fn refresh_live_filter(&mut self, cx: &mut Context<Self>) {
        if let Some(state) = self.live_filter.as_mut() {
            state.scroll_offset = 0;
            state.recompile_regex();
            let q = state.input.text.trim();
            if q.is_empty() || state.regex_error {
                state.matched_lines.clear();
                state.total_lines = 0;
            } else if let Some(session) = self.panes.get(&state.pane_id) {
                let (lines, total) =
                    session.filter_lines(q, state.compiled_regex.as_ref(), LIVE_FILTER_MAX_LINES);
                state.matched_lines = lines;
                state.total_lines = total;
            }
        }
        cx.notify();
    }

    fn handle_live_filter_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
        if self.live_filter.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.alt
            && !ks.modifiers.control
            && !ks.modifiers.platform
            && ks.key.eq_ignore_ascii_case("r")
        {
            self.toggle_live_filter_regex(cx);
            return true;
        }
        match ks.key.as_str() {
            "escape" => {
                self.live_filter = None;
                cx.notify();
                return true;
            }
            "pageup" | "pagedown" => {
                let delta: isize = if event.keystroke.key == "pageup" { 10 } else { -10 };
                let pane_id = self.live_filter.as_ref().map(|f| f.pane_id);
                let viewport_rows = pane_id
                    .and_then(|id| self.snapshots.get(&id))
                    .map_or(40, |s| s.lines.len().max(1));
                if let Some(state) = self.live_filter.as_mut()
                    && state.scroll(delta, viewport_rows)
                {
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }
        if let Some(state) = self.live_filter.as_mut() {
            match state.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    self.refresh_live_filter(cx);
                    return true;
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                    return true;
                }
                TextInputOutcome::Ignored => {}
            }
        }
        false
    }

    /// Before/After Diff on `pane_id`:
    /// - 1st call: captures the last command output block as the "Before" reference.
    /// - 2nd call: captures the new command output block and opens a real `-`/`+` diff modal.
    pub fn toggle_pane_diff_baseline(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        let current: Vec<String> = session
            .capture_last_command_block()
            .lines()
            .map(str::to_owned)
            .collect();

        if let Some(before) = self.pane_diff_baselines.remove(&pane_id) {
            let rows = compute_line_diff(&before, &current);
            let added = rows.iter().filter(|r| matches!(r, DiffRow::Added(_))).count();
            let removed = rows.iter().filter(|r| matches!(r, DiffRow::Removed(_))).count();
            self.close_overlays();
            self.diff_modal = Some(DiffModalState {
                title: "Diff Antes / Después".to_owned(),
                rows,
                added,
                removed,
                scroll_offset: 0,
            });
            cx.notify();
            return;
        }

        if current.is_empty() {
            self.show_toast("Ejecuta un comando primero para guardar referencia".to_owned(), cx);
            return;
        }
        self.pane_diff_baselines.insert(pane_id, current);
        self.show_toast(
            "Referencia guardada · ejecuta el 2º comando y pulsa Ctrl+Shift+D".to_owned(),
            cx,
        );
    }

    pub fn clear_pane_diff_baseline(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        if self.pane_diff_baselines.remove(&pane_id).is_some() {
            cx.notify();
        }
    }

    /// Compares the last command block of two splits in the active tab using the standard `-`/`+` diff modal.
    pub fn toggle_split_diff(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if tab.root.leaf_count() < 2 {
            self.show_toast("Divide el panel (Ctrl+Shift+O) para Split Diff".to_owned(), cx);
            return;
        }
        if tab.zoomed {
            self.show_toast("Restaura los splits para usar Split Diff".to_owned(), cx);
            return;
        }
        let left_id = tab.root.first_leaf();
        let mut right_id = if tab.focused_pane != left_id {
            Some(tab.focused_pane)
        } else {
            None
        };
        if right_id.is_none() {
            tab.root.for_each_leaf(&mut |id| {
                if right_id.is_none() && id != left_id {
                    right_id = Some(id);
                }
            });
        }
        let Some(right_id) = right_id else {
            return;
        };

        let left_lines: Vec<String> = self
            .panes
            .get(&left_id)
            .map(|s| s.capture_last_command_block().lines().map(str::to_owned).collect())
            .unwrap_or_default();
        let right_lines: Vec<String> = self
            .panes
            .get(&right_id)
            .map(|s| s.capture_last_command_block().lines().map(str::to_owned).collect())
            .unwrap_or_default();

        if left_lines.is_empty() && right_lines.is_empty() {
            self.show_toast("Ejecuta un comando en los paneles para comparar".to_owned(), cx);
            return;
        }

        let left_title = self
            .snapshots
            .get(&left_id)
            .map(|s| s.title.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "Panel 1".to_owned());
        let right_title = self
            .snapshots
            .get(&right_id)
            .map(|s| s.title.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "Panel 2".to_owned());

        let rows = compute_line_diff(&left_lines, &right_lines);
        let added = rows.iter().filter(|r| matches!(r, DiffRow::Added(_))).count();
        let removed = rows.iter().filter(|r| matches!(r, DiffRow::Removed(_))).count();
        self.close_overlays();
        self.diff_modal = Some(DiffModalState {
            title: format!("Split Diff  ({left_title} ↔ {right_title})"),
            rows,
            added,
            removed,
            scroll_offset: 0,
        });
        cx.notify();
    }

    /// Smart Diff shortcut (`Ctrl+Shift+D`): toggles Live Split Diff when 2+ unzoomed splits exist,
    /// or Before/After Diff on the active pane otherwise.
    pub fn toggle_diff_smart(&mut self, cx: &mut Context<Self>) {
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.root.leaf_count() >= 2 && !t.zoomed)
        {
            self.toggle_split_diff(cx);
        } else if let Some(id) = self.active_pane_id() {
            self.toggle_pane_diff_baseline(id, cx);
        }
    }

    pub fn open_search(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays();
        self.search = Some(SearchState::default());
        cx.notify();
    }

    pub fn toggle_palette(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.palette.is_some() {
            self.palette = None;
        } else {
            self.close_overlays();
            self.palette = Some(PaletteState::new(&self.config.keybindings));
        }
        cx.notify();
    }

    pub fn refresh_search(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        let mut new_snap = None;
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(state) = self.search.as_mut()
        {
            state.matches = session.search_all(&state.input.text);
            state.current = state.matches.len().saturating_sub(1);
            if let Some(m) = state.matches.get(state.current).copied() {
                new_snap = session.scroll_to_abs_row(m.abs_row);
            }
        }
        if let Some(snap) = new_snap {
            self.snapshots.insert(pane_id, snap);
        }
        cx.notify();
    }

    pub fn search_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        let mut new_snap = None;
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(state) = self.search.as_mut()
            && !state.matches.is_empty()
        {
            let len = state.matches.len();
            state.current = if forward {
                (state.current + 1) % len
            } else {
                (state.current + len - 1) % len
            };
            if let Some(m) = state.matches.get(state.current).copied() {
                new_snap = session.scroll_to_abs_row(m.abs_row);
            }
        }
        if let Some(snap) = new_snap {
            self.snapshots.insert(pane_id, snap);
        }
        cx.notify();
    }

    pub fn close_pane(&mut self, pane_id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(&(gw_id, tmux_pane_id)) = self.tmux_pane_map.get(&pane_id) {
            self.send_tmux_cmd(
                gw_id,
                &format!("kill-pane -t %{tmux_pane_id}\n"),
                TmuxPendingCmd::Ignore,
            );
            return;
        }
        if self.tmux_gateways.contains_key(&pane_id) {
            self.send_tmux_cmd(pane_id, "detach-client\n", TmuxPendingCmd::Ignore);
            self.teardown_tmux_gateway(pane_id, None, cx);
        }
        if self.config.window.confirm_close_running
            && self
                .panes
                .get(&pane_id)
                .is_some_and(PtySession::has_running_child)
        {
            self.pending_close = Some(PendingClose::Pane(pane_id));
            cx.notify();
            return;
        }
        self.force_close_pane(pane_id, window, cx);
    }

    fn force_close_pane(&mut self, pane_id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        self.cleanup_pane(pane_id);

        let Some(tab_idx) = self
            .tabs
            .iter()
            .position(|t| t.root.contains(pane_id))
        else {
            return;
        };

        let old_tab = self.tabs.remove(tab_idx);
        if let Some(new_root) = old_tab.root.remove(pane_id) {
            let focused_changed = old_tab.focused_pane == pane_id;
            let next_focus = if focused_changed {
                new_root.first_leaf()
            } else {
                old_tab.focused_pane
            };
            let has_splits = matches!(new_root, PaneNode::Split { .. });
            self.tabs.insert(
                tab_idx,
                Tab {
                    id: old_tab.id,
                    root: new_root,
                    focused_pane: next_focus,
                    zoomed: old_tab.zoomed && has_splits,
                    is_working: old_tab.is_working,
                    needs_attention: old_tab.needs_attention,
                    custom_title: old_tab.custom_title,
                    group_id: old_tab.group_id,
                },
            );
            if focused_changed && tab_idx == self.active_tab && self.search.is_some() {
                self.refresh_search(cx);
            }
            self.commit_layout_change(window, cx);
        } else {
            let removed_active = tab_idx == self.active_tab;
            if tab_idx < self.active_tab {
                self.active_tab -= 1;
            }
            self.finalize_after_tab_removal(removed_active, window, cx);
        }
    }

    pub fn close_tab(&mut self, tab_idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        if self.config.window.confirm_close_running {
            let mut has_active = false;
            self.tabs[tab_idx].root.for_each_leaf(&mut |id| {
                if !has_active
                    && self
                        .panes
                        .get(&id)
                        .is_some_and(PtySession::has_running_child)
                {
                    has_active = true;
                }
            });
            if has_active {
                self.pending_close = Some(PendingClose::Tab(tab_idx));
                cx.notify();
                return;
            }
        }
        self.force_close_tab(tab_idx, window, cx);
    }

    fn force_close_tab(&mut self, tab_idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let removed = self.tabs.remove(tab_idx);
        self.cleanup_tab_panes(&removed);
        let removed_active = tab_idx == self.active_tab;
        if tab_idx < self.active_tab {
            self.active_tab -= 1;
        }
        self.finalize_after_tab_removal(removed_active, window, cx);
    }

    fn confirm_pending_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(pending) = self.pending_close.take() else {
            return;
        };
        match pending {
            PendingClose::Pane(id) => self.force_close_pane(id, window, cx),
            PendingClose::Tab(idx) => self.force_close_tab(idx, window, cx),
            PendingClose::Group(gid) => self.force_close_tab_group(gid, window, cx),
        }
    }

    pub fn clear_pane(&self, pane_id: PaneId) {
        if let Some(session) = self.panes.get(&pane_id) {
            session.clear_screen();
        }
    }

    /// Writes `bytes` to the active pane, or to all broadcast targets when Broadcast is active.
    fn write_to_active_targets(&self, bytes: &[u8]) {
        match self.broadcast {
            BroadcastMode::Off => {
                if let Some(id) = self.active_pane_id()
                    && let Some(session) = self.panes.get(&id)
                {
                    session.write_input(bytes);
                }
            }
            BroadcastMode::Tab | BroadcastMode::Group(_) | BroadcastMode::All => {
                for (&id, session) in &self.panes {
                    if self.is_pane_broadcast_target(id) {
                        session.write_input(bytes);
                    }
                }
            }
        }
    }

    fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        self.set_theme_index((self.theme_idx + 1) % THEMES.len(), cx);
    }

    pub fn reload_config(&mut self, window: &Window, cx: &mut Context<Self>) {
        let cfg = EddaConfig::load_or_create();
        self.theme_idx = Theme::index_by_name(&cfg.theme);
        self.font_family = cfg.font.family.clone().into();
        self.font_size = cfg.font.size;
        let control_enabled = cfg.control.enabled;
        self.config = cfg;
        if control_enabled {
            self.start_control_server(cx);
        } else {
            self.control_server = None;
        }
        self.update_cell_width(cx);
        self.commit_layout_change(window, cx);
    }

    pub fn adjust_font_size(&mut self, delta_pt: f32, window: &Window, cx: &mut Context<Self>) {
        let next = (self.font_size + delta_pt).clamp(8.0, 36.0);
        if (next - self.font_size).abs() > f32::EPSILON {
            self.set_font_size(next, window, cx);
        }
    }

    fn set_font_size(&mut self, size: f32, window: &Window, cx: &mut Context<Self>) {
        self.font_size = size.clamp(8.0, 36.0);
        self.update_cell_width(cx);
        self.commit_layout_change(window, cx);
    }

    fn focus_direction(&mut self, dir: Direction, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && !tab.zoomed
            && let Some(next) = tab.root.navigate(tab.focused_pane, dir)
        {
            tab.focused_pane = next;
            if self.live_filter.as_ref().is_some_and(|f| f.pane_id != next) {
                self.live_filter = None;
            }
            if self.search.is_some() {
                self.refresh_search(cx);
            }
        }
    }

    fn refresh_visible_snapshots(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let panes = &self.panes;
        let snapshots = &mut self.snapshots;
        let mut refresh_one = |id: PaneId| {
            if let Some(session) = panes.get(&id) {
                snapshots.insert(id, session.snapshot());
            }
        };
        if tab.zoomed {
            refresh_one(tab.focused_pane);
        } else {
            tab.root.for_each_leaf(&mut refresh_one);
        }
    }

    /// Writes pasted text using Bracketed Paste when enabled, respecting Broadcast mode.
    fn write_paste_to_active_targets(&self, text: &str) {
        match self.broadcast {
            BroadcastMode::Off => {
                if let Some(id) = self.active_pane_id()
                    && let Some(session) = self.panes.get(&id)
                {
                    session.write_paste(text);
                }
            }
            BroadcastMode::Tab | BroadcastMode::Group(_) | BroadcastMode::All => {
                for (&id, session) in &self.panes {
                    if self.is_pane_broadcast_target(id) {
                        session.write_paste(text);
                    }
                }
            }
        }
    }

    /// Publishes ready snapshots ONLY for panes currently visible in the active tab,
    /// updates Agent Radar activity states (`is_working` / `needs_attention`), syncs OSC 52
    /// clipboard payloads, fires optional long-command desktop notifications, and expires toasts.
    /// Returns `(published_any, still_pending_coalesce, radar_or_toast_active)`.
    fn publish_ready_snapshots(&mut self, cx: &mut Context<Self>) -> (bool, bool, bool) {
        let mut published = false;
        let mut still_pending = false;
        let mut any_working = false;

        if self.process_tmux_events(cx) {
            published = true;
        }

        if let Some((_, expires)) = &self.toast
            && Instant::now() >= *expires
        {
            self.toast = None;
            published = true;
        }

        let notify_threshold = self.config.terminal.notify_long_command_secs;
        let mut pending_notifications: Vec<(String, u64)> = Vec::new();
        let mut osc52_payload: Option<String> = None;

        for (tab_idx, tab) in self.tabs.iter_mut().enumerate() {
            let mut tab_working = false;
            let was_attention = tab.needs_attention;
            let mut tab_attention = tab.needs_attention;
            let mut max_work_secs = 0u64;
            let active_tab = self.active_tab;
            let panes = &self.panes;
            tab.root.for_each_leaf(&mut |pane_id| {
                if let Some(session) = panes.get(&pane_id) {
                    if let Some(clip) = session.take_osc52_clipboard() {
                        osc52_payload = Some(clip);
                    }
                    if session.take_bell() && tab_idx != active_tab {
                        tab_attention = true;
                    }
                    match session.activity_state() {
                        PaneActivity::Working => {
                            tab_working = true;
                            any_working = true;
                        }
                        PaneActivity::NeedsAttention => {
                            if tab_idx != active_tab {
                                tab_attention = true;
                                max_work_secs =
                                    max_work_secs.max(session.last_work_duration_secs());
                            } else {
                                session.acknowledge_attention();
                            }
                        }
                        PaneActivity::Idle => {}
                    }
                }
            });
            if tab_idx == active_tab {
                tab_attention = false;
            }
            if !was_attention
                && tab_attention
                && notify_threshold > 0
                && max_work_secs >= notify_threshold
            {
                let label = tab
                    .custom_title
                    .clone()
                    .or_else(|| {
                        self.snapshots
                            .get(&tab.focused_pane)
                            .map(|s| s.title.clone())
                    })
                    .unwrap_or_else(|| "Edda".to_owned());
                pending_notifications.push((label, max_work_secs));
            }
            if tab.is_working != tab_working || tab.needs_attention != tab_attention {
                tab.is_working = tab_working;
                tab.needs_attention = tab_attention;
                published = true;
            }
        }

        if let Some(clip) = osc52_payload {
            cx.write_to_clipboard(ClipboardItem::new_string(clip));
        }
        for (label, secs) in pending_notifications {
            send_desktop_notification("Edda", &format!("Pestaña «{label}» terminó ({secs}s)"));
        }

        let filter_pane_id = self
            .live_filter
            .as_ref()
            .filter(|f| !f.input.text.trim().is_empty())
            .map(|f| f.pane_id);
        let mut filter_pane_updated = false;
        if self.mission_control.is_some() {
            // Mission Control renders live previews of every pane across all tabs.
            for (&id, session) in &self.panes {
                if let Some(snap) = session.take_ready_snapshot() {
                    self.snapshots.insert(id, snap);
                    published = true;
                } else if session.is_dirty() {
                    still_pending = true;
                }
            }
        } else if let Some(tab) = self.tabs.get(self.active_tab) {
            let panes = &self.panes;
            let snapshots = &mut self.snapshots;
            let mut publish_one = |id: PaneId| {
                if let Some(session) = panes.get(&id) {
                    if let Some(snap) = session.take_ready_snapshot() {
                        snapshots.insert(id, snap);
                        if filter_pane_id == Some(id) {
                            filter_pane_updated = true;
                        }
                        published = true;
                    } else if session.is_dirty() {
                        still_pending = true;
                    }
                }
            };
            if tab.zoomed {
                publish_one(tab.focused_pane);
            } else {
                tab.root.for_each_leaf(&mut publish_one);
            }
        }

        if filter_pane_updated
            && let Some(filter) = self.live_filter.as_mut()
            && !filter.regex_error
            && let Some(session) = self.panes.get(&filter.pane_id)
        {
            let (lines, total) = session.filter_lines(
                &filter.input.text,
                filter.compiled_regex.as_ref(),
                LIVE_FILTER_MAX_LINES,
            );
            filter.matched_lines = lines;
            filter.total_lines = total;
            let viewport_rows = self
                .snapshots
                .get(&filter.pane_id)
                .map_or(40, |s| s.lines.len().max(1));
            let max_offset = filter.matched_lines.len().saturating_sub(viewport_rows);
            filter.scroll_offset = filter.scroll_offset.min(max_offset);
        }

        if published && let Some(srv) = &self.control_server {
            srv.notify_state_changed();
            self.publish_pane_status_events();
        }
        (published, still_pending, any_working || self.toast.is_some())
    }

    fn publish_pane_status_events(&mut self) {
        if self.control_server.is_none() {
            return;
        }
        let mut updates: Vec<(PaneId, &'static str, String)> = Vec::new();
        for tab in &self.tabs {
            let mut leaf_ids = Vec::new();
            tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));
            for pane_id in leaf_ids {
                if !self.can_read_pane(pane_id) {
                    continue;
                }
                let snap = self.snapshots.get(&pane_id);
                let status_str = self.panes.get(&pane_id).map_or("idle", |s| {
                    match s.live_status(snap, tab.needs_attention) {
                        crate::pty::PaneLiveStatus::Working { .. } => "working",
                        crate::pty::PaneLiveStatus::NeedsInput { .. } => "needs_input",
                        crate::pty::PaneLiveStatus::Failed { .. } => "failed",
                        crate::pty::PaneLiveStatus::Done => "done",
                        crate::pty::PaneLiveStatus::Idle => "idle",
                    }
                });
                if self.last_published_status.get(&pane_id).copied() != Some(status_str) {
                    let title = tab
                        .custom_title
                        .clone()
                        .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                        .unwrap_or_else(|| "shell".to_owned());
                    updates.push((pane_id, status_str, title));
                }
            }
        }
        if updates.is_empty() {
            return;
        }
        for (pane_id, status_str, title) in updates {
            self.last_published_status.insert(pane_id, status_str);
            if let Some(srv) = &self.control_server {
                let topic = format!("pane.{status_str}");
                srv.publish_event(
                    &topic,
                    serde_json::json!({
                        "pane_id": pane_id.0,
                        "status": status_str,
                        "title": title,
                    }),
                );
            }
        }
    }

    fn sync_pane_sizes(&mut self, window: &Window) -> bool {
        let vp = window.viewport_size();
        let vp_w = f32::from(vp.width);
        let vp_h = f32::from(vp.height);
        let is_max = window.is_maximized();
        let sync_key = (self.layout_version, vp_w.to_bits(), vp_h.to_bits(), is_max);
        if self.last_synced_layout == Some(sync_key) {
            return false;
        }
        self.last_synced_layout = Some(sync_key);

        let border = if is_max { 0.0 } else { 1.0 };
        let avail_w = (vp_w - border * 2.0).max(200.0);
        let avail_h = (vp_h - TITLEBAR_HEIGHT - border * 2.0).max(100.0);
        let pad_x = self.config.window.padding_x;
        let pad_y = self.config.window.padding_y;
        let cell_w = self.cell_width_px();
        let cell_h = self.line_height_px();

        if !self.tmux_gateways.is_empty() {
            let client_cols = ((avail_w - pad_x * 2.0) / cell_w).floor().max(20.0) as u16;
            let client_rows = ((avail_h - pad_y * 2.0) / cell_h).floor().max(6.0) as u16;
            if self.last_tmux_client_size != (client_cols, client_rows) {
                self.last_tmux_client_size = (client_cols, client_rows);
                let gws: Vec<PaneId> = self.tmux_gateways.keys().copied().collect();
                for gw_id in gws {
                    self.send_tmux_cmd(
                        gw_id,
                        &format!("refresh-client -C {client_cols}x{client_rows}\n"),
                        TmuxPendingCmd::Ignore,
                    );
                }
            }
        }

        let Some(tab) = self.tabs.get(self.active_tab) else {
            return false;
        };

        self.pane_rects.clear();
        self.split_rects.clear();
        if tab.zoomed {
            resize_leaf_into(
                tab.focused_pane,
                border,
                TITLEBAR_HEIGHT + border,
                avail_w,
                avail_h,
                &mut self.pane_rects,
                &mut self.panes,
                pad_x,
                pad_y,
                cell_w,
                cell_h,
            )
        } else {
            resize_node_into(
                &tab.root,
                border,
                TITLEBAR_HEIGHT + border,
                avail_w,
                avail_h,
                &mut self.pane_rects,
                &mut self.split_rects,
                &mut self.panes,
                pad_x,
                pad_y,
                cell_w,
                cell_h,
            )
        }
    }

    pub fn point_to_cell(&self, pane_id: PaneId, pos: Point<Pixels>) -> Option<(usize, usize)> {
        self.point_to_cell_mode(pane_id, pos, true)
    }

    /// Maps a click point to the exact cell under the cursor (flooring `col` so double-clicking
    /// the right half of a word's last character still hits that character).
    pub fn point_to_cell_click(
        &self,
        pane_id: PaneId,
        pos: Point<Pixels>,
    ) -> Option<(usize, usize)> {
        self.point_to_cell_mode(pane_id, pos, false)
    }

    fn point_to_cell_mode(
        &self,
        pane_id: PaneId,
        pos: Point<Pixels>,
        round_col: bool,
    ) -> Option<(usize, usize)> {
        let max_row = self
            .snapshots
            .get(&pane_id)
            .map(|s| s.lines.len().saturating_sub(1))
            .unwrap_or(0);

        let painted = self.painted_layouts.borrow();
        if let Some(layout) = painted.get(&pane_id)
            && let Some(row) = layout.row_at_y(f32::from(pos.y))
        {
            let cell_w = layout.cell_w.unwrap_or_else(|| self.cell_width_px()).max(4.0);
            let rel_x = (f32::from(pos.x) - layout.origin_x).max(0.0);
            let col = if round_col {
                (rel_x / cell_w).round() as usize
            } else {
                (rel_x / cell_w).floor() as usize
            };
            return Some((row.min(max_row), col));
        }
        drop(painted);

        let &(px_x, px_y, _, _) = self.pane_rects.get(&pane_id)?;
        let cell_w = self.cell_width_px();
        let cell_h = self.line_height_px();
        let rel_x = (f32::from(pos.x) - px_x - self.config.window.padding_x).max(0.0);
        let rel_y = (f32::from(pos.y) - px_y - self.config.window.padding_y).max(0.0);
        let col = if round_col {
            (rel_x / cell_w).round() as usize
        } else {
            (rel_x / cell_w).floor() as usize
        };
        let row = ((rel_y / cell_h).floor() as usize).min(max_row);
        Some((row, col))
    }

    pub fn selected_text(&self) -> Option<String> {
        let sel = self.selection?;
        let snap = self.snapshots.get(&sel.pane_id)?;
        sel.extract_text(snap)
    }

    pub fn commit_primary_selection(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.selected_text() {
            self.last_primary = Some(text.clone());
            cx.write_to_primary(ClipboardItem::new_string(text));
        }
    }

    pub fn copy_selection_to_clipboard(&mut self, cx: &mut Context<Self>) -> bool {
        if let Some(text) = self.selected_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
            self.last_primary = Some(text.clone());
            cx.write_to_primary(ClipboardItem::new_string(text));
            self.selection = None;
            return true;
        }
        false
    }

    fn paste_text_to_pane(&self, pane_id: PaneId, text: &str) {
        if self.is_pane_broadcast_target(pane_id) {
            self.write_paste_to_active_targets(text);
        } else if let Some(session) = self.panes.get(&pane_id) {
            session.write_paste(text);
        }
    }

    pub fn paste_primary(&self, pane_id: PaneId, cx: &mut Context<Self>) {
        let text = cx
            .read_from_primary()
            .and_then(|item| item.text())
            .filter(|s| !s.is_empty())
            .or_else(|| self.last_primary.clone())
            .or_else(|| cx.read_from_clipboard().and_then(|item| item.text()));
        if let Some(text) = text {
            self.paste_text_to_pane(pane_id, &text);
        }
    }

    pub fn paste_clipboard(&self, pane_id: PaneId, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
        {
            self.paste_text_to_pane(pane_id, &text);
        }
    }

    /// Pastes from clipboard after running Secret Shield redaction (works for any clipboard source).
    pub fn paste_redacted(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
            && !text.is_empty()
        {
            let (redacted, count) = redact_secrets(&text);
            self.paste_text_to_pane(pane_id, &redacted);
            let msg = if count > 0 {
                format!("Pegado · {count} secreto(s) redactado(s)")
            } else {
                "Pegado (sin secretos detectados)".to_owned()
            };
            self.show_toast(msg, cx);
        }
    }

    fn handle_tab_rename_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
        let Some((target, mut input)) = self.renaming.take() else {
            return false;
        };
        match event.keystroke.key.as_str() {
            "escape" => {
                cx.notify();
                true
            }
            "enter" => {
                self.renaming = Some((target, input));
                self.commit_rename(cx);
                true
            }
            _ => {
                let outcome = input.handle_key(event, cx);
                self.renaming = Some((target, input));
                if outcome.is_handled() {
                    cx.notify();
                }
                true
            }
        }
    }

    fn handle_search_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
        if self.search.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        match ks.key.as_str() {
            "escape" => {
                self.search = None;
                cx.notify();
                return true;
            }
            "enter" => {
                self.search_step(!ks.modifiers.shift, cx);
                return true;
            }
            _ => {}
        }
        let outcome = self
            .search
            .as_mut()
            .map_or(TextInputOutcome::Ignored, |st| st.input.handle_key(event, cx));
        match outcome {
            TextInputOutcome::TextChanged => {
                self.refresh_search(cx);
                true
            }
            TextInputOutcome::Updated => {
                cx.notify();
                true
            }
            TextInputOutcome::Ignored => false,
        }
    }

    fn handle_palette_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.palette.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        match ks.key.as_str() {
            "escape" => {
                self.palette = None;
                cx.notify();
                return true;
            }
            "up" => {
                if let Some(st) = self.palette.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.palette.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" => {
                if let Some(st) = self.palette.take() {
                    if let Some(action) = st.selected_action() {
                        execute_action(self, action, window, cx);
                    } else {
                        cx.notify();
                    }
                }
                return true;
            }
            _ => {}
        }
        if let Some(st) = self.palette.as_mut() {
            match st.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    st.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    pub fn open_history(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays();
        self.history = Some(HistoryOverlayState::open());
        cx.notify();
    }

    pub fn apply_history_command(
        &mut self,
        cmd: &str,
        execute: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.history = None;
        if let Some(id) = self.active_pane_id() {
            self.paste_text_to_pane(id, cmd);
            if execute {
                self.write_to_active_targets(b"\r");
            }
        }
        window.focus(&self.focus, cx);
        cx.notify();
    }

    fn handle_history_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.history.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "p" | "k" => {
                    if let Some(st) = self.history.as_mut()
                        && st.move_selection(-1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "n" | "j" | "r" => {
                    if let Some(st) = self.history.as_mut()
                        && st.move_selection(1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "g" => {
                    self.history = None;
                    cx.notify();
                    return true;
                }
                "c" if self
                    .history
                    .as_ref()
                    .is_none_or(|st| st.input.selection_chars().is_none()) =>
                {
                    self.history = None;
                    cx.notify();
                    return true;
                }
                _ => {}
            }
        }

        match ks.key.as_str() {
            "escape" => {
                self.history = None;
                cx.notify();
                return true;
            }
            "up" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "pageup" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(-8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "pagedown" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" | "tab" => {
                let execute = ks.key == "enter" && ks.modifiers.control;
                let cmd = self
                    .history
                    .as_ref()
                    .and_then(|st| st.selected_command().map(str::to_owned));
                if let Some(cmd) = cmd {
                    self.apply_history_command(&cmd, execute, window, cx);
                } else {
                    self.history = None;
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }

        if let Some(st) = self.history.as_mut() {
            match st.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    st.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    fn finish_tui_mouse_up(&mut self, event: &MouseUpEvent) {
        if let Some((pane_id, btn)) = self.tui_mouse_down.take()
            && let Some(session) = self.panes.get(&pane_id)
            && let Some((row, col)) = self.point_to_cell_click(pane_id, event.position)
        {
            session.send_mouse_event(
                btn,
                col,
                row,
                false,
                false,
                event.modifiers.shift,
                event.modifiers.alt,
                event.modifiers.control,
            );
        }
    }

    fn handle_mission_control_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.mission_control.is_none() {
            return false;
        }

        let key = event.keystroke.key.as_str();

        // Live interactive PTY passthrough inside Mission Control.
        let live_pane = self
            .mission_control
            .as_ref()
            .and_then(|mc| mc.interactive_pane)
            .filter(|pid| self.panes.contains_key(pid));
        if let Some(pane_id) = live_pane {
            if matches_shortcut(event, &self.config.keybindings.mission_control) {
                self.mission_control = None;
                window.focus(&self.focus, cx);
                cx.notify();
                return true;
            }
            if key == "escape" {
                if event.keystroke.modifiers.shift {
                    if let Some(session) = self.panes.get(&pane_id) {
                        session.write_input(b"\x1b");
                    }
                } else if let Some(mc) = self.mission_control.as_mut() {
                    mc.exit_live();
                }
                cx.notify();
                return true;
            }
            if matches_shortcut(event, &self.config.keybindings.paste) {
                self.paste_clipboard(pane_id, cx);
                return true;
            }
            if matches_shortcut(event, &self.config.keybindings.paste_redacted) {
                self.paste_redacted(pane_id, cx);
                return true;
            }
            if let Some(bytes) = key_event_to_bytes(event) {
                if self.panes.get(&pane_id).is_some_and(PtySession::is_exited) {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.exit_live();
                    }
                    self.close_pane(pane_id, window, cx);
                } else if let Some(session) = self.panes.get(&pane_id) {
                    session.write_input(&bytes);
                }
                cx.notify();
            }
            return true;
        }

        let replying = self
            .mission_control
            .as_ref()
            .and_then(|mc| mc.replying_pane);

        if let Some(target_pane) = replying {
            match key {
                "escape" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.replying_pane = None;
                        mc.reply_input.clear();
                    }
                    cx.notify();
                    return true;
                }
                "enter" => {
                    let text = self
                        .mission_control
                        .as_mut()
                        .map(|mc| {
                            mc.replying_pane = None;
                            std::mem::take(&mut mc.reply_input.text)
                        })
                        .unwrap_or_default();
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.reply_input.clear();
                    }
                    if let Some(session) = self.panes.get(&target_pane) {
                        let mut payload = text.into_bytes();
                        payload.push(b'\r');
                        session.write_input(&payload);
                    }
                    cx.notify();
                    return true;
                }
                _ => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        match mc.reply_input.handle_key(event, cx) {
                            TextInputOutcome::TextChanged | TextInputOutcome::Updated => {
                                cx.notify();
                            }
                            TextInputOutcome::Ignored => {}
                        }
                    }
                    return true;
                }
            }
        }

        let t = self.theme();
        let (cards, _) = match self.mission_control.as_ref() {
            Some(mc) => collect_mission_cards_with_counts(self, mc, t),
            None => return false,
        };
        let total = cards.len();

        let in_broadcast = self
            .mission_control
            .as_ref()
            .is_some_and(|mc| mc.broadcast_mode);
        if in_broadcast {
            match key {
                "escape" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.broadcast_mode = false;
                        mc.broadcast_input.clear();
                    }
                    cx.notify();
                    return true;
                }
                "enter" => {
                    let text = self
                        .mission_control
                        .as_mut()
                        .map(|mc| {
                            mc.broadcast_mode = false;
                            std::mem::take(&mut mc.broadcast_input.text)
                        })
                        .unwrap_or_default();
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.broadcast_input.clear();
                    }
                    let mut payload = text.into_bytes();
                    payload.push(b'\r');
                    let mut sent = 0usize;
                    for card in &cards {
                        if let Some(session) = self.panes.get(&card.pane_id) {
                            session.write_input(&payload);
                            sent += 1;
                        }
                    }
                    if sent > 0 {
                        self.show_toast(format!("Broadcast enviado a {sent} panel(es)"), cx);
                    }
                    return true;
                }
                _ => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        match mc.broadcast_input.handle_key(event, cx) {
                            TextInputOutcome::TextChanged | TextInputOutcome::Updated => {
                                cx.notify();
                            }
                            TextInputOutcome::Ignored => {}
                        }
                    }
                    return true;
                }
            }
        }

        if matches_shortcut(event, &self.config.keybindings.mission_control) {
            self.mission_control = None;
            window.focus(&self.focus, cx);
            cx.notify();
            return true;
        }

        if key == "escape" {
            if let Some(mc) = self.mission_control.as_mut() {
                if mc.card_menu.take().is_some() {
                    cx.notify();
                    return true;
                }
                if mc.filter_focused {
                    mc.filter_focused = false;
                    cx.notify();
                    return true;
                }
            }
            self.mission_control = None;
            window.focus(&self.focus, cx);
            cx.notify();
            return true;
        }

        let density = self
            .mission_control
            .as_ref()
            .map_or(Default::default(), |mc| mc.density);
        let cols = adaptive_grid_cols(total, density) as isize;
        match key {
            "left" => {
                if let Some(mc) = self.mission_control.as_mut()
                    && mc.move_selection(-1, total)
                {
                    cx.notify();
                }
                return true;
            }
            "right" => {
                if let Some(mc) = self.mission_control.as_mut()
                    && mc.move_selection(1, total)
                {
                    cx.notify();
                }
                return true;
            }
            "tab" => {
                let delta = if event.keystroke.modifiers.shift { -1 } else { 1 };
                if let Some(mc) = self.mission_control.as_mut()
                    && mc.move_selection(delta, total)
                {
                    cx.notify();
                }
                return true;
            }
            "up" => {
                if let Some(mc) = self.mission_control.as_mut()
                    && mc.move_selection(-cols, total)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(mc) = self.mission_control.as_mut()
                    && mc.move_selection(cols, total)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" => {
                let sel = self
                    .mission_control
                    .as_ref()
                    .map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel) {
                    let tab_idx = card.tab_idx;
                    let pane_id = card.pane_id;
                    self.mission_control = None;
                    self.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                }
                return true;
            }
            _ => {}
        }

        // Alt+0..5 quick status filters inside Mission Control.
        if event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.platform
        {
            let target = match key {
                "0" => Some(StatusFilter::All),
                "1" => Some(StatusFilter::Working),
                "2" => Some(StatusFilter::NeedsInput),
                "3" => Some(StatusFilter::Failed),
                "4" => Some(StatusFilter::Done),
                "5" => Some(StatusFilter::Shared),
                "6" => Some(StatusFilter::Proposals),
                _ => None,
            };
            if let Some(sf) = target {
                if let Some(mc) = self.mission_control.as_mut() {
                    if sf == StatusFilter::All {
                        mc.status_filter = StatusFilter::All;
                    } else {
                        mc.status_filter.toggle(sf);
                    }
                    mc.reset_view();
                    cx.notify();
                }
                return true;
            }
        }

        let filter_focused = self
            .mission_control
            .as_ref()
            .is_some_and(|mc| mc.filter_focused);

        // Grid-mode single-key shortcuts (only when filter input is NOT focused).
        if !filter_focused
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.platform
        {
            let key_char = event.keystroke.key_char.as_deref();
            if key == "?" || key_char == Some("?") {
                if let Some(mc) = self.mission_control.as_mut() {
                    mc.show_shortcuts = !mc.show_shortcuts;
                    cx.notify();
                }
                return true;
            }
            if key == "/" || key_char == Some("/") {
                if let Some(mc) = self.mission_control.as_mut() {
                    mc.filter_focused = true;
                    mc.card_menu = None;
                    cx.notify();
                }
                return true;
            }
            if key == "i" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel)
                    && let Some(mc) = self.mission_control.as_mut()
                {
                    mc.enter_live(card.pane_id);
                    cx.notify();
                }
                return true;
            }
            if key == "space" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel)
                    && let Some(mc) = self.mission_control.as_mut()
                {
                    mc.toggle_pin(card.pane_id);
                    cx.notify();
                }
                return true;
            }
            if key == "f" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                let fallback = cards.get(sel).map(|c| c.pane_id);
                if let Some(mc) = self.mission_control.as_mut() {
                    mc.toggle_focus_mode(fallback);
                    cx.notify();
                }
                return true;
            }
            if key.len() == 1
                && let Some(d) = key.chars().next().and_then(|c| c.to_digit(10))
                && d >= 1
                && let Some(card) = cards.get((d - 1) as usize)
            {
                let tab_idx = card.tab_idx;
                let pane_id = card.pane_id;
                self.mission_control = None;
                self.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                return true;
            }
        }

        // Control shortcuts inside Mission Control.
        if event.keystroke.modifiers.control && !event.keystroke.modifiers.alt {
            let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
            match key {
                "f" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.filter_focused = true;
                        mc.card_menu = None;
                        cx.notify();
                    }
                    return true;
                }
                "r" => {
                    if let Some(card) = cards.get(sel)
                        && let Some(mc) = self.mission_control.as_mut()
                    {
                        mc.broadcast_mode = false;
                        mc.replying_pane = Some(card.pane_id);
                        mc.reply_input.clear();
                        cx.notify();
                    }
                    return true;
                }
                "b" => {
                    if total > 0
                        && let Some(mc) = self.mission_control.as_mut()
                    {
                        mc.broadcast_mode = true;
                        mc.replying_pane = None;
                        mc.broadcast_input.clear();
                        cx.notify();
                    }
                    return true;
                }
                "s" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.sort_mode.toggle();
                        mc.reset_view();
                        cx.notify();
                    }
                    return true;
                }
                "g" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.density.toggle();
                        mc.reset_view();
                        cx.notify();
                    }
                    return true;
                }
                "n" => {
                    let gf = self.mission_control.as_ref().and_then(|mc| mc.group_filter);
                    if let Some(gid) = gf {
                        self.new_tab_in_group(gid, window, cx);
                    } else {
                        self.new_tab(window, cx);
                    }
                    cx.notify();
                    return true;
                }
                "w" => {
                    if let Some(card) = cards.get(sel) {
                        self.close_pane(card.pane_id, window, cx);
                    }
                    return true;
                }
                "l" => {
                    if let Some(card) = cards.get(sel) {
                        self.copy_pane_for_llm(card.pane_id, cx);
                    }
                    return true;
                }
                "d" => {
                    if let Some(card) = cards.get(sel) {
                        self.toggle_pane_diff_baseline(card.pane_id, cx);
                    }
                    return true;
                }
                "m" => {
                    if let Some(card) = cards.get(sel) {
                        let next = next_grant_scope(card.grant_scope);
                        self.set_pane_grant(card.pane_id, next, None, cx);
                    }
                    return true;
                }
                "y" => {
                    if let Some(card) = cards.get(sel) {
                        if card.proposal.is_some() {
                            self.approve_pane_proposal(card.pane_id, cx);
                        } else if let Some(session) = self.panes.get(&card.pane_id) {
                            session.write_input(b"y\r");
                            self.show_toast(format!("Enviado 'y ↵' a {}", card.title), cx);
                        }
                    }
                    return true;
                }
                "x" => {
                    if let Some(card) = cards.get(sel)
                        && card.proposal.is_some()
                    {
                        self.reject_pane_proposal(card.pane_id, cx);
                    }
                    return true;
                }
                "k" => {
                    if let Some(card) = cards.get(sel)
                        && let Some(session) = self.panes.get(&card.pane_id)
                    {
                        session.write_input(b"\x03");
                        self.show_toast(format!("^C enviado a {}", card.title), cx);
                    }
                    return true;
                }
                _ => {}
            }
        }

        if filter_focused
            && let Some(mc) = self.mission_control.as_mut()
        {
            match mc.filter.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    mc.reset_view();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    fn handle_ssh_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.ssh_overlay.is_none() {
            return false;
        }
        let key = event.keystroke.key.as_str();
        if key == "escape" || matches_shortcut(event, &self.config.keybindings.ssh_connect) {
            self.ssh_overlay = None;
            window.focus(&self.focus, cx);
            cx.notify();
            return true;
        }
        if event.keystroke.modifiers.alt && key == "t" {
            if let Some(ssh) = self.ssh_overlay.as_mut() {
                ssh.auto_tmux = !ssh.auto_tmux;
                cx.notify();
            }
            return true;
        }
        match key {
            "up" => {
                if let Some(ssh) = self.ssh_overlay.as_mut()
                    && ssh.move_selection(-1)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(ssh) = self.ssh_overlay.as_mut()
                    && ssh.move_selection(1)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" => {
                let resolved = self
                    .ssh_overlay
                    .as_ref()
                    .and_then(|s| s.resolved_target().map(|t| (t, s.auto_tmux)));
                if let Some((target, auto_tmux)) = resolved {
                    self.connect_ssh_target(&target, auto_tmux, window, cx);
                }
                return true;
            }
            _ => {}
        }
        if let Some(ssh) = self.ssh_overlay.as_mut() {
            match ssh.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    ssh.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_close.is_some() {
            match event.keystroke.key.as_str() {
                "escape" => {
                    self.pending_close = None;
                    cx.notify();
                }
                "enter" => {
                    self.confirm_pending_close(window, cx);
                }
                _ => {}
            }
            return;
        }

        if self.handle_mission_control_key(event, window, cx) {
            return;
        }

        if self.handle_ssh_key(event, window, cx) {
            return;
        }

        if self.diff_modal.is_some() {
            if event.keystroke.key == "escape"
                || matches_shortcut(event, &self.config.keybindings.toggle_diff)
            {
                self.diff_modal = None;
                cx.notify();
                return;
            }
            if let Some(diff) = self.diff_modal.as_mut() {
                let moved = match event.keystroke.key.as_str() {
                    "up" | "k" => diff.scroll_by(-1),
                    "down" | "j" => diff.scroll_by(1),
                    "pageup" => diff.scroll_by(-(DIFF_MODAL_VISIBLE_ROWS as isize / 2)),
                    "pagedown" => diff.scroll_by(DIFF_MODAL_VISIBLE_ROWS as isize / 2),
                    "home" => {
                        let was = diff.scroll_offset;
                        diff.scroll_offset = 0;
                        was != 0
                    }
                    "end" => {
                        let max = diff.max_scroll();
                        let was = diff.scroll_offset;
                        diff.scroll_offset = max;
                        was != max
                    }
                    _ => false,
                };
                if moved {
                    cx.notify();
                }
            }
            return;
        }

        if self.context_menu.is_some() {
            self.context_menu = None;
            cx.notify();
            if event.keystroke.key == "escape" {
                return;
            }
        }

        if self.handle_tab_rename_key(event, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.command_palette) {
            self.toggle_palette(cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.mission_control) {
            self.toggle_mission_control(cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.ssh_connect) {
            self.open_ssh_overlay(cx);
            return;
        }

        if self.handle_palette_key(event, window, cx) {
            return;
        }

        if self.handle_history_key(event, window, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.history_search) {
            let in_alt_screen = self
                .active_pane_id()
                .and_then(|id| self.panes.get(&id))
                .is_some_and(PtySession::alt_screen_active);
            if !in_alt_screen {
                self.open_history(cx);
                return;
            }
        }

        if matches_shortcut(event, &self.config.keybindings.rename_tab) {
            let in_alt_screen = self
                .active_pane_id()
                .and_then(|id| self.panes.get(&id))
                .is_some_and(PtySession::alt_screen_active);
            if !in_alt_screen {
                self.start_tab_rename(self.active_tab, cx);
                return;
            }
        }

        if matches_shortcut(event, &self.config.keybindings.live_filter) {
            self.open_live_filter(cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.toggle_diff) {
            self.toggle_diff_smart(cx);
            return;
        }

        if self.handle_live_filter_key(event, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.search) {
            self.open_search(cx);
            return;
        }

        if self.handle_search_key(event, cx) {
            return;
        }

        if let Some(action) = resolve_shortcut(event, &self.config.keybindings) {
            match action {
                ShortcutAction::NewWindow => cx.defer(crate::open_window),
                ShortcutAction::NewTab => self.new_tab(window, cx),
                ShortcutAction::ClosePane => {
                    if let Some(id) = self.active_pane_id() {
                        self.close_pane(id, window, cx);
                    }
                }
                ShortcutAction::SplitRight => {
                    self.split_active(SplitAxis::Horizontal, window, cx);
                }
                ShortcutAction::SplitDown => {
                    self.split_active(SplitAxis::Vertical, window, cx);
                }
                ShortcutAction::ToggleZoom => self.toggle_zoom(window, cx),
                ShortcutAction::ToggleBroadcast => self.toggle_broadcast(cx),
                ShortcutAction::JumpAttention => self.jump_to_next_attention(window, cx),
                ShortcutAction::CopyForLlm => self.copy_for_llm(cx),
                ShortcutAction::FocusLeft => {
                    self.focus_direction(Direction::Left, cx);
                    cx.notify();
                }
                ShortcutAction::FocusRight => {
                    self.focus_direction(Direction::Right, cx);
                    cx.notify();
                }
                ShortcutAction::FocusUp => {
                    self.focus_direction(Direction::Up, cx);
                    cx.notify();
                }
                ShortcutAction::FocusDown => {
                    self.focus_direction(Direction::Down, cx);
                    cx.notify();
                }
                ShortcutAction::NextTab => self.select_tab_relative(1, window, cx),
                ShortcutAction::PrevTab => self.select_tab_relative(-1, window, cx),
                ShortcutAction::Copy => {
                    if self.copy_selection_to_clipboard(cx) {
                        cx.notify();
                    } else if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                    {
                        let text = session.visible_plain_text();
                        if !text.is_empty() {
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                        }
                    }
                }
                ShortcutAction::Paste => {
                    if let Some(id) = self.active_pane_id() {
                        self.paste_clipboard(id, cx);
                    }
                }
                ShortcutAction::PasteRedacted => {
                    if let Some(id) = self.active_pane_id() {
                        self.paste_redacted(id, cx);
                    }
                }
                ShortcutAction::ReloadConfig => self.reload_config(window, cx),
                ShortcutAction::CycleTheme => self.cycle_theme(cx),
            }
            return;
        }

        let ks = &event.keystroke;
        let ctrl = ks.modifiers.control;
        let shift = ks.modifiers.shift;
        let alt = ks.modifiers.alt;

        // OSC 133 prompt navigation (Ctrl+Shift+Up / Down) & tab reordering (Ctrl+Shift+PageUp / PageDown)
        if ctrl && shift && !alt {
            match ks.key.as_str() {
                "up" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                    {
                        let snap = session.scroll_to_prompt(false);
                        self.snapshots.insert(id, snap);
                        cx.notify();
                    }
                    return;
                }
                "down" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                    {
                        let snap = session.scroll_to_prompt(true);
                        self.snapshots.insert(id, snap);
                        cx.notify();
                    }
                    return;
                }
                "pageup" => {
                    self.move_active_tab(-1, cx);
                    return;
                }
                "pagedown" => {
                    self.move_active_tab(1, cx);
                    return;
                }
                _ => {}
            }
        }

        if ctrl && !shift && !alt {
            match ks.key.as_str() {
                "pageup" => {
                    self.select_tab_relative(-1, window, cx);
                    return;
                }
                "pagedown" => {
                    self.select_tab_relative(1, window, cx);
                    return;
                }
                "=" | "+" => {
                    self.adjust_font_size(1.0, window, cx);
                    return;
                }
                "-" => {
                    self.adjust_font_size(-1.0, window, cx);
                    return;
                }
                "0" => {
                    let default_size = self.config.font.size;
                    self.set_font_size(default_size, window, cx);
                    return;
                }
                _ => {}
            }
        }

        if alt && !ctrl && !shift && ks.key.len() == 1 {
            let b = ks.key.as_bytes()[0];
            if (b'1'..=b'9').contains(&b) {
                let target = usize::from(b - b'1');
                if target < self.tabs.len() {
                    self.select_tab(target, window, cx);
                }
                return;
            }
        }

        if shift && !ctrl && !alt {
            match ks.key.as_str() {
                "insert" => {
                    if let Some(id) = self.active_pane_id() {
                        self.paste_primary(id, cx);
                    }
                    return;
                }
                "pageup" => {
                    if let Some(id) = self.active_pane_id() {
                        self.scroll_pane_page(id, true, cx);
                    }
                    return;
                }
                "pagedown" => {
                    if let Some(id) = self.active_pane_id() {
                        self.scroll_pane_page(id, false, cx);
                    }
                    return;
                }
                _ => {}
            }
        }

        if let Some(bytes) = key_event_to_bytes(event)
            && let Some(id) = self.active_pane_id()
        {
            if self.selection.take().is_some() {
                cx.notify();
            }
            if self.panes.get(&id).is_some_and(PtySession::is_exited) {
                self.close_pane(id, window, cx);
            } else {
                self.write_to_active_targets(&bytes);
            }
        }
    }
}

impl Render for EddaApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_pane_sizes(window);
        let t = self.theme();

        let body = if let Some(tab) = self.tabs.get(self.active_tab) {
            if tab.zoomed {
                let single = PaneNode::Leaf(tab.focused_pane);
                crate::ui::terminal_view::render_pane_node(
                    self,
                    &single,
                    tab.focused_pane,
                    false,
                    t,
                    cx,
                )
            } else {
                let multiple = matches!(tab.root, PaneNode::Split { .. });
                crate::ui::terminal_view::render_pane_node(
                    self,
                    &tab.root,
                    tab.focused_pane,
                    multiple,
                    t,
                    cx,
                )
            }
        } else {
            div().flex_1().bg(t.bg_hsla()).into_any_element()
        };

        let mut root = div()
            .id("edda-root")
            .relative()
            .track_focus(&self.focus)
            .size_full()
            .bg(t.bg_hsla())
            .text_color(t.fg_hsla())
            .flex()
            .flex_col()
            .overflow_hidden();

        if !window.is_maximized() {
            root = root.border_1().border_color(t.border_hsla().opacity(0.7));
        }

        let mut root = root
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.commit_rename(cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.commit_rename(cx);
                }),
            )
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, _| {
                let escaped: Vec<String> = paths
                    .paths()
                    .iter()
                    .map(|p| shell_escape_path(&p.to_string_lossy()))
                    .collect();
                if !escaped.is_empty() {
                    let joined = format!("{} ", escaped.join(" "));
                    this.write_paste_to_active_targets(&joined);
                }
            }))
            .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, window, cx| {
                if let Some((pane_id, btn)) = this.tui_mouse_down
                    && let Some(session) = this.panes.get(&pane_id)
                    && session.mouse_drag_active()
                    && let Some((row, col)) = this.point_to_cell_click(pane_id, event.position)
                {
                    session.send_mouse_event(
                        btn,
                        col,
                        row,
                        true,
                        true,
                        event.modifiers.shift,
                        event.modifiers.alt,
                        event.modifiers.control,
                    );
                }
                if let Some(origin) = this.titlebar_drag_origin {
                    if event.pressed_button != Some(MouseButton::Left) {
                        this.titlebar_drag_origin = None;
                    } else if (f32::from(event.position.x - origin.x)).abs() >= TITLEBAR_DRAG_SLOP
                        || (f32::from(event.position.y - origin.y)).abs() >= TITLEBAR_DRAG_SLOP
                    {
                        this.titlebar_drag_origin = None;
                        window.start_window_move();
                    }
                }
                if let Some(drag) = this.split_drag {
                    if event.pressed_button != Some(MouseButton::Left) {
                        this.split_drag = None;
                    } else if let Some(&(sx, sy, sw, sh)) = this.split_rects.get(&drag.split_id) {
                        let ratio = match drag.axis {
                            SplitAxis::Horizontal => (f32::from(event.position.x) - sx) / sw.max(1.0),
                            SplitAxis::Vertical => (f32::from(event.position.y) - sy) / sh.max(1.0),
                        };
                        if let Some(tab) = this.tabs.get_mut(this.active_tab)
                            && tab.root.set_ratio(drag.split_id, ratio)
                        {
                            this.bump_layout_version();
                            cx.notify();
                        }
                    }
                }
                if let Some(sel) = this.selection
                    && sel.dragging
                {
                    if event.pressed_button != Some(MouseButton::Left) {
                        if let Some(s) = this.selection.as_mut() {
                            s.dragging = false;
                        }
                        this.commit_primary_selection(cx);
                    } else if let Some(cell) = this.point_to_cell(sel.pane_id, event.position)
                        && cell != sel.head
                    {
                        if let Some(s) = this.selection.as_mut() {
                            s.head = cell;
                        }
                        cx.notify();
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, event: &MouseUpEvent, _, cx| {
                    this.finish_tui_mouse_up(event);
                    this.titlebar_drag_origin = None;
                    this.split_drag = None;
                    if let Some(sel) = this.selection.as_mut()
                        && sel.dragging
                    {
                        sel.dragging = false;
                        if sel.is_non_empty() {
                            this.commit_primary_selection(cx);
                        } else {
                            this.selection = None;
                        }
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Right,
                cx.listener(|this, event: &MouseUpEvent, _, _| {
                    this.finish_tui_mouse_up(event);
                }),
            )
            .on_mouse_up(
                MouseButton::Middle,
                cx.listener(|this, event: &MouseUpEvent, _, _| {
                    this.finish_tui_mouse_up(event);
                }),
            )
            .child(crate::ui::titlebar::render(self, t, cx))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .flex()
                    .overflow_hidden()
                    .child(body),
            );

        if let Some(search) = &self.search {
            root = root.child(crate::ui::search_bar::render(search, t, cx));
        }

        if self.mission_control.is_none()
            && let Some(active_id) = self.active_pane_id()
            && let Some(proposal) = self.pending_proposals.get(&active_id)
        {
            root = root.child(render_proposal_bar(
                active_id,
                proposal,
                self.font_family.clone(),
                t,
                cx,
            ));
        }

        if let Some(filter) = &self.live_filter {
            root = root.child(crate::ui::search_bar::render_live_filter(filter, t, cx));
        }

        if let Some(palette) = &self.palette {
            root = root.child(crate::ui::palette::render(self, palette, t, cx));
        }

        if let Some(history) = &self.history {
            root = root.child(crate::ui::history::render(self, history, t, cx));
        }

        if let Some(menu) = self.context_menu {
            root = root.child(crate::ui::context_menu::render(self, menu, t, window, cx));
        }

        if let Some(diff) = &self.diff_modal {
            root = root.child(render_diff_modal(diff, self.font_family.clone(), t, cx));
        }

        if let Some(mc) = &self.mission_control {
            root = root.child(render_mission_control(
                self,
                mc,
                self.font_family.clone(),
                t,
                window,
                cx,
            ));
        }

        if let Some(ssh) = &self.ssh_overlay {
            root = root.child(render_ssh_overlay(ssh, t, cx));
        }

        if let Some((msg, _)) = &self.toast {
            root = root.child(
                div()
                    .absolute()
                    .bottom(px(14.0))
                    .right(px(16.0))
                    .px(px(12.0))
                    .py(px(7.0))
                    .rounded(px(8.0))
                    .bg(t.tab_active_hsla())
                    .border_1()
                    .border_color(t.accent_hsla().opacity(0.75))
                    .shadow(vec![BoxShadow {
                        color: hsla(0.0, 0.0, 0.0, 0.45),
                        offset: point(px(0.0), px(6.0)),
                        blur_radius: px(16.0),
                        spread_radius: px(0.0),
                        inset: false,
                    }])
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.fg_hsla())
                    .child(SharedString::from(msg.clone())),
            );
        }

        if let Some(pending) = self.pending_close {
            root = root.child(render_close_confirm(pending, t, cx));
        }

        root
    }
}

fn render_proposal_bar(
    pane_id: PaneId,
    proposal: &PaneProposal,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let amber: gpui::Hsla = gpui::rgb(t.ansi[3]).into();
    let green: gpui::Hsla = gpui::rgb(t.ansi[2]).into();
    let red: gpui::Hsla = gpui::rgb(t.ansi[1]).into();
    let who = proposal
        .agent_name
        .as_deref()
        .unwrap_or("agente");
    let header_label = match proposal.reason.as_deref().filter(|r| !r.trim().is_empty()) {
        Some(reason) => format!("⚡ Propuesta ({who}) · {reason}"),
        None => format!("⚡ Propuesta ({who})"),
    };

    div()
        .id("edda-proposal-bar")
        .occlude()
        .absolute()
        .bottom(px(14.0))
        .left(px(16.0))
        .right(px(16.0))
        .px(px(14.0))
        .py(px(10.0))
        .rounded(px(10.0))
        .bg(t.bar_hsla())
        .border_1()
        .border_color(amber.opacity(0.85))
        .shadow(vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.5),
            offset: point(px(0.0), px(8.0)),
            blur_radius: px(20.0),
            spread_radius: px(0.0),
            inset: false,
        }])
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(amber)
                        .child(SharedString::from(header_label)),
                )
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(6.0))
                        .bg(t.bg_hsla())
                        .border_1()
                        .border_color(t.border_hsla())
                        .font_family(mono_font)
                        .text_size(px(12.0))
                        .text_color(t.fg_hsla())
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(SharedString::from(proposal.text.trim().to_owned())),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("edda-proposal-approve")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(green.opacity(0.22))
                        .border_1()
                        .border_color(green.opacity(0.75))
                        .cursor_pointer()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(green)
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.approve_pane_proposal(pane_id, cx);
                                window.focus(&this.focus, cx);
                            }),
                        )
                        .child("Ejecutar ↵"),
                )
                .child(
                    div()
                        .id("edda-proposal-reject")
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(red.opacity(0.14))
                        .border_1()
                        .border_color(red.opacity(0.45))
                        .cursor_pointer()
                        .text_size(px(12.0))
                        .text_color(red)
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.reject_pane_proposal(pane_id, cx);
                                window.focus(&this.focus, cx);
                            }),
                        )
                        .child("Descartar"),
                ),
        )
}

fn render_close_confirm(
    pending: PendingClose,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let title = match pending {
        PendingClose::Pane(_) => "Hay un proceso activo en este panel",
        PendingClose::Tab(_) => "Hay procesos activos en esta pestaña",
        PendingClose::Group(_) => "Hay procesos activos en este grupo",
    };

    let dialog = div()
        .id("edda-confirm-dialog")
        .w(px(360.0))
        .p(px(16.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.55),
            offset: point(px(0.0), px(12.0)),
            blur_radius: px(28.0),
            spread_radius: px(0.0),
            inset: false,
        }])
        .flex()
        .flex_col()
        .gap(px(12.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .text_size(px(14.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(title),
        )
        .child(
            div()
                .text_size(px(12.5))
                .text_color(t.muted_hsla())
                .child("¿Quieres cerrarlo igualmente? (Enter para confirmar, Esc para cancelar)"),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .gap(px(8.0))
                .pt(px(4.0))
                .child(
                    div()
                        .id("edda-confirm-cancel")
                        .h(px(30.0))
                        .px(px(12.0))
                        .rounded(px(6.0))
                        .bg(t.border_hsla())
                        .flex()
                        .items_center()
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.fg_hsla())
                        .hover(move |s| s.bg(t.tab_hover_hsla()))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                cx.stop_propagation();
                                this.pending_close = None;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child("Cancelar"),
                )
                .child(
                    div()
                        .id("edda-confirm-ok")
                        .h(px(30.0))
                        .px(px(12.0))
                        .rounded(px(6.0))
                        .bg(t.danger_hsla())
                        .flex()
                        .items_center()
                        .cursor_pointer()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.bar_hsla())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.confirm_pending_close(window, cx);
                                window.focus(&this.focus, cx);
                            }),
                        )
                        .child("Cerrar"),
                ),
        );

    div()
        .id("edda-confirm-backdrop")
        .absolute()
        .inset_0()
        .bg(hsla(0.0, 0.0, 0.0, 0.35))
        .flex()
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.pending_close = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.pending_close = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .child(dialog)
}

fn compute_line_diff(before: &[String], after: &[String]) -> Vec<DiffRow> {
    let n = before.len().min(200);
    let m = after.len().min(200);
    let a = &before[before.len() - n..];
    let b = &after[after.len() - m..];

    let mut dp = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DiffRow::Same(a[i].clone()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffRow::Removed(a[i].clone()));
            i += 1;
        } else {
            out.push(DiffRow::Added(b[j].clone()));
            j += 1;
        }
    }
    while i < n {
        out.push(DiffRow::Removed(a[i].clone()));
        i += 1;
    }
    while j < m {
        out.push(DiffRow::Added(b[j].clone()));
        j += 1;
    }
    out
}

fn render_diff_modal(
    diff: &DiffModalState,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let green: gpui::Hsla = gpui::rgb(t.ansi[2]).into();
    let red: gpui::Hsla = gpui::rgb(t.ansi[1]).into();

    let mut list = div()
        .max_h(px(600.0))
        .overflow_hidden()
        .flex()
        .flex_col()
        .gap(px(1.0))
        .font_family(mono_font)
        .text_size(px(12.0))
        .line_height(px(18.0));

    let total_rows = diff.rows.len();
    if diff.added == 0 && diff.removed == 0 {
        list = list.child(
            div()
                .py(px(14.0))
                .px(px(10.0))
                .text_color(t.muted_hsla())
                .child("Sin diferencias entre ambos bloques."),
        );
    } else {
        for row in diff
            .rows
            .iter()
            .skip(diff.scroll_offset)
            .take(DIFF_MODAL_VISIBLE_ROWS)
        {
            let (prefix, line, bg, fg) = match row {
                DiffRow::Removed(s) => ("- ", s.as_str(), red.opacity(0.16), red),
                DiffRow::Added(s) => ("+ ", s.as_str(), green.opacity(0.16), green),
                DiffRow::Same(s) => ("  ", s.as_str(), hsla(0.0, 0.0, 0.0, 0.0), t.muted_hsla()),
            };
            list = list.child(
                div()
                    .flex_shrink_0()
                    .px(px(8.0))
                    .py(px(2.0))
                    .rounded(px(3.0))
                    .bg(bg)
                    .text_color(fg)
                    .whitespace_nowrap()
                    .overflow_x_hidden()
                    .child(SharedString::from(format!("{prefix}{line}"))),
            );
        }
    }

    let summary = format!("{}  (+{} / -{})", diff.title, diff.added, diff.removed);
    let mut header_actions = div().flex().items_center().gap(px(6.0));
    if total_rows > DIFF_MODAL_VISIBLE_ROWS {
        let start = diff.scroll_offset + 1;
        let end = (diff.scroll_offset + DIFF_MODAL_VISIBLE_ROWS).min(total_rows);
        header_actions = header_actions.child(
            div()
                .text_size(px(11.0))
                .text_color(t.muted_hsla())
                .pr(px(4.0))
                .child(SharedString::from(format!("{start}–{end} / {total_rows}"))),
        );
    }
    if total_rows > 0 {
        header_actions = header_actions.child(
            div()
                .id("edda-diff-copy")
                .px(px(8.0))
                .py(px(3.0))
                .rounded(px(5.0))
                .bg(t.accent_hsla().opacity(0.22))
                .border_1()
                .border_color(t.accent_hsla().opacity(0.6))
                .cursor_pointer()
                .text_size(px(11.5))
                .text_color(t.fg_hsla())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(diff) = &this.diff_modal {
                            let text = diff.to_unified_text();
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                            this.show_toast("Diff copiado al portapapeles".to_owned(), cx);
                        }
                    }),
                )
                .child("Copiar diff"),
        );
    }
    header_actions = header_actions.child(
        div()
            .id("edda-diff-close")
            .px(px(8.0))
            .py(px(3.0))
            .rounded(px(5.0))
            .bg(t.border_hsla())
            .cursor_pointer()
            .text_size(px(11.5))
            .text_color(t.fg_hsla())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.diff_modal = None;
                    window.focus(&this.focus, cx);
                    cx.notify();
                }),
            )
            .child("Esc cerrar"),
    );

    let dialog = div()
        .id("edda-diff-modal")
        .w(px(780.0))
        .p(px(12.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.55),
            offset: point(px(0.0), px(14.0)),
            blur_radius: px(32.0),
            spread_radius: px(0.0),
            inset: false,
        }])
        .flex()
        .flex_col()
        .gap(px(10.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = crate::ui::scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(diff) = this.diff_modal.as_mut()
                && diff.scroll_by(delta * 3)
            {
                cx.notify();
            }
        }))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg_hsla())
                        .child(SharedString::from(summary)),
                )
                .child(header_actions),
        )
        .child(list);

    div()
        .id("edda-diff-backdrop")
        .absolute()
        .inset_0()
        .bg(hsla(0.0, 0.0, 0.0, 0.40))
        .flex()
        .items_start()
        .justify_center()
        .pt(px(56.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.diff_modal = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(dialog)
}

fn send_desktop_notification(title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("notify-send")
            .args(["-a", "Edda", title, body])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "display notification {:?} with title {:?}",
            body, title
        );
        let _ = std::process::Command::new("osascript")
            .args(["-e", &script])
            .spawn();
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (title, body);
    }
}

fn shell_escape_path(path: &str) -> String {
    if path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':'))
    {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

#[derive(Debug, Clone, Copy)]
enum ShortcutAction {
    NewWindow,
    NewTab,
    ClosePane,
    SplitRight,
    SplitDown,
    ToggleZoom,
    ToggleBroadcast,
    JumpAttention,
    CopyForLlm,
    FocusLeft,
    FocusRight,
    FocusUp,
    FocusDown,
    NextTab,
    PrevTab,
    Copy,
    Paste,
    PasteRedacted,
    ReloadConfig,
    CycleTheme,
}

fn resolve_shortcut(
    event: &KeyDownEvent,
    kb: &crate::config::KeybindingsConfig,
) -> Option<ShortcutAction> {
    let table = [
        (&kb.new_window, ShortcutAction::NewWindow),
        (&kb.new_tab, ShortcutAction::NewTab),
        (&kb.close_pane, ShortcutAction::ClosePane),
        (&kb.split_right, ShortcutAction::SplitRight),
        (&kb.split_down, ShortcutAction::SplitDown),
        (&kb.toggle_zoom, ShortcutAction::ToggleZoom),
        (&kb.toggle_broadcast, ShortcutAction::ToggleBroadcast),
        (&kb.jump_attention, ShortcutAction::JumpAttention),
        (&kb.copy_for_llm, ShortcutAction::CopyForLlm),
        (&kb.focus_left, ShortcutAction::FocusLeft),
        (&kb.focus_right, ShortcutAction::FocusRight),
        (&kb.focus_up, ShortcutAction::FocusUp),
        (&kb.focus_down, ShortcutAction::FocusDown),
        (&kb.next_tab, ShortcutAction::NextTab),
        (&kb.prev_tab, ShortcutAction::PrevTab),
        (&kb.copy, ShortcutAction::Copy),
        (&kb.paste, ShortcutAction::Paste),
        (&kb.paste_redacted, ShortcutAction::PasteRedacted),
        (&kb.reload_config, ShortcutAction::ReloadConfig),
        (&kb.cycle_theme, ShortcutAction::CycleTheme),
    ];
    for (spec, action) in table {
        if matches_shortcut(event, spec) {
            return Some(action);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resize_leaf_into(
    id: PaneId,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pane_rects: &mut HashMap<PaneId, (f32, f32, f32, f32)>,
    panes: &mut HashMap<PaneId, PtySession>,
    pad_x: f32,
    pad_y: f32,
    cell_w: f32,
    cell_h: f32,
) -> bool {
    pane_rects.insert(id, (x, y, w, h));
    let inner_w = (w - pad_x * 2.0).max(40.0);
    let inner_h = (h - pad_y * 2.0).max(40.0);
    let cols = (inner_w / cell_w).floor().clamp(10.0, 500.0) as u16;
    let rows = (inner_h / cell_h).floor().clamp(4.0, 200.0) as u16;
    if let Some(session) = panes.get_mut(&id) {
        session.resize(cols, rows, cell_w.round() as u16, cell_h.round() as u16)
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn resize_node_into(
    node: &PaneNode,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pane_rects: &mut HashMap<PaneId, (f32, f32, f32, f32)>,
    split_rects: &mut HashMap<SplitId, (f32, f32, f32, f32)>,
    panes: &mut HashMap<PaneId, PtySession>,
    pad_x: f32,
    pad_y: f32,
    cell_w: f32,
    cell_h: f32,
) -> bool {
    match node {
        PaneNode::Leaf(id) => resize_leaf_into(
            *id, x, y, w, h, pane_rects, panes, pad_x, pad_y, cell_w, cell_h,
        ),
        PaneNode::Split {
            id,
            axis,
            ratio,
            first,
            second,
        } => {
            split_rects.insert(*id, (x, y, w, h));
            let r = (*ratio).clamp(0.15, 0.85);
            match axis {
                SplitAxis::Horizontal => {
                    let usable = (w - 5.0).max(160.0);
                    let w1 = usable * r;
                    let w2 = usable - w1;
                    let a = resize_node_into(
                        first, x, y, w1, h, pane_rects, split_rects, panes, pad_x, pad_y, cell_w,
                        cell_h,
                    );
                    let b = resize_node_into(
                        second,
                        x + w1 + 5.0,
                        y,
                        w2,
                        h,
                        pane_rects,
                        split_rects,
                        panes,
                        pad_x,
                        pad_y,
                        cell_w,
                        cell_h,
                    );
                    a || b
                }
                SplitAxis::Vertical => {
                    let usable = (h - 5.0).max(120.0);
                    let h1 = usable * r;
                    let h2 = usable - h1;
                    let a = resize_node_into(
                        first, x, y, w, h1, pane_rects, split_rects, panes, pad_x, pad_y, cell_w,
                        cell_h,
                    );
                    let b = resize_node_into(
                        second,
                        x,
                        y + h1 + 5.0,
                        w,
                        h2,
                        pane_rects,
                        split_rects,
                        panes,
                        pad_x,
                        pad_y,
                        cell_w,
                        cell_h,
                    );
                    a || b
                }
            }
        }
    }
}

/// Moves `tabs[*active_tab]` by one step in the direction of `delta` while preserving Chrome-style
/// tab group contiguity (jumping cleanly over foreign groups instead of getting stuck).
fn move_tab_with_groups(tabs: &mut Vec<Tab>, active_tab: &mut usize, delta: isize) -> bool {
    let len = tabs.len();
    if len < 2 || delta == 0 || *active_tab >= len {
        return false;
    }
    let cur = *active_tab;
    let step = delta.signum();
    if (step < 0 && cur == 0) || (step > 0 && cur + 1 >= len) {
        return false;
    }

    let neighbor_idx = (cur as isize + step) as usize;
    let cur_gid = tabs[cur].group_id;
    let neighbor_gid = tabs[neighbor_idx].group_id;

    if cur_gid == neighbor_gid {
        tabs.swap(cur, neighbor_idx);
        *active_tab = neighbor_idx;
        return true;
    }

    match (cur_gid, neighbor_gid) {
        (None, Some(ngid)) => {
            if step < 0 {
                let first = tabs.iter().position(|t| t.group_id == Some(ngid)).unwrap_or(neighbor_idx);
                let tab = tabs.remove(cur);
                tabs.insert(first, tab);
                *active_tab = first;
            } else {
                let last = tabs.iter().rposition(|t| t.group_id == Some(ngid)).unwrap_or(neighbor_idx);
                let tab = tabs.remove(cur);
                tabs.insert(last, tab);
                *active_tab = last;
            }
            true
        }
        (Some(cgid), _) => {
            let g_start = tabs.iter().position(|t| t.group_id == Some(cgid)).unwrap_or(cur);
            let g_end = tabs.iter().rposition(|t| t.group_id == Some(cgid)).unwrap_or(cur);
            if step < 0 {
                if g_start == 0 {
                    return false;
                }
                let dest = match tabs[g_start - 1].group_id {
                    Some(other) => tabs.iter().position(|t| t.group_id == Some(other)).unwrap_or(g_start - 1),
                    None => g_start - 1,
                };
                let shift = g_start - dest;
                tabs[dest..=g_end].rotate_left(shift);
                *active_tab = cur - shift;
            } else {
                if g_end + 1 >= len {
                    return false;
                }
                let dest_end = match tabs[g_end + 1].group_id {
                    Some(other) => tabs.iter().rposition(|t| t.group_id == Some(other)).unwrap_or(g_end + 1),
                    None => g_end + 1,
                };
                let shift = dest_end - g_end;
                tabs[g_start..=dest_end].rotate_right(shift);
                *active_tab = cur + shift;
            }
            true
        }
        (None, None) => unreachable!(),
    }
}

/// Computes the next tab index for `Ctrl+Tab` / `Ctrl+PageUp` / `Ctrl+PageDown`, skipping
/// collapsed tab groups when any visible tab exists.
fn next_tab_index(
    tabs: &[Tab],
    tab_groups: &[TabGroup],
    active_tab: usize,
    delta: isize,
) -> Option<usize> {
    let len = tabs.len();
    if len < 2 || delta == 0 || active_tab >= len {
        return None;
    }
    let is_collapsed = |idx: usize| -> bool {
        tabs[idx]
            .group_id
            .and_then(|gid| tab_groups.iter().find(|g| g.id == gid))
            .is_some_and(|g| g.collapsed)
    };
    let step = delta.signum();
    for k in 1..len {
        let candidate = (active_tab as isize + step * k as isize).rem_euclid(len as isize) as usize;
        if !is_collapsed(candidate) {
            return Some(candidate);
        }
    }
    // Fallback if every tab belongs to a collapsed group.
    Some((active_tab as isize + delta).rem_euclid(len as isize) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_tab(id: u64, group_id: Option<TabGroupId>) -> Tab {
        Tab {
            id,
            root: PaneNode::Leaf(PaneId(id)),
            focused_pane: PaneId(id),
            zoomed: false,
            is_working: false,
            needs_attention: false,
            custom_title: None,
            group_id,
        }
    }

    #[test]
    fn compute_line_diff_detects_added_removed_and_same_lines() {
        let before = vec![
            "Mem:  100  50".to_owned(),
            "Swap:   8   0".to_owned(),
        ];
        let after = vec![
            "Mem:  100  60".to_owned(),
            "Swap:   8   0".to_owned(),
            "Extra:  1".to_owned(),
        ];
        let rows = compute_line_diff(&before, &after);
        assert_eq!(
            rows,
            vec![
                DiffRow::Removed("Mem:  100  50".to_owned()),
                DiffRow::Added("Mem:  100  60".to_owned()),
                DiffRow::Same("Swap:   8   0".to_owned()),
                DiffRow::Added("Extra:  1".to_owned()),
            ]
        );
    }

    #[test]
    fn move_tab_with_groups_jumps_cleanly_left_and_right() {
        let mut tabs = vec![
            dummy_tab(1, Some(10)),
            dummy_tab(2, Some(10)),
            dummy_tab(3, None),
        ];
        let mut active = 2;

        // Ungrouped tab moving left past a 2-tab group should jump to index 0 (not get stuck).
        assert!(move_tab_with_groups(&mut tabs, &mut active, -1));
        assert_eq!(active, 0);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![3, 1, 2]);

        // Moving right jumps back past the 2-tab group to index 2.
        assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
        assert_eq!(active, 2);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![1, 2, 3]);

        // Reordering within a group swaps members.
        active = 0;
        assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
        assert_eq!(active, 1);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![2, 1, 3]);

        // Moving the group right past ungrouped tab 3 moves the whole group block contiguously.
        assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
        assert_eq!(active, 2);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![3, 2, 1]);
    }

    #[test]
    fn next_tab_index_skips_collapsed_groups() {
        let tabs = vec![
            dummy_tab(1, None),
            dummy_tab(2, Some(10)),
            dummy_tab(3, Some(10)),
            dummy_tab(4, None),
        ];
        let groups = vec![TabGroup {
            id: 10,
            name: "work".to_owned(),
            color_idx: 0,
            collapsed: true,
        }];
        assert_eq!(next_tab_index(&tabs, &groups, 0, 1), Some(3));
        assert_eq!(next_tab_index(&tabs, &groups, 3, -1), Some(0));
    }

    #[test]
    fn shell_escape_path_quotes_spaces_and_single_quotes() {
        assert_eq!(shell_escape_path("/tmp/simple_file-1.txt"), "/tmp/simple_file-1.txt");
        assert_eq!(shell_escape_path("/tmp/my file.txt"), "'/tmp/my file.txt'");
        assert_eq!(shell_escape_path("/tmp/it's.txt"), "'/tmp/it'\\''s.txt'");
    }

    #[test]
    fn painted_layout_row_at_y_handles_fractional_hidpi_rows() {
        // Simulate 40 rows painted at 18.45px pitch (e.g. fractional HiDPI rounding vs 19px nominal).
        let row_bounds: Vec<(f32, f32)> = (0..40)
            .map(|r| {
                let top = 44.0 + r as f32 * 18.45;
                (top, top + 18.45)
            })
            .collect();
        let layout = PanePaintedLayout {
            origin_x: 12.0,
            cell_w: Some(9.5),
            row_bounds,
        };
        assert_eq!(layout.row_at_y(0.0), Some(0));
        assert_eq!(layout.row_at_y(44.5), Some(0));
        // Clicking the center of row 34 must land on row 34 (not drift to row 33).
        let row34_mid = 44.0 + 34.5 * 18.45;
        assert_eq!(layout.row_at_y(row34_mid), Some(34));
        assert_eq!(layout.row_at_y(5000.0), Some(39));
    }
}
