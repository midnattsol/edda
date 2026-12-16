//! Core Edda application state and module orchestration.

mod agent_tools;
mod control_handler;
mod diff;
mod grants;
mod hover;
mod layout;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod mac_menu;
mod mission_control_input;
mod overlays;
mod panes;
mod profiles;
mod render;
mod session_io;
mod settings;
mod shortcuts;
mod state;
mod tab_groups;
#[cfg(test)]
mod tests;
mod tmux_gateway;
mod workspace_launch;

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{
    App, AppContext, ClipboardItem, Context, FocusHandle, MouseUpEvent, Pixels, Point,
    SharedString, Window,
};

use crate::config::{EddaConfig, MAX_FONT_SIZE, MIN_FONT_SIZE};
use crate::control::ControlServer;
use crate::i18n::{Language, strings};
use crate::llm::{format_for_llm, redact_secrets};
use crate::pane::{Direction, PaneId, SplitId};
use crate::pty::{PtySession, TermSnapshot};
use crate::selection::TextSelection;
use crate::theme::{THEMES, Theme};
use crate::ui::context_menu::ContextMenuState;
use crate::ui::ds::TITLEBAR_HEIGHT as DS_TITLEBAR_HEIGHT;
use crate::ui::history::HistoryOverlayState;
use crate::ui::mission_control::MissionControlState;
use crate::ui::palette::PaletteState;
use crate::ui::search_bar::{LiveFilterState, SearchState};
use crate::ui::settings::SettingsOverlayState;
use crate::ui::ssh::SshOverlayState;
use crate::ui::terminal_view::TerminalRenderCaches;
use crate::ui::text_input::TextInput;

pub use crate::theme::{TAB_GROUP_COLOR_COUNT, group_color, tab_group_color};
pub use agent_tools::{AgentAuditEntry, SendTarget};
pub(crate) use hover::is_primary_cmd_modifier;
use layout::{PT_TO_PX, measure_cell_width};
pub use state::{
    BroadcastMode, ClosedTabRecord, DIFF_MODAL_VISIBLE_ROWS, DetachedSessionInfo, DiffModalState,
    DiffRow, HoveredLink, LaunchArgs, PanePaintedLayout, PaneProposal, PendingClose, RenameTarget,
    ScrollbarDragState, SplitDragState, Tab, TabGroup, TabGroupId,
};
use state::{TmuxGatewayState, TmuxPendingCmd};
use tab_groups::next_tab_index;
pub(crate) use tab_groups::{TabDrop, TabSlot};

pub const TITLEBAR_HEIGHT: f32 = DS_TITLEBAR_HEIGHT;
const TITLEBAR_DRAG_SLOP: f32 = 4.0;
const COALESCE_TICK_MS: u64 = 4;
const LIVE_FILTER_MAX_LINES: usize = 400;

pub struct EddaApp {
    pub config: EddaConfig,
    pub font_family: SharedString,
    pub available_fonts: Vec<String>,
    theme_idx: usize,
    language: Language,
    pub font_size: f32,
    cell_width: f32,
    pub tabs: Vec<Tab>,
    session_meta: session_io::WindowSessionMeta,
    restored_session: Option<crate::session::SavedWindow>,
    pub tab_groups: Vec<TabGroup>,
    pub active_tab: usize,
    pub titlebar: gpui::Entity<crate::ui::titlebar::TitlebarView>,
    titlebar_sync_pending: bool,
    pub panes: HashMap<PaneId, PtySession>,
    pub snapshots: HashMap<PaneId, Arc<TermSnapshot>>,
    pub pane_groups: HashMap<PaneId, u8>,
    pub pane_grants: tieline::GrantTable,
    pub has_pane_grants: bool,
    pub pane_owners: HashMap<PaneId, (u32, String)>,
    pub pending_proposals: HashMap<PaneId, PaneProposal>,
    pub agent_audit_log: VecDeque<AgentAuditEntry>,
    pub pane_diff_baselines: HashMap<PaneId, Vec<String>>,
    last_published_status: HashMap<PaneId, &'static str>,
    control_server: Option<ControlServer>,
    pub broadcast: BroadcastMode,
    broadcast_guard: grants::BroadcastGuard,
    pane_rects: HashMap<PaneId, (f32, f32, f32, f32)>,
    pub painted_layouts: Rc<RefCell<HashMap<PaneId, PanePaintedLayout>>>,
    pub render_caches: TerminalRenderCaches,
    split_rects: HashMap<SplitId, (f32, f32, f32, f32)>,
    layout_version: u64,
    last_synced_layout: Option<(u64, u32, u32, bool, u32)>,
    pub(crate) needs_focus_on_render: bool,
    pub split_drag: Option<SplitDragState>,
    pub scrollbar_drag: Option<ScrollbarDragState>,
    pub closed_tabs: Vec<ClosedTabRecord>,
    pub last_tui_hover: Option<(PaneId, usize, usize, u8)>,
    pub tui_mouse_down: Option<(PaneId, u8)>,
    pub last_tui_drag: Option<(PaneId, usize, usize, u8, u8)>,
    pub pane_scroll_accum: HashMap<PaneId, f32>,
    pub selection: Option<TextSelection>,
    pub hovered_link: Option<HoveredLink>,
    last_hover_cell: Option<(PaneId, usize, usize, u64)>,
    cursor_blink_on: bool,
    cursor_blink_gen: u64,
    cursor_blink_deadline: Instant,
    cursor_blink_task_active: bool,
    cursor_blink_task: Option<gpui::Task<()>>,
    config_save_task: Option<gpui::Task<()>>,
    config_save_gen: u64,
    config_dirty: bool,
    pending_dropped_images: Vec<Arc<gpui::RenderImage>>,
    window_active: bool,
    terminal_keys: shortcuts::TerminalKeys,
    pub context_menu: Option<ContextMenuState>,
    pub search: Option<SearchState>,
    pub live_filter: Option<LiveFilterState>,
    live_filter_request: Option<Arc<()>>,
    live_filter_pending: bool,
    last_live_filter_at: Option<std::time::Instant>,
    live_filter_trailing_task: Option<gpui::Task<()>>,
    search_request: Option<Arc<()>>,
    history_load_gen: u64,
    ssh_load_gen: u64,
    palette_load_gen: u64,
    detached_refresh_gen: u64,
    mc_telemetry_gen: u64,
    proc_scan: layout::ProcessScan,
    pub history: Option<HistoryOverlayState>,
    pub palette: Option<PaletteState>,
    pub diff_modal: Option<DiffModalState>,
    pub mission_control: Option<MissionControlState>,
    pub detached_sessions: Vec<DetachedSessionInfo>,
    pub daemon_status: crate::daemon::DaemonStatus,
    #[cfg(unix)]
    reattaching: std::collections::HashSet<u64>,
    pub settings_overlay: Option<SettingsOverlayState>,
    pub ssh_overlay: Option<SshOverlayState>,
    pub pane_ssh: HashMap<PaneId, crate::ssh_transfer::SshPaneInfo>,
    recent_ssh_hosts: Vec<String>,
    pub pending_close: Option<(PendingClose, Vec<String>)>,
    pending_close_gen: u64,
    tmux_gateways: HashMap<PaneId, TmuxGatewayState>,
    tmux_pane_map: HashMap<PaneId, (PaneId, u64)>,
    last_tmux_client_size: (u16, u16),
    pub toast: Option<(String, Instant)>,
    pub renaming: Option<(RenameTarget, TextInput)>,
    pub(crate) ime_marked_text: Option<String>,
    last_primary: Option<String>,
    wake_tx: async_channel::Sender<()>,
    next_id: u64,
    pub focus: FocusHandle,
    /// A tab click gives the next key priority over an alternate-screen app.
    pub clicked_tab_id: Option<u64>,
    pub titlebar_drag_origin: Option<Point<Pixels>>,
}

pub(super) fn resolve_cli_profile_launch(
    profile_id: &str,
    spawn_profile: impl FnOnce(&str) -> Result<(), String>,
) -> (bool, Option<String>) {
    match spawn_profile(profile_id) {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err)),
    }
}

impl EddaApp {
    pub fn new(
        config: EddaConfig,
        launch: LaunchArgs,
        restore: Option<crate::session::SavedWindow>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let theme_idx = Theme::index_by_name(&config.theme);
        let language = config.language;
        let font_family = layout::terminal_font(&config.font.family, cx);
        let available_fonts = Vec::new();
        let font_size = config.font.size;
        let blink_interval = Duration::from_millis(config.terminal.cursor_blink_interval_ms);
        let cell_width = measure_cell_width(&font_family, (font_size * PT_TO_PX).round(), cx);
        let focus = cx.focus_handle();
        let (wake_tx, wake_rx) = async_channel::bounded::<()>(1);
        let app_entity_id = cx.entity_id();
        let weak_self = cx.weak_entity();
        let titlebar = cx.new(|_| crate::ui::titlebar::TitlebarView::new(weak_self, app_entity_id));

        let mut app = Self {
            config,
            font_family,
            available_fonts,
            theme_idx,
            language,
            font_size,
            cell_width,
            tabs: Vec::new(),
            session_meta: session_io::window_session_meta(),
            restored_session: None,
            tab_groups: Vec::new(),
            active_tab: 0,
            titlebar,
            titlebar_sync_pending: false,
            panes: HashMap::new(),
            snapshots: HashMap::new(),
            pane_groups: HashMap::new(),
            pane_grants: tieline::GrantTable::default(),
            has_pane_grants: false,
            pane_owners: HashMap::new(),
            pending_proposals: HashMap::new(),
            agent_audit_log: VecDeque::new(),
            pane_diff_baselines: HashMap::new(),
            last_published_status: HashMap::new(),
            control_server: None,
            broadcast: BroadcastMode::Off,
            broadcast_guard: Default::default(),
            pane_rects: HashMap::new(),
            painted_layouts: Rc::new(RefCell::new(HashMap::new())),
            render_caches: Rc::new(RefCell::new(HashMap::new())),
            split_rects: HashMap::new(),
            layout_version: 1,
            last_synced_layout: None,
            needs_focus_on_render: false,
            split_drag: None,
            scrollbar_drag: None,
            closed_tabs: Vec::new(),
            tui_mouse_down: None,
            last_tui_hover: None,
            last_tui_drag: None,
            pane_scroll_accum: HashMap::new(),
            selection: None,
            hovered_link: None,
            last_hover_cell: None,
            cursor_blink_on: true,
            cursor_blink_gen: 0,
            cursor_blink_deadline: Instant::now() + blink_interval,
            cursor_blink_task_active: false,
            cursor_blink_task: None,
            config_save_task: None,
            config_save_gen: 0,
            config_dirty: false,
            pending_dropped_images: Vec::new(),
            window_active: true,
            terminal_keys: Default::default(),
            context_menu: None,
            search: None,
            live_filter: None,
            live_filter_request: None,
            live_filter_pending: false,
            last_live_filter_at: None,
            live_filter_trailing_task: None,
            search_request: None,
            history_load_gen: 0,
            ssh_load_gen: 0,
            palette_load_gen: 0,
            detached_refresh_gen: 0,
            mc_telemetry_gen: 0,
            proc_scan: Default::default(),
            history: None,
            palette: None,
            diff_modal: None,
            mission_control: None,
            detached_sessions: Vec::new(),
            daemon_status: Default::default(),
            #[cfg(unix)]
            reattaching: Default::default(),
            settings_overlay: None,
            ssh_overlay: None,
            pane_ssh: HashMap::new(),
            recent_ssh_hosts: Vec::new(),
            pending_close: None,
            pending_close_gen: 0,
            tmux_gateways: HashMap::new(),
            tmux_pane_map: HashMap::new(),
            last_tmux_client_size: (0, 0),
            toast: None,
            renaming: None,
            ime_marked_text: None,
            last_primary: None,
            wake_tx,
            next_id: 1,
            focus,
            clicked_tab_id: None,
            titlebar_drag_origin: None,
        };

        if app.config.control.enabled {
            app.start_control_server(cx);
        }

        let start_dir = launch
            .working_dir
            .filter(|p| p.is_dir())
            .or_else(|| std::env::current_dir().ok())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        let mut ids = Vec::new();
        if let Some(id) = &launch.profile {
            ids.push(id.clone());
        } else if let Some(name) = &launch.workspace {
            if let Some(ws) = app.config.workspaces.get(name) {
                ids.extend(ws.tabs.iter().filter_map(|tab| tab.profile.clone()));
            }
        } else if let Some(saved) = &restore {
            for tab in &saved.tabs {
                tab.root.collect_profiles(&mut ids);
            }
        }
        app.prepare_profiles(ids, window, cx, move |app, _, cx, prepared| {
            let launched = if let Some(id) = launch.profile.as_deref() {
                let (ok, err) = resolve_cli_profile_launch(id, |pid| {
                    if app.spawn_profile_tab(prepared, pid, &start_dir, None, cx) {
                        Ok(())
                    } else {
                        Err(app.toast.as_ref().map_or_else(
                            || "profile launch failed".to_owned(),
                            |(msg, _)| msg.clone(),
                        ))
                    }
                });
                if let Some(err) = err {
                    eprintln!("edda: {err}");
                }
                ok
            } else if let Some(ws_name) = launch.workspace.as_deref() {
                app.launch_workspace(ws_name, &start_dir, prepared)
            } else {
                restore
                    .is_some_and(|win| app.try_restore_workspace_session(win, prepared, &start_dir))
            };
            if !launched {
                let cmd_ref = launch
                    .command
                    .as_ref()
                    .map(|(prog, args)| (prog.as_str(), args.as_slice()));
                app.spawn_tab_with_command(&start_dir, cmd_ref, cx);
            }
            app.ensure_cursor_blink_task(cx);
            app.sync_titlebar(cx);
            cx.notify();
        });

        let (radar_tx, radar_rx) = async_channel::bounded::<()>(1);

        // Task 1: Instant event-driven PTY wakeup (NEVER blocks on slow timers -> 0ms typing latency).
        let radar_kick = radar_tx.clone();
        cx.spawn(async move |this, cx| {
            while wake_rx.recv().await.is_ok() {
                loop {
                    let res = this.update(cx, |app, cx| {
                        let (published, still_pending, radar_active) =
                            app.publish_ready_snapshots(cx);
                        let pruned = app.prune_exited_panes_headless(cx);
                        if published || pruned {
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
                                .await
                        }
                        Ok(false) => break,
                        Err(_) => return,
                    }
                }
            }
        })
        .detach();

        // Task 2: Independent low-frequency housekeeping for Agent Radar transitions & toast expiry.
        cx.spawn(async move |this, cx| {
            while radar_rx.recv().await.is_ok() {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(750))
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

        app.spawn_update_check(cx);
        app
    }

    pub(crate) fn sync_titlebar(&mut self, cx: &mut Context<Self>) {
        // A titlebar listener may still hold the view while it changes the layout.
        // Publish the final state once GPUI has released the listener's borrow.
        if self.titlebar_sync_pending {
            return;
        }
        self.titlebar_sync_pending = true;
        let app = cx.weak_entity();
        cx.defer(move |cx| {
            let _ = app.update(cx, |app, cx| {
                app.titlebar_sync_pending = false;
                let next = crate::ui::titlebar::TitlebarSnapshot::from_app(app, cx);
                app.titlebar
                    .update(cx, |tb, cx| tb.apply_snapshot(next, cx));
            });
        });
    }

    pub(crate) fn is_window_active(&self) -> bool {
        self.window_active
    }

    pub(crate) fn prefers_ime_for_printable_keys(&self) -> bool {
        self.has_active_overlay() || self.renaming.is_some()
    }

    pub(crate) fn watch_keyboard_focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        cx.observe_window_activation(window, |app, window, cx| {
            app.window_active = window.is_window_active();
            if !window.is_window_active() {
                app.terminal_keys.clear();
                app.clicked_tab_id = None;
            }
            app.sync_titlebar(cx);
            cx.notify();
        })
        .detach();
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

    pub(super) fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub(super) fn update_cell_width(&mut self, cx: &App) {
        self.cell_width = measure_cell_width(&self.font_family, self.font_size_px(), cx);
    }

    pub(super) fn bump_layout_version(&mut self) {
        self.layout_version = self.layout_version.wrapping_add(1);
        if self.broadcast != BroadcastMode::Off {
            self.terminal_keys.clear();
        }
    }

    pub fn active_pane_id(&self) -> Option<PaneId> {
        self.tabs.get(self.active_tab).map(|t| t.focused_pane)
    }

    pub fn set_theme_index(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(theme) = THEMES.get(idx) {
            self.theme_idx = idx;
            self.config.theme = theme.id.to_owned();
            self.save_config_debounced(cx);
            self.sync_titlebar(cx);
            cx.notify();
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

    pub(super) fn write_llm_clipboard(
        &mut self,
        pane_id: PaneId,
        raw: &str,
        cx: &mut Context<Self>,
    ) {
        let s = strings(self.language());
        if raw.trim().is_empty() {
            self.show_toast(s.toast_nothing_to_copy.to_owned(), cx);
            return;
        }
        let cwd = self.panes.get(&pane_id).and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), raw);
        cx.write_to_clipboard(ClipboardItem::new_string(md));
        let msg = if redacted > 0 {
            format!(
                "{} · {line_count} {} · {redacted} {}",
                s.toast_copied_llm, s.toast_lines_word, s.toast_secrets_redacted
            )
        } else {
            format!(
                "{} · {line_count} {}",
                s.toast_copied_llm, s.toast_lines_word
            )
        };
        self.show_toast(msg, cx);
    }

    pub fn scroll_pane_lines(&mut self, pane_id: PaneId, delta: i32, cx: &mut Context<Self>) {
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(snap) = session.scroll_lines(delta)
        {
            self.snapshots.insert(pane_id, Arc::new(snap));
            cx.notify();
        }
    }

    pub fn scroll_pane_page(&mut self, pane_id: PaneId, up: bool, cx: &mut Context<Self>) {
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(snap) = session.scroll_page(up)
        {
            self.snapshots.insert(pane_id, Arc::new(snap));
            cx.notify();
        }
    }

    pub fn clear_pane(&self, pane_id: PaneId) {
        if let Some(session) = self.panes.get(&pane_id) {
            session.clear_screen();
        }
    }

    /// Writes `bytes` to the active pane, or to all broadcast targets when Broadcast is active.
    pub(super) fn write_to_active_targets(&self, bytes: &[u8]) {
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

    pub(super) fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        self.set_theme_index((self.theme_idx + 1) % THEMES.len(), cx);
    }

    pub fn reload_config(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.discard_pending_config_save();
        let cfg = EddaConfig::load_or_create();
        self.theme_idx = Theme::index_by_name(&cfg.theme);
        self.language = cfg.language;
        #[cfg(target_os = "macos")]
        mac_menu::refresh(self.language, cx);
        self.available_fonts.clear();
        self.font_family = layout::terminal_font(&cfg.font.family, cx);
        self.font_size = cfg.font.size;
        let control_enabled = cfg.control.enabled;
        let effective_sb = cfg.terminal.effective_scrollback_lines();
        for session in self.panes.values() {
            session.set_scrollback_lines(effective_sb);
        }
        self.reconcile_group_profiles_against(&cfg.profiles);
        self.config = cfg;
        window.set_background_appearance(self.window_background_appearance());
        if control_enabled {
            self.start_control_server(cx);
        } else {
            self.control_server = None;
        }
        self.update_cell_width(cx);
        self.reset_cursor_blink(cx);
        self.refresh_detached_sessions(cx);
        self.commit_layout_change(window, cx);
    }

    pub fn adjust_font_size(&mut self, delta_pt: f32, window: &Window, cx: &mut Context<Self>) {
        let next = (self.font_size + delta_pt).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        if (next - self.font_size).abs() > f32::EPSILON {
            self.set_font_size(next, window, cx);
        }
    }

    pub(super) fn set_font_size(&mut self, size: f32, window: &Window, cx: &mut Context<Self>) {
        self.font_size = size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        self.update_cell_width(cx);
        self.commit_layout_change(window, cx);
    }

    pub(super) fn focus_direction(&mut self, dir: Direction, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && !tab.zoomed
            && let Some(next) = tab.root.navigate(tab.focused_pane, dir)
        {
            tab.focused_pane = next;
            self.ime_marked_text = None;
            if self.live_filter.as_ref().is_some_and(|f| f.pane_id != next) {
                self.clear_live_filter();
            }
            if self.search.is_some() {
                self.refresh_search(cx);
            }
            self.reset_cursor_blink(cx);
            self.sync_titlebar(cx);
        }
    }

    pub(super) fn write_paste_to_active_targets(&self, text: &str) {
        match self.broadcast {
            BroadcastMode::Off => {
                if let Some(id) = self.active_pane_id()
                    && let Some(session) = self.panes.get(&id)
                {
                    session.write_paste(text);
                }
            }
            BroadcastMode::Tab | BroadcastMode::Group(_) | BroadcastMode::All => {
                let targets = self.panes.iter().filter_map(|(&id, session)| {
                    self.is_pane_broadcast_target(id).then_some(session)
                });
                PtySession::paste_to(targets, text);
            }
        }
    }

    pub fn selected_text(&self) -> Option<String> {
        let sel = self.selection?;
        let snap = self.snapshots.get(&sel.pane_id)?;
        sel.extract_text(snap)
    }

    pub fn commit_primary_selection(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.selected_text() {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            cx.write_to_primary(ClipboardItem::new_string(text.clone()));
            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            let _ = cx;
            self.last_primary = Some(text);
        }
    }

    pub fn copy_selection_to_clipboard(&mut self, cx: &mut Context<Self>) -> bool {
        if let Some(text) = self.selected_text() {
            cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            cx.write_to_primary(ClipboardItem::new_string(text.clone()));
            self.last_primary = Some(text);
            self.selection = None;
            return true;
        }
        false
    }

    pub(super) fn paste_text_to_pane(&self, pane_id: PaneId, text: &str) {
        if self.mission_control.is_none() && self.is_pane_broadcast_target(pane_id) {
            self.write_paste_to_active_targets(text);
        } else if let Some(session) = self.panes.get(&pane_id) {
            session.write_paste(text);
        }
    }

    pub fn paste_primary(&self, pane_id: PaneId, cx: &mut Context<Self>) {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        let primary = cx
            .read_from_primary()
            .and_then(|item| item.text())
            .filter(|s| !s.is_empty());
        #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
        let primary: Option<String> = None;

        let text = primary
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
            let s = strings(self.language());
            let (redacted, count) = redact_secrets(&text);
            self.paste_text_to_pane(pane_id, &redacted);
            let msg = if count > 0 {
                format!("{} · {count} {}", s.toast_pasted, s.toast_secrets_redacted)
            } else {
                s.toast_pasted_no_secrets.to_owned()
            };
            self.show_toast(msg, cx);
        }
    }

    pub(super) fn finish_tui_mouse_up(&mut self, event: &MouseUpEvent) {
        self.last_tui_drag = None;
        if let Some((pane_id, btn)) = self.tui_mouse_down.take()
            && let Some(session) = self.panes.get(&pane_id)
            && let Some((row, col)) = self.point_to_cell_click(pane_id, event.position)
        {
            let m = &event.modifiers;
            session.send_mouse_event(
                btn,
                col,
                row,
                false,
                false,
                crate::pty::MouseModifiers {
                    shift: m.shift,
                    alt: m.alt,
                    ctrl: m.control,
                },
            );
        }
    }
}
