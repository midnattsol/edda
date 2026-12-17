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
mod plugin_events;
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
    AuditHistoryOverlayState, BroadcastMode, ClosedTabRecord, ControlOperationSource,
    DIFF_MODAL_VISIBLE_ROWS, DetachedSessionInfo, DiffModalState, DiffRow, HoveredLink, LaunchArgs,
    NetworkConfirmTarget, PanePaintedLayout, PaneProposal, PendingClose,
    PendingCloseProtectionInfo, PendingOperation, PendingOperationKind, PendingProtectionAction,
    PendingProtectionConfirm, PendingProtectionKind, ProfileLaunchContinuation,
    ProtectionChangeAction, RenameTarget, ScrollbarDragState, SpawnPlacement, SplitDragState, Tab,
    TabGroup, TabGroupId,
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
    pub pending_close_protection: Option<PendingCloseProtectionInfo>,
    pub(crate) pending_close_opened_at: Option<Instant>,
    pub(crate) pending_close_revalidation: Option<(
        edda::execution::ExecutionRequest,
        edda::execution::ExecutionEvaluationVerdict,
        edda::execution::ConfirmationRevalidationSnapshot,
    )>,
    pending_close_gen: u64,
    pub window_id: u64,
    pub protection_epoch: u64,
    pub protection_details_open: bool,
    pub pending_protection_confirm: Option<PendingProtectionConfirm>,
    pub(crate) pending_operations:
        HashMap<edda::security_runtime::PendingOperationId, PendingOperation>,
    pub(crate) active_pending_op_id: Option<edda::security_runtime::PendingOperationId>,
    pub audit_history: Option<AuditHistoryOverlayState>,
    pub(crate) audit_history_load_gen: u64,
    pub(crate) security_runtime: Option<Arc<edda::security_runtime::ProductionSecurityRuntime>>,
    pub(crate) execution_coordinator: Arc<edda::execution::ExecutionCoordinator>,
    pub(crate) audit_log: Option<Arc<edda::audit::AuditLog>>,
    pub(crate) process_supervisor: Option<Arc<edda::process_supervision::ProcessSupervisor>>,
    pub(crate) execution_sandbox: Arc<edda::sandbox::ExecutionSandbox>,
    pub(crate) fs_mediator: Arc<edda::fs_mediation::FsMediator>,
    pub(crate) last_supervision_seq: u64,
    pub(crate) plugin_notifications: VecDeque<edda::plugin_host::PluginNotification>,
    pub(crate) protected_write_grants: HashMap<PaneId, tieline::Grant>,
    pub(crate) broadcast_protected_opt_in: Option<edda::protection::ProtectionTargetDigest>,
    pub(crate) mc_broadcast_protected_opt_in:
        Option<(Vec<PaneId>, edda::protection::ProtectionTargetDigest)>,
    #[cfg(unix)]
    pub(crate) daemon_protection_fallback: HashMap<
        u64,
        (
            edda::protection::ProtectionOverride,
            edda::protection::ProtectionOrigin,
            bool,
        ),
    >,
    #[cfg(unix)]
    pub(crate) detached_protection: HashMap<
        u64,
        (
            edda::protection::ProtectionOverride,
            edda::protection::ProtectionOrigin,
            bool,
        ),
    >,
    pub(crate) bridge_window: Arc<std::sync::RwLock<PluginBridgeWindow>>,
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
        let window_id = edda::protection::next_global_window_id();
        let bridge_window = Arc::new(std::sync::RwLock::new(PluginBridgeWindow::new(
            window_id,
            wake_tx.clone(),
        )));

        let host = edda::plugin_host::global_plugin_host();
        let host_cfg = edda::plugin_host::HostAppConfig::edda_default();
        let security_runtime = crate::init_edda_security_runtime(&config);
        update_shared_security_config(&config);
        let (execution_coordinator, audit_log, process_supervisor, execution_sandbox, fs_mediator) =
            if let Some(rt) = &security_runtime {
                crate::plugins::sync_adapter_runtime_from_config(rt, &config);
                install_adapter_bridge_providers(rt);
                ensure_supervision_drainer_started(rt);
                let audit_log = if config.security.audit.enabled {
                    Some(Arc::clone(&rt.audit_log))
                } else {
                    None
                };
                let sandbox = if config.security.audit.enabled {
                    Arc::clone(&rt.sandbox)
                } else {
                    Arc::new(
                        edda::sandbox::ExecutionSandbox::new("edda")
                            .with_coverage_registry(rt.coordinator.shared_coverage_registry()),
                    )
                };
                (
                    Arc::clone(&rt.coordinator),
                    audit_log,
                    Some(Arc::clone(&rt.process_supervisor)),
                    sandbox,
                    rt.active_fs_mediator(),
                )
            } else {
                let execution_coordinator = host.execution_coordinator();
                let audit_log = Self::audit_log_from_config(&config.security.audit, &host_cfg);
                let shared_coverage = execution_coordinator.shared_coverage_registry();
                let process_supervisor = edda::process_supervision::ProcessSupervisor::new("edda")
                    .ok()
                    .map(|sup| {
                        if let Some(log) = &audit_log {
                            sup.attach_audit_log(Arc::clone(log));
                        }
                        sup.attach_coverage_registry(Arc::clone(&shared_coverage));
                        Arc::new(sup)
                    });
                let mut execution_sandbox = edda::sandbox::ExecutionSandbox::new("edda")
                    .with_coverage_registry(shared_coverage);
                if let Some(log) = &audit_log {
                    execution_sandbox = execution_sandbox.with_audit_log(Arc::clone(log));
                }
                let fs_mediator = Arc::new(Self::build_fs_mediator(
                    &config,
                    &host_cfg,
                    audit_log.clone(),
                ));
                (
                    execution_coordinator,
                    audit_log,
                    process_supervisor,
                    Arc::new(execution_sandbox),
                    fs_mediator,
                )
            };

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
            pending_close_protection: None,
            pending_close_opened_at: None,
            pending_close_revalidation: None,
            pending_close_gen: 0,
            window_id,
            protection_epoch: 1,
            protection_details_open: false,
            pending_protection_confirm: None,
            pending_operations: HashMap::new(),
            active_pending_op_id: None,
            audit_history: None,
            audit_history_load_gen: 0,
            security_runtime,
            execution_coordinator,
            audit_log,
            process_supervisor,
            execution_sandbox,
            fs_mediator,
            last_supervision_seq: current_supervision_seq(),
            plugin_notifications: VecDeque::new(),
            protected_write_grants: HashMap::new(),
            broadcast_protected_opt_in: None,
            mc_broadcast_protected_opt_in: None,
            #[cfg(unix)]
            daemon_protection_fallback: HashMap::new(),
            #[cfg(unix)]
            detached_protection: HashMap::new(),
            bridge_window: Arc::clone(&bridge_window),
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
        register_plugin_bridge_window(window_id, Arc::clone(&bridge_window));
        app.sync_bridge_snapshot();
        {
            cx.background_executor()
                .spawn(async move {
                    let host = edda::plugin_host::global_plugin_host();
                    host.start_startup_plugins();
                    use edda::plugin_host::PluginEventPayload as Event;
                    static READY: std::sync::Once = std::sync::Once::new();
                    READY.call_once(|| {
                        host.emit_event_or_activate(Event::AppReady { schema_version: 1 })
                    });
                    host.emit_event_or_activate(Event::WindowCreated {
                        schema_version: 1,
                        window_id: plugin_events::window_id(window_id),
                    });
                })
                .detach();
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
                app.launch_workspace(ws_name, &start_dir, prepared, cx)
            } else {
                restore.is_some_and(|win| {
                    app.try_restore_workspace_session_interactive(win, prepared, &start_dir, cx)
                })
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
        let (adapter_confirm_tx, adapter_confirm_rx) =
            async_channel::bounded::<PendingAdapterConfirmEnvelope>(16);
        register_adapter_confirm_sink(window_id, adapter_confirm_tx);

        // Task 1: Instant event-driven PTY + supervision wakeup (NEVER blocks on slow timers -> 0ms typing latency).
        let radar_kick = radar_tx.clone();
        cx.spawn(async move |this, cx| {
            while wake_rx.recv().await.is_ok() {
                loop {
                    let res = this.update(cx, |app, cx| {
                        let (published, still_pending, radar_active) =
                            app.publish_ready_snapshots(cx);
                        let pruned = app.prune_exited_panes_headless(cx);
                        let seq = current_supervision_seq();
                        let sup_changed = seq != app.last_supervision_seq;
                        if sup_changed {
                            app.last_supervision_seq = seq;
                            app.sync_titlebar(cx);
                        }
                        if published || pruned || sup_changed {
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

        // Task 1b: AdapterBridge non-blocking Confirm pump (never blocks GPUI thread or 1.5s bridge socket).
        cx.spawn(async move |this, cx| {
            while let Ok(env) = adapter_confirm_rx.recv().await {
                let updated = this.update(cx, |app, cx| {
                    let Some((owner, pid)) = adapter_owner(&env.request) else {
                        return;
                    };
                    if owner != app.window_id || !app.panes.contains_key(&pid) {
                        remove_adapter_pending_entry(&env.pending_id);
                        return;
                    }
                    let target_panes = vec![pid];
                    let preview = env
                        .preview
                        .or_else(|| env.request.preview.clone())
                        .unwrap_or_default();
                    let actor_fallback = env.request.actor.id.to_string();
                    let adapter_label = env
                        .request
                        .identity
                        .adapter_id
                        .as_deref()
                        .unwrap_or(&actor_fallback);
                    let title = format!("Confirm adapter action ({adapter_label})");
                    let summary = env
                        .verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| format!("Action: {:?}", env.request.action));
                    let req = env.request;
                    let verdict = env.verdict;
                    let pending_id = env.pending_id;
                    let eval_policy_rev = env.eval_policy_rev;
                    app.enqueue_pending_operation(
                        req,
                        verdict,
                        (title, summary, preview, target_panes),
                        PendingOperationKind::AdapterToolCall {
                            pending_id,
                            eval_policy_rev,
                        },
                        cx,
                    );
                });
                if updated.is_err() {
                    break;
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

        app.maybe_spawn_update_check(cx);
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

    pub(crate) fn maybe_spawn_update_check(&mut self, cx: &mut Context<Self>) {
        let target_url = "https://api.github.com/repos/midnattsol/edda/releases/latest";
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        self.evaluate_execution_hook_async(
            (
                edda::execution::ExecutionHookKind::BeforeNetworkRequest,
                edda::execution::ExecutionAction::NetworkRequest,
                None,
                actor,
            ),
            (target_url.as_bytes().to_vec(), Some(target_url.to_owned())),
            cx,
            move |app, req, verdict, cx| match verdict.decision {
                edda::execution::ExecutionDecision::Allow => {
                    app.spawn_update_check(cx);
                }
                edda::execution::ExecutionDecision::Confirm => {
                    app.enqueue_pending_operation(
                        req,
                        verdict,
                        (
                            "Confirm startup update check".to_owned(),
                            "Startup update check requires confirmation by policy".to_owned(),
                            target_url.to_owned(),
                            Vec::new(),
                        ),
                        PendingOperationKind::NetworkConnect {
                            target: NetworkConfirmTarget::UpdateCheck,
                        },
                        cx,
                    );
                }
                edda::execution::ExecutionDecision::Deny => {
                    app.record_audit_event(
                        edda::audit::AuditEventKind::ExecutionEvaluated,
                        (
                            Some(edda::execution::ExecutionHookKind::BeforeNetworkRequest),
                            Some(edda::execution::ExecutionAction::NetworkRequest),
                            Some(edda::execution::ExecutionDecision::Deny),
                        ),
                        None,
                        Some(verdict.coverage_at_eval),
                        Some(target_url.to_owned()),
                        verdict.reasons.first().map(|r| r.reason.clone()),
                    );
                }
            },
        );
    }

    pub fn reload_config(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.discard_pending_config_save();
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforePolicyChange)
        {
            self.request_policy_mutation(
                "config.toml reload".to_owned(),
                "config.toml".to_owned(),
                |app, cx| app.apply_reloaded_config(cx),
                cx,
            );
            return;
        }
        let (req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforePolicyChange,
            edda::execution::ExecutionAction::PolicyChange,
            None,
            actor,
            b"config.toml",
            Some("config.toml reload"),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                self.enqueue_pending_operation(
                    req,
                    verdict,
                    (
                        "Confirm configuration reload".to_owned(),
                        "Config reload requires confirmation by policy".to_owned(),
                        "config.toml".to_owned(),
                        Vec::new(),
                    ),
                    PendingOperationKind::PolicyReload,
                    cx,
                );
                return;
            }
            edda::execution::ExecutionDecision::Deny => {
                self.show_toast("Config reload blocked by policy".to_owned(), cx);
                return;
            }
        }
        self.apply_reloaded_config(cx);
        window.set_background_appearance(self.window_background_appearance());
        self.commit_layout_change(window, cx);
    }

    pub(crate) fn apply_reloaded_config(&mut self, cx: &mut Context<Self>) {
        let reloaded = EddaConfig::config_path()
            .filter(|p| p.exists())
            .and_then(|p| self.config.prepare_hot_reload_from(&p).ok());
        let (cfg, security_or_policy_changed) = match reloaded {
            Some((next, delta)) => {
                // Invariant: config hot-reload preserves live shell processes (`!delta.requires_shell_restart`).
                let bump = delta.policy_revision_bump_needed || delta.security_changed;
                (next, bump)
            }
            None => (EddaConfig::load_or_create(), true),
        };
        let audit_changed = cfg.security.audit != self.config.security.audit;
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
        update_shared_security_config(&self.config);
        let host_cfg = edda::plugin_host::HostAppConfig::edda_default();
        if let Some(rt) = &self.security_runtime {
            let fs_policy = crate::build_fs_policy_for_config(&self.config, &host_cfg);
            if security_or_policy_changed || audit_changed {
                let _ = rt.reload_policies_in_place(Some(fs_policy));
            }
            self.fs_mediator = rt.active_fs_mediator();
            crate::plugins::sync_adapter_runtime_from_config(rt, &self.config);
            if audit_changed {
                let audit = &self.config.security.audit;
                let result = rt
                    .audit_log
                    .reconfigure(Self::build_audit_config(audit, &host_cfg));
                if let Err(err) = &result {
                    eprintln!("edda: failed to reload audit configuration: {err}");
                }
                self.audit_log =
                    (audit.enabled && result.is_ok()).then(|| Arc::clone(&rt.audit_log));
                let shared_cov = self.execution_coordinator.shared_coverage_registry();
                let mut sb =
                    edda::sandbox::ExecutionSandbox::new("edda").with_coverage_registry(shared_cov);
                if let Some(log) = &self.audit_log {
                    sb = sb.with_audit_log(Arc::clone(log));
                }
                self.execution_sandbox = Arc::new(sb);
            }
        } else {
            self.fs_mediator = Arc::new(Self::build_fs_mediator(
                &self.config,
                &host_cfg,
                self.audit_log.clone(),
            ));
            if audit_changed {
                self.audit_log =
                    Self::audit_log_from_config(&self.config.security.audit, &host_cfg);
                let shared_cov = self.execution_coordinator.shared_coverage_registry();
                let mut sb =
                    edda::sandbox::ExecutionSandbox::new("edda").with_coverage_registry(shared_cov);
                if let Some(log) = &self.audit_log {
                    sb = sb.with_audit_log(Arc::clone(log));
                    if let Some(sup) = &self.process_supervisor {
                        sup.attach_audit_log(Arc::clone(log));
                    }
                }
                self.execution_sandbox = Arc::new(sb);
            }
        }
        if security_or_policy_changed {
            if self.security_runtime.is_none() {
                self.execution_coordinator.bump_policy_revision();
            }
            self.protection_epoch = self.protection_epoch.saturating_add(1);
            // Any pending human confirmation must be invalidated across policy changes.
            self.invalidate_stale_pending_operations(cx);
            self.dismiss_pending_protection(cx);
        }
        self.sync_bridge_snapshot();
        {
            let host_cfg = crate::plugins::build_plugin_host_config(&self.config);
            cx.background_executor()
                .spawn(async move {
                    edda::plugin_host::global_plugin_host().reload(host_cfg);
                })
                .detach();
        }
        if control_enabled {
            self.start_control_server(cx);
        } else {
            self.control_server = None;
        }
        self.record_audit_event(
            edda::audit::AuditEventKind::ConfigReloaded,
            (
                Some(edda::execution::ExecutionHookKind::BeforePolicyChange),
                Some(edda::execution::ExecutionAction::PolicyChange),
                Some(edda::execution::ExecutionDecision::Allow),
            ),
            None,
            None,
            Some("config.toml".to_owned()),
            Some("hot-reloaded config without killing live shells".to_owned()),
        );
        self.emit_after_action(
            edda::execution::ExecutionAction::PolicyChange,
            None,
            "config_reloaded",
        );
        self.update_cell_width(cx);
        self.reset_cursor_blink(cx);
        self.refresh_detached_sessions(cx);
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn set_protection_confirm_focus(&mut self, confirm_focused: bool, cx: &mut Context<Self>) {
        if let Some(pending) = self.pending_protection_confirm.as_mut()
            && pending.confirm_focused != confirm_focused
        {
            pending.confirm_focused = confirm_focused;
            cx.notify();
        }
    }

    pub(crate) fn build_audit_config(
        audit: &crate::config::AuditRetentionConfig,
        host_cfg: &edda::plugin_host::HostAppConfig,
    ) -> edda::audit::AuditConfig {
        let mut cfg = edda::audit::AuditConfig::new(
            host_cfg.audit_dir(),
            edda::execution::HostApplicationId::new("edda"),
        );
        cfg.enabled = audit.enabled;
        cfg.max_file_bytes = u64::from(audit.max_file_mb.max(1)) * 1024 * 1024;
        cfg.max_rotated_files = audit.max_rotated_files.max(1);
        cfg.max_age_secs = u64::from(audit.retention_days.max(1)) * 86_400;
        cfg.redact_on_ingest = audit.redact_on_ingest;
        cfg
    }

    pub(crate) fn audit_log_from_config(
        audit: &crate::config::AuditRetentionConfig,
        host_cfg: &edda::plugin_host::HostAppConfig,
    ) -> Option<Arc<edda::audit::AuditLog>> {
        if !audit.enabled {
            return None;
        }
        let cfg = Self::build_audit_config(audit, host_cfg);
        edda::audit::AuditLog::open(cfg).ok().map(Arc::new)
    }

    pub(crate) fn effective_minimum_coverage_policies(
        &self,
        pane_id: Option<PaneId>,
        profile_override: Option<&str>,
    ) -> Vec<edda::execution::ExecutionPolicy> {
        let scope = pane_id
            .map(|pid| self.pane_policy_scope(pid))
            .unwrap_or_default();
        Self::coverage_for_scope(
            &self.config,
            profile_override.or(scope.profile.as_deref()),
            scope.group.as_deref(),
        )
    }

    fn coverage_for_scope(
        config: &EddaConfig,
        profile_id: Option<&str>,
        group_name: Option<&str>,
    ) -> Vec<edda::execution::ExecutionPolicy> {
        let mut min_cov = config.security.policy.minimum_coverage;
        let merge_cov = |dst: &mut Option<edda::execution::ExecutionCoverage>,
                         src: Option<edda::execution::ExecutionCoverage>| {
            if let Some(c) = src {
                *dst = Some(match *dst {
                    Some(prev) if prev.strength_rank() >= c.strength_rank() => prev,
                    _ => c,
                });
            }
        };
        if let Some(pid) = profile_id
            && let Some(prof) = config.profiles.get(pid)
            && let Some(pol) = &prof.policy
        {
            merge_cov(&mut min_cov, pol.minimum_coverage);
        }
        if let Some(gname) = group_name
            && let Some(grp) = config.groups.get(gname)
            && let Some(pol) = &grp.policy
        {
            merge_cov(&mut min_cov, pol.minimum_coverage);
        }
        let eff_sb = config.effective_sandbox(None, profile_id, group_name, None);
        merge_cov(&mut min_cov, eff_sb.minimum_coverage);

        let enforcement = match config.security.policy.enforcement {
            Some(edda::policy::PolicyEnforcement::Advisory) => {
                edda::execution::EnforcementLevel::Advisory
            }
            _ => edda::execution::EnforcementLevel::Mandatory,
        };
        match min_cov {
            Some(cov) => vec![edda::execution::ExecutionPolicy::new(
                "edda:configured-min-coverage",
                edda::execution::ExecutionScope::Global,
                enforcement,
                Some(cov),
            )],
            None => Vec::new(),
        }
    }

    pub(crate) fn build_fs_mediator(
        config: &EddaConfig,
        host_cfg: &edda::plugin_host::HostAppConfig,
        _audit_log: Option<Arc<edda::audit::AuditLog>>,
    ) -> edda::fs_mediation::FsMediator {
        let mut allowed_roots = Vec::new();
        for ws in config.workspaces.values() {
            if let Some(root) = ws.root.as_deref().filter(|s| !s.trim().is_empty()) {
                allowed_roots.push(PathBuf::from(root));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            allowed_roots.push(cwd);
        }
        edda::fs_mediation::FsMediator::from_host_dirs(
            host_cfg.config_dir.clone(),
            host_cfg.data_root.clone(),
            host_cfg.runtime_dir.clone(),
            allowed_roots,
        )
    }

    pub(crate) fn pane_execution_session_id(
        &self,
        pane_id: Option<PaneId>,
    ) -> edda::execution::ExecutionSessionId {
        match pane_id {
            Some(pid) => edda::execution::ExecutionSessionId::new(format!(
                "edda:win:{}:pane:{}",
                self.window_id, pid.0
            )),
            None => {
                edda::execution::ExecutionSessionId::new(format!("edda:win:{}", self.window_id))
            }
        }
    }

    pub(crate) fn session_coverage_snapshot(
        &self,
        pane_id: Option<PaneId>,
    ) -> edda::execution::SessionCoverageSnapshot {
        let target_pane = pane_id.or_else(|| self.active_pane_id());
        if let Some(pid) = target_pane {
            let sid = self.pane_execution_session_id(Some(pid));
            let reg_snap = self
                .execution_coordinator
                .coverage_registry()
                .snapshot(&sid);
            if !reg_snap.domains.is_empty() {
                return reg_snap;
            }
            if let Some(session) = self.panes.get(&pid) {
                return session.execution_coverage_snapshot();
            }
        }
        edda::execution::SessionCoverageSnapshot::default()
    }

    pub(crate) fn pane_execution_coverage(
        &self,
        pane_id: Option<PaneId>,
        domain: edda::execution::CoverageDomain,
    ) -> edda::execution::ExecutionCoverage {
        let Some(pid) = pane_id else {
            if let Some(active) = self.active_pane_id() {
                let snap = self.session_coverage_snapshot(Some(active));
                let dom_cov = snap.get(domain);
                if dom_cov != edda::execution::ExecutionCoverage::Unknown {
                    return dom_cov;
                }
                if !snap.domains.is_empty() {
                    return snap.aggregate_coverage_headline().headline;
                }
            }
            return edda::execution::ExecutionCoverage::Observed;
        };
        let sid = self.pane_execution_session_id(Some(pid));
        let reg_snap = self
            .execution_coordinator
            .coverage_registry()
            .snapshot(&sid);
        if !reg_snap.domains.is_empty() {
            return reg_snap.get(domain);
        }
        if let Some(session) = self.panes.get(&pid) {
            return session.execution_coverage_snapshot().get(domain);
        }
        edda::execution::ExecutionCoverage::Unknown
    }

    pub(crate) fn resolved_config_policy_hash(&self) -> String {
        let rev = self.execution_coordinator.policy_revision();
        edda::policy::PolicyEvaluationRequest::hash_payload(
            format!("rev:{rev}:epoch:{}", self.protection_epoch).as_bytes(),
        )
    }

    fn pane_policy_scope(&self, pid: PaneId) -> PanePolicyScope {
        let group = self
            .tabs
            .iter()
            .find(|t| t.root.contains(pid))
            .and_then(|t| t.group_id)
            .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid));
        PanePolicyScope {
            group: group.map(|g| g.name.clone()),
            profile: self.panes.get(&pid).and_then(|s| s.profile.clone()),
        }
    }

    fn coverage_for_panes(&self, panes: &[PaneId]) -> Vec<edda::execution::ExecutionPolicy> {
        if panes.is_empty() {
            return self.effective_minimum_coverage_policies(None, None);
        }
        panes
            .iter()
            .flat_map(|&pid| self.effective_minimum_coverage_policies(Some(pid), None))
            .collect()
    }

    fn collect_scoped_policy_rules(
        &self,
        hook: edda::execution::ExecutionHookKind,
        panes: &[PaneId],
    ) -> Vec<edda::policy::ScopedPolicyRule> {
        Self::rules_for_scopes(
            &self.config,
            hook,
            panes.iter().map(|&pid| self.pane_policy_scope(pid)),
        )
    }

    fn rules_for_scopes(
        config: &EddaConfig,
        hook: edda::execution::ExecutionHookKind,
        scopes: impl IntoIterator<Item = PanePolicyScope>,
    ) -> Vec<edda::policy::ScopedPolicyRule> {
        let mut out = Vec::new();
        let push_block = |dst: &mut Vec<edda::policy::ScopedPolicyRule>,
                          block: &crate::config::ScopedPolicyConfig,
                          level: edda::policy::PolicyScopeLevel,
                          scope_id: Option<String>| {
            if block.enabled == Some(false) {
                return;
            }
            for rule in &block.rules {
                if rule.applies_to_hook(Some(hook)) {
                    dst.push(rule.to_scoped_rule(level, scope_id.clone()));
                }
            }
        };
        push_block(
            &mut out,
            &config.security.policy,
            edda::policy::PolicyScopeLevel::Global,
            None,
        );
        let mut groups = std::collections::BTreeSet::new();
        let mut profiles = std::collections::BTreeSet::new();
        for scope in scopes {
            groups.extend(scope.group);
            profiles.extend(scope.profile);
        }
        for name in groups {
            if let Some(pol) = config.groups.get(&name).and_then(|g| g.policy.as_ref()) {
                push_block(
                    &mut out,
                    pol,
                    edda::policy::PolicyScopeLevel::Group,
                    Some(name),
                );
            }
        }
        for id in profiles {
            if let Some(pol) = config.profiles.get(&id).and_then(|p| p.policy.as_ref()) {
                push_block(
                    &mut out,
                    pol,
                    edda::policy::PolicyScopeLevel::Profile,
                    Some(id),
                );
            }
        }
        out
    }

    pub(crate) fn build_execution_request_for_panes(
        &self,
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
        panes: &[PaneId],
        actor: (
            edda::identity::ExecutionIdentity,
            edda::execution::ExecutionOrigin,
        ),
        payload: &[u8],
        preview: Option<&str>,
    ) -> edda::execution::ExecutionRequest {
        let (identity, origin) = actor;
        let first_pane = panes.first().copied();
        let session_id = self.pane_execution_session_id(first_pane);
        let domain = match hook {
            edda::execution::ExecutionHookKind::BeforePaste
            | edda::execution::ExecutionHookKind::BeforeBroadcast
            | edda::execution::ExecutionHookKind::BeforeAgentWrite
            | edda::execution::ExecutionHookKind::BeforeExternalWrite
            | edda::execution::ExecutionHookKind::BeforeCommand => {
                edda::execution::CoverageDomain::CommandExec
            }
            edda::execution::ExecutionHookKind::BeforeToolCall
            | edda::execution::ExecutionHookKind::BeforeAgentAction
            | edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                edda::execution::CoverageDomain::ToolCall
            }
            edda::execution::ExecutionHookKind::BeforeFileRead
            | edda::execution::ExecutionHookKind::BeforeFileWrite
            | edda::execution::ExecutionHookKind::BeforeFileDelete => {
                edda::execution::CoverageDomain::FileSystem
            }
            edda::execution::ExecutionHookKind::BeforeNetworkRequest => {
                edda::execution::CoverageDomain::Network
            }
            edda::execution::ExecutionHookKind::BeforeProcessSpawn
            | edda::execution::ExecutionHookKind::BeforeClose
            | edda::execution::ExecutionHookKind::BeforePrivilegeChange => {
                edda::execution::CoverageDomain::ProcessTree
            }
            edda::execution::ExecutionHookKind::BeforeSecretAccess => {
                edda::execution::CoverageDomain::CredentialAccess
            }
            edda::execution::ExecutionHookKind::BeforeProtectionChange
            | edda::execution::ExecutionHookKind::BeforePolicyChange
            | edda::execution::ExecutionHookKind::AfterAction => {
                edda::execution::CoverageDomain::CommandExec
            }
        };
        let observed_coverage = self.pane_execution_coverage(first_pane, domain);
        let target_digest = self.current_target_digest(panes);
        let scope = edda::execution::ScopeRef::new(
            edda::execution::ScopeKind::Custom("window".to_owned()),
            edda::protection::format_external_id(edda::protection::ExternalEntityId::window(
                self.window_id,
            )),
        );
        let scope_digest = edda::protection::ScopeTargetDigest {
            epoch: target_digest.epoch,
            scope_count: target_digest.target_count,
            sha256_hex: target_digest.sha256_hex.clone(),
        };
        let targets = panes
            .iter()
            .map(|&pid| {
                let prot = self.pane_protection(pid);
                let tab_id = self
                    .tabs
                    .iter()
                    .find(|t| t.root.contains(pid))
                    .map_or(0, |t| t.id);
                edda::execution::ExecutionTarget::Pane {
                    window_id: self.window_id,
                    tab_id,
                    pane_id: pid.0,
                    protection: prot,
                }
            })
            .collect();
        let any_protected = panes.iter().any(|&pid| self.pane_protection(pid).protected);
        let exec_actor = edda::identity::ExecutionActor {
            id: identity.actor_id.clone(),
            kind: identity.actor_kind,
            display_name: identity.executable_path.clone(),
        };
        let policy_hash = self.resolved_config_policy_hash();
        edda::execution::ExecutionRequest {
            request_id: edda::execution::ExecutionRequestId::next(),
            hook,
            action,
            session_id,
            actor: exec_actor,
            identity,
            context: edda::execution::ExecutionContext {
                host_app_id: edda::execution::HostApplicationId::new("edda"),
                host_capabilities: Vec::new(),
                origin,
                scopes: vec![scope.clone()],
                active_scope: Some(scope),
                scope_target_digest: scope_digest,
                policy_epoch: self.protection_epoch,
                snapshot: None,
            },
            targets,
            resources: Vec::new(),
            required_capability: None,
            payload_hash: edda::execution::ExecutionRequest::hash_payload(payload),
            payload_bytes: payload.len(),
            preview: preview.map(str::to_owned),
            coverage_domain: domain,
            observed_coverage,
            policy_hash,
            any_protected,
            shell_capable_preexec: false,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        }
    }

    pub(crate) fn evaluate_execution_hook_full(
        &self,
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
        pane_id: Option<PaneId>,
        actor: (
            edda::identity::ExecutionIdentity,
            edda::execution::ExecutionOrigin,
        ),
        payload: &[u8],
        preview: Option<&str>,
    ) -> (
        edda::execution::ExecutionRequest,
        edda::execution::ExecutionEvaluationVerdict,
    ) {
        let panes: Vec<PaneId> = pane_id.into_iter().collect();
        let req =
            self.build_execution_request_for_panes(hook, action, &panes, actor, payload, preview);
        let policies = self.effective_minimum_coverage_policies(pane_id, None);
        let scoped_rules = self.collect_scoped_policy_rules(hook, &panes);
        // Never execute synchronous PluginHost IPC on the GPUI thread; plugin-interested hooks
        // should dispatch through `evaluate_execution_hook_async`.
        let verdict = self
            .execution_coordinator
            .evaluate(&req, &policies, &scoped_rules, None);
        (req, verdict)
    }

    pub(crate) fn evaluate_execution_hook_async(
        &self,
        target_ctx: (
            edda::execution::ExecutionHookKind,
            edda::execution::ExecutionAction,
            Option<PaneId>,
            (
                edda::identity::ExecutionIdentity,
                edda::execution::ExecutionOrigin,
            ),
        ),
        payload_ctx: (Vec<u8>, Option<String>),
        cx: &mut Context<Self>,
        on_verdict: impl FnOnce(
            &mut Self,
            edda::execution::ExecutionRequest,
            edda::execution::ExecutionEvaluationVerdict,
            &mut Context<Self>,
        ) + 'static,
    ) {
        let (hook, action, pane_id, actor) = target_ctx;
        let (payload, preview) = payload_ctx;
        let panes: Vec<PaneId> = pane_id.into_iter().collect();
        let native_allows = !pane_id.is_some_and(|pid| self.pane_protection(pid).protected);
        let policies = self.effective_minimum_coverage_policies(pane_id, None);
        let scoped_rules = self.collect_scoped_policy_rules(hook, &panes);
        let req = self.build_execution_request_for_panes(
            hook,
            action,
            &panes,
            actor,
            &payload,
            preview.as_deref(),
        );
        if scoped_rules.is_empty()
            && policies.is_empty()
            && matches!(
                self.execution_coordinator
                    .evaluate_fast_or_skip(hook, native_allows),
                edda::execution::FastPathOutcome::AllowNoAlloc
            )
        {
            let verdict = self
                .execution_coordinator
                .evaluate(&req, &policies, &scoped_rules, None);
            let deferred = (req, verdict);
            cx.spawn(async move |this, cx| {
                let _ = this.update(cx, |app, cx| {
                    on_verdict(app, deferred.0, deferred.1, cx);
                });
            })
            .detach();
            return;
        }
        if !self.execution_coordinator.is_hook_interested(hook) {
            let verdict = self
                .execution_coordinator
                .evaluate(&req, &policies, &scoped_rules, None);
            cx.spawn(async move |this, cx| {
                let _ = this.update(cx, |app, cx| {
                    on_verdict(app, req, verdict, cx);
                });
            })
            .detach();
            return;
        }
        let coord = Arc::clone(&self.execution_coordinator);
        cx.spawn(async move |this, cx| {
            let (req, verdict) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: &dyn edda::execution::ExecutionPluginEvaluator =
                        edda::plugin_host::global_plugin_host();
                    let verdict = coord.evaluate(&req, &policies, &scoped_rules, Some(evaluator));
                    (req, verdict)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.record_audit_event(
                    edda::audit::AuditEventKind::ExecutionEvaluated,
                    (Some(hook), Some(action), Some(verdict.decision)),
                    pane_id,
                    Some(verdict.coverage_at_eval),
                    preview.clone(),
                    verdict.reasons.first().map(|r| r.reason.clone()),
                );
                on_verdict(app, req, verdict, cx);
            });
        })
        .detach();
    }

    pub(crate) fn record_audit_event(
        &self,
        event_kind: edda::audit::AuditEventKind,
        outcome: (
            Option<edda::execution::ExecutionHookKind>,
            Option<edda::execution::ExecutionAction>,
            Option<edda::execution::ExecutionDecision>,
        ),
        pane_id: Option<PaneId>,
        coverage: Option<edda::execution::ExecutionCoverage>,
        target_summary: Option<String>,
        reason: Option<String>,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let (hook, action, decision) = outcome;
        let mut rec = edda::audit::AuditRecord::new("edda", event_kind);
        rec.session_id = pane_id.map(|pid| self.pane_execution_session_id(Some(pid)));
        rec.hook = hook;
        rec.action = action;
        rec.decision = decision;
        rec.coverage = coverage;
        rec.target_summary = target_summary;
        rec.reason = reason;
        let _ = log.record(rec);
    }

    pub(crate) fn emit_after_action(
        &self,
        action: edda::execution::ExecutionAction,
        pane_id: Option<PaneId>,
        summary: &str,
    ) {
        if matches!(
            self.execution_coordinator
                .evaluate_fast_or_skip(edda::execution::ExecutionHookKind::AfterAction, true),
            edda::execution::FastPathOutcome::AllowNoAlloc
        ) {
            return;
        }
        let panes: Vec<PaneId> = pane_id.into_iter().collect();
        let req = self.build_execution_request_for_panes(
            edda::execution::ExecutionHookKind::AfterAction,
            action,
            &panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            summary.as_bytes(),
            Some(summary),
        );
        let policies = self.effective_minimum_coverage_policies(pane_id, None);
        let scoped_rules = self
            .collect_scoped_policy_rules(edda::execution::ExecutionHookKind::AfterAction, &panes);
        let coord = Arc::clone(&self.execution_coordinator);
        if coord.is_hook_interested(edda::execution::ExecutionHookKind::AfterAction) {
            let _ = std::thread::Builder::new()
                .name("edda-after-action".to_owned())
                .spawn(move || {
                    let evaluator: &dyn edda::execution::ExecutionPluginEvaluator =
                        edda::plugin_host::global_plugin_host();
                    let _ = coord.evaluate(&req, &policies, &scoped_rules, Some(evaluator));
                });
        } else {
            let _ = coord.evaluate(&req, &policies, &scoped_rules, None);
        }
    }

    /// Evaluates `BeforeAdapterActivation` locally (non-blocking) for an adapter launch.
    /// Updates `CoverageRegistry` (and daemon metadata when applicable) with
    /// `CoverageDomain::ToolCall = Cooperative` after a consented adapter pane spawns.
    pub(crate) fn record_adapter_activation_coverage(
        &self,
        adapter_id: &str,
        pane_id: PaneId,
        session_id: &edda::execution::ExecutionSessionId,
    ) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        let mut snap = session.execution_coverage_snapshot();
        snap.update(
            edda::execution::CoverageDomain::ToolCall,
            edda::execution::ExecutionCoverage::Cooperative,
            format!("adapter '{adapter_id}' attached"),
        );
        self.execution_coordinator
            .coverage_registry()
            .set_session_snapshot(session_id.clone(), snap.clone());
        #[cfg(unix)]
        if let Some(daemon_id) = session.daemon_pane_id() {
            let _ = crate::daemon::client::set_pane_coverage_sync(daemon_id, snap);
        }
        #[cfg(not(unix))]
        let _ = snap;
    }

    /// Evaluates path access against `FsMediator` (`BeforeFileRead`/`BeforeFileWrite`).
    pub(crate) fn check_fs_mediation(
        &self,
        path: &std::path::Path,
        access: edda::fs_mediation::FsAccessKind,
    ) -> Result<(), String> {
        match self.fs_mediator.check_access(path, access) {
            Ok(edda::fs_mediation::FsMediationDecision::Allowed { .. }) => Ok(()),
            Ok(edda::fs_mediation::FsMediationDecision::Denied { reason, .. }) => Err(reason),
            Ok(edda::fs_mediation::FsMediationDecision::RequiresConfirmation {
                reason, ..
            }) => Err(reason),
            Err(err) => Err(err.to_string()),
        }
    }

    #[cfg(unix)]
    pub(crate) fn daemon_confirm_key_for_panes(&self, panes: &[PaneId]) -> Option<String> {
        let mut daemon_ids: Vec<u64> = panes
            .iter()
            .filter_map(|pid| self.panes.get(pid)?.daemon_pane_id())
            .collect();
        if daemon_ids.is_empty() {
            return None;
        }
        daemon_ids.sort_unstable();
        daemon_ids.dedup();
        Some(format!(
            "confirm:epoch:{}:panes:{}",
            self.protection_epoch,
            daemon_ids
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ))
    }

    #[cfg(not(unix))]
    pub(crate) fn daemon_confirm_key_for_panes(&self, _panes: &[PaneId]) -> Option<String> {
        None
    }

    pub(crate) fn try_claim_daemon_confirm(&self, panes: &[PaneId]) -> Result<Option<String>, ()> {
        #[cfg(unix)]
        {
            let Some(key) = self.daemon_confirm_key_for_panes(panes) else {
                return Ok(None);
            };
            let first_daemon_pane = panes
                .iter()
                .filter_map(|pid| self.panes.get(pid)?.daemon_pane_id())
                .next()
                .unwrap_or(0);
            let sock = crate::daemon::daemon_socket_path();
            match crate::daemon::client::claim_confirm_prompt_on_socket(
                &sock,
                &key,
                self.window_id,
                first_daemon_pane,
            ) {
                Ok(true) | Err(_) => Ok(Some(key)),
                Ok(false) => Err(()),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = panes;
            Ok(None)
        }
    }

    pub(crate) fn release_daemon_confirm_key(&self, key: Option<&str>) {
        #[cfg(unix)]
        if let Some(prompt_key) = key {
            let sock = crate::daemon::daemon_socket_path();
            let owned = prompt_key.to_owned();
            std::thread::Builder::new()
                .name("edda-confirm-release".to_owned())
                .spawn(move || {
                    let _ = crate::daemon::client::release_confirm_prompt_on_socket(&sock, &owned);
                })
                .ok();
        }
        #[cfg(not(unix))]
        let _ = key;
    }

    #[cfg(test)]
    pub(crate) fn issue_token_for_prepared_request(
        coordinator: &edda::execution::ExecutionCoordinator,
        req: &edda::execution::ExecutionRequest,
        policies: &[edda::execution::ExecutionPolicy],
        scoped_rules: &[edda::policy::ScopedPolicyRule],
        evaluator: Option<&dyn edda::execution::ExecutionPluginEvaluator>,
    ) -> Option<edda::execution::HumanAuthorizationToken> {
        let verdict = coordinator.evaluate(req, policies, scoped_rules, evaluator);
        match verdict.decision {
            edda::execution::ExecutionDecision::Deny => None,
            edda::execution::ExecutionDecision::Confirm => coordinator
                .issue_authorization_token(req, &verdict, PendingProtectionConfirm::default_ttl())
                .ok(),
            edda::execution::ExecutionDecision::Allow => {
                let mut host_confirm_rules = scoped_rules.to_vec();
                host_confirm_rules.push(edda::policy::ScopedPolicyRule {
                    rule_id: "host:pending_confirm".to_owned(),
                    scope_level: edda::policy::PolicyScopeLevel::Global,
                    scope_id: None,
                    enforcement: edda::policy::PolicyEnforcement::Mandatory,
                    decision: edda::policy::PolicyDecisionKind::Confirm,
                    reason: "Host confirmation gate".to_owned(),
                    reason_es: None,
                    code: Some("host_confirm".to_owned()),
                });
                let confirm_verdict =
                    coordinator.evaluate(req, policies, &host_confirm_rules, evaluator);
                if confirm_verdict.decision != edda::execution::ExecutionDecision::Confirm {
                    return None;
                }
                coordinator
                    .issue_authorization_token(
                        req,
                        &confirm_verdict,
                        PendingProtectionConfirm::default_ttl(),
                    )
                    .ok()
            }
        }
    }

    pub(crate) fn build_host_confirm_eval(
        &self,
        hook_action: (
            edda::execution::ExecutionHookKind,
            edda::execution::ExecutionAction,
        ),
        panes: &[PaneId],
        payload: &[u8],
        preview: Option<&str>,
        rule_id: &str,
        reason: &str,
    ) -> Result<
        (
            edda::execution::ExecutionRequest,
            edda::execution::ExecutionEvaluationVerdict,
        ),
        String,
    > {
        let (hook, action) = hook_action;
        let req = self.build_execution_request_for_panes(
            hook,
            action,
            panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            payload,
            preview,
        );
        let policies = self.coverage_for_panes(panes);
        let mut scoped_rules = self.collect_scoped_policy_rules(hook, panes);
        scoped_rules.push(edda::policy::ScopedPolicyRule {
            rule_id: rule_id.to_owned(),
            scope_level: edda::policy::PolicyScopeLevel::Global,
            scope_id: None,
            enforcement: edda::policy::PolicyEnforcement::Mandatory,
            decision: edda::policy::PolicyDecisionKind::Confirm,
            reason: reason.to_owned(),
            reason_es: None,
            code: Some(rule_id.to_owned()),
        });
        let verdict = self
            .execution_coordinator
            .evaluate(&req, &policies, &scoped_rules, None);
        if verdict.decision == edda::execution::ExecutionDecision::Deny {
            return Err(verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "Action denied by execution policy".to_owned()));
        }
        Ok((req, verdict))
    }

    fn present_protection_confirm(
        &mut self,
        pending: PendingProtectionConfirm,
        cx: &mut Context<Self>,
    ) {
        let opened_at = pending.opened_at;
        self.protection_details_open = false;
        self.pending_protection_confirm = Some(pending);
        cx.notify();

        // Idle terminals may not produce another frame when the button becomes available.
        cx.spawn(async move |this, cx| {
            let delay = PendingProtectionConfirm::ARM_DELAY.saturating_sub(opened_at.elapsed());
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .pending_protection_confirm
                    .as_ref()
                    .is_some_and(|p| p.opened_at == opened_at)
                {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn open_legacy_protection_confirm(
        &mut self,
        pending: PendingProtectionConfirm,
        exec_req: edda::execution::ExecutionRequest,
        exec_verdict: edda::execution::ExecutionEvaluationVerdict,
        cx: &mut Context<Self>,
    ) {
        let expires_at = pending.expires_at;
        let coverage_breakdown = pending.target_panes.first().copied().map(|pid| {
            self.session_coverage_snapshot(Some(pid))
                .aggregate_coverage_headline()
        });
        let op = PendingOperation::new(
            exec_req,
            exec_verdict,
            PendingOperationKind::LegacyConfirm,
            expires_at,
            coverage_breakdown,
        );
        let op_id = op.id;
        self.dismiss_pending_protection(cx);
        self.pending_operations.insert(op_id, op);
        self.active_pending_op_id = Some(op_id);
        self.present_protection_confirm(pending, cx);
    }

    pub(crate) fn pending_close_opened_at(&self) -> Option<Instant> {
        self.pending_close_opened_at
    }

    /// Evaluates `BeforePolicyChange` (async via `PluginHost` if interested) before executing a
    /// policy/security settings mutation closure, routing `Confirm` through `PendingProtectionConfirm`.
    pub(crate) fn request_policy_mutation(
        &mut self,
        summary: String,
        preview: String,
        apply: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        self.evaluate_execution_hook_async(
            (
                edda::execution::ExecutionHookKind::BeforePolicyChange,
                edda::execution::ExecutionAction::PolicyChange,
                None,
                actor,
            ),
            (preview.as_bytes().to_vec(), Some(preview.clone())),
            cx,
            move |app, req, verdict, cx| match verdict.decision {
                edda::execution::ExecutionDecision::Allow => {
                    apply(app, cx);
                    app.emit_after_action(
                        edda::execution::ExecutionAction::PolicyChange,
                        None,
                        &summary,
                    );
                }
                edda::execution::ExecutionDecision::Confirm => {
                    let title = "Confirm security policy change".to_owned();
                    app.enqueue_pending_operation(
                        req,
                        verdict,
                        (title, summary.clone(), preview, Vec::new()),
                        PendingOperationKind::PolicyMutation {
                            summary,
                            apply: Box::new(apply),
                        },
                        cx,
                    );
                }
                edda::execution::ExecutionDecision::Deny => {
                    let msg = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| "Security policy change blocked by policy".to_owned());
                    app.show_toast(msg, cx);
                }
            },
        );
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

    pub(super) fn write_paste_to_active_targets(&mut self, text: &str, cx: &mut Context<Self>) {
        self.write_paste_or_execute_to_active_targets(
            text,
            false,
            edda::policy::WriteSource::Paste,
            cx,
        );
    }

    pub(crate) fn write_paste_or_execute_to_active_targets(
        &mut self,
        text: &str,
        send_cr: bool,
        source: edda::policy::WriteSource,
        cx: &mut Context<Self>,
    ) {
        self.write_paste_or_execute_to_active_targets_with_followup(
            text,
            send_cr,
            source,
            WriteFollowUp::default(),
            cx,
        );
    }

    pub(crate) fn write_paste_or_execute_to_active_targets_with_followup(
        &mut self,
        text: &str,
        send_cr: bool,
        source: edda::policy::WriteSource,
        follow_up: WriteFollowUp,
        cx: &mut Context<Self>,
    ) {
        let (targets, is_broadcast) = match self.broadcast {
            BroadcastMode::Off => (self.active_pane_id().into_iter().collect::<Vec<_>>(), false),
            BroadcastMode::Tab | BroadcastMode::Group(_) | BroadcastMode::All => (
                self.panes
                    .keys()
                    .copied()
                    .filter(|&id| self.is_pane_broadcast_target(id))
                    .collect(),
                true,
            ),
        };
        if targets.is_empty() {
            return;
        }
        let _ = self.gate_write_operation_with_followup(
            targets,
            text.to_owned(),
            WriteGateOptions {
                send_cr,
                as_paste: true,
                source,
                is_broadcast,
            },
            follow_up,
            cx,
        );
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

    pub(super) fn paste_text_to_pane(
        &mut self,
        pane_id: PaneId,
        text: &str,
        cx: &mut Context<Self>,
    ) {
        if self.mission_control.is_none() && self.is_pane_broadcast_target(pane_id) {
            self.write_paste_to_active_targets(text, cx);
        } else {
            self.gate_write_operation(
                vec![pane_id],
                text.to_owned(),
                false,
                edda::policy::WriteSource::Paste,
                false,
                cx,
            );
        }
    }

    pub fn paste_primary(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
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
            self.paste_text_to_pane(pane_id, &text, cx);
        }
    }

    pub fn paste_clipboard(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
        {
            self.paste_text_to_pane(pane_id, &text, cx);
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
            let msg = if count > 0 {
                format!("{} · {count} {}", s.toast_pasted, s.toast_secrets_redacted)
            } else {
                s.toast_pasted_no_secrets.to_owned()
            };
            let follow_up = WriteFollowUp {
                toast: Some(msg),
                ..Default::default()
            };
            if self.mission_control.is_none() && self.is_pane_broadcast_target(pane_id) {
                self.write_paste_or_execute_to_active_targets_with_followup(
                    &redacted,
                    false,
                    edda::policy::WriteSource::Paste,
                    follow_up,
                    cx,
                );
            } else {
                let _ = self.gate_write_operation_with_followup(
                    vec![pane_id],
                    redacted,
                    WriteGateOptions {
                        send_cr: false,
                        as_paste: true,
                        source: edda::policy::WriteSource::Paste,
                        is_broadcast: false,
                    },
                    follow_up,
                    cx,
                );
            }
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

    pub fn tab_protection(&self, tab_idx: usize) -> edda::protection::EffectiveProtection {
        self.tabs.get(tab_idx).map_or(
            edda::protection::EffectiveProtection {
                protected: false,
                origin: edda::protection::ProtectionOrigin::None,
                override_mode: edda::protection::ProtectionOverride::Inherit,
            },
            |tab| self.tab_protection_for(tab),
        )
    }

    pub fn tab_protection_for(&self, tab: &Tab) -> edda::protection::EffectiveProtection {
        let group_default = tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        edda::protection::resolve_protection(
            tab.protection_override,
            tab.protection_origin_hint,
            group_default,
        )
    }

    pub fn pane_protection(&self, pane_id: PaneId) -> edda::protection::EffectiveProtection {
        self.tabs.iter().find(|t| t.root.contains(pane_id)).map_or(
            edda::protection::EffectiveProtection {
                protected: false,
                origin: edda::protection::ProtectionOrigin::None,
                override_mode: edda::protection::ProtectionOverride::Inherit,
            },
            |tab| self.tab_protection_for(tab),
        )
    }

    pub fn group_protection_summary(
        &self,
        group_id: TabGroupId,
    ) -> edda::protection::GroupProtectionSummary {
        edda::protection::summarize_group_protection(
            self.tabs
                .iter()
                .filter(|t| t.group_id == Some(group_id))
                .map(|t| self.tab_protection_for(t)),
        )
    }

    pub fn any_tab_protected(&self) -> bool {
        self.tabs
            .iter()
            .any(|t| self.tab_protection_for(t).protected)
    }

    #[cfg(unix)]
    pub fn detached_session_protection(
        &self,
        daemon_pane_id: u64,
    ) -> (
        edda::protection::ProtectionOverride,
        edda::protection::ProtectionOrigin,
        bool,
    ) {
        self.detached_protection
            .get(&daemon_pane_id)
            .copied()
            .or_else(|| {
                self.daemon_protection_fallback
                    .get(&daemon_pane_id)
                    .copied()
            })
            .unwrap_or((
                edda::protection::ProtectionOverride::Inherit,
                edda::protection::ProtectionOrigin::None,
                false,
            ))
    }

    pub fn pending_close_protection_info(&self) -> Option<&PendingCloseProtectionInfo> {
        self.pending_close_protection.as_ref()
    }

    pub fn drain_plugin_notifications(&mut self) -> Vec<edda::plugin_host::PluginNotification> {
        self.plugin_notifications.drain(..).collect()
    }

    pub fn shell_capability_for_pane(
        &self,
        pane_id: PaneId,
    ) -> Option<crate::pty::ShellCapabilityMatrix> {
        self.panes
            .get(&pane_id)
            .map(PtySession::shell_capability_matrix)
    }

    pub(crate) fn policy_host_settings(&self) -> edda::policy::PolicyHostSettings {
        let s = &self.config.security;
        edda::policy::PolicyHostSettings {
            confirm_protected_multiline_paste: s.confirm_protected_multiline_paste,
            confirm_all_multiline_paste: s.confirm_all_multiline_paste,
            confirm_close_protected_running: s.confirm_close_protected_running,
            exclude_protected_from_broadcast: s.exclude_protected_from_broadcast,
            require_broadcast_reconfirm: s.require_broadcast_reconfirm,
            external_write_policy: s.external_write_policy,
            gate_spawn_cmd_on_protected: s.gate_spawn_cmd_on_protected,
        }
    }

    pub(crate) fn build_protection_targets(
        &self,
        pane_ids: &[PaneId],
    ) -> Vec<edda::protection::ProtectionTarget> {
        pane_ids
            .iter()
            .map(|&pid| {
                let tab_id = self
                    .tabs
                    .iter()
                    .find(|t| t.root.contains(pid))
                    .map_or(0, |t| t.id);
                edda::protection::ProtectionTarget {
                    window_id: self.window_id,
                    tab_id,
                    pane_id: pid.0,
                    protection: self.pane_protection(pid),
                }
            })
            .collect()
    }

    pub fn current_target_digest(
        &self,
        pane_ids: &[PaneId],
    ) -> edda::protection::ProtectionTargetDigest {
        edda::protection::ProtectionTargetDigest::compute(
            self.protection_epoch,
            &self.build_protection_targets(pane_ids),
        )
    }

    pub(crate) fn has_consented_policy_plugin(&self, hook: edda::policy::PolicyHookKind) -> bool {
        edda::plugin_host::global_plugin_host().has_policy(hook)
    }

    pub(crate) fn is_mc_broadcast_pane_eligible(
        &self,
        pane_id: PaneId,
        all_panes: &[PaneId],
    ) -> bool {
        if !self.config.security.exclude_protected_from_broadcast
            || !self.pane_protection(pane_id).protected
        {
            return true;
        }
        let mut current_prot: Vec<PaneId> = all_panes
            .iter()
            .copied()
            .filter(|&id| self.pane_protection(id).protected)
            .collect();
        current_prot.sort_by_key(|p| p.0);
        self.mc_broadcast_protected_opt_in
            .as_ref()
            .is_some_and(|(opt_panes, saved)| {
                *opt_panes == current_prot && *saved == self.current_target_digest(opt_panes)
            })
    }

    pub(crate) fn bump_protection_epoch(&mut self) {
        self.protection_epoch = self.protection_epoch.wrapping_add(1).max(1);
        if let Some(saved) = &self.broadcast_protected_opt_in {
            let current = self.current_broadcast_protected_digest(self.broadcast);
            if *saved != current {
                self.broadcast_protected_opt_in = None;
            }
        }
        if let Some((opt_panes, saved)) = &self.mc_broadcast_protected_opt_in
            && self.current_target_digest(opt_panes) != *saved
        {
            self.mc_broadcast_protected_opt_in = None;
        }
        self.sync_bridge_snapshot();
    }

    pub(crate) fn on_tab_protection_mutated(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if tab_idx < self.tabs.len() {
            self.sync_tab_panes_daemon_protection(tab_idx);
        }
        self.on_protection_topology_changed(cx);
    }

    pub(crate) fn on_protection_topology_changed(&mut self, cx: &mut Context<Self>) {
        self.bump_protection_epoch();
        self.invalidate_stale_pending_operations(cx);
        if self.any_tab_protected() {
            self.trigger_protected_mode_plugin_activation();
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn toggle_tab_protection(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let group_default = tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let old_eff = self.tab_protection(tab_idx);
        let (next_ov, next_hint) = if old_eff.protected {
            edda::protection::toggle_tab_protection_off(group_default)
        } else {
            edda::protection::toggle_tab_protection_on(group_default, tab.protection_origin_hint)
        };
        let new_eff = edda::protection::resolve_protection(next_ov, next_hint, group_default);
        let panes = self.tab_pane_ids(tab_idx);
        self.gate_protection_downgrade(
            panes,
            old_eff.protected,
            new_eff.protected,
            ProtectionChangeAction::SetTabOverride {
                tab_id,
                override_mode: next_ov,
                origin_hint: next_hint,
            },
            cx,
        );
    }

    pub fn set_tab_protection_override(
        &mut self,
        tab_idx: usize,
        override_mode: edda::protection::ProtectionOverride,
        origin_hint: edda::protection::ProtectionOrigin,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let group_default = tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let old_eff = self.tab_protection(tab_idx);
        let new_eff =
            edda::protection::resolve_protection(override_mode, origin_hint, group_default);
        let panes = self.tab_pane_ids(tab_idx);
        self.gate_protection_downgrade(
            panes,
            old_eff.protected,
            new_eff.protected,
            ProtectionChangeAction::SetTabOverride {
                tab_id,
                override_mode,
                origin_hint,
            },
            cx,
        );
    }

    // Legacy UI gates still run their built-in checks and plugin evaluation.
    // Apply configured execution rules to the same destinations before dispatch.
    fn apply_scoped_gate(
        &self,
        mut verdict: edda::policy::PolicyVerdict,
        panes: &[PaneId],
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
    ) -> edda::policy::PolicyVerdict {
        let rules = self.collect_scoped_policy_rules(hook, panes);
        let policies = self.coverage_for_panes(panes);
        if rules.is_empty() && policies.is_empty() {
            return verdict;
        }
        let mut req = self.build_execution_request_for_panes(
            hook,
            action,
            panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            b"",
            None,
        );
        req.payload_hash.clone_from(&verdict.payload_hash);
        let scoped = self
            .execution_coordinator
            .evaluate(&req, &policies, &rules, None);
        verdict.decision = strongest_decision(verdict.decision, scoped.decision.into());
        verdict.host_decision =
            strongest_decision(verdict.host_decision, scoped.host_decision.into());
        verdict.blocked_by_host |= scoped.blocked_by_host_mandatory;
        verdict.reasons.extend(scoped.reasons);
        verdict
    }

    pub(crate) fn gate_protection_downgrade(
        &mut self,
        panes: Vec<PaneId>,
        from_protected: bool,
        to_protected: bool,
        change: ProtectionChangeAction,
        cx: &mut Context<Self>,
    ) {
        if !from_protected || to_protected {
            self.apply_protection_change_action(change, cx);
            return;
        }
        let target_digest = self.current_target_digest(&panes);
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeProtectionChange,
            source: edda::policy::WriteSource::InteractiveKeyboard,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&panes),
            payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(b""),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process: panes.iter().any(|pid| {
                self.panes
                    .get(pid)
                    .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()))
            }),
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: Some(edda::policy::ProtectionChangeContext::new(
                from_protected,
                to_protected,
            )),
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        let sync_verdict = self.apply_scoped_gate(
            edda::policy::PolicyEngine::evaluate_sync(&req, &settings),
            &panes,
            edda::execution::ExecutionHookKind::BeforeProtectionChange,
            edda::execution::ExecutionAction::ProtectionChange,
        );
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeProtectionChange) {
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.finish_protection_downgrade(sync_verdict, panes, change, cx);
                return;
            }
            cx.spawn(async move |this, cx| {
                let verdict = cx
                    .background_executor()
                    .spawn(async move {
                        edda::policy::PolicyEngine::evaluate_with_plugins(
                            &req,
                            &settings,
                            Some(edda::plugin_host::global_plugin_host()),
                        )
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.current_target_digest(&panes) != verdict.target_digest {
                        let msg = if app.language() == Language::Es {
                            "El estado de protección cambió; cambio cancelado".to_owned()
                        } else {
                            "Protection state changed; protection change cancelled".to_owned()
                        };
                        app.show_toast(msg, cx);
                        return;
                    }
                    app.finish_protection_downgrade(
                        merge_write_verdicts(sync_verdict, verdict),
                        panes,
                        change,
                        cx,
                    );
                });
            })
            .detach();
            return;
        }
        self.finish_protection_downgrade(sync_verdict, panes, change, cx);
    }

    fn finish_protection_downgrade(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        panes: Vec<PaneId>,
        change: ProtectionChangeAction,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == Language::Es;
        match verdict.decision {
            edda::policy::PolicyDecisionKind::Allow => {
                self.apply_protection_change_action(change, cx);
            }
            edda::policy::PolicyDecisionKind::Deny => {
                let msg = verdict
                    .reasons
                    .first()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .unwrap_or_else(|| {
                        if is_es {
                            "Cambio de protección denegado por la política".to_owned()
                        } else {
                            "Protection change denied by policy".to_owned()
                        }
                    });
                self.show_toast(msg, cx);
            }
            edda::policy::PolicyDecisionKind::Confirm => {
                let protected_targets: Vec<_> = panes
                    .iter()
                    .filter_map(|&pid| {
                        let prot = self.pane_protection(pid);
                        prot.protected.then_some((pid, prot.origin))
                    })
                    .collect();
                let target_digest = verdict.target_digest;
                let token = edda::policy::ConfirmationToken::issue(
                    target_digest.clone(),
                    verdict.payload_hash,
                    Duration::from_secs(120),
                );
                let title = if is_es {
                    "Confirmar reducción de protección".to_owned()
                } else {
                    "Confirm weakening Protected Mode".to_owned()
                };
                let summary = if is_es {
                    format!(
                        "Afecta a {} panel(es) protegido(s)",
                        protected_targets.len()
                    )
                } else {
                    format!("Affects {} protected pane(s)", protected_targets.len())
                };
                let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&panes) else {
                    self.show_toast("Confirmation already open in another window".to_owned(), cx);
                    return;
                };
                let now = Instant::now();
                let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                    (
                        edda::execution::ExecutionHookKind::BeforeProtectionChange,
                        edda::execution::ExecutionAction::ProtectionChange,
                    ),
                    &panes,
                    b"",
                    Some("weakening Protected Mode"),
                    "host:protection_downgrade",
                    &summary,
                ) {
                    Ok(pair) => pair,
                    Err(reason) => {
                        self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                        self.show_toast(reason, cx);
                        return;
                    }
                };
                let first_pane = panes.first().copied();
                let coverage = self.pane_execution_coverage(
                    first_pane,
                    edda::execution::CoverageDomain::CommandExec,
                );
                let pending = PendingProtectionConfirm {
                    kind: PendingProtectionKind::PolicyConfirm,
                    title,
                    summary,
                    reasons: verdict
                        .reasons
                        .iter()
                        .map(|r| r.localized_reason(is_es).to_owned())
                        .collect(),
                    policy_reasons: verdict.reasons,
                    line_count: 0,
                    byte_len: 0,
                    has_control_chars: false,
                    preview: String::new(),
                    target_panes: panes.clone(),
                    protected_targets,
                    target_digest,
                    token: Some(token),
                    action: PendingProtectionAction::ApplyProtectionChange { change },
                    session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                    actor_display: "Human User (UI)".to_owned(),
                    coverage,
                    expires_at: now + PendingProtectionConfirm::default_ttl(),
                    opened_at: now,
                    confirm_focused: false,
                    human_token: None,
                    daemon_confirm_key,
                };
                self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            }
        }
    }

    pub(crate) fn apply_protection_change_action(
        &mut self,
        change: ProtectionChangeAction,
        cx: &mut Context<Self>,
    ) {
        match change {
            ProtectionChangeAction::SetTabOverride {
                tab_id,
                override_mode,
                origin_hint,
            } => {
                let Some(tab_idx) = Tab::index_by_id(&self.tabs, tab_id) else {
                    return;
                };
                let old_eff = self.tab_protection(tab_idx);
                if let Some(tab) = self.tabs.get_mut(tab_idx) {
                    tab.protection_override = override_mode;
                    tab.protection_origin_hint = origin_hint;
                }
                let new_eff = self.tab_protection(tab_idx);
                if new_eff != old_eff {
                    self.emit_tab_protection_changed(tab_idx, old_eff, new_eff);
                }
                self.on_tab_protection_mutated(tab_idx, cx);
            }
            ProtectionChangeAction::SetGroupDefault { group_id, enabled } => {
                self.apply_set_group_default_protected(group_id, enabled, cx);
            }
            ProtectionChangeAction::UnprotectGroupAndInherited { group_id } => {
                self.apply_unprotect_group_and_inherited_tabs(group_id, cx);
            }
        }
    }

    pub(crate) fn gate_close_with_policy(
        &mut self,
        pending: PendingClose,
        panes: Vec<PaneId>,
        has_running_process: bool,
        host_confirm_on_allow: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let target_digest = self.current_target_digest(&panes);
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeClose,
            source: edda::policy::WriteSource::InteractiveKeyboard,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&panes),
            payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(b""),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        let sync_verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
        if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
            let is_es = self.language() == Language::Es;
            let msg = sync_verdict
                .reasons
                .first()
                .map(|r| r.localized_reason(is_es).to_owned())
                .unwrap_or_else(|| {
                    if is_es {
                        "Cierre denegado por la política".to_owned()
                    } else {
                        "Close denied by policy".to_owned()
                    }
                });
            self.show_toast(msg, cx);
            return;
        }
        let exec_req = self.build_execution_request_for_panes(
            edda::execution::ExecutionHookKind::BeforeClose,
            edda::execution::ExecutionAction::CloseSession,
            &panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            b"",
            Some("BeforeClose"),
        );
        let exec_policies = self.coverage_for_panes(&panes);
        let exec_rules = self
            .collect_scoped_policy_rules(edda::execution::ExecutionHookKind::BeforeClose, &panes);
        let exec_coord = Arc::clone(&self.execution_coordinator);
        let exec_req_eval = exec_req.clone();
        cx.spawn_in(window, async move |this, cx| {
            let (verdict, exec_verdict) = cx
                .background_executor()
                .spawn(async move {
                    let host = edda::plugin_host::global_plugin_host();
                    let legacy = edda::policy::PolicyEngine::evaluate_with_plugins(
                        &req,
                        &settings,
                        Some(host),
                    );
                    let exec_eval = if exec_coord
                        .is_hook_interested(edda::execution::ExecutionHookKind::BeforeClose)
                    {
                        exec_coord.evaluate(&exec_req_eval, &exec_policies, &exec_rules, Some(host))
                    } else {
                        exec_coord.evaluate(&exec_req_eval, &exec_policies, &exec_rules, None)
                    };
                    (legacy, exec_eval)
                })
                .await;
            let _ = this.update_in(cx, |app, window, cx| {
                let is_es = app.language() == Language::Es;
                if app.current_target_digest(&panes) != verdict.target_digest {
                    let msg = if is_es {
                        "La protección o pestaña cambió; cierre cancelado".to_owned()
                    } else {
                        "Protection or tab state changed; close cancelled".to_owned()
                    };
                    app.show_toast(msg, cx);
                    return;
                }
                let combined_decision = match (verdict.decision, exec_verdict.decision) {
                    (edda::policy::PolicyDecisionKind::Deny, _)
                    | (_, edda::execution::ExecutionDecision::Deny) => {
                        edda::policy::PolicyDecisionKind::Deny
                    }
                    (edda::policy::PolicyDecisionKind::Confirm, _)
                    | (_, edda::execution::ExecutionDecision::Confirm) => {
                        edda::policy::PolicyDecisionKind::Confirm
                    }
                    _ => edda::policy::PolicyDecisionKind::Allow,
                };
                app.record_audit_event(
                    edda::audit::AuditEventKind::ExecutionEvaluated,
                    (
                        Some(edda::execution::ExecutionHookKind::BeforeClose),
                        Some(edda::execution::ExecutionAction::CloseSession),
                        Some(match combined_decision {
                            edda::policy::PolicyDecisionKind::Allow => {
                                edda::execution::ExecutionDecision::Allow
                            }
                            edda::policy::PolicyDecisionKind::Confirm => {
                                edda::execution::ExecutionDecision::Confirm
                            }
                            edda::policy::PolicyDecisionKind::Deny => {
                                edda::execution::ExecutionDecision::Deny
                            }
                        }),
                    ),
                    panes.first().copied(),
                    Some(exec_verdict.coverage_at_eval),
                    Some("BeforeClose".to_owned()),
                    exec_verdict.reasons.first().map(|r| r.reason.clone()),
                );
                match combined_decision {
                    edda::policy::PolicyDecisionKind::Deny => {
                        let msg = exec_verdict
                            .reasons
                            .first()
                            .or_else(|| verdict.reasons.first())
                            .map(|r| r.localized_reason(is_es).to_owned())
                            .unwrap_or_else(|| {
                                if is_es {
                                    "Cierre denegado por la política".to_owned()
                                } else {
                                    "Close denied by policy".to_owned()
                                }
                            });
                        app.show_toast(msg, cx);
                    }
                    edda::policy::PolicyDecisionKind::Confirm => {
                        if let Some(reason) = exec_verdict
                            .reasons
                            .first()
                            .or_else(|| verdict.reasons.first())
                        {
                            app.show_toast(reason.localized_reason(is_es).to_owned(), cx);
                        }
                        app.set_pending_close(pending, cx);
                        let confirm_verdict = if exec_verdict.decision
                            == edda::execution::ExecutionDecision::Confirm
                        {
                            exec_verdict
                        } else {
                            let mut rules = app.collect_scoped_policy_rules(
                                edda::execution::ExecutionHookKind::BeforeClose,
                                &panes,
                            );
                            rules.push(edda::policy::ScopedPolicyRule {
                                rule_id: "host:before_close_confirm".to_owned(),
                                scope_level: edda::policy::PolicyScopeLevel::Global,
                                scope_id: None,
                                enforcement: edda::policy::PolicyEnforcement::Mandatory,
                                decision: edda::policy::PolicyDecisionKind::Confirm,
                                reason: "Close confirmation required by policy".to_owned(),
                                reason_es: None,
                                code: Some("before_close_confirm".to_owned()),
                            });
                            let policies = app.coverage_for_panes(&panes);
                            app.execution_coordinator
                                .evaluate(&exec_req, &policies, &rules, None)
                        };
                        let reval = edda::execution::ConfirmationRevalidationSnapshot::from_request(
                            &exec_req,
                            Instant::now() + PendingProtectionConfirm::default_ttl(),
                        );
                        app.pending_close_revalidation = Some((exec_req, confirm_verdict, reval));
                        cx.notify();
                    }
                    edda::policy::PolicyDecisionKind::Allow => {
                        if host_confirm_on_allow {
                            app.set_pending_close(pending, cx);
                            cx.notify();
                        } else {
                            app.execute_pending_close_direct(pending, window, cx);
                        }
                    }
                }
            });
        })
        .detach();
    }

    fn execute_pending_close_direct(
        &mut self,
        pending: PendingClose,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match pending {
            PendingClose::Window(_) => {
                self.emit_window_closed_plugin_event();
                self.save_before_close(window);
                window.remove_window();
            }
            PendingClose::Detached(targets) => self.terminate_detached(targets, cx),
            PendingClose::Pane(id) => self.force_close_pane(id, window, cx),
            PendingClose::Tab(id) => {
                if let Some(idx) = Tab::index_by_id(&self.tabs, id) {
                    self.force_close_tab(idx, window, cx);
                }
            }
            PendingClose::Group(gid) => self.force_close_tab_group(gid, window, cx),
        }
    }

    fn tab_pane_ids(&self, tab_idx: usize) -> Vec<PaneId> {
        let mut out = Vec::new();
        if let Some(tab) = self.tabs.get(tab_idx) {
            tab.root.for_each_leaf(&mut |pid| out.push(pid));
        }
        out
    }

    pub(crate) fn sync_tab_panes_daemon_protection(&mut self, tab_idx: usize) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let eff = self.tab_protection_for(tab);
        let ov = tab.protection_override;
        let orig = tab.protection_origin_hint;
        let mut ids = Vec::new();
        tab.root.for_each_leaf(&mut |pid| ids.push(pid));
        for pid in ids {
            self.sync_daemon_pane_protection_with_fields(pid, ov, orig, eff.protected);
        }
    }

    pub(crate) fn sync_daemon_pane_protection(
        &mut self,
        pane_id: PaneId,
        eff: edda::protection::EffectiveProtection,
    ) {
        let (ov, orig) = self
            .tabs
            .iter()
            .find(|t| t.root.contains(pane_id))
            .map_or((eff.override_mode, eff.origin), |t| {
                (t.protection_override, t.protection_origin_hint)
            });
        self.sync_daemon_pane_protection_with_fields(pane_id, ov, orig, eff.protected);
    }

    fn sync_daemon_pane_protection_with_fields(
        &mut self,
        pane_id: PaneId,
        ov: edda::protection::ProtectionOverride,
        orig: edda::protection::ProtectionOrigin,
        effective_protected: bool,
    ) {
        #[cfg(unix)]
        if let Some(daemon_id) = self
            .panes
            .get(&pane_id)
            .and_then(PtySession::daemon_pane_id)
        {
            self.daemon_protection_fallback
                .insert(daemon_id, (ov, orig, effective_protected));
            let _ = std::thread::Builder::new()
                .name("edda-daemon-prot".to_owned())
                .spawn(move || {
                    let _ = crate::daemon::client::set_pane_protection_sync(
                        daemon_id,
                        ov,
                        orig,
                        effective_protected,
                    );
                });
        }
        #[cfg(not(unix))]
        let _ = (pane_id, ov, orig, effective_protected);
    }

    pub(crate) fn emit_plugin_event_if_subscribed(
        &self,
        kind: edda::plugin_host::PluginEventKind,
        build: impl FnOnce() -> edda::plugin_host::PluginEventPayload,
    ) {
        let host = edda::plugin_host::global_plugin_host();
        if host.needs_event_dispatch(kind) {
            host.emit_event_or_activate(build());
        }
    }

    pub(crate) fn emit_tab_protection_changed(
        &self,
        tab_idx: usize,
        old_eff: edda::protection::EffectiveProtection,
        new_eff: edda::protection::EffectiveProtection,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let window_id = self.window_id;
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::TabProtectionChanged,
            || edda::plugin_host::PluginEventPayload::TabProtectionChanged {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
                tab_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::tab(window_id, tab_id),
                ),
                old: old_eff,
                new: new_eff,
                origin: new_eff.origin,
            },
        );
    }

    pub(crate) fn emit_group_protection_changed(&self, group_id: TabGroupId) {
        let default_protected = self
            .tab_group(group_id)
            .is_some_and(|g| g.default_protected);
        let summary = self.group_protection_summary(group_id);
        let window_id = self.window_id;
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::GroupProtectionChanged,
            || edda::plugin_host::PluginEventPayload::GroupProtectionChanged {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
                group_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::group(window_id, group_id),
                ),
                default_protected,
                summary,
            },
        );
    }

    pub(crate) fn notify_tab_focused_plugin_event(&self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let window_id = self.window_id;
        let tab_id = tab.id;
        let group_id = tab.group_id;
        let effective_protection = self.tab_protection_for(tab);
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::TabFocused,
            || edda::plugin_host::PluginEventPayload::TabFocused {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
                tab_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::tab(window_id, tab_id),
                ),
                group_id: group_id.map(|gid| {
                    edda::protection::format_external_id(edda::protection::ExternalEntityId::group(
                        window_id, gid,
                    ))
                }),
                effective_protection,
            },
        );
        self.sync_bridge_snapshot();
    }

    pub(crate) fn emit_window_closed_plugin_event(&self) {
        let window_id = self.window_id;
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::WindowClosed,
            || edda::plugin_host::PluginEventPayload::WindowClosed {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
            },
        );
    }

    pub(crate) fn trigger_workspace_plugin_activation(&self, workspace_name: &str) {
        let ws = workspace_name.to_owned();
        let id = self.window_id;
        let _ = std::thread::Builder::new()
            .name("edda-plugin-ws".to_owned())
            .spawn(move || {
                let host = edda::plugin_host::global_plugin_host();
                host.trigger_workspace(&ws);
                host.emit_event_or_activate(
                    edda::plugin_host::PluginEventPayload::WorkspaceOpened {
                        schema_version: 1,
                        window_id: plugin_events::window_id(id),
                        workspace: ws,
                    },
                );
            });
    }

    pub(crate) fn trigger_protected_mode_plugin_activation(&self) {
        let _ = std::thread::Builder::new()
            .name("edda-plugin-prot".to_owned())
            .spawn(move || {
                edda::plugin_host::global_plugin_host().trigger_protected_mode(true);
            });
    }

    pub(crate) fn sync_bridge_snapshot(&self) {
        let window_ext_id = edda::protection::format_external_id(
            edda::protection::ExternalEntityId::window(self.window_id),
        );
        let active_tab_id = self.tabs.get(self.active_tab).map(|t| {
            edda::protection::format_external_id(edda::protection::ExternalEntityId::tab(
                self.window_id,
                t.id,
            ))
        });
        let mut pane_entries = HashMap::new();
        let mut tabs_snap = Vec::with_capacity(self.tabs.len());
        for (tab_idx, tab) in self.tabs.iter().enumerate() {
            let tab_prot = self.tab_protection_for(tab);
            let mut tab_panes = Vec::new();
            let mut pids = Vec::new();
            tab.root.for_each_leaf(&mut |pid| pids.push(pid));
            for pid in pids {
                let pane_ext_id = edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::pane(self.window_id, pid.0),
                );
                let session = self.panes.get(&pid);
                let title = self
                    .snapshots
                    .get(&pid)
                    .map(|s| s.title.clone())
                    .or_else(|| tab.custom_title.clone())
                    .unwrap_or_else(|| format!("pane {}", pid.0));
                let cwd = session
                    .and_then(PtySession::current_cwd)
                    .map(|p| p.display().to_string());
                let is_remote = session
                    .and_then(PtySession::osc7_location)
                    .is_some_and(|loc| loc.is_remote)
                    || self.pane_ssh.contains_key(&pid);
                let shell_capability = session
                    .map(|s| s.shell_capability_matrix().capability)
                    .unwrap_or(edda::plugin_host::ShellTelemetryCapability::None);
                let has_running_process = tab.active_process.is_some();
                tab_panes.push(edda::plugin_host::ContextPaneSnapshotV1 {
                    external_id: pane_ext_id.clone(),
                    window_id: self.window_id,
                    tab_id: tab.id,
                    pane_id: pid.0,
                    title,
                    cwd,
                    is_active: tab_idx == self.active_tab && pid == tab.focused_pane,
                    is_remote,
                    shell_capability,
                    has_running_process,
                    protection: tab_prot,
                });
                if let Some(s) = session {
                    pane_entries.insert(
                        pid.0,
                        BridgePaneEntry {
                            scope: PanePolicyScope {
                                profile: s.profile.clone(),
                                group: tab
                                    .group_id
                                    .and_then(|id| self.tab_groups.iter().find(|g| g.id == id))
                                    .map(|g| g.name.clone()),
                            },
                            pane_id: pid,
                            tab_id: tab.id,
                            protection: tab_prot,
                            protected_grant: self.protected_write_grants.get(&pid).cloned(),
                            io: s.io_handle(),
                        },
                    );
                }
            }
            let tab_title = tab
                .custom_title
                .clone()
                .or_else(|| {
                    self.snapshots
                        .get(&tab.focused_pane)
                        .map(|s| s.title.clone())
                })
                .unwrap_or_else(|| format!("Tab {}", tab_idx + 1));
            tabs_snap.push(edda::plugin_host::ContextTabSnapshotV1 {
                external_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::tab(self.window_id, tab.id),
                ),
                window_id: self.window_id,
                tab_id: tab.id,
                group_id: tab.group_id.map(|gid| {
                    edda::protection::format_external_id(edda::protection::ExternalEntityId::group(
                        self.window_id,
                        gid,
                    ))
                }),
                title: tab_title,
                is_active: tab_idx == self.active_tab,
                protection: tab_prot,
                active_pane_id: Some(edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::pane(self.window_id, tab.focused_pane.0),
                )),
                panes: tab_panes,
            });
        }
        let groups_snap = self
            .tab_groups
            .iter()
            .map(|g| edda::plugin_host::ContextGroupSnapshotV1 {
                profile_id: g.profile.clone(),
                external_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::group(self.window_id, g.id),
                ),
                window_id: self.window_id,
                group_id: g.id,
                name: g.name.clone(),
                default_protected: g.default_protected,
                protection_summary: self.group_protection_summary(g.id),
            })
            .collect();
        let active_pane_id = self.active_pane_id().map(|pid| {
            edda::protection::format_external_id(edda::protection::ExternalEntityId::pane(
                self.window_id,
                pid.0,
            ))
        });
        let win_snap = edda::plugin_host::ContextWindowSnapshotV1 {
            external_id: window_ext_id,
            window_id: self.window_id,
            is_focused: self.window_active,
            active_tab_id,
            tabs: tabs_snap,
            groups: groups_snap,
        };
        if let Ok(mut guard) = self.bridge_window.write() {
            guard.protection_epoch = self.protection_epoch;
            guard.active_pane_id = active_pane_id;
            let host = edda::plugin_host::global_plugin_host();
            let events = plugin_events::changes(&guard.snapshot, &win_snap, |kind| {
                host.needs_event_dispatch(kind)
            });
            guard.snapshot = win_snap;
            guard.panes = pane_entries;
            guard.host_settings = self.policy_host_settings();
            drop(guard);
            for event in events {
                host.emit_event_or_activate(event);
            }
        }
    }

    pub(crate) fn pump_plugin_telemetry_and_bridge(&mut self, cx: &mut Context<Self>) {
        let bus = edda::plugin_host::global_plugin_host().event_bus();
        let want_telem = bus
            .has_subscribers(edda::plugin_host::PluginEventKind::TerminalCommandLifecycle)
            || bus.has_subscribers(edda::plugin_host::PluginEventKind::TerminalCwdChanged);
        if want_telem {
            let pane_ids: Vec<PaneId> = self.panes.keys().copied().collect();
            for pid in pane_ids {
                let Some(session) = self.panes.get(&pid) else {
                    continue;
                };
                let events = session.drain_telemetry_events();
                if events.is_empty() {
                    continue;
                }
                let ext_pane = edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::pane(self.window_id, pid.0),
                );
                let shell_kind = Some(
                    session
                        .shell_capability_matrix()
                        .transport
                        .as_str()
                        .to_owned(),
                );
                for ev in events {
                    match ev {
                        crate::pty::PtyTelemetryEvent::CommandLifecycle {
                            phase,
                            exit_code,
                            duration_ms,
                        } => {
                            if bus.has_subscribers(
                                edda::plugin_host::PluginEventKind::TerminalCommandLifecycle,
                            ) {
                                bus.publish(
                                    edda::plugin_host::PluginEventPayload::TerminalCommandLifecycle {
                                        schema_version: 1,
                                        pane_id: ext_pane.clone(),
                                        phase,
                                        shell_kind: shell_kind.clone(),
                                        command_preview: None,
                                        exit_code,
                                        duration_ms,
                                    },
                                );
                            }
                        }
                        crate::pty::PtyTelemetryEvent::CwdChanged(loc) => {
                            if bus.has_subscribers(
                                edda::plugin_host::PluginEventKind::TerminalCwdChanged,
                            ) {
                                bus.publish(
                                    edda::plugin_host::PluginEventPayload::TerminalCwdChanged {
                                        schema_version: 1,
                                        pane_id: ext_pane.clone(),
                                        cwd: loc.path,
                                        hostname: loc.host,
                                        is_remote: loc.is_remote,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        let host_notifs = edda::plugin_host::global_plugin_host().drain_notifications();
        for n in host_notifs {
            if self.plugin_notifications.len() >= 32 {
                self.plugin_notifications.pop_front();
            }
            self.plugin_notifications.push_back(n);
        }
        if self.plugin_notifications.len() > 16 {
            let drained = self.drain_plugin_notifications();
            if let Some(last) = drained.last() {
                self.show_toast(format!("{}: {}", last.title, last.body), cx);
            }
        }
        let (win_notifs, proposals) = if let Ok(mut guard) = self.bridge_window.write() {
            (
                std::mem::take(&mut guard.pending_notifications),
                std::mem::take(&mut guard.pending_proposals),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        for n in win_notifs {
            let msg = format!("{}: {}", n.title, n.body);
            if self.plugin_notifications.len() >= 32 {
                self.plugin_notifications.pop_front();
            }
            self.plugin_notifications.push_back(n);
            self.show_toast(msg, cx);
        }
        for QueuedPluginProposal {
            pane_id,
            text,
            plugin_id,
            digest,
            policy_epoch,
        } in proposals
        {
            if digest != self.current_target_digest(&[pane_id])
                || policy_epoch != edda::plugin_host::global_plugin_host().policy_epoch()
            {
                continue;
            }
            if self.panes.contains_key(&pane_id) {
                let prot = self.pane_protection(pane_id);
                let target_digest = self.current_target_digest(&[pane_id]);
                let payload_hash = grants::proposal_payload_hash(&text);
                self.pending_proposals.insert(
                    pane_id,
                    PaneProposal {
                        text,
                        reason: Some("Plugin proposal".to_owned()),
                        agent_name: Some(plugin_id),
                        is_protected: prot.protected,
                        protection_origin: prot.origin,
                        target_digest,
                        payload_hash,
                    },
                );
                cx.notify();
            }
        }
    }

    pub(crate) fn gate_write_operation(
        &mut self,
        panes: Vec<PaneId>,
        text: String,
        send_cr: bool,
        source: edda::policy::WriteSource,
        is_broadcast: bool,
        cx: &mut Context<Self>,
    ) {
        let _ = self.gate_write_operation_with_followup(
            panes,
            text,
            WriteGateOptions {
                send_cr,
                as_paste: true,
                source,
                is_broadcast,
            },
            WriteFollowUp::default(),
            cx,
        );
    }

    pub(crate) fn gate_write_operation_with_followup(
        &mut self,
        panes: Vec<PaneId>,
        text: String,
        opts: WriteGateOptions,
        follow_up: WriteFollowUp,
        cx: &mut Context<Self>,
    ) -> bool {
        let WriteGateOptions {
            send_cr,
            as_paste,
            source,
            is_broadcast,
        } = opts;
        if panes.is_empty() || (text.is_empty() && !send_cr) {
            return false;
        }
        let hook = if is_broadcast {
            edda::policy::PolicyHookKind::BeforeBroadcast
        } else {
            edda::policy::PolicyHookKind::BeforePaste
        };
        let exec_hook = edda::execution::ExecutionHookKind::from(hook);
        let simple_singleline_unprotected = !is_broadcast
            && !send_cr
            && !matches!(
                source,
                edda::policy::WriteSource::MissionControlQuick
                    | edda::policy::WriteSource::AgentGrant
                    | edda::policy::WriteSource::AgentProposal
                    | edda::policy::WriteSource::ControlApi
                    | edda::policy::WriteSource::Mcp
                    | edda::policy::WriteSource::Plugin
            )
            && !text.contains(['\n', '\r'])
            && !text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            && !panes.iter().any(|&pid| self.pane_protection(pid).protected)
            && !self.has_consented_policy_plugin(hook)
            && self
                .collect_scoped_policy_rules(exec_hook, &panes)
                .is_empty()
            && self.coverage_for_panes(&panes).is_empty();
        if simple_singleline_unprotected
            && matches!(
                self.execution_coordinator
                    .evaluate_fast_or_skip(exec_hook, true),
                edda::execution::FastPathOutcome::AllowNoAlloc
            )
        {
            self.execute_verified_paste_or_bytes(&panes, text.as_bytes(), as_paste, send_cr);
            self.apply_write_followup(follow_up, cx);
            return true;
        }
        let scan = edda::policy::scan_and_format_paste_preview(&text);
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(text.as_bytes());
        let target_digest = self.current_target_digest(&panes);
        let explicit_broadcast_opt_in = is_broadcast && {
            if self.mission_control.is_some() || self.broadcast == BroadcastMode::Off {
                let mut prot: Vec<PaneId> = panes
                    .iter()
                    .copied()
                    .filter(|&id| self.pane_protection(id).protected)
                    .collect();
                prot.sort_by_key(|p| p.0);
                !prot.is_empty()
                    && self.mc_broadcast_protected_opt_in.as_ref().is_some_and(
                        |(saved_panes, saved)| {
                            *saved_panes == prot
                                && *saved == self.current_target_digest(saved_panes)
                        },
                    )
            } else {
                self.broadcast_protected_opt_in
                    .as_ref()
                    .is_some_and(|d| *d == self.current_broadcast_protected_digest(self.broadcast))
            }
        };
        let targets = self.build_protection_targets(&panes);
        let has_running_process = panes.iter().any(|pid| {
            self.panes
                .get(pid)
                .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()))
        });
        let req = edda::policy::PolicyEvaluationRequest {
            hook,
            source,
            target_digest: target_digest.clone(),
            targets: targets.clone(),
            payload_hash: payload_hash.clone(),
            payload_bytes: text.len(),
            paste_scan: Some(scan.clone()),
            has_running_process,
            explicit_broadcast_opt_in,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let cmd_req = (send_cr && !text.trim().is_empty()).then(|| {
            let shell_capable_preexec = !panes.is_empty()
                && panes.iter().all(|&pid| {
                    self.shell_capability_for_pane(pid)
                        .is_some_and(|m| m.can_prevent_command_exec)
                });
            edda::policy::PolicyEvaluationRequest {
                hook: edda::policy::PolicyHookKind::BeforeCommand,
                source,
                target_digest,
                targets,
                payload_hash,
                payload_bytes: text.len(),
                paste_scan: Some(scan.clone()),
                has_running_process,
                explicit_broadcast_opt_in,
                has_protected_grant: false,
                protection_change: None,
                command_preview: Some(scan.preview.clone()),
                shell_capable_preexec,
                plugin_id_actor: None,
            }
        });
        let settings = self.policy_host_settings();
        let has_policy_plugin = self.has_consented_policy_plugin(hook)
            || (cmd_req.is_some()
                && self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeCommand));
        let action = if is_broadcast {
            edda::execution::ExecutionAction::Broadcast
        } else {
            edda::execution::ExecutionAction::Paste
        };
        let mut sync_verdict = self.apply_scoped_gate(
            edda::policy::PolicyEngine::evaluate_sync(&req, &settings),
            &panes,
            exec_hook,
            action,
        );
        if let Some(ref creq) = cmd_req {
            let cmd_sync = self.apply_scoped_gate(
                edda::policy::PolicyEngine::evaluate_sync(creq, &settings),
                &panes,
                edda::execution::ExecutionHookKind::BeforeCommand,
                edda::execution::ExecutionAction::ShellCommand,
            );
            sync_verdict = merge_write_verdicts(sync_verdict, cmd_sync);
        }
        if has_policy_plugin {
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.apply_write_policy_verdict(
                    sync_verdict,
                    WriteGateContext {
                        panes,
                        text,
                        send_cr,
                        as_paste,
                        source,
                        scan,
                        is_broadcast,
                        follow_up,
                    },
                    cx,
                );
                return false;
            }
            cx.spawn(async move |this, cx| {
                let verdict = cx
                    .background_executor()
                    .spawn(async move {
                        let host = edda::plugin_host::global_plugin_host();
                        let mut v = edda::policy::PolicyEngine::evaluate_with_plugins(
                            &req,
                            &settings,
                            Some(host),
                        );
                        if let Some(ref creq) = cmd_req {
                            let cv = edda::policy::PolicyEngine::evaluate_with_plugins(
                                creq,
                                &settings,
                                Some(host),
                            );
                            v = merge_write_verdicts(v, cv);
                        }
                        v
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.current_target_digest(&panes) != verdict.target_digest {
                        let msg = if app.language() == Language::Es {
                            "La protección o los destinatarios cambiaron; escritura cancelada"
                                .to_owned()
                        } else {
                            "Target protection or panes changed; write cancelled".to_owned()
                        };
                        app.show_toast(msg, cx);
                        return;
                    }
                    app.apply_write_policy_verdict(
                        merge_write_verdicts(sync_verdict, verdict),
                        WriteGateContext {
                            panes,
                            text,
                            send_cr,
                            as_paste,
                            source,
                            scan,
                            is_broadcast,
                            follow_up,
                        },
                        cx,
                    );
                });
            })
            .detach();
            return false;
        }
        let verdict = sync_verdict;
        let dispatched_immediately = verdict.decision == edda::policy::PolicyDecisionKind::Allow
            && !(matches!(source, edda::policy::WriteSource::MissionControlQuick)
                && panes.iter().any(|&pid| self.pane_protection(pid).protected));
        self.apply_write_policy_verdict(
            verdict,
            WriteGateContext {
                panes,
                text,
                send_cr,
                as_paste,
                source,
                scan,
                is_broadcast,
                follow_up,
            },
            cx,
        );
        dispatched_immediately
    }

    fn apply_write_policy_verdict(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        ctx: WriteGateContext,
        cx: &mut Context<Self>,
    ) {
        let WriteGateContext {
            panes,
            text,
            send_cr,
            as_paste,
            source,
            scan,
            is_broadcast,
            follow_up,
        } = ctx;
        let is_es = self.language() == Language::Es;
        let effective_decision = if matches!(source, edda::policy::WriteSource::MissionControlQuick)
            && verdict.decision == edda::policy::PolicyDecisionKind::Allow
            && panes.iter().any(|&pid| self.pane_protection(pid).protected)
        {
            edda::policy::PolicyDecisionKind::Confirm
        } else {
            verdict.decision
        };
        match effective_decision {
            edda::policy::PolicyDecisionKind::Allow => {
                if self.current_target_digest(&panes) != verdict.target_digest {
                    let msg = if is_es {
                        "La protección o los destinatarios cambiaron; escritura cancelada"
                            .to_owned()
                    } else {
                        "Target protection or panes changed; write cancelled".to_owned()
                    };
                    self.show_toast(msg, cx);
                    return;
                }
                self.execute_verified_paste_or_bytes(&panes, text.as_bytes(), as_paste, send_cr);
                self.apply_write_followup(follow_up, cx);
            }
            edda::policy::PolicyDecisionKind::Deny => {
                let msg = verdict
                    .reasons
                    .first()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .unwrap_or_else(|| {
                        if is_es {
                            "Escritura denegada por la política de Modo Protegido".to_owned()
                        } else {
                            "Write denied by Protected Mode policy".to_owned()
                        }
                    });
                self.show_toast(msg, cx);
            }
            edda::policy::PolicyDecisionKind::Confirm => {
                let protected_targets: Vec<_> = panes
                    .iter()
                    .filter_map(|&pid| {
                        let prot = self.pane_protection(pid);
                        prot.protected.then_some((pid, prot.origin))
                    })
                    .collect();
                let target_digest = verdict.target_digest;
                let token = edda::policy::ConfirmationToken::issue(
                    target_digest.clone(),
                    verdict.payload_hash,
                    Duration::from_secs(120),
                );
                let kind = if is_broadcast {
                    PendingProtectionKind::BroadcastWrite
                } else if protected_targets.is_empty() {
                    PendingProtectionKind::PolicyConfirm
                } else {
                    PendingProtectionKind::PasteConfirm
                };
                let title = if is_es {
                    if is_broadcast {
                        "Confirmar difusión a terminales".to_owned()
                    } else if matches!(source, edda::policy::WriteSource::MissionControlQuick) {
                        "Confirmar acción rápida en terminal protegida".to_owned()
                    } else if !protected_targets.is_empty() {
                        "Confirmar escritura en terminal protegida".to_owned()
                    } else {
                        "Confirmar pegado multilínea".to_owned()
                    }
                } else if is_broadcast {
                    "Confirm broadcast write".to_owned()
                } else if matches!(source, edda::policy::WriteSource::MissionControlQuick) {
                    "Confirm quick action on Protected Terminal".to_owned()
                } else if !protected_targets.is_empty() {
                    "Confirm write to Protected Terminal".to_owned()
                } else {
                    "Confirm multiline paste".to_owned()
                };
                let summary = if is_es {
                    if send_cr {
                        format!(
                            "{} línea(s), {} byte(s) — se ejecutará con Enter",
                            scan.line_count, scan.total_bytes
                        )
                    } else {
                        format!("{} línea(s), {} byte(s)", scan.line_count, scan.total_bytes)
                    }
                } else if send_cr {
                    format!(
                        "{} line(s), {} byte(s) — will execute with Enter",
                        scan.line_count, scan.total_bytes
                    )
                } else {
                    format!("{} line(s), {} byte(s)", scan.line_count, scan.total_bytes)
                };
                let mut reasons: Vec<String> = verdict
                    .reasons
                    .iter()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .collect();
                if reasons.is_empty() && !protected_targets.is_empty() {
                    reasons.push(if is_es {
                        "La terminal de destino está en Modo Protegido".to_owned()
                    } else {
                        "Target terminal is in Protected Mode".to_owned()
                    });
                }
                let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&panes) else {
                    self.show_toast("Confirmation already open in another window".to_owned(), cx);
                    return;
                };
                let now = Instant::now();
                let exec_hook = if is_broadcast {
                    edda::execution::ExecutionHookKind::BeforeBroadcast
                } else if send_cr {
                    edda::execution::ExecutionHookKind::BeforeCommand
                } else {
                    edda::execution::ExecutionHookKind::BeforePaste
                };
                let exec_action = if is_broadcast {
                    edda::execution::ExecutionAction::Broadcast
                } else if send_cr {
                    edda::execution::ExecutionAction::ShellCommand
                } else {
                    edda::execution::ExecutionAction::Paste
                };
                let preview = if scan.truncated_preview {
                    let note = if is_es {
                        "Vista previa incompleta"
                    } else {
                        "Partial preview"
                    };
                    format!("[{note}]\n{}", scan.preview)
                } else {
                    scan.preview
                };
                let payload_bytes = text.into_bytes();
                let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                    (exec_hook, exec_action),
                    &panes,
                    &payload_bytes,
                    Some(&preview),
                    "host:write_confirm",
                    &summary,
                ) {
                    Ok(pair) => pair,
                    Err(reason) => {
                        self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                        self.show_toast(reason, cx);
                        return;
                    }
                };
                let first_pane = panes.first().copied();
                let coverage = self.pane_execution_coverage(
                    first_pane,
                    edda::execution::CoverageDomain::CommandExec,
                );
                let actor_display = match source {
                    edda::policy::WriteSource::AgentGrant
                    | edda::policy::WriteSource::AgentProposal => "Agent".to_owned(),
                    edda::policy::WriteSource::ControlApi => "Control CLI".to_owned(),
                    edda::policy::WriteSource::Mcp => "MCP Client".to_owned(),
                    edda::policy::WriteSource::Plugin => "Plugin".to_owned(),
                    _ => "Human User (UI)".to_owned(),
                };
                let pending = PendingProtectionConfirm {
                    kind,
                    title,
                    summary,
                    reasons,
                    policy_reasons: verdict.reasons,
                    line_count: scan.line_count,
                    byte_len: scan.total_bytes,
                    has_control_chars: scan.has_dangerous_control,
                    preview,
                    target_panes: panes.clone(),
                    protected_targets,
                    target_digest,
                    token: Some(token),
                    action: PendingProtectionAction::WriteBytes {
                        panes,
                        payload: payload_bytes,
                        as_paste,
                        send_cr,
                        source,
                        on_success_toast: follow_up.toast,
                        on_success_audit: follow_up.audit,
                        focus_tab_pane: follow_up.focus_tab_pane,
                    },
                    session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                    actor_display,
                    coverage,
                    expires_at: now + PendingProtectionConfirm::default_ttl(),
                    opened_at: now,
                    confirm_focused: false,
                    human_token: None,
                    daemon_confirm_key,
                };
                self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            }
        }
    }

    fn apply_write_followup(&mut self, follow_up: WriteFollowUp, cx: &mut Context<Self>) {
        if let Some((tab_idx, pane_id)) = follow_up.focus_tab_pane
            && tab_idx < self.tabs.len()
        {
            self.active_tab = tab_idx;
            if let Some(tab) = self.tabs.get_mut(tab_idx) {
                tab.zoomed = false;
                if tab.root.contains(pane_id) {
                    tab.focused_pane = pane_id;
                }
            }
            self.needs_focus_on_render = true;
            self.refresh_visible_snapshots();
            self.notify_tab_focused_plugin_event();
            self.sync_titlebar(cx);
        }
        if let Some((action, detail)) = follow_up.audit {
            self.record_agent_audit(None, action, detail);
        }
        if let Some(msg) = follow_up.toast {
            self.show_toast(msg, cx);
        }
        cx.notify();
    }

    fn execute_verified_paste_or_bytes(
        &self,
        panes: &[PaneId],
        payload: &[u8],
        as_paste: bool,
        send_cr: bool,
    ) {
        if as_paste && let Ok(text) = std::str::from_utf8(payload) {
            if let [single] = panes {
                if let Some(session) = self.panes.get(single) {
                    session.write_paste(text);
                    if send_cr {
                        session.write_input(b"\r");
                    }
                }
                return;
            }
            let sessions = panes.iter().filter_map(|id| self.panes.get(id));
            PtySession::paste_to(sessions, text);
            if send_cr {
                for id in panes {
                    if let Some(session) = self.panes.get(id) {
                        session.write_input(b"\r");
                    }
                }
            }
            return;
        }
        for id in panes {
            if let Some(session) = self.panes.get(id) {
                if !payload.is_empty() {
                    session.write_input(payload);
                }
                if send_cr {
                    session.write_input(b"\r");
                }
            }
        }
    }

    pub fn mc_quick_write(&mut self, pane_id: PaneId, bytes: &[u8], cx: &mut Context<Self>) {
        if bytes.is_empty() || !self.panes.contains_key(&pane_id) {
            return;
        }
        let text = String::from_utf8_lossy(bytes).into_owned();
        let _ = self.gate_write_operation_with_followup(
            vec![pane_id],
            text,
            WriteGateOptions {
                send_cr: false,
                as_paste: false,
                source: edda::policy::WriteSource::MissionControlQuick,
                is_broadcast: false,
            },
            WriteFollowUp::default(),
            cx,
        );
    }

    pub fn mc_broadcast_write(
        &mut self,
        all_targets: Vec<PaneId>,
        text: String,
        cx: &mut Context<Self>,
    ) -> usize {
        let targets: Vec<PaneId> = all_targets
            .iter()
            .copied()
            .filter(|&id| self.is_mc_broadcast_pane_eligible(id, &all_targets))
            .collect();
        if targets.is_empty() {
            let msg = if self.language() == Language::Es {
                "Las pestañas protegidas están excluidas de la difusión".to_owned()
            } else {
                "Protected tabs are excluded from broadcast".to_owned()
            };
            self.show_toast(msg, cx);
            return 0;
        }
        let sent_count = targets.len();
        let s = strings(self.language());
        let follow_up = WriteFollowUp {
            toast: Some(format!(
                "{} {sent_count} {}",
                s.mc_toast_broadcast_sent, s.mc_pane_unit
            )),
            ..Default::default()
        };
        if self.gate_write_operation_with_followup(
            targets,
            text,
            WriteGateOptions {
                send_cr: true,
                as_paste: false,
                source: edda::policy::WriteSource::Broadcast,
                is_broadcast: true,
            },
            follow_up,
            cx,
        ) {
            sent_count
        } else {
            0
        }
    }

    pub fn mc_stop_panes(
        &mut self,
        panes: Vec<PaneId>,
        include_protected: bool,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == Language::Es;
        let targets: Vec<PaneId> = panes
            .into_iter()
            .filter(|&id| include_protected || !self.pane_protection(id).protected)
            .collect();
        if targets.is_empty() {
            let msg = if is_es {
                "No hay destinos sin protección para interrumpir".to_owned()
            } else {
                "No unprotected targets to interrupt".to_owned()
            };
            self.show_toast(msg, cx);
            return;
        }
        let first_pane = targets.first().copied();
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        self.evaluate_execution_hook_async(
            (
                edda::execution::ExecutionHookKind::BeforeCommand,
                edda::execution::ExecutionAction::ShellCommand,
                first_pane,
                actor,
            ),
            (b"\x03".to_vec(), Some("<CTRL-C>".to_owned())),
            cx,
            move |app, _req, verdict, cx| {
                app.finish_mc_stop_panes(targets, include_protected, verdict, cx);
            },
        );
    }

    fn finish_mc_stop_panes(
        &mut self,
        targets: Vec<PaneId>,
        include_protected: bool,
        verdict: edda::execution::ExecutionEvaluationVerdict,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == Language::Es;
        if verdict.decision == edda::execution::ExecutionDecision::Deny {
            let msg = verdict
                .reasons
                .first()
                .map(|r| r.localized_reason(is_es).to_owned())
                .unwrap_or_else(|| "Interrupt denied by execution policy".to_owned());
            self.show_toast(msg, cx);
            return;
        }
        let protected_targets: Vec<_> = targets
            .iter()
            .filter_map(|&pid| {
                let prot = self.pane_protection(pid);
                prot.protected.then_some((pid, prot.origin))
            })
            .collect();
        if !protected_targets.is_empty()
            || verdict.decision == edda::execution::ExecutionDecision::Confirm
        {
            let target_digest = self.current_target_digest(&targets);
            let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(b"\x03");
            let token = edda::policy::ConfirmationToken::issue(
                target_digest.clone(),
                payload_hash,
                Duration::from_secs(120),
            );
            let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&targets) else {
                self.show_toast("Confirmation already open in another window".to_owned(), cx);
                return;
            };
            let now = Instant::now();
            let reason = if is_es {
                "Incluye terminales protegidas".to_owned()
            } else {
                "Includes protected terminals".to_owned()
            };
            let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                (
                    edda::execution::ExecutionHookKind::BeforeCommand,
                    edda::execution::ExecutionAction::ShellCommand,
                ),
                &targets,
                b"\x03",
                Some("<CTRL-C>"),
                "host:mc_stop_confirm",
                &reason,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                    self.show_toast(err, cx);
                    return;
                }
            };
            let first_pane = targets.first().copied();
            let coverage = self
                .pane_execution_coverage(first_pane, edda::execution::CoverageDomain::CommandExec);
            let reasons = if verdict.reasons.is_empty() {
                vec![reason]
            } else {
                verdict
                    .reasons
                    .iter()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .collect()
            };
            let pending = PendingProtectionConfirm {
                kind: PendingProtectionKind::MissionControlStop,
                title: if is_es {
                    "Confirmar interrupción Ctrl+C en terminales protegidas".to_owned()
                } else {
                    "Confirm Ctrl+C interrupt on Protected Terminals".to_owned()
                },
                summary: if is_es {
                    format!("Enviar Ctrl+C a {} panel(es)", targets.len())
                } else {
                    format!("Send Ctrl+C to {} pane(s)", targets.len())
                },
                reasons,
                policy_reasons: verdict.reasons,
                line_count: 1,
                byte_len: 1,
                has_control_chars: true,
                preview: "<CTRL-C>".to_owned(),
                target_panes: targets.clone(),
                protected_targets,
                target_digest,
                token: Some(token),
                action: PendingProtectionAction::MissionControlStop {
                    panes: targets,
                    include_protected,
                },
                session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                actor_display: "Human User (Mission Control)".to_owned(),
                coverage,
                expires_at: now + PendingProtectionConfirm::default_ttl(),
                opened_at: now,
                confirm_focused: false,
                human_token: None,
                daemon_confirm_key,
            };
            self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            return;
        }
        for id in targets {
            if let Some(session) = self.panes.get(&id) {
                session.write_input(b"\x03");
            }
        }
    }

    pub(crate) fn current_policy_epoch(&self) -> edda::execution::PolicyEpoch {
        edda::execution::PolicyEpoch::new(self.protection_epoch)
    }

    pub(crate) fn enqueue_pending_operation(
        &mut self,
        request: edda::execution::ExecutionRequest,
        verdict: edda::execution::ExecutionEvaluationVerdict,
        display_ctx: (String, String, String, Vec<PaneId>),
        kind: PendingOperationKind,
        cx: &mut Context<Self>,
    ) -> edda::security_runtime::PendingOperationId {
        let (title, summary, preview, target_panes) = display_ctx;
        let is_es = self.language() == Language::Es;

        self.dismiss_pending_protection(cx);

        let now = Instant::now();
        let expires_at = now + PendingProtectionConfirm::default_ttl();
        let coverage_breakdown = target_panes.first().copied().map(|pid| {
            self.session_coverage_snapshot(Some(pid))
                .aggregate_coverage_headline()
        });
        let op = PendingOperation::new(request, verdict, kind, expires_at, coverage_breakdown);
        let op_id = op.id;

        let protected_targets: Vec<_> = target_panes
            .iter()
            .filter_map(|&pid| {
                let prot = self.pane_protection(pid);
                prot.protected.then_some((pid, prot.origin))
            })
            .collect();
        let target_digest = self.current_target_digest(&target_panes);
        let reasons: Vec<String> = op
            .verdict
            .reasons
            .iter()
            .map(|r| r.localized_reason(is_es).to_owned())
            .collect();
        let pending = PendingProtectionConfirm {
            kind: PendingProtectionKind::PolicyConfirm,
            title,
            summary,
            reasons,
            policy_reasons: op.verdict.reasons.clone(),
            line_count: preview
                .lines()
                .count()
                .max(usize::from(!preview.is_empty())),
            byte_len: op.request.payload_bytes,
            has_control_chars: preview
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            preview,
            target_panes: target_panes.clone(),
            protected_targets,
            target_digest,
            token: None,
            action: PendingProtectionAction::WriteBytes {
                panes: target_panes,
                payload: Vec::new(),
                as_paste: false,
                send_cr: false,
                source: edda::policy::WriteSource::InteractiveKeyboard,
                on_success_toast: None,
                on_success_audit: None,
                focus_tab_pane: None,
            },
            session_id: Some(op.request.session_id.clone()),
            actor_display: op.display.actor_display.clone(),
            coverage: op.display.coverage,
            expires_at,
            opened_at: now,
            confirm_focused: false,
            human_token: None,
            daemon_confirm_key: None,
        };
        self.pending_operations.insert(op_id, op);
        self.active_pending_op_id = Some(op_id);
        self.present_protection_confirm(pending, cx);
        op_id
    }

    pub(crate) fn cancel_pending_operation_entry(
        &mut self,
        kind: PendingOperationKind,
        status: state::ControlConfirmResolution,
        reason: &str,
    ) {
        match kind {
            PendingOperationKind::ControlOperation { pending_id, .. } => {
                if let Some(srv) = &self.control_server {
                    Self::resolve_control_confirm_status(
                        srv,
                        &pending_id,
                        status,
                        Some(reason.to_owned()),
                    );
                }
            }
            PendingOperationKind::AdapterToolCall { pending_id, .. } => {
                let code = match status {
                    state::ControlConfirmResolution::Expired => "confirmation_expired",
                    state::ControlConfirmResolution::Invalidated => "revalidation_failed",
                    _ => "user_denied",
                };
                set_adapter_confirm_status(
                    &pending_id,
                    edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                        reason: reason.to_owned(),
                        code: Some(code.to_owned()),
                    },
                );
            }
            _ => {}
        }
    }

    pub(crate) fn invalidate_stale_pending_operations(&mut self, cx: &mut Context<Self>) {
        let current_epoch = self.current_policy_epoch();
        let current_policy_rev = self.execution_coordinator.policy_revision();
        let live_adapter_snap = self
            .pending_operations
            .values()
            .any(|op| matches!(op.kind, PendingOperationKind::AdapterToolCall { .. }))
            .then(current_adapter_host_snapshot);
        let now = Instant::now();
        let stale_ids: Vec<_> = self
            .pending_operations
            .iter()
            .filter_map(|(id, op)| {
                let expired = now > op.expires_at;
                let stale = match &op.kind {
                    PendingOperationKind::AdapterToolCall {
                        eval_policy_rev, ..
                    } => {
                        let snap = live_adapter_snap
                            .as_ref()
                            .expect("live_adapter_snap computed for AdapterToolCall");
                        op.policy_epoch_at_eval.as_u64() != snap.policy_epoch
                            || *eval_policy_rev != current_policy_rev
                            || snap.scope_digest() != op.revalidation.scope_target_digest
                            || snap.any_protected() != op.revalidation.protection_protected
                    }
                    PendingOperationKind::ControlOperation {
                        request, source, ..
                    } => {
                        let (scope_digest, any_protected) =
                            self.current_control_revalidation_state(request, &source.meta);
                        op.policy_epoch_at_eval != current_epoch
                            || scope_digest != op.revalidation.scope_target_digest
                            || any_protected != op.revalidation.protection_protected
                    }
                    _ => op.policy_epoch_at_eval != current_epoch,
                };
                (expired || stale).then_some(*id)
            })
            .collect();
        let mut cleared_active = false;
        for id in stale_ids {
            if let Some(op) = self.pending_operations.remove(&id) {
                let status = if now > op.expires_at {
                    state::ControlConfirmResolution::Expired
                } else {
                    state::ControlConfirmResolution::Invalidated
                };
                self.cancel_pending_operation_entry(
                    op.kind,
                    status,
                    "pending operation expired or invalidated by policy/protection change",
                );
            }
            if self.active_pending_op_id == Some(id) {
                self.active_pending_op_id = None;
                self.pending_protection_confirm = None;
                cleared_active = true;
            }
        }
        if cleared_active {
            cx.notify();
        }
    }

    fn execute_confirmed_pending_operation(
        &mut self,
        kind: PendingOperationKind,
        token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        match kind {
            PendingOperationKind::ProcessSpawn { spawn, placement } => {
                self.execute_confirmed_spawn(*spawn, placement, token, cx);
            }
            PendingOperationKind::SecretAccess {
                launch,
                secret_ids,
                continuation,
            } => {
                self.execute_confirmed_secret_access(*launch, secret_ids, *continuation, token, cx);
            }
            PendingOperationKind::PolicyReload => {
                let _ = token.is_consumed();
                self.apply_reloaded_config(cx);
            }
            PendingOperationKind::PolicyMutation { summary, apply } => {
                let _ = token.is_consumed();
                apply(self, cx);
                self.emit_after_action(
                    edda::execution::ExecutionAction::PolicyChange,
                    None,
                    &summary,
                );
            }
            PendingOperationKind::LegacyConfirm => {}
            PendingOperationKind::AgentProposalApprove {
                pane_id,
                raw_text,
                payload,
                is_protected,
                protection_origin,
            } => {
                let _ = token.is_consumed();
                self.execute_confirmed_proposal_approve(
                    pane_id,
                    raw_text,
                    payload,
                    is_protected,
                    protection_origin,
                    cx,
                );
            }
            PendingOperationKind::PrivilegeGrantChange {
                pane_id,
                scope,
                ttl_secs,
                allow_protected,
            } => {
                let _ = token.is_consumed();
                self.execute_confirmed_privilege_grant(
                    pane_id,
                    scope,
                    ttl_secs,
                    allow_protected,
                    cx,
                );
            }
            PendingOperationKind::NetworkConnect { target } => {
                let _ = token.is_consumed();
                self.execute_confirmed_network_connect(target, cx);
            }
            PendingOperationKind::AuditExport {
                export_path,
                filter,
            } => {
                let _ = token.is_consumed();
                self.execute_confirmed_audit_export(export_path, *filter, cx);
            }
            PendingOperationKind::AuditClear => {
                let _ = token.is_consumed();
                self.execute_confirmed_audit_clear(cx);
            }
            PendingOperationKind::SessionRestore { state_path } => {
                let _ = token.is_consumed();
                self.execute_confirmed_session_restore(state_path, cx);
            }
            PendingOperationKind::ControlOperation {
                pending_id,
                request,
                source,
            } => {
                self.execute_confirmed_control_operation(pending_id, *request, *source, token, cx);
            }
            PendingOperationKind::AdapterToolCall { pending_id, .. } => {
                set_adapter_confirm_status(
                    &pending_id,
                    edda::plugin_host::adapters::BridgeConfirmResolution::Approved {
                        authorization_id: Some(token.authorization_id),
                        reason: Some("confirmed by host user".to_owned()),
                    },
                );
            }
        }
    }

    pub fn confirm_pending_protection(&mut self, cx: &mut Context<Self>) {
        let Some(pending) = self.pending_protection_confirm.take() else {
            return;
        };
        let is_es = self.language() == Language::Es;
        let first_pane = pending.target_panes.first().copied();
        if let Some(op_id) = self.active_pending_op_id.take()
            && let Some(op) = self.pending_operations.remove(&op_id)
        {
            let now = Instant::now();
            if now > pending.expires_at || now > op.expires_at {
                let action = op.request.action;
                self.cancel_pending_operation_entry(
                    op.kind,
                    state::ControlConfirmResolution::Expired,
                    "confirmation expired",
                );
                self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationRejected,
                    (
                        None,
                        Some(action),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    first_pane,
                    Some(pending.coverage),
                    Some(pending.title.clone()),
                    Some("authorization expired".to_owned()),
                );
                self.show_toast(
                    if is_es {
                        "La confirmación ha expirado; acción cancelada".to_owned()
                    } else {
                        "Confirmation expired; action cancelled".to_owned()
                    },
                    cx,
                );
                cx.notify();
                return;
            }
            let current_digest_legacy = self.current_target_digest(&pending.target_panes);
            let (current_epoch, current_scope_digest, current_policy_hash, current_protected) =
                match &op.kind {
                    PendingOperationKind::AdapterToolCall {
                        eval_policy_rev, ..
                    } => {
                        let live_snap = current_adapter_host_snapshot();
                        let policy_hash =
                            if self.execution_coordinator.policy_revision() != *eval_policy_rev {
                                "policy_revision_changed".to_owned()
                            } else {
                                op.revalidation.policy_hash.clone()
                            };
                        let protected = live_snap.any_protected()
                            || pending
                                .target_panes
                                .iter()
                                .any(|&pid| self.pane_protection(pid).protected);
                        (
                            edda::execution::PolicyEpoch::new(live_snap.policy_epoch),
                            live_snap.scope_digest(),
                            policy_hash,
                            protected,
                        )
                    }
                    PendingOperationKind::ControlOperation {
                        request, source, ..
                    } => {
                        let (scope_digest, any_protected) =
                            self.current_control_revalidation_state(request, &source.meta);
                        (
                            self.current_policy_epoch(),
                            scope_digest,
                            self.resolved_config_policy_hash(),
                            any_protected,
                        )
                    }
                    _ => {
                        let scope_digest = if pending.target_panes.is_empty()
                            && op.request.context.scope_target_digest.scope_count == 0
                        {
                            edda::protection::ScopeTargetDigest {
                                epoch: self.protection_epoch,
                                scope_count: 0,
                                sha256_hex: current_digest_legacy.sha256_hex.clone(),
                            }
                        } else {
                            edda::protection::ScopeTargetDigest {
                                epoch: current_digest_legacy.epoch,
                                scope_count: current_digest_legacy.target_count,
                                sha256_hex: current_digest_legacy.sha256_hex.clone(),
                            }
                        };
                        let protected = if pending.target_panes.is_empty() {
                            op.revalidation.protection_protected
                        } else {
                            pending
                                .target_panes
                                .iter()
                                .any(|&pid| self.pane_protection(pid).protected)
                        };
                        (
                            self.current_policy_epoch(),
                            scope_digest,
                            self.resolved_config_policy_hash(),
                            protected,
                        )
                    }
                };
            let reval_ctx = edda::security_runtime::RevalidationContext {
                current_epoch,
                current_target_digest: &current_scope_digest,
                current_payload_hash: &op.revalidation.payload_hash,
                current_policy_hash: &current_policy_hash,
                current_protected,
                token_ttl: PendingProtectionConfirm::default_ttl(),
                now,
            };
            let token =
                match op.revalidate_and_issue_token_at(&self.execution_coordinator, &reval_ctx) {
                    Ok(t) => t,
                    Err(err) => {
                        let action = op.request.action;
                        self.cancel_pending_operation_entry(
                            op.kind,
                            state::ControlConfirmResolution::Invalidated,
                            &err,
                        );
                        self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                        self.record_audit_event(
                            edda::audit::AuditEventKind::AuthorizationRejected,
                            (
                                None,
                                Some(action),
                                Some(edda::execution::ExecutionDecision::Deny),
                            ),
                            first_pane,
                            Some(pending.coverage),
                            Some(pending.title.clone()),
                            Some(err.clone()),
                        );
                        self.show_toast(
                            if is_es {
                                format!("Confirmación invalidada: {err}")
                            } else {
                                format!("Confirmation invalidated: {err}")
                            },
                            cx,
                        );
                        cx.notify();
                        return;
                    }
                };
            let defer_consume_to_callee =
                matches!(op.kind, PendingOperationKind::SecretAccess { .. });
            if !defer_consume_to_callee {
                let host_id = edda::execution::HostApplicationId::new("edda");
                let binding = edda::execution::AuthorizationBinding {
                    host_app_id: &host_id,
                    action: op.request.action,
                    session_id: &op.request.session_id,
                    actor_id: &op.request.actor.id,
                    scope_target_digest: &current_scope_digest,
                    payload_hash: &op.revalidation.payload_hash,
                    policy_hash: &current_policy_hash,
                    protection_protected: current_protected,
                };
                if let Err(err) = token.consume(&binding) {
                    token.revoke();
                    let action = op.request.action;
                    self.cancel_pending_operation_entry(
                        op.kind,
                        state::ControlConfirmResolution::Invalidated,
                        &err.to_string(),
                    );
                    self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                    self.record_audit_event(
                        edda::audit::AuditEventKind::AuthorizationRejected,
                        (
                            None,
                            Some(action),
                            Some(edda::execution::ExecutionDecision::Deny),
                        ),
                        first_pane,
                        Some(pending.coverage),
                        Some(pending.title.clone()),
                        Some(err.to_string()),
                    );
                    self.show_toast(
                        if is_es {
                            format!("Confirmación invalidada: {err}")
                        } else {
                            format!("Confirmation invalidated: {err}")
                        },
                        cx,
                    );
                    cx.notify();
                    return;
                }
            }
            let is_legacy_confirm = matches!(op.kind, PendingOperationKind::LegacyConfirm);
            if !is_legacy_confirm {
                self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationConsumed,
                    (
                        Some(op.request.hook),
                        Some(op.request.action),
                        Some(edda::execution::ExecutionDecision::Allow),
                    ),
                    first_pane,
                    Some(pending.coverage),
                    Some(pending.title.clone()),
                    None,
                );
                self.emit_after_action(op.request.action, first_pane, &pending.title);
                self.execute_confirmed_pending_operation(op.kind, token, cx);
                cx.notify();
                return;
            }
        }
        let current_digest = self.current_target_digest(&pending.target_panes);
        let (exec_action, payload_slice): (edda::execution::ExecutionAction, &[u8]) =
            match &pending.action {
                PendingProtectionAction::WriteBytes {
                    payload, send_cr, ..
                } => {
                    let act = if matches!(pending.kind, PendingProtectionKind::BroadcastWrite) {
                        edda::execution::ExecutionAction::Broadcast
                    } else if *send_cr {
                        edda::execution::ExecutionAction::ShellCommand
                    } else {
                        edda::execution::ExecutionAction::Paste
                    };
                    (act, payload.as_slice())
                }
                PendingProtectionAction::EnableBroadcastProtected { .. }
                | PendingProtectionAction::EnableMcBroadcastProtected { .. } => {
                    (edda::execution::ExecutionAction::Broadcast, b"")
                }
                PendingProtectionAction::ApplyProtectionChange { .. } => {
                    (edda::execution::ExecutionAction::ProtectionChange, b"")
                }
                PendingProtectionAction::MissionControlStop { .. } => {
                    (edda::execution::ExecutionAction::ShellCommand, b"\x03")
                }
            };
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(payload_slice);
        let exec_payload_hash = edda::execution::ExecutionRequest::hash_payload(payload_slice);
        if Instant::now() > pending.expires_at {
            if let Some(ht) = pending.human_token.as_ref() {
                ht.revoke();
            }
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.record_audit_event(
                edda::audit::AuditEventKind::AuthorizationRejected,
                (
                    None,
                    Some(exec_action),
                    Some(edda::execution::ExecutionDecision::Deny),
                ),
                first_pane,
                Some(pending.coverage),
                Some(pending.title.clone()),
                Some("authorization expired".to_owned()),
            );
            self.show_toast(
                if is_es {
                    "La confirmación ha expirado; acción cancelada".to_owned()
                } else {
                    "Confirmation expired; action cancelled".to_owned()
                },
                cx,
            );
            cx.notify();
            return;
        }
        if let Some(ht) = pending.human_token.as_ref() {
            let host_id = edda::execution::HostApplicationId::new("edda");
            let session_id = pending
                .session_id
                .clone()
                .unwrap_or_else(|| self.pane_execution_session_id(first_pane));
            let actor_id = edda::identity::ExecutionIdentity::human_user().actor_id;
            let scope_digest = edda::protection::ScopeTargetDigest {
                epoch: current_digest.epoch,
                scope_count: current_digest.target_count,
                sha256_hex: current_digest.sha256_hex.clone(),
            };
            let policy_hash = self.resolved_config_policy_hash();
            let protection_protected = pending
                .target_panes
                .iter()
                .any(|&pid| self.pane_protection(pid).protected);
            let binding = edda::execution::AuthorizationBinding {
                host_app_id: &host_id,
                action: exec_action,
                session_id: &session_id,
                actor_id: &actor_id,
                scope_target_digest: &scope_digest,
                payload_hash: &exec_payload_hash,
                policy_hash: &policy_hash,
                protection_protected,
            };
            if let Err(err) = ht.consume(&binding) {
                ht.revoke();
                self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationRejected,
                    (
                        None,
                        Some(exec_action),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    first_pane,
                    Some(pending.coverage),
                    Some(pending.title.clone()),
                    Some(err.to_string()),
                );
                self.show_toast(
                    if is_es {
                        format!("Confirmación invalidada: {err}")
                    } else {
                        format!("Confirmation invalidated: {err}")
                    },
                    cx,
                );
                cx.notify();
                return;
            }
        }
        if let Some(token) = pending.token.as_ref()
            && let Err(err) = token.consume(&current_digest, &payload_hash)
        {
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.show_toast(
                if is_es {
                    format!("Confirmación invalidada: {err}")
                } else {
                    format!("Confirmation invalidated: {err}")
                },
                cx,
            );
            cx.notify();
            return;
        }
        if current_digest != pending.target_digest {
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.show_toast(
                if is_es {
                    "La protección o topología de destino cambió; acción cancelada".to_owned()
                } else {
                    "Target protection or topology changed; action cancelled".to_owned()
                },
                cx,
            );
            cx.notify();
            return;
        }
        self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
        self.record_audit_event(
            edda::audit::AuditEventKind::AuthorizationConsumed,
            (
                None,
                Some(exec_action),
                Some(edda::execution::ExecutionDecision::Allow),
            ),
            first_pane,
            Some(pending.coverage),
            Some(pending.title.clone()),
            None,
        );
        self.emit_after_action(exec_action, first_pane, &pending.title);
        match pending.action {
            PendingProtectionAction::WriteBytes {
                panes,
                payload,
                as_paste,
                send_cr,
                source,
                on_success_toast,
                on_success_audit,
                focus_tab_pane,
            } => {
                let effective_as_paste =
                    as_paste && !matches!(source, edda::policy::WriteSource::MissionControlQuick);
                self.execute_verified_paste_or_bytes(&panes, &payload, effective_as_paste, send_cr);
                self.apply_write_followup(
                    WriteFollowUp {
                        toast: on_success_toast,
                        audit: on_success_audit,
                        focus_tab_pane,
                    },
                    cx,
                );
                return;
            }
            PendingProtectionAction::EnableBroadcastProtected {
                mode,
                protected_panes,
            } => {
                self.broadcast_protected_opt_in =
                    Some(self.current_broadcast_protected_digest(mode));
                self.broadcast = mode;
                self.show_toast(
                    if is_es {
                        format!(
                            "Difusión activa (incluyendo {} panel(es) protegido(s))",
                            protected_panes.len()
                        )
                    } else {
                        format!(
                            "Broadcast active (including {} protected pane(s))",
                            protected_panes.len()
                        )
                    },
                    cx,
                );
                self.sync_titlebar(cx);
            }
            PendingProtectionAction::EnableMcBroadcastProtected {
                mut protected_panes,
            } => {
                protected_panes.sort_by_key(|p| p.0);
                let digest = self.current_target_digest(&protected_panes);
                let count = protected_panes.len();
                self.mc_broadcast_protected_opt_in = Some((protected_panes, digest));
                if self.mission_control.is_some() {
                    let cards = self.mission_control.as_ref().map(|mc| {
                        crate::ui::mission_control::collect_mission_cards_with_counts(
                            self,
                            mc,
                            self.theme(),
                        )
                        .0
                    });
                    if let Some(cards) = cards {
                        let all_panes: Vec<PaneId> = cards.iter().map(|c| c.pane_id).collect();
                        let updated_targets: Vec<PaneId> = all_panes
                            .iter()
                            .copied()
                            .filter(|&id| self.is_mc_broadcast_pane_eligible(id, &all_panes))
                            .collect();
                        if let Some(mc) = self.mission_control.as_mut() {
                            mc.broadcast_targets = updated_targets;
                        }
                    }
                }
                self.show_toast(
                    if is_es {
                        format!(
                            "Difusión de Mission Control incluye {count} panel(es) protegido(s)"
                        )
                    } else {
                        format!("Mission Control broadcast includes {count} protected pane(s)")
                    },
                    cx,
                );
                self.sync_titlebar(cx);
            }
            PendingProtectionAction::MissionControlStop {
                panes,
                include_protected,
            } => {
                for id in panes {
                    if !include_protected && self.pane_protection(id).protected {
                        continue;
                    }
                    if let Some(session) = self.panes.get(&id) {
                        session.write_input(b"\x03");
                    }
                }
            }
            PendingProtectionAction::ApplyProtectionChange { change } => {
                self.apply_protection_change_action(change, cx);
                return;
            }
        }
        cx.notify();
    }

    pub fn dismiss_pending_protection(&mut self, cx: &mut Context<Self>) {
        if let Some(op_id) = self.active_pending_op_id.take()
            && let Some(op) = self.pending_operations.remove(&op_id)
        {
            self.cancel_pending_operation_entry(
                op.kind,
                state::ControlConfirmResolution::Cancelled,
                "dismissed by user or policy change",
            );
        }
        if let Some(pending) = self.pending_protection_confirm.take() {
            if let Some(ht) = pending.human_token.as_ref() {
                ht.revoke();
            }
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.record_audit_event(
                edda::audit::AuditEventKind::AuthorizationRejected,
                (None, None, Some(edda::execution::ExecutionDecision::Deny)),
                pending.target_panes.first().copied(),
                Some(pending.coverage),
                Some(pending.title),
                Some("dismissed by user or policy change".to_owned()),
            );
            cx.notify();
        }
    }
}

impl Drop for EddaApp {
    fn drop(&mut self) {
        self.active_pending_op_id = None;
        for (_, op) in self.pending_operations.drain() {
            match op.kind {
                PendingOperationKind::ControlOperation { pending_id, .. } => {
                    if let Some(srv) = &self.control_server {
                        Self::resolve_control_confirm_status(
                            srv,
                            &pending_id,
                            state::ControlConfirmResolution::Cancelled,
                            Some("window closed".to_owned()),
                        );
                    }
                }
                PendingOperationKind::AdapterToolCall { pending_id, .. } => {
                    set_adapter_confirm_status(
                        &pending_id,
                        edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "window closed".to_owned(),
                            code: Some("window_closed".to_owned()),
                        },
                    );
                }
                _ => {}
            }
        }
        if let Some(pending) = self.pending_protection_confirm.take() {
            if let Some(ht) = pending.human_token.as_ref() {
                ht.revoke();
            }
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
        }
        unregister_plugin_bridge_window(self.window_id);
        self.emit_window_closed_plugin_event();
    }
}

#[derive(Default)]
pub(crate) struct WriteFollowUp {
    pub(crate) toast: Option<String>,
    pub(crate) audit: Option<(&'static str, String)>,
    pub(crate) focus_tab_pane: Option<(usize, PaneId)>,
}

pub(crate) struct WriteGateOptions {
    pub(crate) send_cr: bool,
    pub(crate) as_paste: bool,
    pub(crate) source: edda::policy::WriteSource,
    pub(crate) is_broadcast: bool,
}

fn strongest_decision(
    a: edda::policy::PolicyDecisionKind,
    b: edda::policy::PolicyDecisionKind,
) -> edda::policy::PolicyDecisionKind {
    fn rank(d: edda::policy::PolicyDecisionKind) -> u8 {
        match d {
            edda::policy::PolicyDecisionKind::Allow => 0,
            edda::policy::PolicyDecisionKind::Confirm => 1,
            edda::policy::PolicyDecisionKind::Deny => 2,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

fn merge_write_verdicts(
    mut a: edda::policy::PolicyVerdict,
    b: edda::policy::PolicyVerdict,
) -> edda::policy::PolicyVerdict {
    a.decision = strongest_decision(a.decision, b.decision);
    a.host_decision = strongest_decision(a.host_decision, b.host_decision);
    a.blocked_by_host |= b.blocked_by_host;
    for reason in b.reasons {
        if !a.reasons.contains(&reason) {
            a.reasons.push(reason);
        }
    }
    a
}

struct WriteGateContext {
    panes: Vec<PaneId>,
    text: String,
    send_cr: bool,
    as_paste: bool,
    source: edda::policy::WriteSource,
    scan: edda::policy::PasteScanResult,
    is_broadcast: bool,
    follow_up: WriteFollowUp,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct PanePolicyScope {
    profile: Option<String>,
    group: Option<String>,
}

pub(crate) struct BridgePaneEntry {
    scope: PanePolicyScope,
    pane_id: PaneId,
    tab_id: u64,
    protection: edda::protection::EffectiveProtection,
    protected_grant: Option<tieline::Grant>,
    io: crate::pty::PtyIoHandle,
}

impl BridgePaneEntry {
    fn allows_protected_write(&self) -> bool {
        self.protected_grant.as_ref().is_some_and(|grant| {
            grant.scope.allows_write() && grant.is_active_at(tieline::unix_now_secs())
        })
    }
}

struct QueuedPluginProposal {
    pane_id: PaneId,
    text: String,
    plugin_id: String,
    digest: edda::protection::ProtectionTargetDigest,
    policy_epoch: u64,
}

pub(crate) struct PluginBridgeWindow {
    protection_epoch: u64,
    active_pane_id: Option<String>,
    snapshot: edda::plugin_host::ContextWindowSnapshotV1,
    panes: HashMap<u64, BridgePaneEntry>,
    host_settings: edda::policy::PolicyHostSettings,
    pending_notifications: Vec<edda::plugin_host::PluginNotification>,
    pending_proposals: Vec<QueuedPluginProposal>,
    wake_tx: async_channel::Sender<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BridgeWriteStamp {
    target: edda::protection::ProtectionTarget,
    grant: bool,
    settings: edda::policy::PolicyHostSettings,
    epoch: u64,
    policy_epoch: u64,
}

impl PluginBridgeWindow {
    fn write_stamp(&self, entry: &BridgePaneEntry, policy_epoch: u64) -> BridgeWriteStamp {
        BridgeWriteStamp {
            target: edda::protection::ProtectionTarget {
                window_id: self.snapshot.window_id,
                tab_id: entry.tab_id,
                pane_id: entry.pane_id.0,
                protection: entry.protection,
            },
            grant: entry.allows_protected_write(),
            settings: self.host_settings,
            epoch: self.protection_epoch,
            policy_epoch,
        }
    }

    fn new(window_id: u64, wake_tx: async_channel::Sender<()>) -> Self {
        let external_id = edda::protection::format_external_id(
            edda::protection::ExternalEntityId::window(window_id),
        );
        Self {
            protection_epoch: 1,
            active_pane_id: None,
            snapshot: edda::plugin_host::ContextWindowSnapshotV1 {
                external_id,
                window_id,
                is_focused: false,
                active_tab_id: None,
                tabs: Vec::new(),
                groups: Vec::new(),
            },
            panes: HashMap::new(),
            host_settings: edda::policy::PolicyHostSettings::default(),
            pending_notifications: Vec::new(),
            pending_proposals: Vec::new(),
            wake_tx,
        }
    }
}

struct GlobalPluginBridge {
    windows: std::sync::RwLock<HashMap<u64, Arc<std::sync::RwLock<PluginBridgeWindow>>>>,
}

impl GlobalPluginBridge {
    fn new() -> Self {
        Self {
            windows: std::sync::RwLock::new(HashMap::new()),
        }
    }
}

fn global_plugin_bridge() -> &'static Arc<GlobalPluginBridge> {
    static BRIDGE: std::sync::OnceLock<Arc<GlobalPluginBridge>> = std::sync::OnceLock::new();
    BRIDGE.get_or_init(|| {
        let bridge = Arc::new(GlobalPluginBridge::new());
        let host = edda::plugin_host::global_plugin_host();
        host.set_context_provider(
            Arc::clone(&bridge) as Arc<dyn edda::plugin_host::PluginHostContextProvider>
        );
        host.set_host_context_provider(Arc::new(
            edda::plugin_host::EddaContextProviderBridge::new(
                Arc::clone(&bridge) as Arc<dyn edda::plugin_host::PluginHostContextProvider>
            ),
        ));
        bridge
    })
}

fn register_plugin_bridge_window(
    window_id: u64,
    entry: Arc<std::sync::RwLock<PluginBridgeWindow>>,
) {
    let bridge = global_plugin_bridge();
    if let Ok(mut guard) = bridge.windows.write() {
        guard.insert(window_id, entry);
    }
}

fn unregister_plugin_bridge_window(window_id: u64) {
    let bridge = global_plugin_bridge();
    if let Ok(mut guard) = bridge.windows.write() {
        guard.remove(&window_id);
    }
}

impl edda::plugin_host::PluginHostContextProvider for GlobalPluginBridge {
    fn snapshot(&self) -> edda::plugin_host::ContextSnapshotV1 {
        let Ok(wins) = self.windows.read() else {
            return edda::plugin_host::ContextSnapshotV1::default();
        };
        let mut windows = Vec::with_capacity(wins.len());
        let mut max_epoch = 0u64;
        let mut active_window_id = None;
        let mut active_tab_id = None;
        let mut active_pane_id = None;
        let mut entries: Vec<_> = wins.values().cloned().collect();
        drop(wins);
        for w in entries.drain(..) {
            if let Ok(guard) = w.read() {
                max_epoch = max_epoch.max(guard.protection_epoch);
                if guard.snapshot.is_focused || active_window_id.is_none() {
                    active_window_id = Some(guard.snapshot.external_id.clone());
                    active_tab_id = guard.snapshot.active_tab_id.clone();
                    active_pane_id = guard.active_pane_id.clone();
                }
                windows.push(guard.snapshot.clone());
            }
        }
        windows.sort_by_key(|w| w.window_id);
        edda::plugin_host::ContextSnapshotV1 {
            schema_version: 1,
            protection_epoch: max_epoch,
            active_window_id,
            active_tab_id,
            active_pane_id,
            windows,
        }
    }

    fn read_terminal_buffer(
        &self,
        pane_external_id: &str,
        max_lines: usize,
    ) -> Result<String, edda::plugin_host::HostActionError> {
        let parsed = edda::protection::parse_external_id(pane_external_id).ok_or_else(|| {
            edda::plugin_host::HostActionError::InvalidTarget(pane_external_id.to_owned())
        })?;
        if parsed.kind != edda::protection::ExternalEntityKind::Pane {
            return Err(edda::plugin_host::HostActionError::InvalidTarget(
                pane_external_id.to_owned(),
            ));
        }
        let win_arc = {
            let wins = self.windows.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("bridge lock poisoned".to_owned())
            })?;
            wins.get(&parsed.window_id).cloned().ok_or_else(|| {
                edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
            })?
        };
        let io = {
            let win = win_arc.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("window bridge poisoned".to_owned())
            })?;
            win.panes
                .get(&parsed.local_id)
                .map(|p| p.io.clone())
                .ok_or_else(|| {
                    edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
                })?
        };
        let raw = io.recent_plain_text(max_lines.clamp(1, 2_000));
        Ok(raw)
    }

    fn send_terminal_input(
        &self,
        plugin_id: &str,
        pane_external_id: &str,
        text: &str,
        propose_only: bool,
    ) -> Result<edda::plugin_host::TerminalWriteOutcome, edda::plugin_host::HostActionError> {
        let parsed = edda::protection::parse_external_id(pane_external_id).ok_or_else(|| {
            edda::plugin_host::HostActionError::InvalidTarget(pane_external_id.to_owned())
        })?;
        if parsed.kind != edda::protection::ExternalEntityKind::Pane {
            return Err(edda::plugin_host::HostActionError::InvalidTarget(
                pane_external_id.to_owned(),
            ));
        }
        let win_arc = {
            let wins = self.windows.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("bridge lock poisoned".to_owned())
            })?;
            wins.get(&parsed.window_id).cloned().ok_or_else(|| {
                edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
            })?
        };
        let host = edda::plugin_host::global_plugin_host();
        let stamp = {
            let win = win_arc.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("window bridge poisoned".to_owned())
            })?;
            let entry = win.panes.get(&parsed.local_id).ok_or_else(|| {
                edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
            })?;
            win.write_stamp(entry, host.policy_epoch())
        };
        let target = stamp.target;
        let digest = edda::protection::ProtectionTargetDigest::compute(stamp.epoch, &[target]);
        let req = edda::policy::PolicyEvaluationRequest {
            hook: if propose_only {
                edda::policy::PolicyHookKind::BeforeAgentWrite
            } else {
                edda::policy::PolicyHookKind::BeforeExternalWrite
            },
            source: if propose_only {
                edda::policy::WriteSource::AgentProposal
            } else {
                edda::policy::WriteSource::Plugin
            },
            target_digest: digest,
            targets: vec![target],
            payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(text.as_bytes()),
            payload_bytes: text.len(),
            paste_scan: Some(edda::policy::scan_and_format_paste_preview(text)),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: stamp.grant,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: Some(plugin_id.to_owned()),
        };
        let verdict = edda::policy::PolicyEngine::evaluate_with_plugins(
            &req,
            &stamp.settings,
            Some(edda::plugin_host::global_plugin_host()),
        );
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "blocked by policy".to_owned());
            return Err(edda::plugin_host::HostActionError::ProtectedDenied(reason));
        }
        // No locks are held during plugin IPC. Reacquire in registry -> window
        // order and keep the destination pinned through the nonblocking enqueue.
        let windows = self.windows.read().map_err(|_| {
            edda::plugin_host::HostActionError::Internal("bridge lock poisoned".into())
        })?;
        if !windows
            .get(&parsed.window_id)
            .is_some_and(|w| Arc::ptr_eq(w, &win_arc))
        {
            return Err(edda::plugin_host::HostActionError::NotFound(
                pane_external_id.to_owned(),
            ));
        }
        let mut win = win_arc.write().map_err(|_| {
            edda::plugin_host::HostActionError::Internal("window bridge poisoned".into())
        })?;
        let entry = win.panes.get(&parsed.local_id).ok_or_else(|| {
            edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
        })?;
        if win.write_stamp(entry, host.policy_epoch()) != stamp {
            return Err(edda::plugin_host::HostActionError::ProtectedDenied(
                "Target or policy changed during evaluation".into(),
            ));
        }
        if propose_only {
            win.pending_proposals.push(QueuedPluginProposal {
                pane_id: PaneId(target.pane_id),
                text: text.to_owned(),
                plugin_id: plugin_id.to_owned(),
                digest: req.target_digest,
                policy_epoch: stamp.policy_epoch,
            });
            let _ = win.wake_tx.try_send(());
            return Ok(edda::plugin_host::TerminalWriteOutcome::ProposalQueued);
        }
        if verdict.decision != edda::policy::PolicyDecisionKind::Allow {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "confirmation required for protected terminal".to_owned());
            return Err(edda::plugin_host::HostActionError::RequiresConfirmation(
                reason,
            ));
        }
        entry
            .io
            .try_write_paste(text)
            .map_err(|e| edda::plugin_host::HostActionError::Internal(e.to_string()))?;
        Ok(edda::plugin_host::TerminalWriteOutcome::Sent)
    }

    fn notify_ui(&self, notification: edda::plugin_host::PluginNotification) {
        if let Ok(wins) = self.windows.read()
            && let Some(first) = wins.values().next()
            && let Ok(mut guard) = first.write()
        {
            let wake_tx = guard.wake_tx.clone();
            guard.pending_notifications.push(notification);
            let _ = wake_tx.try_send(());
        }
    }
}

struct PendingAdapterConfirmEnvelope {
    pending_id: String,
    request: edda::execution::ExecutionRequest,
    verdict: edda::execution::ExecutionEvaluationVerdict,
    preview: Option<String>,
    eval_policy_rev: u64,
}

struct AdapterPendingEntry {
    adapter_id: String,
    session_id: edda::execution::ExecutionSessionId,
    resolution: edda::plugin_host::adapters::BridgeConfirmResolution,
    expires_at: Instant,
}

static SHARED_SECURITY_CONFIG: std::sync::OnceLock<std::sync::RwLock<Arc<EddaConfig>>> =
    std::sync::OnceLock::new();
static ADAPTER_CONFIRM_SINKS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<u64, async_channel::Sender<PendingAdapterConfirmEnvelope>>>,
> = std::sync::OnceLock::new();
static ADAPTER_CONFIRM_STATUSES: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, AdapterPendingEntry>>,
> = std::sync::OnceLock::new();
static NEXT_ADAPTER_PENDING_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);
static ADAPTER_PROVIDERS_INSTALLED: std::sync::Once = std::sync::Once::new();
static SUPERVISION_DRAINER_STARTED: std::sync::Once = std::sync::Once::new();
static SUPERVISION_SHUTDOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static SUPERVISION_EVENT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn current_adapter_host_snapshot() -> edda::execution::HostContextSnapshot {
    let bridge =
        edda::plugin_host::EddaContextProviderBridge::new(Arc::clone(global_plugin_bridge())
            as Arc<dyn edda::plugin_host::PluginHostContextProvider>);
    edda::plugin_host::HostContextProvider::host_snapshot(&bridge)
}

fn register_adapter_pending_entry(
    pending_id: &str,
    adapter_id: String,
    session_id: edda::execution::ExecutionSessionId,
    reason: String,
    ttl: Duration,
) {
    let cell = ADAPTER_CONFIRM_STATUSES.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    guard.retain(|_, entry| entry.expires_at + Duration::from_secs(60) > now);
    if guard.len() >= 256 {
        let keys: Vec<String> = guard.keys().take(64).cloned().collect();
        for k in keys {
            guard.remove(&k);
        }
    }
    guard.insert(
        pending_id.to_owned(),
        AdapterPendingEntry {
            adapter_id,
            session_id,
            resolution: edda::plugin_host::adapters::BridgeConfirmResolution::Pending {
                pending_id: pending_id.to_owned(),
                reason: Some(reason),
            },
            expires_at: now + ttl,
        },
    );
}

fn set_adapter_confirm_status(
    pending_id: &str,
    resolution: edda::plugin_host::adapters::BridgeConfirmResolution,
) {
    if let Some(cell) = ADAPTER_CONFIRM_STATUSES.get() {
        let mut guard = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(pending_id) {
            entry.resolution = resolution;
        }
    }
}

fn remove_adapter_pending_entry(pending_id: &str) {
    if let Some(cell) = ADAPTER_CONFIRM_STATUSES.get() {
        let mut guard = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(pending_id);
    }
}

fn update_shared_security_config(config: &EddaConfig) {
    let cell =
        SHARED_SECURITY_CONFIG.get_or_init(|| std::sync::RwLock::new(Arc::new(config.clone())));
    let mut guard = cell
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Arc::new(config.clone());
}

fn register_adapter_confirm_sink(
    window_id: u64,
    tx: async_channel::Sender<PendingAdapterConfirmEnvelope>,
) {
    let cell = ADAPTER_CONFIRM_SINKS.get_or_init(Default::default);
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, s| !s.is_closed());
    guard.insert(window_id, tx);
}

fn dispatch_adapter_confirm_to_ui(env: PendingAdapterConfirmEnvelope) -> Result<(), String> {
    let Some(cell) = ADAPTER_CONFIRM_SINKS.get() else {
        return Err("no interactive UI sink registered".to_owned());
    };
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, s| !s.is_closed());
    let (window_id, _) = adapter_owner(&env.request).ok_or("invalid adapter session")?;
    let Some(sink) = guard.get(&window_id).cloned() else {
        return Err("no active interactive window for adapter confirmation".to_owned());
    };
    drop(guard);
    sink.try_send(env)
        .map_err(|_| "adapter confirmation queue busy or closed".to_owned())
}

fn pane_session_owner(session_id: &edda::execution::ExecutionSessionId) -> Option<(u64, PaneId)> {
    let (window, pane) = session_id
        .as_str()
        .strip_prefix("edda:win:")?
        .split_once(":pane:")?;
    Some((window.parse().ok()?, PaneId(pane.parse().ok()?)))
}

// The bridge authenticates the session against its token. Adapter-supplied
// targets may be empty and must never select another window or pane.
fn adapter_owner(req: &edda::execution::ExecutionRequest) -> Option<(u64, PaneId)> {
    let owner = pane_session_owner(&req.session_id)?;
    for target in &req.targets {
        if let edda::execution::ExecutionTarget::Pane {
            window_id, pane_id, ..
        } = target
            && (*window_id, PaneId(*pane_id)) != owner
        {
            return None;
        }
    }
    Some(owner)
}

fn adapter_scope(req: &edda::execution::ExecutionRequest) -> Option<PanePolicyScope> {
    let (window, pid) = adapter_owner(req)?;
    let entry = global_plugin_bridge()
        .windows
        .read()
        .ok()?
        .get(&window)?
        .clone();
    let snapshot = entry.read().ok()?;
    Some(snapshot.panes.get(&pid.0)?.scope.clone())
}

fn install_adapter_bridge_providers(rt: &Arc<edda::security_runtime::ProductionSecurityRuntime>) {
    ADAPTER_PROVIDERS_INSTALLED.call_once(|| {
        let bridge_for_snapshot =
            edda::plugin_host::EddaContextProviderBridge::new(Arc::clone(global_plugin_bridge())
                as Arc<dyn edda::plugin_host::PluginHostContextProvider>);
        edda::plugin_host::set_adapter_host_snapshot_provider_for_runtime(
            rt,
            Some(Arc::new(move || {
                edda::plugin_host::HostContextProvider::host_snapshot(&bridge_for_snapshot)
            })),
        );
        edda::plugin_host::set_adapter_policy_provider_for_runtime(
            rt,
            Some(Arc::new(|req: &edda::execution::ExecutionRequest| {
                let cfg = SHARED_SECURITY_CONFIG
                    .get()
                    .and_then(|c| c.read().ok().map(|g| Arc::clone(&g)));
                let (Some(cfg), Some(scope)) = (cfg, adapter_scope(req)) else {
                    return (
                        Vec::new(),
                        vec![edda::policy::ScopedPolicyRule {
                            rule_id: "host:missing_adapter_scope".into(),
                            scope_level: edda::policy::PolicyScopeLevel::HostMandatory,
                            scope_id: None,
                            enforcement: edda::policy::PolicyEnforcement::Mandatory,
                            decision: edda::policy::PolicyDecisionKind::Deny,
                            reason: "Adapter session is no longer available".into(),
                            reason_es: None,
                            code: None,
                        }],
                    );
                };
                let policies = EddaApp::coverage_for_scope(
                    &cfg,
                    scope.profile.as_deref(),
                    scope.group.as_deref(),
                );
                let rules = EddaApp::rules_for_scopes(&cfg, req.hook, [scope]);
                (policies, rules)
            })),
        );
        let coord_for_confirm = Arc::clone(&rt.coordinator);
        edda::plugin_host::set_adapter_confirm_callback_for_runtime(
            rt,
            Some(Arc::new(
                move |confirm_req: &edda::plugin_host::AdapterConfirmRequest| {
                    let pending_id = format!(
                        "adapter-pending-{}",
                        NEXT_ADAPTER_PENDING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    );
                    let adapter_id = confirm_req
                        .request
                        .identity
                        .adapter_id
                        .clone()
                        .unwrap_or_else(|| confirm_req.request.actor.id.to_string());
                    let reason = confirm_req
                        .verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| "adapter confirmation required".to_owned());
                    register_adapter_pending_entry(
                        &pending_id,
                        adapter_id,
                        confirm_req.request.session_id.clone(),
                        reason.clone(),
                        PendingProtectionConfirm::default_ttl(),
                    );
                    let env = PendingAdapterConfirmEnvelope {
                        pending_id: pending_id.clone(),
                        request: confirm_req.request.clone(),
                        verdict: confirm_req.verdict.clone(),
                        preview: confirm_req.preview.clone(),
                        eval_policy_rev: coord_for_confirm.policy_revision(),
                    };
                    if let Err(err) = dispatch_adapter_confirm_to_ui(env) {
                        remove_adapter_pending_entry(&pending_id);
                        return edda::plugin_host::adapters::BridgeConfirmResolution::FailClosed {
                            reason: Some(err),
                        };
                    }
                    edda::plugin_host::adapters::BridgeConfirmResolution::Pending {
                        pending_id,
                        reason: Some(reason),
                    }
                },
            )),
        );
        edda::plugin_host::adapter_bridge::set_adapter_confirm_status_callback_for_runtime(
            rt,
            Some(Arc::new(
                |adapter_id: &str,
                 session_id: &edda::execution::ExecutionSessionId,
                 pending_id: &str| {
                    let Some(cell) = ADAPTER_CONFIRM_STATUSES.get() else {
                        return edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "confirmation not found".to_owned(),
                            code: Some("confirmation_not_found".to_owned()),
                        };
                    };
                    let mut guard = cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(entry) = guard.get_mut(pending_id) else {
                        return edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "confirmation not found or expired".to_owned(),
                            code: Some("confirmation_not_found".to_owned()),
                        };
                    };
                    if crate::plugins::canonical_adapter_id(&entry.adapter_id)
                        != crate::plugins::canonical_adapter_id(adapter_id)
                        || &entry.session_id != session_id
                    {
                        return edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "confirmation adapter or session mismatch".to_owned(),
                            code: Some("confirmation_scope_mismatch".to_owned()),
                        };
                    }
                    if Instant::now() > entry.expires_at
                        && matches!(
                            entry.resolution,
                            edda::plugin_host::adapters::BridgeConfirmResolution::Pending { .. }
                        )
                    {
                        entry.resolution =
                            edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                                reason: "adapter confirmation expired".to_owned(),
                                code: Some("confirmation_expired".to_owned()),
                            };
                    }
                    entry.resolution.clone()
                },
            )),
        );
    });
}

fn current_supervision_seq() -> u64 {
    SUPERVISION_EVENT_SEQ.load(std::sync::atomic::Ordering::Acquire)
}

fn wake_all_plugin_bridge_windows() {
    let bridge = global_plugin_bridge();
    if let Ok(wins) = bridge.windows.read() {
        for win in wins.values() {
            if let Ok(guard) = win.read() {
                let _ = guard.wake_tx.try_send(());
            }
        }
    }
}

fn ensure_supervision_drainer_started(rt: &Arc<edda::security_runtime::ProductionSecurityRuntime>) {
    SUPERVISION_SHUTDOWN.store(false, std::sync::atomic::Ordering::Release);
    SUPERVISION_DRAINER_STARTED.call_once(|| {
        let weak_rt = Arc::downgrade(rt);
        let _ = std::thread::Builder::new()
            .name("edda-supervision-drain".to_owned())
            .spawn(move || {
                let mut last_verify = Instant::now();
                while !SUPERVISION_SHUTDOWN.load(std::sync::atomic::Ordering::Acquire) {
                    let Some(runtime) = weak_rt.upgrade() else {
                        break;
                    };
                    let mut changed = false;
                    if runtime
                        .process_supervisor
                        .wait_for_event(Duration::from_millis(500))
                        .is_some()
                    {
                        let _ = runtime.process_supervisor.drain_events();
                        changed = true;
                    }
                    if last_verify.elapsed() >= Duration::from_secs(5) {
                        last_verify = Instant::now();
                        let results = runtime.process_supervisor.verify_all_active();
                        if results.iter().any(|(_, v)| !v.is_verified()) {
                            changed = true;
                        }
                        if !runtime.process_supervisor.drain_events().is_empty() {
                            changed = true;
                        }
                    }
                    if !runtime
                        .coordinator
                        .coverage_registry()
                        .drain_events()
                        .is_empty()
                    {
                        changed = true;
                    }
                    if changed {
                        SUPERVISION_EVENT_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        wake_all_plugin_bridge_windows();
                    }
                }
            });
    });
}

pub(crate) fn stop_supervision_drainer() {
    SUPERVISION_SHUTDOWN.store(true, std::sync::atomic::Ordering::Release);
}
