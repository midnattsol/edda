//! Core Edda application state and module orchestration.

mod adapter_confirmations;
mod agent_tools;
mod authorization;
mod clipboard;
mod close_policy;
mod confirmation;
mod control_handler;
mod coordination;
pub(crate) use coordination::ProjectMode;
mod coverage;
mod diff;
mod execution;
mod grants;
mod hover;
mod layout;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod mac_menu;
mod mission_control_input;
mod operations;
mod overlays;
pub(crate) mod pane_access;
mod pane_actions;
mod panes;
mod pending_close;
mod plugin_bridge;
mod plugin_events;
mod plugin_sync;
mod preferences;
mod profiles;
mod protection;
mod protection_changes;
mod render;
mod selection;
mod session_io;
mod settings;
mod shortcuts;
mod startup;
mod state;
mod tab_groups;
#[cfg(test)]
mod tests;
mod tmux_gateway;
mod window;
mod workspace_launch;
mod write_policy;
mod writes;

pub(crate) use adapter_confirmations::*;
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
    terminal_palette: crate::pty::TerminalPalette,
    language: Language,
    pub font_size: f32,
    cell_width: f32,
    pub tabs: Vec<Tab>,
    session_meta: session_io::WindowSessionMeta,
    checkpoint: session_io::WorkspaceCheckpoint,
    restored_session: Option<Arc<crate::session::SavedWindow>>,
    pub tab_groups: Vec<TabGroup>,
    pub active_tab: usize,
    pub titlebar: gpui::Entity<crate::ui::titlebar::TitlebarView>,
    titlebar_sync_pending: bool,
    pub panes: HashMap<PaneId, PtySession>,
    pub snapshots: HashMap<PaneId, Arc<TermSnapshot>>,
    pub pane_groups: HashMap<PaneId, u8>,
    pub(crate) pane_policies: HashMap<PaneId, pane_access::PanePolicy>,
    pub(crate) access_revisions: HashMap<PaneId, u64>,
    pub(crate) control_peers: Vec<(edda::identity::ProcessFingerprint, String)>,
    pub pane_grants: tieline::GrantTable,
    pub has_pane_grants: bool,
    pub pane_owners: HashMap<PaneId, (u32, String)>,
    pub pending_proposals: HashMap<PaneId, PaneProposal>,
    pub agent_audit_log: VecDeque<AgentAuditEntry>,
    pub pane_diff_baselines: HashMap<PaneId, Vec<String>>,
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
    selection: Option<selection::PaneSelection>,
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
    pub(crate) terminal_images: crate::ui::terminal_view::TerminalImages,
    pending_dropped_images: Vec<Arc<crate::pty::TerminalImage>>,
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
    pub(crate) coordination: coordination::Coordination,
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
    gpui_window_id: gpui::WindowId,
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
    pending_adapters: HashMap<PaneId, edda::plugin_host::adapters::PendingAdapterToken>,
    pub(crate) bridge_window: Arc<std::sync::RwLock<PluginBridgeWindow>>,
    tmux_gateways: HashMap<PaneId, TmuxGatewayState>,
    tmux_pane_map: HashMap<PaneId, (PaneId, u64)>,
    last_tmux_client_size: (u16, u16),
    pub toast: Option<(String, Instant)>,
    pub renaming: Option<(RenameTarget, TextInput)>,
    pub(crate) ime_marked_text: Option<String>,
    last_primary: Option<Arc<str>>,
    wake_tx: async_channel::Sender<()>,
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

impl Drop for EddaApp {
    fn drop(&mut self) {
        self.active_pending_op_id = None;
        for (_, op) in self.pending_operations.drain() {
            match op.kind {
                PendingOperationKind::ControlOperation { pending_id, .. } => {
                    if let Some(srv) = &self.control_server {
                        srv.resolve_pending_confirmation(
                            &pending_id,
                            crate::control::ControlConfirmResolution::Cancelled,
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

fn merge_write_verdicts(
    mut a: edda::policy::PolicyVerdict,
    b: edda::policy::PolicyVerdict,
) -> edda::policy::PolicyVerdict {
    a.decision = a.decision.max(b.decision);
    a.host_decision = a.host_decision.max(b.host_decision);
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
