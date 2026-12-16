//! Workspace session save and restore integration on `EddaApp`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pane::{PaneId, PaneNode, SplitId};
use crate::profiles::Profile;
use crate::pty::PtySession;
use crate::session::{
    SavedPaneNode, SavedSplitAxis, SavedTab, SavedTabGroup, SavedWindow, save_window_session,
};

use super::{EddaApp, TITLEBAR_HEIGHT, Tab, TabGroup};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonAttachOutcome {
    #[cfg(unix)]
    Attached(PaneId),
    #[cfg(unix)]
    AlreadyAttached,
    Unavailable,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct WindowSessionMeta {
    window_id: u64,
    epoch: u64,
    started_at_ms: u64,
}

fn unix_now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    })
}

fn process_session_epoch() -> u64 {
    static EPOCH: OnceLock<u64> = OnceLock::new();
    *EPOCH.get_or_init(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        (nanos ^ (u64::from(std::process::id()) << 16)).max(1)
    })
}

pub(super) fn window_session_meta() -> WindowSessionMeta {
    static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let window_id = (u64::from(std::process::id()) << 32) | (seq & 0xFFFF_FFFF);
    WindowSessionMeta {
        window_id,
        epoch: process_session_epoch(),
        started_at_ms: unix_now_ms(),
    }
}

#[cfg(any(unix, test))]
pub(super) fn attach_error_is_already_attached(err: &str) -> bool {
    err.contains("is already attached")
}

pub(super) fn estimate_cols_rows(
    avail_w: f32,
    avail_h: f32,
    pad_x: f32,
    pad_y: f32,
    cell_w: f32,
    cell_h: f32,
) -> (u16, u16) {
    let inner_w = (avail_w - pad_x * 2.0).max(40.0);
    let inner_h = (avail_h - pad_y * 2.0).max(40.0);
    let cw = cell_w.max(4.0);
    let ch = cell_h.max(8.0);
    let cols = (inner_w / cw).floor().clamp(10.0, 500.0) as u16;
    let rows = (inner_h / ch).floor().clamp(4.0, 200.0) as u16;
    (cols, rows)
}

pub(super) fn resolve_existing_profile<'a>(
    profile: Option<&'a str>,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<&'a str>, Option<&'a str>) {
    match profile {
        Some(id) if profiles.contains_key(id) => (Some(id), None),
        Some(missing) => (None, Some(missing)),
        None => (None, None),
    }
}

impl EddaApp {
    /// Captures the current workspace (tabs, tab groups, split layouts, and live CWDs) to disk.
    pub fn save_workspace_session(&self) {
        // Flush any pending debounced config write before window teardown drops `config_save_task`.
        if self.config_dirty {
            self.config.save();
        }
        // Layout restoration and process lifetime are independent: detach kept tabs and
        // synchronously kill ephemeral daemon panes before `cx.quit()` runs.
        for tab in &self.tabs {
            if self.config.window.persist_sessions.keeps(tab.keep_alive) {
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = self.panes.get(&id) {
                        session.mark_detach_on_drop();
                    }
                });
            } else {
                #[cfg(unix)]
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = self.panes.get(&id)
                        && let Some(daemon_id) = session.daemon_pane_id()
                    {
                        crate::daemon::client::kill_pane_sync(
                            daemon_id,
                            std::time::Duration::from_millis(200),
                        );
                        session.mark_killed_on_drop();
                    }
                });
            }
        }
        if !self.config.window.restore_session {
            return;
        }
        let fallback = crate::platform::home_dir().unwrap_or_else(|| PathBuf::from("/"));

        let mut tabs = Vec::new();
        let mut active_tab_out = 0usize;

        for (idx, tab) in self.tabs.iter().enumerate() {
            // Skip ephemeral tmux gateway virtual tabs
            let mut has_virtual = false;
            tab.root.for_each_leaf(&mut |pid| {
                if self.panes.get(&pid).is_some_and(PtySession::is_virtual) {
                    has_virtual = true;
                }
            });
            if has_virtual {
                continue;
            }
            if idx == self.active_tab {
                active_tab_out = tabs.len();
            }
            let root = self.serialize_pane_node(
                &tab.root,
                tab.focused_pane,
                &fallback,
                self.config.window.persist_sessions.keeps(tab.keep_alive),
            );
            tabs.push(SavedTab {
                keep_alive: tab.keep_alive,
                custom_title: tab.custom_title.clone(),
                group_id: tab.group_id,
                zoomed: tab.zoomed,
                root,
            });
        }

        if tabs.is_empty() {
            return;
        }

        let used_groups: std::collections::HashSet<u64> =
            tabs.iter().filter_map(|t| t.group_id).collect();
        let tab_groups: Vec<SavedTabGroup> = self
            .tab_groups
            .iter()
            .filter(|g| used_groups.contains(&g.id))
            .map(|g| SavedTabGroup {
                profile: g.profile.clone(),
                id: g.id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
            })
            .collect();

        let meta = self.session_meta;
        let restored_epoch = self
            .restored_session
            .as_ref()
            .map(|w| w.epoch)
            .filter(|&e| e != 0);

        save_window_session(
            SavedWindow {
                window_id: meta.window_id,
                epoch: meta.epoch,
                closed_at_ms: unix_now_ms(),
                active_tab: active_tab_out.min(tabs.len().saturating_sub(1)),
                tab_groups,
                tabs,
            },
            meta.started_at_ms,
            restored_epoch,
        );
    }

    fn serialize_pane_node(
        &self,
        node: &PaneNode,
        focused_pane: PaneId,
        fallback: &Path,
        keep_alive: bool,
    ) -> SavedPaneNode {
        match node {
            PaneNode::Leaf(pid) => {
                let session = self.panes.get(pid);
                let cwd = session
                    .and_then(PtySession::current_cwd)
                    .unwrap_or_else(|| fallback.to_path_buf());
                let daemon_pane_id = keep_alive
                    .then(|| session.and_then(PtySession::daemon_pane_id))
                    .flatten();
                let ssh_target = self
                    .pane_ssh
                    .get(pid)
                    .map(|s| (s.target.clone(), s.auto_tmux));
                SavedPaneNode::Leaf {
                    profile: session.and_then(|s| s.profile.clone()),
                    cwd,
                    focused: *pid == focused_pane,
                    daemon_pane_id,
                    ssh_target,
                }
            }
            PaneNode::Split {
                axis,
                ratio,
                first,
                second,
                ..
            } => SavedPaneNode::Split {
                axis: SavedSplitAxis::from(*axis),
                ratio: *ratio,
                first: Box::new(self.serialize_pane_node(
                    first,
                    focused_pane,
                    fallback,
                    keep_alive,
                )),
                second: Box::new(self.serialize_pane_node(
                    second,
                    focused_pane,
                    fallback,
                    keep_alive,
                )),
            },
        }
    }

    /// Restores the last saved workspace if available. Returns `true` if at least one tab was restored.
    pub(super) fn try_restore_workspace_session(
        &mut self,
        win: SavedWindow,
        prepared: &super::profiles::Prepared,
        fallback: &Path,
    ) -> bool {
        let (vp_w, vp_h) = self.config.load_window_size();
        let avail_w = (vp_w - 2.0).max(200.0);
        let avail_h = (vp_h - TITLEBAR_HEIGHT - 2.0).max(100.0);

        let mut group_id_map: HashMap<u64, u64> = HashMap::new();
        for g in &win.tab_groups {
            let new_id = self.alloc_id();
            group_id_map.insert(g.id, new_id);
            let (valid_profile, missing) =
                resolve_existing_profile(g.profile.as_deref(), &self.config.profiles);
            if let Some(pid) = missing {
                eprintln!("edda: profile '{pid}' no longer exists; clearing group profile");
            }
            self.tab_groups.push(TabGroup {
                profile: valid_profile.map(str::to_owned),
                id: new_id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
            });
        }

        for saved_tab in &win.tabs {
            let mut focused_pane: Option<PaneId> = None;
            let Some(root) = self.restore_pane_node(
                &saved_tab.root,
                fallback,
                &mut focused_pane,
                (avail_w, avail_h),
                prepared,
            ) else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let tab_id = self.alloc_id();
            self.tabs.push(Tab {
                keep_alive: saved_tab.keep_alive,
                id: tab_id,
                root,
                focused_pane: focused,
                zoomed: saved_tab.zoomed,
                is_working: false,
                title_activity: Default::default(),
                needs_attention: false,
                progress: None,
                custom_title: saved_tab.custom_title.clone(),
                active_process: None,
                group_id: saved_tab
                    .group_id
                    .and_then(|old| group_id_map.get(&old).copied()),
            });
        }
        if self.tabs.is_empty() {
            self.tab_groups.clear();
            return false;
        }

        self.prune_empty_tab_groups();
        self.active_tab = win.active_tab.min(self.tabs.len() - 1);
        self.restored_session = Some(win);
        self.bump_layout_version();
        true
    }

    fn restore_pane_node(
        &mut self,
        saved: &SavedPaneNode,
        fallback: &Path,
        focused_out: &mut Option<PaneId>,
        pane_px: (f32, f32),
        prepared: &super::profiles::Prepared,
    ) -> Option<PaneNode> {
        match saved {
            SavedPaneNode::Leaf {
                profile,
                cwd,
                focused,
                daemon_pane_id,
                ssh_target,
            } => {
                let dir = if cwd.is_dir() {
                    cwd.as_path()
                } else {
                    fallback
                };
                let (effective_profile, missing) =
                    resolve_existing_profile(profile.as_deref(), &self.config.profiles);
                if let Some(pid) = missing {
                    eprintln!(
                        "edda: profile '{pid}' no longer exists; restoring pane with default profile"
                    );
                }
                let effective_profile_owned = effective_profile.map(str::to_owned);
                let (cols, rows) = estimate_cols_rows(
                    pane_px.0,
                    pane_px.1,
                    self.config.window.padding_x,
                    self.config.window.padding_y,
                    self.cell_width_px(),
                    self.line_height_px(),
                );
                let attach_outcome = if let Some(id) =
                    daemon_pane_id.filter(|_| self.config.window.persist_sessions.uses_daemon())
                {
                    self.attach_daemon_pane(id, cols, rows)
                } else {
                    DaemonAttachOutcome::Unavailable
                };
                let (pane_id, was_attached) = match attach_outcome {
                    #[cfg(unix)]
                    DaemonAttachOutcome::Attached(id) => {
                        if let Some(pane) = self.panes.get_mut(&id) {
                            // Live shells retain their original environment even after config deletion.
                            if pane.profile.is_none() {
                                pane.profile = profile.clone();
                            }
                        }
                        (id, true)
                    }
                    #[cfg(unix)]
                    DaemonAttachOutcome::AlreadyAttached => {
                        // Do not spawn a duplicate shell when another live window owns this daemon pane.
                        return None;
                    }
                    DaemonAttachOutcome::Unavailable => {
                        let id = self
                            .spawn_configured(
                                dir,
                                None,
                                effective_profile_owned.as_deref().map(|id| (id, prepared)),
                                false,
                            )
                            .map_err(|e| eprintln!("edda: restore failed: {e}"))
                            .ok()?;
                        (id, false)
                    }
                };
                if was_attached && let Some((target, auto_tmux)) = ssh_target {
                    self.pane_ssh.insert(
                        pane_id,
                        crate::ssh_transfer::SshPaneInfo {
                            target: target.clone(),
                            auto_tmux: *auto_tmux,
                        },
                    );
                }
                if *focused {
                    *focused_out = Some(pane_id);
                }
                Some(PaneNode::Leaf(pane_id))
            }
            SavedPaneNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let r = (*ratio).clamp(0.15, 0.85);
                let (first_px, second_px) = match axis {
                    SavedSplitAxis::Horizontal => {
                        let usable = (pane_px.0 - 5.0).max(160.0);
                        let w1 = usable * r;
                        ((w1, pane_px.1), (usable - w1, pane_px.1))
                    }
                    SavedSplitAxis::Vertical => {
                        let usable = (pane_px.1 - 5.0).max(120.0);
                        let h1 = usable * r;
                        ((pane_px.0, h1), (pane_px.0, usable - h1))
                    }
                };
                let first_node =
                    self.restore_pane_node(first, fallback, focused_out, first_px, prepared);
                let second_node =
                    self.restore_pane_node(second, fallback, focused_out, second_px, prepared);
                match (first_node, second_node) {
                    (Some(a), Some(b)) => Some(PaneNode::Split {
                        id: SplitId(self.alloc_id()),
                        axis: (*axis).into(),
                        ratio: ratio.clamp(0.1, 0.9),
                        first: Box::new(a),
                        second: Box::new(b),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    fn attach_daemon_pane(&mut self, daemon_id: u64, cols: u16, rows: u16) -> DaemonAttachOutcome {
        #[cfg(unix)]
        {
            // Older daemons allocated IDs starting at one. Never attach a
            // fallback shell created earlier in this same restore.
            if self
                .panes
                .values()
                .any(|pane| pane.daemon_pane_id() == Some(daemon_id))
            {
                return DaemonAttachOutcome::AlreadyAttached;
            }
            let cell_w = self.cell_width_px().round() as u16;
            let cell_h = self.line_height_px().round() as u16;
            match PtySession::attach_daemon(
                daemon_id,
                crate::pty::TerminalSize {
                    cols,
                    rows,
                    cell_w,
                    cell_h,
                },
                self.config.terminal.effective_scrollback_lines(),
                self.wake_tx.clone(),
            ) {
                Ok(session) => {
                    let pane_id = PaneId(self.alloc_id());
                    let snap = session.snapshot();
                    self.panes.insert(pane_id, session);
                    self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                    DaemonAttachOutcome::Attached(pane_id)
                }
                Err(err) if attach_error_is_already_attached(&err) => {
                    DaemonAttachOutcome::AlreadyAttached
                }
                Err(_) => DaemonAttachOutcome::Unavailable,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (daemon_id, cols, rows);
            DaemonAttachOutcome::Unavailable
        }
    }

    /// Asynchronously discovers live detached PTYs hosted on `edda daemon` (0 UI-thread blocking).
    pub fn refresh_detached_sessions(&mut self, cx: &mut gpui::Context<Self>) {
        self.detached_refresh_gen = self.detached_refresh_gen.wrapping_add(1);
        let req_gen = self.detached_refresh_gen;
        #[cfg(unix)]
        {
            cx.spawn(async move |this, cx| {
                // The launcher needs only the live daemon inventory. Do not gate it on
                // a system-wide process scan or publish partially populated filter results.
                let (status, detached) = cx
                    .background_executor()
                    .spawn(async move {
                        let (status, panes) =
                            crate::daemon::client::inventory(&crate::daemon::daemon_socket_path());
                        let mut sessions: Vec<_> = panes
                            .into_iter()
                            .filter(|p| p.alive && p.attached_clients == Some(0))
                            .map(|p| super::DetachedSessionInfo {
                                daemon_pane_id: p.id,
                                shell_pid: p.shell_pid,
                                detached_secs: p.detached_secs,
                                process_name: None,
                                cwd: None,
                                memory_bytes: 0,
                            })
                            .collect();
                        crate::ui::mission_control::sort_detached_sessions(&mut sessions);
                        (status, sessions)
                    })
                    .await;
                let need_details = this
                    .update(cx, |app, cx| {
                        if app.detached_refresh_gen != req_gen {
                            return false;
                        }
                        app.daemon_status = status;
                        if detached.is_empty() {
                            app.detached_sessions.clear();
                            cx.notify();
                            return false;
                        }
                        if app.mission_control.is_none() && app.tabs.is_empty() {
                            app.detached_sessions.clone_from(&detached);
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);
                if !need_details {
                    return;
                }
                let detached = cx
                    .background_executor()
                    .spawn(async move {
                        let mut detached = detached;
                        let tree = crate::platform::ProcessTreeSnapshot::capture();
                        for session in &mut detached {
                            let Some(pid) = session.shell_pid else {
                                continue;
                            };
                            session.cwd = crate::platform::process_cwd(pid)
                                .map(|path| path.to_string_lossy().into_owned());
                            session.memory_bytes = tree.subtree_memory_bytes(pid);
                            session.process_name = tree
                                .direct_child_names(pid)
                                .first()
                                .map(|name| (*name).to_owned())
                                .or_else(|| tree.process_name(pid).map(str::to_owned));
                        }
                        detached
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.detached_refresh_gen != req_gen {
                        return;
                    }
                    app.detached_sessions = detached;
                    cx.notify();
                });
            })
            .detach();
        }
        #[cfg(not(unix))]
        {
            let _ = (cx, req_gen);
        }
    }

    /// Reattaches a single detached daemon PTY as a new tab and focuses it.
    pub fn reattach_detached_session(
        &mut self,
        daemon_pane_id: u64,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        if let Some(target) = self
            .detached_sessions
            .iter()
            .find(|d| d.daemon_pane_id == daemon_pane_id)
            .map(|d| (daemon_pane_id, d.shell_pid))
        {
            self.reattach_sessions(vec![target], window, cx);
        }
    }

    pub fn reattach_filtered_sessions(
        &mut self,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        self.reattach_sessions(self.filtered_detached_targets(), window, cx);
    }

    fn reattach_sessions(
        &mut self,
        targets: Vec<(u64, Option<u32>)>,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        #[cfg(not(unix))]
        let _ = (targets, window, cx);
        #[cfg(unix)]
        {
            let cell_w_f = self.cell_width_px();
            let cell_h_f = self.line_height_px();
            let cell_w = cell_w_f.round() as u16;
            let cell_h = cell_h_f.round() as u16;
            let vp = window.viewport_size();
            let border = if window.is_maximized() { 0.0 } else { 1.0 };
            let avail_w = (f32::from(vp.width) - border * 2.0).max(200.0);
            let avail_h = (f32::from(vp.height) - TITLEBAR_HEIGHT - border * 2.0).max(100.0);
            let (cols, rows) = estimate_cols_rows(
                avail_w,
                avail_h,
                self.config.window.padding_x,
                self.config.window.padding_y,
                cell_w_f,
                cell_h_f,
            );
            let history = self.config.terminal.effective_scrollback_lines();
            let wake = self.wake_tx.clone();
            let targets: Vec<_> = targets
                .into_iter()
                .filter(|(id, _)| {
                    !self
                        .panes
                        .values()
                        .any(|pane| pane.daemon_pane_id() == Some(*id))
                })
                .filter(|(id, _)| self.reattaching.insert(*id))
                .collect();
            if targets.is_empty() {
                return;
            }
            let request_gen = self.mc_telemetry_gen;
            cx.spawn_in(window, async move |this, cx| {
                // Bound concurrent socket handshakes and preserve the selected order.
                for batch in targets.chunks(4) {
                    let jobs: Vec<_> = batch.iter().map(|&(id, expected)| {
                        let wake = wake.clone();
                        cx.background_executor().spawn(async move {
                            let session = PtySession::attach_daemon(id, crate::pty::TerminalSize { cols, rows, cell_w, cell_h }, history, wake).ok()?;
                            // Dropping an unclaimed result (closed window, cancellation,
                            // stale listing) must leave the background process alive.
                            session.mark_detach_on_drop();
                            if session.shell_pid() != expected { return None; }
                            let snap = session.snapshot();
                            Some((session, snap))
                        })
                    }).collect();
                    for (&(id, _), job) in batch.iter().zip(jobs) {
                        let result = job.await;
                        if this
                            .update_in(cx, |app, window, cx| {
                                app.reattaching.remove(&id);
                                app.detached_sessions.retain(|d| d.daemon_pane_id != id);
                                let Some((session, snap)) = result else {
                                    return;
                                };
                                if session.is_exited() {
                                    return;
                                }
                                session.claim_reattached_session();
                                let (_, missing_profile) = resolve_existing_profile(
                                    session.profile.as_deref(),
                                    &app.config.profiles,
                                );
                                if let Some(missing) = missing_profile {
                                    let missing = missing.to_owned();
                                    eprintln!(
                                        "edda: profile '{missing}' no longer exists; keeping live pane identity"
                                    );

                                    let msg = if app.language() == crate::i18n::Language::En {
                                        format!("Profile '{missing}' no longer exists; existing shell retains its environment")
                                    } else {
                                        format!("El perfil '{missing}' ya no existe; la terminal conserva su entorno")
                                    };
                                    app.show_toast(msg, cx);
                                }
                                let pane_id = PaneId(app.alloc_id());
                                let group_id = session
                                    .profile
                                    .as_deref()
                                    .and_then(|id| app.profile_group(id));
                                let index = group_id
                                    .and_then(|gid| {
                                        app.tabs.iter().rposition(|t| t.group_id == Some(gid))
                                    })
                                    .map_or(app.tabs.len(), |i| i + 1);
                                if app.active_tab >= index && !app.tabs.is_empty() {
                                    app.active_tab += 1;
                                }
                                app.panes.insert(pane_id, session);
                                app.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                                let tab_id = app.alloc_id();
                                app.tabs.insert(
                                    index,
                                    Tab {
                                        keep_alive: true,
                                        id: tab_id,
                                        root: PaneNode::Leaf(pane_id),
                                        focused_pane: pane_id,
                                        custom_title: None,
                                        active_process: None,
                                        group_id,
                                        zoomed: false,
                                        needs_attention: false,
                                        progress: None,
                                        is_working: false,
                                        title_activity: Default::default(),
                                    },
                                );
                                // A delayed handshake must not steal focus after the
                                // user switches windows, starts editing or leaves this view.
                                if window.is_window_active()
                                    && app.mc_telemetry_gen == request_gen
                                    && app.pending_close.is_none()
                                    && app.mission_control.as_ref().is_some_and(|mc| {
                                        mc.status_filter
                                            == crate::ui::mission_control::StatusFilter::Detached
                                            && !mc.filter_focused
                                            && mc.card_menu.is_none()
                                            && !mc.broadcast_mode
                                            && mc.interactive_pane.is_none()
                                            && mc.replying_pane.is_none()
                                    })
                                {
                                    app.active_tab = index;
                                    app.mission_control = None;
                                    window.focus(&app.focus, cx);
                                }
                                app.commit_layout_change(window, cx);
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                let _ = this.update(cx, |app, cx| {
                    app.refresh_detached_sessions(cx);
                    cx.notify();
                });
            }).detach();
        }
    }

    fn filtered_detached_targets(&self) -> Vec<(u64, Option<u32>)> {
        let Some(mc) = self.mission_control.as_ref() else {
            return Vec::new();
        };
        crate::ui::mission_control::filter_detached_sessions(
            &self.detached_sessions,
            &mc.filter.text,
        )
        .into_iter()
        .map(|d| (d.daemon_pane_id, d.shell_pid))
        .collect()
    }

    pub fn request_terminate_detached(
        &mut self,
        single: Option<u64>,
        cx: &mut gpui::Context<Self>,
    ) {
        if !self.daemon_status.can_terminate() {
            if let Some(reason) = self
                .daemon_status
                .notice(self.language() == crate::i18n::Language::En)
            {
                self.show_toast(reason.to_owned(), cx);
            }
            return;
        }
        let mut targets = self.filtered_detached_targets();
        if let Some(id) = single {
            targets.retain(|(pane_id, _)| *pane_id == id);
        }
        if !targets.is_empty() {
            self.set_pending_close(super::PendingClose::Detached(targets), cx);
            cx.notify();
        }
    }

    pub(super) fn terminate_detached(
        &mut self,
        targets: Vec<(u64, Option<u32>)>,
        cx: &mut gpui::Context<Self>,
    ) {
        cx.notify();
        #[cfg(not(unix))]
        let _ = targets;
        #[cfg(unix)]
        cx.spawn(async move |this, cx| {
            let (failed, total) = cx
                .background_executor()
                .spawn(async move {
                    let total = targets.len();
                    let failed = targets
                        .into_iter()
                        .filter(|&(id, pid)| {
                            crate::daemon::client::kill_detached_pane(id, pid).is_err()
                        })
                        .count();
                    (failed, total)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if failed > 0 {
                    let msg = if app.language() == crate::i18n::Language::En {
                        format!("Could not terminate {failed} of {total} background sessions.")
                    } else {
                        format!(
                            "No se pudieron terminar {failed} de {total} sesiones en segundo plano."
                        )
                    };
                    app.show_toast(msg, cx);
                }
                app.refresh_detached_sessions(cx);
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_cols_rows_uses_viewport_dimensions() {
        let (cols, rows) = estimate_cols_rows(1398.0, 862.0, 8.0, 8.0, 9.0, 18.0);
        assert_ne!((cols, rows), (100, 30));
        assert_eq!(cols, ((1398.0_f32 - 16.0) / 9.0).floor() as u16);
        assert_eq!(rows, ((862.0_f32 - 16.0) / 18.0).floor() as u16);

        let (min_cols, min_rows) = estimate_cols_rows(10.0, 10.0, 0.0, 0.0, 8.0, 16.0);
        assert_eq!((min_cols, min_rows), (10, 4));
    }

    #[test]
    fn distinguishes_already_attached_from_dead_daemon_pane() {
        assert!(attach_error_is_already_attached(
            "pane 42 is already attached"
        ));
        assert!(!attach_error_is_already_attached(
            "pane 42 not found or exited"
        ));
        assert!(!attach_error_is_already_attached(
            "pane 42 is not confirmed detached"
        ));
    }

    #[test]
    fn deleted_profile_degrades_to_none_while_existing_profile_is_preserved() {
        let mut profiles = BTreeMap::new();
        profiles.insert("prod".to_owned(), Profile::default());

        assert_eq!(
            resolve_existing_profile(Some("deleted"), &profiles),
            (None, Some("deleted"))
        );
        assert_eq!(
            resolve_existing_profile(Some("prod"), &profiles),
            (Some("prod"), None)
        );
        assert_eq!(resolve_existing_profile(None, &profiles), (None, None));
    }

    #[cfg(unix)]
    #[test]
    fn clean_close_sends_sync_kill_for_non_kept_daemon_panes() {
        use std::os::unix::net::UnixListener;
        use std::time::Duration;

        use crate::config::SessionPersistence;
        use crate::daemon::protocol::{ClientReq, DaemonResp, Frame, read_frame, write_json};

        assert!(!SessionPersistence::Selected.keeps(false));
        assert!(SessionPersistence::Selected.keeps(true));

        let dir = std::env::temp_dir().join(format!("edda-aud019-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let Frame::Json(raw) = read_frame(&mut stream).unwrap() else {
                panic!("expected json kill frame");
            };
            let req: ClientReq = serde_json::from_slice(&raw).unwrap();
            assert!(matches!(req, ClientReq::Kill { id: 77 }));
            write_json(&mut stream, &DaemonResp::Ok).unwrap();
        });

        crate::daemon::client::kill_pane_on_socket(&sock, 77, Duration::from_millis(200))
            .expect("sync kill should succeed");
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
