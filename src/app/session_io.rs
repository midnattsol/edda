//! Workspace session save and restore integration on `EddaApp`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::pane::{PaneId, PaneNode, SplitId};
use crate::pty::PtySession;
use crate::session::{
    SESSION_SCHEMA_VERSION, SavedPaneNode, SavedSession, SavedSplitAxis, SavedTab, SavedTabGroup,
    load_session, save_session,
};

use super::{EddaApp, Tab, TabGroup};

impl EddaApp {
    /// Captures the current workspace (tabs, tab groups, split layouts, and live CWDs) to disk.
    pub fn save_workspace_session(&self) {
        // Flush any pending debounced config write before window teardown drops `config_save_task`.
        if self.config_dirty {
            self.config.save();
        }
        // Always detach live daemon-backed PTYs on window close when `persist_sessions` is enabled,
        // even if `restore_session` is `false` (fresh startup + on-demand reattach from Mission Control).
        if self.config.window.persist_sessions {
            for session in self.panes.values() {
                session.mark_detach_on_drop();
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
            let root = self.serialize_pane_node(&tab.root, tab.focused_pane, &fallback);
            tabs.push(SavedTab {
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
                id: g.id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
            })
            .collect();

        save_session(&SavedSession {
            version: SESSION_SCHEMA_VERSION,
            active_tab: active_tab_out.min(tabs.len().saturating_sub(1)),
            tab_groups,
            tabs,
        });
    }

    fn serialize_pane_node(
        &self,
        node: &PaneNode,
        focused_pane: PaneId,
        fallback: &Path,
    ) -> SavedPaneNode {
        match node {
            PaneNode::Leaf(pid) => {
                let session = self.panes.get(pid);
                let cwd = session
                    .and_then(PtySession::current_cwd)
                    .unwrap_or_else(|| fallback.to_path_buf());
                let daemon_pane_id = if self.config.window.persist_sessions {
                    session.and_then(PtySession::daemon_pane_id)
                } else {
                    None
                };
                let ssh_target = self
                    .pane_ssh
                    .get(pid)
                    .map(|s| (s.target.clone(), s.auto_tmux));
                SavedPaneNode::Leaf {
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
                first: Box::new(self.serialize_pane_node(first, focused_pane, fallback)),
                second: Box::new(self.serialize_pane_node(second, focused_pane, fallback)),
            },
        }
    }

    /// Restores the last saved workspace if available. Returns `true` if at least one tab was restored.
    pub(super) fn try_restore_workspace_session(&mut self, fallback: &Path) -> bool {
        let Some(saved) = load_session() else {
            return false;
        };

        let mut group_id_map: HashMap<u64, u64> = HashMap::new();
        for g in &saved.tab_groups {
            let new_id = self.alloc_id();
            group_id_map.insert(g.id, new_id);
            self.tab_groups.push(TabGroup {
                id: new_id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
            });
        }

        for saved_tab in &saved.tabs {
            let mut focused_pane: Option<PaneId> = None;
            let Some(root) = self.restore_pane_node(&saved_tab.root, fallback, &mut focused_pane)
            else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let tab_id = self.alloc_id();
            self.tabs.push(Tab {
                id: tab_id,
                root,
                focused_pane: focused,
                zoomed: saved_tab.zoomed,
                is_working: false,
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
        self.active_tab = saved.active_tab.min(self.tabs.len() - 1);
        self.restored_session = Some(saved);
        self.bump_layout_version();
        true
    }

    fn restore_pane_node(
        &mut self,
        saved: &SavedPaneNode,
        fallback: &Path,
        focused_out: &mut Option<PaneId>,
    ) -> Option<PaneNode> {
        match saved {
            SavedPaneNode::Leaf {
                cwd,
                focused,
                daemon_pane_id,
                ssh_target,
            } => {
                let dir = if cwd.is_dir() { cwd.as_path() } else { fallback };
                let attached_id = daemon_pane_id
                    .filter(|_| self.config.window.persist_sessions)
                    .and_then(|id| self.attach_daemon_pane(id));
                let pane_id = attached_id.or_else(|| self.spawn_pane(dir, None))?;
                if attached_id.is_some()
                    && let Some((target, auto_tmux)) = ssh_target
                {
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
                let first_node = self.restore_pane_node(first, fallback, focused_out);
                let second_node = self.restore_pane_node(second, fallback, focused_out);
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

    fn attach_daemon_pane(&mut self, daemon_id: u64) -> Option<PaneId> {
        #[cfg(unix)]
        {
            // Older daemons allocated IDs starting at one. Never attach a
            // fallback shell created earlier in this same restore.
            if self.panes.values().any(|pane| pane.daemon_pane_id() == Some(daemon_id)) {
                return None;
            }
            let cell_w = self.cell_width_px().round() as u16;
            let cell_h = self.line_height_px().round() as u16;
            let session = PtySession::attach_daemon(
                daemon_id,
                100,
                30,
                cell_w,
                cell_h,
                self.config.terminal.effective_scrollback_lines(),
                self.wake_tx.clone(),
            )
            .ok()?;
            let pane_id = PaneId(self.alloc_id());
            let snap = session.snapshot();
            self.panes.insert(pane_id, session);
            self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
            Some(pane_id)
        }
        #[cfg(not(unix))]
        {
            let _ = daemon_id;
            None
        }
    }

    /// Asynchronously discovers live detached PTYs hosted on `edda daemon` (0 UI-thread blocking).
    pub fn refresh_detached_sessions(&mut self, cx: &mut gpui::Context<Self>) {
        self.detached_refresh_gen = self.detached_refresh_gen.wrapping_add(1);
        let req_gen = self.detached_refresh_gen;
        #[cfg(unix)]
        {
            if !self.config.window.persist_sessions {
                if !self.detached_sessions.is_empty() {
                    self.detached_sessions.clear();
                    cx.notify();
                }
                return;
            }
            cx.spawn(async move |this, cx| {
                let detached = cx
                    .background_executor()
                    .spawn(async move {
                        let Ok(panes) = crate::daemon::client::list_daemon_panes() else {
                            return Vec::new();
                        };
                        let raw: Vec<_> = panes
                            .into_iter()
                            .filter(|p| p.alive && p.attached_clients == 0)
                            .collect();
                        if raw.is_empty() {
                            return Vec::new();
                        }
                        let tree = crate::platform::ProcessTreeSnapshot::capture();
                        let mut out = Vec::with_capacity(raw.len());
                        for p in raw {
                            let cwd = p
                                .shell_pid
                                .and_then(crate::platform::process_cwd)
                                .map(|path| path.to_string_lossy().into_owned());
                            let memory_bytes =
                                p.shell_pid.map_or(0, |pid| tree.subtree_memory_bytes(pid));
                            let process_name = p.shell_pid.and_then(|pid| {
                                let child_names = tree.direct_child_names(pid);
                                if let Some(first) = child_names.into_iter().next() {
                                    Some(first.to_owned())
                                } else {
                                    crate::platform::process_name(pid)
                                }
                            });
                            out.push(super::DetachedSessionInfo {
                                daemon_pane_id: p.id,
                                shell_pid: p.shell_pid,
                                cwd,
                                process_name,
                                detached_secs: p.detached_secs.unwrap_or(0),
                                memory_bytes,
                            });
                        }
                        // Most recently detached first, tie-breaking deterministically by daemon_pane_id.
                        crate::ui::mission_control::sort_detached_sessions(&mut out);
                        out
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.detached_refresh_gen != req_gen || !app.config.window.persist_sessions {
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
        if let Some(target) = self.detached_sessions.iter()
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
            let cell_w = self.cell_width_px().round() as u16;
            let cell_h = self.line_height_px().round() as u16;
            let history = self.config.terminal.effective_scrollback_lines();
            let wake = self.wake_tx.clone();
            let targets: Vec<_> = targets.into_iter()
                .filter(|(id, _)| !self.panes.values().any(|pane| pane.daemon_pane_id() == Some(*id)))
                .filter(|(id, _)| self.reattaching.insert(*id))
                .collect();
            if targets.is_empty() { return; }
            cx.spawn_in(window, async move |this, cx| {
                // Bound concurrent socket handshakes and preserve the selected order.
                for batch in targets.chunks(4) {
                    let jobs: Vec<_> = batch.iter().map(|&(id, expected)| {
                        let wake = wake.clone();
                        cx.background_executor().spawn(async move {
                            let session = PtySession::attach_daemon(
                                id, 100, 30, cell_w, cell_h, history, wake,
                            ).ok()?;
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
                        if this.update_in(cx, |app, window, cx| {
                            app.reattaching.remove(&id);
                            app.detached_sessions.retain(|d| d.daemon_pane_id != id);
                            let Some((session, snap)) = result else { return };
                            if !app.config.window.persist_sessions || session.is_exited() {
                                return;
                            }
                            session.claim_reattached_session();
                            let pane_id = PaneId(app.alloc_id());
                            app.panes.insert(pane_id, session);
                            app.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                            let tab_id = app.alloc_id();
                            app.tabs.push(Tab {
                                id: tab_id,
                                root: PaneNode::Leaf(pane_id),
                                focused_pane: pane_id,
                                custom_title: None,
                                active_process: None,
                                group_id: None,
                                zoomed: false,
                                needs_attention: false,
                                progress: None,
                                is_working: false,
                            });
                            app.active_tab = app.tabs.len() - 1;
                            app.mission_control = None;
                            app.commit_layout_change(window, cx);
                            window.focus(&app.focus, cx);
                        }).is_err() { return; }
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
        let mut targets = self.filtered_detached_targets();
        if let Some(id) = single {
            targets.retain(|(pane_id, _)| *pane_id == id);
        }
        if !targets.is_empty() {
            self.set_pending_close(super::PendingClose::Detached(targets));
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
            let failed = cx
                .background_executor()
                .spawn(async move {
                    targets
                        .into_iter()
                        .filter_map(|(id, pid)| {
                            crate::daemon::client::kill_detached_pane(id, pid)
                                .err()
                                .map(|_| format!("#{id}"))
                        })
                        .collect::<Vec<_>>()
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if !failed.is_empty() {
                    let msg = if app.language() == crate::i18n::Language::En {
                        "Could not terminate"
                    } else {
                        "No se pudieron terminar"
                    };
                    app.show_toast(format!("{msg} {}", failed.join(", ")), cx);
                }
                app.refresh_detached_sessions(cx);
            });
        })
        .detach();
    }

    /// Opens Mission Control focused directly on the Detached sessions view (while also populating
    /// live pane snapshots & async telemetry so switching to `All` is instant).
    pub fn open_mission_control_detached(&mut self, cx: &mut gpui::Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays(cx);
        let mc = crate::ui::mission_control::MissionControlState {
            status_filter: crate::ui::mission_control::StatusFilter::Detached,
            ..Default::default()
        };
        self.mission_control = Some(mc);
        self.mc_telemetry_gen = self.mc_telemetry_gen.wrapping_add(1);
        let telemetry_gen = self.mc_telemetry_gen;
        self.refresh_detached_sessions(cx);
        cx.spawn(async move |this, cx| {
            let tree = cx
                .background_executor()
                .spawn(async move { crate::platform::ProcessTreeSnapshot::capture() })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.mission_control.is_none() || app.mc_telemetry_gen != telemetry_gen {
                    return;
                }
                let mut telemetry = std::collections::HashMap::with_capacity(app.panes.len());
                for (&pid, session) in &app.panes {
                    let mem = session.shell_pid().map_or(0, |p| tree.subtree_memory_bytes(p));
                    let badge = app.detect_pane_process(pid, None, &tree);
                    telemetry.insert(pid, (badge, mem));
                }
                if let Some(mc) = app.mission_control.as_mut() {
                    mc.pane_telemetry = telemetry;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }
}
