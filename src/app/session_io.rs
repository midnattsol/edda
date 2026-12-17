//! Workspace session save and restore integration on `EddaApp`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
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

pub(super) fn root_has_migrated_profile(
    node: &PaneNode,
    panes: &HashMap<PaneId, PtySession>,
    security: &crate::config::SecurityConfig,
) -> bool {
    if security.auto_protect_profile_ids.is_empty() {
        return false;
    }
    let mut found = false;
    node.for_each_leaf(&mut |pid| {
        if !found
            && let Some(profile_id) = panes.get(&pid).and_then(|s| s.profile.as_deref())
            && security.auto_protect_profile_ids.contains(profile_id)
        {
            found = true;
        }
    });
    found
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
                        if let Some(id) = session.daemon_pane_id() {
                            self.emit_session_event(id, false);
                        }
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
                protection_override: tab.protection_override,
                protection_origin: (tab.protection_origin_hint
                    != edda::protection::ProtectionOrigin::None)
                    .then_some(tab.protection_origin_hint),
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
                default_protected: g.default_protected,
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

    /// Restores the last saved workspace if available. Returns `true` if at least one tab was restored
    /// or a confirmation prompt was queued.
    pub(super) fn try_restore_workspace_session_interactive(
        &mut self,
        win: SavedWindow,
        prepared: &super::profiles::Prepared,
        fallback: &Path,
        cx: &mut gpui::Context<Self>,
    ) -> bool {
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        let fallback_str = fallback.to_string_lossy().into_owned();
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeFileRead)
        {
            let fallback_buf = fallback.to_path_buf();
            let prepared_owned = prepared.clone();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeFileRead,
                    edda::execution::ExecutionAction::FileRead,
                    None,
                    actor,
                ),
                (
                    fallback_str.into_bytes(),
                    Some("session restore".to_owned()),
                ),
                cx,
                move |app, req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if !app.restore_workspace_session_verified(
                            win,
                            &prepared_owned,
                            &fallback_buf,
                            cx,
                        ) && app.tabs.is_empty()
                        {
                            app.spawn_tab_with_command(&fallback_buf, None, cx);
                        }
                        app.bump_layout_version();
                        app.ensure_cursor_blink_task(cx);
                        app.sync_titlebar(cx);
                        cx.notify();
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            req,
                            verdict,
                            (
                                "Confirm workspace session restore".to_owned(),
                                "Restoring saved session requires confirmation by policy"
                                    .to_owned(),
                                fallback_buf.display().to_string(),
                                Vec::new(),
                            ),
                            super::PendingOperationKind::SessionRestore {
                                state_path: fallback_buf,
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.record_audit_event(
                            edda::audit::AuditEventKind::ExecutionEvaluated,
                            (
                                Some(edda::execution::ExecutionHookKind::BeforeFileRead),
                                Some(edda::execution::ExecutionAction::FileRead),
                                Some(edda::execution::ExecutionDecision::Deny),
                            ),
                            None,
                            Some(verdict.coverage_at_eval),
                            Some(fallback_buf.display().to_string()),
                            verdict.reasons.first().map(|r| r.reason.clone()),
                        );
                        if app.tabs.is_empty() {
                            app.spawn_tab_with_command(&fallback_buf, None, cx);
                        }
                    }
                },
            );
            return true;
        }
        let (req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeFileRead,
            edda::execution::ExecutionAction::FileRead,
            None,
            actor,
            fallback_str.as_bytes(),
            Some("session restore"),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {
                self.restore_workspace_session_verified(win, prepared, fallback, cx)
            }
            edda::execution::ExecutionDecision::Confirm => {
                self.enqueue_pending_operation(
                    req,
                    verdict,
                    (
                        "Confirm workspace session restore".to_owned(),
                        "Restoring saved session requires confirmation by policy".to_owned(),
                        fallback.display().to_string(),
                        Vec::new(),
                    ),
                    super::PendingOperationKind::SessionRestore {
                        state_path: fallback.to_path_buf(),
                    },
                    cx,
                );
                true
            }
            edda::execution::ExecutionDecision::Deny => {
                self.record_audit_event(
                    edda::audit::AuditEventKind::ExecutionEvaluated,
                    (
                        Some(edda::execution::ExecutionHookKind::BeforeFileRead),
                        Some(edda::execution::ExecutionAction::FileRead),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    None,
                    Some(verdict.coverage_at_eval),
                    Some(fallback.display().to_string()),
                    verdict.reasons.first().map(|r| r.reason.clone()),
                );
                false
            }
        }
    }

    pub(crate) fn execute_confirmed_session_restore(
        &mut self,
        fallback: PathBuf,
        cx: &mut gpui::Context<Self>,
    ) {
        let Some(saved) = crate::session::load_session() else {
            return;
        };
        let Some(win) = saved.effective_windows().into_iter().next() else {
            return;
        };
        let mut ids = Vec::new();
        for tab in &win.tabs {
            tab.root.collect_profiles(&mut ids);
        }
        let requested: std::collections::BTreeMap<_, _> = ids
            .into_iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(&id)?;
                (!profile.secrets.is_empty()).then(|| (id, profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            let empty = super::profiles::Prepared::new();
            let _ = self.restore_workspace_session_verified(win, &empty, &fallback, cx);
            self.sync_titlebar(cx);
            cx.notify();
            return;
        }
        let input = self.build_prepare_profile_secrets_input(requested, None);
        let broker = super::profiles::app_credential_broker(self);
        let coordinator = Arc::clone(&self.execution_coordinator);
        cx.spawn(async move |this, cx| {
            let (input, outcome, challenge) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn edda::execution::ExecutionPluginEvaluator> =
                        if coordinator.is_hook_interested(
                            edda::execution::ExecutionHookKind::BeforeSecretAccess,
                        ) {
                            Some(edda::plugin_host::global_plugin_host())
                        } else {
                            None
                        };
                    let (outcome, challenge) =
                        super::profiles::prepare_profile_secrets_with_challenge(
                            &input,
                            &broker,
                            evaluator,
                            &[],
                        );
                    (input, outcome, challenge)
                })
                .await;
            let ready_bundle = match this.update(cx, |app, cx| match outcome {
                super::profiles::PreparedProfileSecrets::Ready(bundle) => Some(bundle),
                super::profiles::PreparedProfileSecrets::NeedsConfirmation(pending) => {
                    if let Some(ch) = challenge {
                        let target_panes = input.target_pane_id.into_iter().collect();
                        let title = format!(
                            "Confirm secret access ({})",
                            ch.launch.profile_ids.join(", ")
                        );
                        let preview = ch.ref_id.to_string();
                        app.enqueue_pending_operation(
                            ch.request,
                            ch.verdict,
                            (title, ch.reason, preview, target_panes),
                            super::PendingOperationKind::SecretAccess {
                                launch: Box::new(ch.launch),
                                secret_ids: vec![ch.ref_id],
                                continuation: Box::new(super::ProfileLaunchContinuation::Workspace),
                            },
                            cx,
                        );
                    } else {
                        let _ = pending;
                        app.show_toast(
                            "Secret access requires confirmation by policy.".to_owned(),
                            cx,
                        );
                    }
                    None
                }
                super::profiles::PreparedProfileSecrets::Denied { reason } => {
                    app.show_toast(reason, cx);
                    None
                }
            }) {
                Ok(Some(bundle)) => bundle,
                _ => return,
            };
            let Ok(broker_consume) =
                this.update(cx, |app, _| super::profiles::app_credential_broker(app))
            else {
                return;
            };
            let Ok(coord_consume) =
                this.update(cx, |app, _| Arc::clone(&app.execution_coordinator))
            else {
                return;
            };
            let mut prepared = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn edda::execution::ExecutionPluginEvaluator> =
                        if coord_consume.is_hook_interested(
                            edda::execution::ExecutionHookKind::BeforeSecretAccess,
                        ) {
                            Some(edda::plugin_host::global_plugin_host())
                        } else {
                            None
                        };
                    ready_bundle.consume_into_prepared(&broker_consume, evaluator, true)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                let _ = app.restore_workspace_session_verified(win, &prepared, &fallback, cx);
                for ov in prepared.values_mut().flatten() {
                    ov.env.clear();
                }
                prepared.clear();
                app.bump_layout_version();
                app.ensure_cursor_blink_task(cx);
                app.sync_titlebar(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn restore_workspace_session_verified(
        &mut self,
        win: SavedWindow,
        prepared: &super::profiles::Prepared,
        fallback: &Path,
        cx: &mut gpui::Context<Self>,
    ) -> bool {
        if let Err(reason) =
            self.check_fs_mediation(fallback, edda::fs_mediation::FsAccessKind::Read)
        {
            self.record_audit_event(
                edda::audit::AuditEventKind::ExecutionEvaluated,
                (
                    Some(edda::execution::ExecutionHookKind::BeforeFileRead),
                    Some(edda::execution::ExecutionAction::FileRead),
                    Some(edda::execution::ExecutionDecision::Deny),
                ),
                None,
                None,
                Some(fallback.display().to_string()),
                Some(reason),
            );
            return false;
        }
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
                default_protected: g.default_protected,
            });
        }

        let mut tabs = Vec::new();
        let mut launches = Vec::new();
        for saved_tab in &win.tabs {
            let restored_group_id = saved_tab
                .group_id
                .and_then(|old| group_id_map.get(&old).copied());

            let mut focused_pane: Option<PaneId> = None;
            let Some(root) = self.restore_pane_node(
                &saved_tab.root,
                fallback,
                &mut focused_pane,
                (avail_w, avail_h),
                prepared,
                (restored_group_id, &mut launches),
            ) else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let tab_id = self.alloc_id();
            let protection_override = saved_tab.protection_override;
            let protection_origin_hint = saved_tab
                .protection_origin
                .unwrap_or(edda::protection::ProtectionOrigin::None);
            tabs.push(Tab {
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
                group_id: restored_group_id,
                protection_override,
                protection_origin_hint,
            });
        }
        self.launch_planned_tabs(tabs, launches, cx, move |app, _| {
            app.active_tab = win.active_tab.min(app.tabs.len() - 1);
            app.restored_session = Some(win);
        })
    }

    fn restore_pane_node(
        &mut self,
        saved: &SavedPaneNode,
        fallback: &Path,
        focused_out: &mut Option<PaneId>,
        pane_px: (f32, f32),
        prepared: &super::profiles::Prepared,
        batch: (Option<u64>, &mut Vec<super::panes::PlannedLaunch>),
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
                        if let Some(daemon_id) = daemon_pane_id {
                            self.emit_session_event(*daemon_id, true);
                        }
                        (id, true)
                    }
                    #[cfg(unix)]
                    DaemonAttachOutcome::AlreadyAttached => {
                        // Do not spawn a duplicate shell when another live window owns this daemon pane.
                        return None;
                    }
                    DaemonAttachOutcome::Unavailable => {
                        let req = self
                            .build_configured_launch_request(
                                dir,
                                None,
                                None,
                                effective_profile_owned.as_deref().map(|id| (id, prepared)),
                                false,
                            )
                            .map_err(|e| eprintln!("edda: restore failed: {}", e.into_message()))
                            .ok()?;
                        let spawn = edda::security_runtime::PendingSpawnRequest {
                            cwd: dir.to_owned(),
                            wsl_cwd: None,
                            command: None,
                            profile: effective_profile_owned,
                            group_id: batch.0,
                            use_profile_dir: false,
                            target: req.target.clone(),
                            title: None,
                        };
                        let id = self.plan_launch(batch.1, req, spawn);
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
                let first_node = self.restore_pane_node(
                    first,
                    fallback,
                    focused_out,
                    first_px,
                    prepared,
                    (batch.0, batch.1),
                );
                let second_node = self.restore_pane_node(
                    second,
                    fallback,
                    focused_out,
                    second_px,
                    prepared,
                    batch,
                );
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

    fn register_attached_daemon_pane_security(&self, pane_id: PaneId, session: &PtySession) {
        let session_id = self.pane_execution_session_id(Some(pane_id));
        let registry = self.execution_coordinator.shared_coverage_registry();
        session.attach_coverage_registry(Arc::clone(&registry), session_id.clone());
        let unified_sid = session.execution_session_id().unwrap_or(session_id);
        let mut sandbox_enforced = session
            .sandbox_applied_report()
            .as_ref()
            .is_some_and(|r| r.is_os_enforced());
        if let Some(report) = session.sandbox_applied_report() {
            self.execution_sandbox.record_applied_report(&report);
        } else {
            let cov_snap = session.execution_coverage_snapshot();
            registry.set_session_snapshot(unified_sid.clone(), cov_snap);
        }
        if let Some(sup) = &self.process_supervisor {
            if let Some(reg) = session.daemon_process_registration() {
                sandbox_enforced |= reg.coverage.is_os_enforced();
                if let Err(err) = sup.attach_existing(
                    unified_sid.clone(),
                    reg.fingerprint,
                    &reg.program,
                    reg.transport,
                    sandbox_enforced,
                ) {
                    registry.update_domain(
                        &unified_sid,
                        edda::execution::CoverageDomain::ProcessTree,
                        edda::execution::ExecutionCoverage::Degraded,
                        format!("daemon pane supervision attach failed: {err}"),
                    );
                    self.record_audit_event(
                        edda::audit::AuditEventKind::SupervisionLost,
                        (None, None, None),
                        Some(pane_id),
                        Some(edda::execution::ExecutionCoverage::Degraded),
                        Some(reg.program),
                        Some(err.to_string()),
                    );
                }
            } else if let Some(pid) = session.shell_pid()
                && let Err(err) = sup.register_process(
                    unified_sid.clone(),
                    pid,
                    "daemon-pty",
                    edda::process_supervision::ProcessTransport::DaemonPty,
                    sandbox_enforced,
                )
            {
                registry.update_domain(
                    &unified_sid,
                    edda::execution::CoverageDomain::ProcessTree,
                    edda::execution::ExecutionCoverage::Degraded,
                    format!("daemon pane process registration failed: {err}"),
                );
                self.record_audit_event(
                    edda::audit::AuditEventKind::SupervisionLost,
                    (None, None, None),
                    Some(pane_id),
                    Some(edda::execution::ExecutionCoverage::Degraded),
                    Some("daemon-pty".to_owned()),
                    Some(err.to_string()),
                );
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
                    self.register_attached_daemon_pane_security(pane_id, &session);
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
                let (status, detached, prot_map) = cx
                    .background_executor()
                    .spawn(async move {
                        let (status, panes) =
                            crate::daemon::client::inventory(&crate::daemon::daemon_socket_path());
                        let mut prot_map = HashMap::new();
                        let mut sessions: Vec<_> = panes
                            .into_iter()
                            .filter(|p| p.alive && p.attached_clients == Some(0))
                            .map(|p| {
                                prot_map.insert(
                                    p.id,
                                    (
                                        p.protection_override,
                                        p.protection_origin,
                                        p.effective_protected,
                                    ),
                                );
                                super::DetachedSessionInfo {
                                    daemon_pane_id: p.id,
                                    shell_pid: p.shell_pid,
                                    detached_secs: p.detached_secs,
                                    process_name: None,
                                    cwd: None,
                                    memory_bytes: 0,
                                }
                            })
                            .collect();
                        crate::ui::mission_control::sort_detached_sessions(&mut sessions);
                        (status, sessions, prot_map)
                    })
                    .await;
                let need_details = this
                    .update(cx, |app, cx| {
                        if app.detached_refresh_gen != req_gen {
                            return false;
                        }
                        app.daemon_status = status;
                        for (daemon_id, (ov, orig, eff)) in prot_map {
                            if eff || ov != edda::protection::ProtectionOverride::Inherit {
                                app.detached_protection.insert(daemon_id, (ov, orig, eff));
                            } else if let Some(fallback) =
                                app.daemon_protection_fallback.get(&daemon_id)
                            {
                                app.detached_protection.insert(daemon_id, *fallback);
                            } else {
                                app.detached_protection.insert(daemon_id, (ov, orig, eff));
                            }
                        }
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
                                let (det_ov, det_orig, det_eff) = {
                                    let existing = app.detached_session_protection(id);
                                    if existing.2
                                        || existing.0
                                            != edda::protection::ProtectionOverride::Inherit
                                    {
                                        existing
                                    } else {
                                        session.daemon_protection().unwrap_or(existing)
                                    }
                                };
                                let dest_group_default = group_id
                                    .and_then(|gid| app.tab_group(gid))
                                    .is_some_and(|g| g.default_protected);
                                let (mut protection_override, mut protection_origin_hint) =
                                    edda::protection::reopen_protection_for_destination(
                                        det_ov,
                                        det_orig,
                                        det_eff,
                                        dest_group_default,
                                    );
                                if protection_override
                                    == edda::protection::ProtectionOverride::Inherit
                                    && protection_origin_hint
                                        == edda::protection::ProtectionOrigin::None
                                    && session
                                        .profile
                                        .as_deref()
                                        .is_some_and(|pid| app.is_migrated_protected_profile(pid))
                                {
                                    protection_override =
                                        edda::protection::ProtectionOverride::Protected;
                                    protection_origin_hint =
                                        edda::protection::ProtectionOrigin::MigratedProfile;
                                }
                                let index = group_id
                                    .and_then(|gid| {
                                        app.tabs.iter().rposition(|t| t.group_id == Some(gid))
                                    })
                                    .map_or(app.tabs.len(), |i| i + 1);
                                if app.active_tab >= index && !app.tabs.is_empty() {
                                    app.active_tab += 1;
                                }
                                app.register_attached_daemon_pane_security(pane_id, &session);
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
                                        protection_override,
                                        protection_origin_hint,
                                    },
                                );
                                app.sync_tab_panes_daemon_protection(index);
                                app.bump_protection_epoch();
                                app.emit_session_event(id,true);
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
