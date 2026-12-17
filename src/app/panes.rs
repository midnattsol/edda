//! Pane and tab lifecycle: spawning, focusing, splitting, zooming, and closing.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::{Context, Window};

use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::profiles::Profile;
use crate::pty::PtySession;

use super::{
    ClosedTabRecord, EddaApp, PendingClose, PendingOperationKind, SpawnPlacement, Tab,
    TmuxPendingCmd, next_tab_index,
};

pub(crate) struct LaunchPtyRequest {
    pub(crate) pane_id: Option<PaneId>,
    pub(crate) cwd: PathBuf,
    pub(crate) wsl_cwd: Option<String>,
    pub(crate) shell_override: Option<String>,
    pub(crate) command: Option<(String, Vec<String>)>,
    pub(crate) extra_env: Vec<(String, String)>,
    pub(crate) size: crate::pty::TerminalSize,
    pub(crate) shell_integration: bool,
    pub(crate) allow_daemon: bool,
    pub(crate) profile: Option<String>,
    pub(crate) group_name: Option<String>,
    pub(crate) target: edda::sandbox::LaunchTarget,
    pub(crate) skip_process_spawn_hook: bool,
    pub(crate) actor_identity: edda::identity::ExecutionIdentity,
    pub(crate) origin: edda::execution::ExecutionOrigin,
}

pub(super) struct PlannedLaunch {
    req: LaunchPtyRequest,
    spawn: edda::security_runtime::PendingSpawnRequest,
}

pub(crate) enum LaunchPtyError {
    NeedsConfirmation {
        request: Box<edda::execution::ExecutionRequest>,
        verdict: Box<edda::execution::ExecutionEvaluationVerdict>,
        program: String,
    },
    Failed(String),
}

impl LaunchPtyError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::NeedsConfirmation { program, .. } => {
                format!("Process spawn '{program}' requires confirmation by policy")
            }
            Self::Failed(msg) => msg,
        }
    }
}

pub(super) fn build_wsl_hook_args() -> Vec<String> {
    vec![
        "--exec".into(),
        "bash".into(),
        "-c".into(),
        r#"exec bash --rcfile <(printf '%s\n' '[ ! -r /etc/bash.bashrc ] || . /etc/bash.bashrc' '[ ! -r ~/.bashrc ] || . ~/.bashrc' '__edda_init=$EDDA_PROFILE_INIT; unset EDDA_PROFILE_INIT; eval "$__edda_init"; unset __edda_init') -i"#.into(),
    ]
}

pub(super) fn configure_wsl_profile_args(
    program: &str,
    args: &mut Vec<String>,
    profile_cwd: Option<&str>,
    host_cwd: &Path,
    wsl_cwd: Option<&str>,
    use_profile_dir: bool,
    has_hook: bool,
) {
    let unc_linux = host_cwd
        .to_str()
        .and_then(|s| crate::wsl::windows_unc_to_wsl_linux(s).map(|(_, p)| p));
    let host_linux = host_cwd
        .to_str()
        .filter(|s| s.starts_with('/') || *s == "~" || s.starts_with("~/"));
    let cd_target = if use_profile_dir {
        Some(profile_cwd.filter(|s| !s.is_empty()).unwrap_or("~"))
    } else {
        wsl_cwd.or(unc_linux.as_deref()).or(host_linux)
    };
    crate::wsl::append_wsl_cd_arg(program, args, cd_target);
    if has_hook {
        args.extend(build_wsl_hook_args());
    }
}

pub(super) fn pop_reopenable_tab(
    closed_tabs: &mut Vec<ClosedTabRecord>,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<ClosedTabRecord>, Option<String>) {
    let mut skipped_profile: Option<String> = None;
    while let Some(rec) = closed_tabs.pop() {
        if let Some(id) = rec.profile.as_deref()
            && !profiles.contains_key(id)
        {
            skipped_profile.get_or_insert_with(|| id.to_owned());
            continue;
        }
        return (Some(rec), skipped_profile);
    }
    (None, skipped_profile)
}

pub(super) fn resolve_split_profile(
    pane_profile: Option<&str>,
    has_command: bool,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<String>, Option<String>) {
    if has_command {
        return (None, None);
    }
    let Some(id) = pane_profile else {
        return (None, None);
    };
    if profiles.contains_key(id) {
        (Some(id.to_owned()), None)
    } else {
        (None, Some(id.to_owned()))
    }
}

pub(super) fn context_menu_target_exists(
    target: crate::ui::context_menu::ContextMenuTarget,
    tabs: &[Tab],
    tab_groups: &[super::TabGroup],
    panes: &HashMap<PaneId, PtySession>,
) -> bool {
    match target {
        crate::ui::context_menu::ContextMenuTarget::Tab(id) => Tab::index_by_id(tabs, id).is_some(),
        crate::ui::context_menu::ContextMenuTarget::TabGroup(gid) => {
            tab_groups.iter().any(|g| g.id == gid)
        }
        crate::ui::context_menu::ContextMenuTarget::Pane(pid) => panes.contains_key(&pid),
    }
}

impl EddaApp {
    pub(super) fn prune_stale_context_menu(&mut self) {
        if let Some(target) = self.context_menu.as_ref().map(|m| m.target)
            && !context_menu_target_exists(target, &self.tabs, &self.tab_groups, &self.panes)
        {
            self.context_menu = None;
        }
    }
    pub(super) fn cleanup_pane(&mut self, pane_id: PaneId) {
        if self.selection.is_some_and(|s| s.pane_id == pane_id) {
            self.selection = None;
        }
        if self.tui_mouse_down.is_some_and(|(id, _)| id == pane_id) {
            self.tui_mouse_down = None;
        }
        if self.last_tui_drag.is_some_and(|(id, ..)| id == pane_id) {
            self.last_tui_drag = None;
        }
        self.pane_scroll_accum.remove(&pane_id);
        if self
            .hovered_link
            .as_ref()
            .is_some_and(|h| h.pane_id == pane_id)
        {
            self.hovered_link = None;
        }
        if let Some((gw_id, tmux_pid)) = self.tmux_pane_map.remove(&pane_id)
            && let Some(gw) = self.tmux_gateways.get_mut(&gw_id)
        {
            gw.tmux_pane_to_edda.remove(&tmux_pid);
        }
        if self.tmux_gateways.contains_key(&pane_id) {
            self.teardown_tmux_gateway_silent(pane_id);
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
        self.protected_write_grants.remove(&pane_id);
        self.pane_diff_baselines.remove(&pane_id);
        self.pane_ssh.remove(&pane_id);
        if let Some(session) = self.panes.remove(&pane_id) {
            let is_local = session.daemon_pane_id().is_none();
            self.pending_dropped_images
                .extend(session.drain_all_textures());
            let session_id = self.pane_execution_session_id(Some(pane_id));
            self.execution_coordinator
                .coverage_registry()
                .remove_session(&session_id);
            if let Some(sup) = &self.process_supervisor {
                if is_local {
                    let _ = sup.terminate_tree(&session_id, std::time::Duration::from_millis(150));
                }
                let _ = sup.unregister_session(&session_id);
            }
            if let Some(rt) = &self.security_runtime {
                let _ = edda::plugin_host::revoke_adapter_session_tokens(rt, &session_id);
            }
        } else {
            let session_id = self.pane_execution_session_id(Some(pane_id));
            self.execution_coordinator
                .coverage_registry()
                .remove_session(&session_id);
            if let Some(sup) = &self.process_supervisor {
                let _ = sup.unregister_session(&session_id);
            }
            if let Some(rt) = &self.security_runtime {
                let _ = edda::plugin_host::revoke_adapter_session_tokens(rt, &session_id);
            }
        }
        self.snapshots.remove(&pane_id);
        self.pane_rects.remove(&pane_id);
        if self.scrollbar_drag.is_some_and(|sb| sb.pane_id == pane_id) {
            self.scrollbar_drag = None;
        }
        if let Some(mc) = self.mission_control.as_mut() {
            mc.remove_pane(pane_id);
        }
        self.painted_layouts.borrow_mut().remove(&pane_id);
        self.render_caches.borrow_mut().remove(&pane_id);
    }

    pub(super) fn cleanup_tab_panes(&mut self, tab: &Tab) {
        tab.root.for_each_leaf(&mut |pane_id| {
            self.cleanup_pane(pane_id);
        });
    }

    pub(super) fn finalize_after_tab_removal(
        &mut self,
        removed_active: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.finalize_after_tab_removal_core(removed_active, Some(window), cx);
    }

    pub(super) fn finalize_after_tab_removal_core(
        &mut self,
        removed_active: bool,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty() {
            if self.config.window.restore_session
                && let Some(restored) = self.restored_session.take()
            {
                crate::session::clear_restored_session(&restored);
            }
            self.flush_pending_config_save();

            // The empty Mission Control view is the window body until a new
            // tab opens. Drop live input, filters and menus for the old panes.
            self.active_tab = 0;
            self.broadcast = super::BroadcastMode::Off;
            self.renaming = None;
            self.ime_marked_text = None;
            self.prune_empty_tab_groups();
            self.close_overlays(cx);
            self.refresh_detached_sessions(cx);
            if let Some(win) = window {
                win.focus(&self.focus, cx);
                self.commit_layout_change(win, cx);
            } else {
                self.needs_focus_on_render = true;
                self.bump_layout_version();
                self.ensure_cursor_blink_task(cx);
                self.sync_titlebar(cx);
                cx.notify();
            }
            return;
        }
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.prune_empty_tab_groups();
        self.prune_stale_context_menu();

        if removed_active {
            // A shell may exit while the user is typing in another view.
            // Close stale context menus, but keep the current input owner.
            self.context_menu = None;
            self.ime_marked_text = None;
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
                if tab.title_activity != crate::pty::TitleActivity::Working {
                    tab.title_activity = Default::default();
                }
                let panes = &self.panes;
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = panes.get(&id) {
                        session.acknowledge_attention();
                    }
                });
            }
            self.refresh_visible_snapshots();
            if self.search.is_some() {
                self.refresh_search(cx);
            }
        }
        if let Some(win) = window {
            self.commit_layout_change(win, cx);
        } else {
            self.needs_focus_on_render |= removed_active;
            self.bump_layout_version();
            self.ensure_cursor_blink_task(cx);
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub(super) fn active_cwd(&self) -> PathBuf {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::current_cwd)
            .filter(|p| p.is_dir())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub(super) fn active_wsl_cwd(&self) -> Option<String> {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::wsl_linux_cwd)
    }

    pub(crate) fn resolve_launch_target_for(
        &self,
        _profile: Option<&str>,
        command: Option<&str>,
    ) -> edda::sandbox::LaunchTarget {
        let Some(raw_cmd) = command.map(str::trim).filter(|s| !s.is_empty()) else {
            // `cmd: None` shell launches are always UserShell; never infer adapters from profile IDs.
            return edda::sandbox::LaunchTarget::UserShell;
        };
        let exe = std::path::Path::new(raw_cmd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw_cmd)
            .trim();
        let base = exe
            .strip_suffix(".exe")
            .or_else(|| exe.strip_suffix(".EXE"))
            .or_else(|| exe.strip_suffix(".cmd"))
            .or_else(|| exe.strip_suffix(".CMD"))
            .or_else(|| exe.strip_suffix(".bat"))
            .or_else(|| exe.strip_suffix(".BAT"))
            .unwrap_or(exe);
        let canonical = crate::plugins::canonical_adapter_id(base);
        if canonical.starts_with("com.edda.adapter.")
            && crate::plugins::is_adapter_consented(&self.config, canonical)
        {
            return edda::sandbox::LaunchTarget::AgentAdapter {
                adapter_id: canonical.to_owned(),
            };
        }
        edda::sandbox::LaunchTarget::UserShell
    }

    pub(crate) fn build_sandbox_policy_for(
        &self,
        cwd: &Path,
        profile: Option<&str>,
        group_name: Option<&str>,
        target_is_wsl_guest: bool,
    ) -> edda::sandbox::SandboxPolicy {
        let eff_sb = self
            .config
            .effective_sandbox(None, profile, group_name, None);
        let level = match eff_sb.mode {
            crate::config::SandboxModeConfig::Off => edda::sandbox::SandboxLevel::Off,
            crate::config::SandboxModeConfig::Observe => edda::sandbox::SandboxLevel::Observe,
            crate::config::SandboxModeConfig::Restricted => edda::sandbox::SandboxLevel::Restricted,
            crate::config::SandboxModeConfig::Strict => edda::sandbox::SandboxLevel::Strict,
        };
        let network_mode = match eff_sb.network {
            crate::config::SandboxNetworkMode::Disabled => {
                edda::sandbox::net::NetworkMode::Disabled
            }
            crate::config::SandboxNetworkMode::LoopbackOnly => {
                edda::sandbox::net::NetworkMode::LoopbackOnly
            }
            crate::config::SandboxNetworkMode::BrokeredEndpoints => {
                edda::sandbox::net::NetworkMode::BrokeredEndpoints {
                    allow_loopback: true,
                    allowed_endpoints: eff_sb
                        .allowed_hosts
                        .into_iter()
                        .map(|h| edda::sandbox::net::AllowedEndpoint::new(h, None, None::<String>))
                        .collect(),
                }
            }
        };
        let mut sb_policy =
            edda::sandbox::SandboxPolicy::for_workspace(cwd.to_path_buf(), level, network_mode);
        if !eff_sb.allow_workspace_writes {
            sb_policy.writable_paths.clear();
        }
        sb_policy.max_memory_bytes = eff_sb.max_memory_bytes;
        sb_policy.max_open_files = eff_sb.max_open_files;
        sb_policy.max_processes = eff_sb.max_processes;
        sb_policy.target_is_wsl_guest = target_is_wsl_guest;
        sb_policy
    }

    pub(crate) fn launch_supervised_pty(
        &mut self,
        req: LaunchPtyRequest,
    ) -> Result<PaneId, LaunchPtyError> {
        self.launch_checked_pty(req, false)
    }

    fn launch_checked_pty(
        &mut self,
        mut req: LaunchPtyRequest,
        adapter_approved: bool,
    ) -> Result<PaneId, LaunchPtyError> {
        let pane_id = req.pane_id.unwrap_or_else(|| PaneId(self.alloc_id()));
        let session_id = self.pane_execution_session_id(Some(pane_id));
        let (spawn_program, spawn_preview) = match &req.command {
            Some((prog, args)) if !args.is_empty() => {
                (prog.clone(), format!("{prog} {}", args.join(" ")))
            }
            Some((prog, _)) => (prog.clone(), prog.clone()),
            None => {
                let prog = req
                    .shell_override
                    .clone()
                    .unwrap_or_else(|| "shell".to_owned());
                (prog.clone(), prog)
            }
        };

        if !req.skip_process_spawn_hook {
            let (exec_req, policies, rules) =
                self.launch_evaluation(&req, pane_id, &spawn_preview, None);
            let verdict = self
                .execution_coordinator
                .evaluate(&exec_req, &policies, &rules, None);
            match verdict.decision {
                edda::execution::ExecutionDecision::Allow => {}
                edda::execution::ExecutionDecision::Confirm => {
                    self.record_audit_event(
                        edda::audit::AuditEventKind::ExecutionEvaluated,
                        (
                            Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                            Some(edda::execution::ExecutionAction::ProcessSpawn),
                            Some(edda::execution::ExecutionDecision::Confirm),
                        ),
                        Some(pane_id),
                        Some(verdict.coverage_at_eval),
                        Some(spawn_preview),
                        verdict.reasons.first().map(|r| r.reason.clone()),
                    );
                    return Err(LaunchPtyError::NeedsConfirmation {
                        request: Box::new(exec_req),
                        verdict: Box::new(verdict),
                        program: spawn_program,
                    });
                }
                edda::execution::ExecutionDecision::Deny => {
                    let reason = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| {
                            format!("Process spawn '{spawn_program}' blocked by policy")
                        });
                    self.record_audit_event(
                        edda::audit::AuditEventKind::ExecutionEvaluated,
                        (
                            Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                            Some(edda::execution::ExecutionAction::ProcessSpawn),
                            Some(edda::execution::ExecutionDecision::Deny),
                        ),
                        Some(pane_id),
                        Some(verdict.coverage_at_eval),
                        Some(spawn_preview),
                        Some(reason.clone()),
                    );
                    return Err(LaunchPtyError::Failed(reason));
                }
            }
        }

        let target_is_wsl_guest =
            req.command
                .as_ref()
                .is_some_and(|(p, _)| crate::wsl::is_wsl_executable(p))
                || req.shell_override.as_deref().is_some_and(|s| {
                    crate::wsl::is_wsl_executable(&crate::wsl::parse_shell_spec(s).0)
                });
        let sb_policy = self.build_sandbox_policy_for(
            &req.cwd,
            req.profile.as_deref(),
            req.group_name.as_deref(),
            target_is_wsl_guest,
        );
        let mut launch_plan = self
            .execution_sandbox
            .prepare_launch_plan(session_id.clone(), req.target.clone(), sb_policy)
            .map_err(|err| {
                LaunchPtyError::Failed(format!(
                    "Sandbox refused launch for '{spawn_program}': {err}"
                ))
            })?;

        let mut env_pairs = std::mem::take(&mut req.extra_env);
        if let Some(server) = &self.control_server {
            if !env_pairs.iter().any(|(k, _)| k == "EDDA_SOCKET") {
                env_pairs.push((
                    "EDDA_SOCKET".into(),
                    server.socket_path().to_string_lossy().into_owned(),
                ));
            }
            if !env_pairs.iter().any(|(k, _)| k == "EDDA_PANE_ID") {
                env_pairs.push(("EDDA_PANE_ID".into(), pane_id.0.to_string()));
            }
        }
        if let edda::sandbox::LaunchTarget::AgentAdapter { ref adapter_id } = req.target {
            let canonical_adapter = crate::plugins::canonical_adapter_id(adapter_id);
            if !adapter_approved {
                let (adapter_req, policies, rules) = self.launch_evaluation(
                    &req,
                    pane_id,
                    canonical_adapter,
                    Some(canonical_adapter),
                );
                let adapter_verdict =
                    self.execution_coordinator
                        .evaluate(&adapter_req, &policies, &rules, None);
                match adapter_verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {}
                    edda::execution::ExecutionDecision::Confirm => {
                        self.record_audit_event(
                            edda::audit::AuditEventKind::ExecutionEvaluated,
                            (
                                Some(edda::execution::ExecutionHookKind::BeforeAdapterActivation),
                                Some(edda::execution::ExecutionAction::AdapterActivation),
                                Some(edda::execution::ExecutionDecision::Confirm),
                            ),
                            Some(pane_id),
                            Some(adapter_verdict.coverage_at_eval),
                            Some(canonical_adapter.to_owned()),
                            adapter_verdict.reasons.first().map(|r| r.reason.clone()),
                        );
                        return Err(LaunchPtyError::NeedsConfirmation {
                            request: Box::new(adapter_req),
                            verdict: Box::new(adapter_verdict),
                            program: format!("adapter:{canonical_adapter}"),
                        });
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        let reason = adapter_verdict
                            .reasons
                            .first()
                            .map(|r| r.reason.clone())
                            .unwrap_or_else(|| {
                                format!(
                                    "Adapter '{canonical_adapter}' activation blocked by policy"
                                )
                            });
                        self.record_audit_event(
                            edda::audit::AuditEventKind::ExecutionEvaluated,
                            (
                                Some(edda::execution::ExecutionHookKind::BeforeAdapterActivation),
                                Some(edda::execution::ExecutionAction::AdapterActivation),
                                Some(edda::execution::ExecutionDecision::Deny),
                            ),
                            Some(pane_id),
                            Some(adapter_verdict.coverage_at_eval),
                            Some(canonical_adapter.to_owned()),
                            Some(reason.clone()),
                        );
                        return Err(LaunchPtyError::Failed(reason));
                    }
                }
            }
            if let Some(rt) = &self.security_runtime {
                let scoped_env = crate::plugins::mint_scoped_adapter_env_for_config(
                    rt,
                    &self.config,
                    canonical_adapter,
                    &session_id,
                    &req.target,
                )
                .map_err(LaunchPtyError::Failed)?;
                env_pairs.extend(scoped_env);
            }
        }
        for (k, v) in env_pairs {
            launch_plan = launch_plan.with_extra_env(k, v);
        }

        // If replacing an existing pane in-place (e.g. SSH reconnect), retire its prior
        // process-tree entry before spawning/registering so `register_process` never sees DuplicateSession.
        if req.pane_id.is_some()
            && let Some(sup) = &self.process_supervisor
        {
            let _ = sup.terminate_tree(&session_id, std::time::Duration::from_millis(150));
            let _ = sup.unregister_session(&session_id);
        }

        let cmd_ref = req
            .command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        let mut merged_env_map = BTreeMap::new();
        for (k, v) in &launch_plan.extra_env {
            merged_env_map.insert(k.clone(), v.clone());
        }
        let extra_env_refs: Vec<(&str, &str)> = merged_env_map
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        #[cfg(unix)]
        let use_daemon = req.allow_daemon && self.config.window.persist_sessions.uses_daemon();
        #[cfg(not(unix))]
        let use_daemon = false;

        let shell_opts = crate::pty::ShellOptions {
            shell_override: req.shell_override.as_deref(),
            command: cmd_ref,
            extra_env: &extra_env_refs,
            shell_integration: req.shell_integration,
            wsl_cwd: req.wsl_cwd.as_deref(),
        };
        let session_res = if use_daemon {
            #[cfg(unix)]
            {
                PtySession::spawn_persistent_with_sandbox(
                    &req.cwd,
                    req.size,
                    self.config.terminal.effective_scrollback_lines(),
                    shell_opts,
                    &launch_plan,
                    self.wake_tx.clone(),
                    self.config.window.daemon_detached_ttl_days,
                )
            }
            #[cfg(not(unix))]
            {
                unreachable!()
            }
        } else {
            PtySession::spawn_with_sandbox(
                &req.cwd,
                req.size,
                self.config.terminal.effective_scrollback_lines(),
                shell_opts,
                &launch_plan,
                self.wake_tx.clone(),
            )
        };
        let mut session = session_res.map_err(LaunchPtyError::Failed)?;
        session.profile = req.profile;

        let resolved_sid = session.execution_session_id().unwrap_or(session_id);
        let resolved_sid_for_cov = resolved_sid.clone();
        let registry = self.execution_coordinator.shared_coverage_registry();
        session.attach_coverage_registry(Arc::clone(&registry), resolved_sid.clone());
        let mut sandbox_enforced = false;
        if let Some(report) = session.sandbox_applied_report() {
            sandbox_enforced = report.is_os_enforced();
            self.execution_sandbox.record_applied_report(&report);
        } else {
            let cov_snap = session.execution_coverage_snapshot();
            registry.set_session_snapshot(resolved_sid.clone(), cov_snap);
        }
        if matches!(req.target, edda::sandbox::LaunchTarget::SshSession { .. }) {
            // Local sandbox only supervises the local `ssh` binary/env; remote host commands run outside it.
            registry.update_domain(
                &resolved_sid_for_cov,
                edda::execution::CoverageDomain::CommandExec,
                edda::execution::ExecutionCoverage::Observed,
                "local ssh client supervised; remote host executes outside local sandbox",
            );
        }

        if let Some(pid) = session.shell_pid()
            && let Some(sup) = &self.process_supervisor
        {
            let transport = if session.wsl_distro().is_some() {
                edda::process_supervision::ProcessTransport::WslGuest
            } else if session.daemon_pane_id().is_some() {
                edda::process_supervision::ProcessTransport::DaemonPty
            } else {
                edda::process_supervision::ProcessTransport::LocalPty
            };
            if let Err(err) = sup.register_process(
                resolved_sid,
                pid,
                &spawn_program,
                transport,
                sandbox_enforced,
            ) {
                registry.update_domain(
                    &resolved_sid_for_cov,
                    edda::execution::CoverageDomain::ProcessTree,
                    edda::execution::ExecutionCoverage::Degraded,
                    format!("process supervision registration failed: {err}"),
                );
                self.record_audit_event(
                    edda::audit::AuditEventKind::SupervisionLost,
                    (
                        None,
                        Some(edda::execution::ExecutionAction::ProcessSpawn),
                        None,
                    ),
                    Some(pane_id),
                    Some(edda::execution::ExecutionCoverage::Degraded),
                    Some(spawn_program.clone()),
                    Some(err.to_string()),
                );
            }
        }
        self.emit_after_action(
            edda::execution::ExecutionAction::ProcessSpawn,
            Some(pane_id),
            &spawn_program,
        );
        let snap = session.snapshot();
        if let Some(old) = self.panes.insert(pane_id, session) {
            self.pending_dropped_images.extend(old.drain_all_textures());
        }
        self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
        if let edda::sandbox::LaunchTarget::AgentAdapter { ref adapter_id } = req.target {
            self.record_adapter_activation_coverage(adapter_id, pane_id, &resolved_sid_for_cov);
        }
        Ok(pane_id)
    }

    pub(crate) fn launch_supervised_pty_interactive(
        &mut self,
        mut req: LaunchPtyRequest,
        cx: &mut Context<Self>,
        on_result: impl FnOnce(&mut Self, Result<PaneId, LaunchPtyError>, &mut Context<Self>) + 'static,
    ) {
        let spawn_interested = !req.skip_process_spawn_hook
            && self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeProcessSpawn);
        let adapter_id_interested = match &req.target {
            edda::sandbox::LaunchTarget::AgentAdapter { adapter_id }
                if self.execution_coordinator.is_hook_interested(
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                ) =>
            {
                Some(crate::plugins::canonical_adapter_id(adapter_id).to_owned())
            }
            _ => None,
        };
        if !spawn_interested && adapter_id_interested.is_none() {
            let res = self.launch_supervised_pty(req);
            on_result(self, res, cx);
            return;
        }
        let pane_id = req.pane_id.unwrap_or_else(|| PaneId(self.alloc_id()));
        req.pane_id = Some(pane_id);
        let (spawn_program, spawn_preview) = match &req.command {
            Some((prog, args)) if !args.is_empty() => {
                (prog.clone(), format!("{prog} {}", args.join(" ")))
            }
            Some((prog, _)) => (prog.clone(), prog.clone()),
            None => {
                let prog = req
                    .shell_override
                    .clone()
                    .unwrap_or_else(|| "shell".to_owned());
                (prog.clone(), prog)
            }
        };
        let coord = Arc::clone(&self.execution_coordinator);
        let spawn_eval = (!req.skip_process_spawn_hook)
            .then(|| self.launch_evaluation(&req, pane_id, &spawn_preview, None));
        let adapter_eval = adapter_id_interested.map(|id| {
            let (request, policies, rules) = self.launch_evaluation(&req, pane_id, &id, Some(&id));
            (id, request, policies, rules)
        });
        let revision = self.resolved_config_policy_hash();
        cx.spawn(async move |this, cx| {
            let (spawn_out, adapter_out) = cx
                .background_executor()
                .spawn(async move {
                    let host = edda::plugin_host::global_plugin_host();
                    let s_out = spawn_eval.map(|(exec_req, policies, rules)| {
                        let verdict = coord.evaluate(&exec_req, &policies, &rules, Some(host));
                        (exec_req, verdict)
                    });
                    if s_out.as_ref().is_some_and(|(_, v)| {
                        v.decision != edda::execution::ExecutionDecision::Allow
                    }) {
                        return (s_out, None);
                    }
                    let a_out = adapter_eval.map(|(aid, exec_req, policies, rules)| {
                        let verdict = coord.evaluate(&exec_req, &policies, &rules, Some(host));
                        (aid, exec_req, verdict)
                    });
                    (s_out, a_out)
                })
                .await;
            let _ = this.update(cx, move |app, cx| {
                if app.resolved_config_policy_hash() != revision {
                    on_result(
                        app,
                        Err(LaunchPtyError::Failed(
                            "Launch policies changed during evaluation".into(),
                        )),
                        cx,
                    );
                    return;
                }
                if let Some((exec_req, verdict)) = spawn_out {
                    match verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {
                            req.skip_process_spawn_hook = true;
                        }
                        edda::execution::ExecutionDecision::Confirm => {
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                                    Some(edda::execution::ExecutionAction::ProcessSpawn),
                                    Some(edda::execution::ExecutionDecision::Confirm),
                                ),
                                Some(pane_id),
                                Some(verdict.coverage_at_eval),
                                Some(spawn_preview),
                                verdict.reasons.first().map(|r| r.reason.clone()),
                            );
                            on_result(
                                app,
                                Err(LaunchPtyError::NeedsConfirmation {
                                    request: Box::new(exec_req),
                                    verdict: Box::new(verdict),
                                    program: spawn_program,
                                }),
                                cx,
                            );
                            return;
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            let reason = verdict
                                .reasons
                                .first()
                                .map(|r| r.reason.clone())
                                .unwrap_or_else(|| {
                                    format!("Process spawn '{spawn_program}' blocked by policy")
                                });
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                                    Some(edda::execution::ExecutionAction::ProcessSpawn),
                                    Some(edda::execution::ExecutionDecision::Deny),
                                ),
                                Some(pane_id),
                                Some(verdict.coverage_at_eval),
                                Some(spawn_preview),
                                Some(reason.clone()),
                            );
                            on_result(app, Err(LaunchPtyError::Failed(reason)), cx);
                            return;
                        }
                    }
                }
                let adapter_approved = adapter_out.is_some();
                if let Some((aid, adapter_req, adapter_verdict)) = adapter_out {
                    match adapter_verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {}
                        edda::execution::ExecutionDecision::Confirm => {
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(
                                        edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                                    ),
                                    Some(edda::execution::ExecutionAction::AdapterActivation),
                                    Some(edda::execution::ExecutionDecision::Confirm),
                                ),
                                Some(pane_id),
                                Some(adapter_verdict.coverage_at_eval),
                                Some(aid.clone()),
                                adapter_verdict.reasons.first().map(|r| r.reason.clone()),
                            );
                            on_result(
                                app,
                                Err(LaunchPtyError::NeedsConfirmation {
                                    request: Box::new(adapter_req),
                                    verdict: Box::new(adapter_verdict),
                                    program: format!("adapter:{aid}"),
                                }),
                                cx,
                            );
                            return;
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            let reason = adapter_verdict
                                .reasons
                                .first()
                                .map(|r| r.reason.clone())
                                .unwrap_or_else(|| {
                                    format!("Adapter '{aid}' activation blocked by policy")
                                });
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(
                                        edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                                    ),
                                    Some(edda::execution::ExecutionAction::AdapterActivation),
                                    Some(edda::execution::ExecutionDecision::Deny),
                                ),
                                Some(pane_id),
                                Some(adapter_verdict.coverage_at_eval),
                                Some(aid),
                                Some(reason.clone()),
                            );
                            on_result(app, Err(LaunchPtyError::Failed(reason)), cx);
                            return;
                        }
                    }
                }
                let res = app.launch_checked_pty(req, adapter_approved);
                on_result(app, res, cx);
            });
        })
        .detach();
    }

    pub(crate) fn enqueue_spawn_confirmation(
        &mut self,
        request: edda::execution::ExecutionRequest,
        verdict: edda::execution::ExecutionEvaluationVerdict,
        program: String,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        cx: &mut Context<Self>,
    ) {
        let panes = super::pane_session_owner(&request.session_id)
            .map(|(_, pid)| pid)
            .into_iter()
            .collect();
        self.enqueue_pending_operation(
            request,
            verdict,
            (
                format!("Confirm process launch ({program})"),
                format!("Launching '{program}' requires confirmation by policy"),
                program,
                panes,
            ),
            PendingOperationKind::ProcessSpawn {
                spawn: Box::new(spawn),
                placement,
            },
            cx,
        );
    }

    pub(crate) fn execute_confirmed_spawn(
        &mut self,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        if let Some(ref prof_id) = spawn.profile
            && let Some(prof) = self.config.profiles.get(prof_id)
            && !prof.secrets.is_empty()
        {
            let mut requested = std::collections::BTreeMap::new();
            requested.insert(prof_id.clone(), prof.clone());
            let target_pane = match placement {
                SpawnPlacement::SshReconnect { pane_id } => Some(pane_id),
                SpawnPlacement::Plugin { pane_id } => pane_id,
                _ => None,
            };
            let input = self.build_prepare_profile_secrets_input(requested, None);
            let _ = target_pane;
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
                            let continuation = if let Some(gid) = ch.launch.group_id
                                && let Some(pid) = ch.launch.profile_ids.first()
                            {
                                super::ProfileLaunchContinuation::NewTabInGroup {
                                    profile_id: pid.clone(),
                                    group_id: gid,
                                }
                            } else if let Some(pid) = ch.launch.profile_ids.first() {
                                super::ProfileLaunchContinuation::NewTab {
                                    profile_id: pid.clone(),
                                }
                            } else {
                                super::ProfileLaunchContinuation::Workspace
                            };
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
                                PendingOperationKind::SecretAccess {
                                    launch: Box::new(ch.launch),
                                    secret_ids: vec![ch.ref_id],
                                    continuation: Box::new(continuation),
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
                    app.finish_execute_confirmed_spawn(spawn, placement, &prepared, token, cx);
                    for ov in prepared.values_mut().flatten() {
                        ov.env.clear();
                    }
                    prepared.clear();
                });
            })
            .detach();
            return;
        }
        self.finish_execute_confirmed_spawn(
            spawn,
            placement,
            &super::profiles::Prepared::new(),
            token,
            cx,
        );
    }

    fn finish_execute_confirmed_spawn(
        &mut self,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        prepared: &super::profiles::Prepared,
        token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        let Some((owner, pid)) = super::pane_session_owner(&token.session_id) else {
            return;
        };
        if owner != self.window_id
            || !token.is_consumed()
            || token.is_revoked()
            || std::time::Instant::now() >= token.expires_at
            || token.policy_hash != self.resolved_config_policy_hash()
        {
            self.show_toast("Launch authorization expired".into(), cx);
            return;
        }
        let allow_daemon = !matches!(placement, SpawnPlacement::Plugin { .. });
        let shell_integration = !matches!(placement, SpawnPlacement::SshReconnect { .. })
            && self.config.terminal.shell_integration;
        let cmd_ref = spawn
            .command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        let mut req = match self.build_configured_launch_request(
            &spawn.cwd,
            spawn.wsl_cwd.clone(),
            cmd_ref,
            spawn.profile.as_deref().map(|id| (id, prepared)),
            spawn.use_profile_dir,
        ) {
            Ok(req) => req,
            Err(err) => {
                self.show_toast(err.into_message(), cx);
                return;
            }
        };
        req.pane_id = Some(pid);
        req.allow_daemon = allow_daemon;
        req.shell_integration = shell_integration;
        req.group_name = spawn
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .map(|g| g.name.clone());
        req.target = spawn.target.clone();
        req.skip_process_spawn_hook = true;
        if token.action == edda::execution::ExecutionAction::AdapterActivation {
            match self.launch_checked_pty(req, true) {
                Ok(pane) => self.place_confirmed_pane(pane, spawn, placement, cx),
                Err(err) => self.show_toast(err.into_message(), cx),
            }
        } else {
            // A spawn approval cannot also approve a separate activation hook.
            self.launch_supervised_pty_interactive(req, cx, move |app, result, cx| match result {
                Ok(pane) => app.place_confirmed_pane(pane, spawn, placement, cx),
                Err(LaunchPtyError::NeedsConfirmation {
                    request,
                    verdict,
                    program,
                }) => app
                    .enqueue_spawn_confirmation(*request, *verdict, program, spawn, placement, cx),
                Err(LaunchPtyError::Failed(error)) => app.show_toast(error, cx),
            });
        }
    }

    fn place_confirmed_pane(
        &mut self,
        pane_id: PaneId,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        cx: &mut Context<Self>,
    ) {
        match placement {
            SpawnPlacement::NewTab => {
                let profile_id = spawn.profile.clone();
                let migrated_protected = profile_id
                    .as_deref()
                    .is_some_and(|id| self.is_migrated_protected_profile(id));
                let dest_group = spawn
                    .group_id
                    .filter(|id| self.tab_group(*id).is_some())
                    .or_else(|| profile_id.as_deref().and_then(|id| self.profile_group(id)));
                self.push_pane_tab(pane_id);
                let tab_idx = self.active_tab;
                if let Some(title) = spawn.title
                    && let Some(tab) = self.tabs.get_mut(tab_idx)
                {
                    tab.custom_title = Some(title);
                }
                if migrated_protected {
                    self.set_tab_protection_override(
                        tab_idx,
                        edda::protection::ProtectionOverride::Protected,
                        edda::protection::ProtectionOrigin::MigratedProfile,
                        cx,
                    );
                }
                if let Some(gid) = dest_group {
                    self.assign_tab_to_group(tab_idx, Some(gid), cx);
                }
            }
            SpawnPlacement::Split { target_pane, axis } => {
                let split_id = SplitId(self.alloc_id());
                let Some(index) = self
                    .tabs
                    .iter()
                    .position(|tab| tab.root.contains(target_pane))
                else {
                    self.cleanup_pane(pane_id);
                    return;
                };
                let tab = &mut self.tabs[index];
                if tab.root.split(target_pane, axis, split_id, pane_id) {
                    tab.focused_pane = pane_id;
                    tab.zoomed = false;
                }
                self.sync_tab_panes_daemon_protection(index);
                self.bump_protection_epoch();
            }
            SpawnPlacement::TabInGroup(group_id) => {
                if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
                    g.collapsed = false;
                }
                let migrated_protected = spawn
                    .profile
                    .as_deref()
                    .is_some_and(|id| self.is_migrated_protected_profile(id));
                let tab_id = self.alloc_id();
                let insert_at = self
                    .tabs
                    .iter()
                    .rposition(|t| t.group_id == Some(group_id))
                    .map_or(self.tabs.len(), |last| last + 1);
                self.tabs.insert(
                    insert_at,
                    Tab {
                        keep_alive: false,
                        id: tab_id,
                        root: PaneNode::Leaf(pane_id),
                        focused_pane: pane_id,
                        zoomed: false,
                        is_working: false,
                        title_activity: Default::default(),
                        needs_attention: false,
                        progress: None,
                        custom_title: spawn.title,
                        active_process: None,
                        group_id: Some(group_id),
                        protection_override: if migrated_protected {
                            edda::protection::ProtectionOverride::Protected
                        } else {
                            edda::protection::ProtectionOverride::Inherit
                        },
                        protection_origin_hint: if migrated_protected {
                            edda::protection::ProtectionOrigin::MigratedProfile
                        } else {
                            edda::protection::ProtectionOrigin::None
                        },
                    },
                );
                self.active_tab = insert_at;
                self.sync_tab_panes_daemon_protection(insert_at);
                self.bump_protection_epoch();
            }
            SpawnPlacement::Plugin { .. } => {
                self.push_pane_tab(pane_id);
                if let Some(title) = spawn.title
                    && let Some(tab) = self.tabs.last_mut()
                {
                    tab.custom_title = Some(title);
                }
            }
            SpawnPlacement::SshReconnect { .. } => {
                self.teardown_tmux_gateway(pane_id, None, cx);
            }
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub(super) fn build_configured_launch_request(
        &self,
        cwd: &Path,
        mut wsl_cwd: Option<String>,
        command: Option<(&str, &[String])>,
        profile: Option<(&str, &super::profiles::Prepared)>,
        use_profile_dir: bool,
    ) -> Result<LaunchPtyRequest, LaunchPtyError> {
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let mut shell = self.config.terminal.shell.clone();
        let mut dir = cwd.to_owned();
        let mut env = std::collections::BTreeMap::new();
        let mut startup = None;
        let profile = if let Some((id, prepared)) = profile {
            let p = self
                .config
                .profiles
                .get(id)
                .ok_or_else(|| LaunchPtyError::Failed(format!("Unknown profile: {id}")))?;
            let default = shell.clone().unwrap_or_else(crate::platform::default_shell);
            let resolved = if p.secrets.is_empty() {
                p.launch(id, &default).map_err(LaunchPtyError::Failed)?
            } else {
                prepared
                    .get(id)
                    .ok_or_else(|| {
                        LaunchPtyError::Failed(format!("Profile {id} was not prepared"))
                    })?
                    .clone()
                    .map_err(LaunchPtyError::Failed)?
            };
            shell = resolved.shell;
            env = resolved.env;
            let (program, mut args) =
                crate::wsl::parse_shell_spec(shell.as_deref().unwrap_or(&default));
            let wsl = crate::wsl::is_wsl_executable(&program);
            let hook = resolved
                .startup
                .filter(|v| !v.trim().is_empty() && command.is_none());
            if let Some(code) = &hook {
                env.insert("EDDA_PROFILE_INIT".into(), code.clone());
            }
            if wsl {
                let mut keys = env.keys().cloned().collect::<Vec<_>>();
                if let Ok(inherited) = std::env::var("WSLENV") {
                    keys.push(inherited)
                }
                env.insert("WSLENV".into(), keys.join(":"));
                configure_wsl_profile_args(
                    &program,
                    &mut args,
                    resolved.cwd.as_deref(),
                    &dir,
                    wsl_cwd.as_deref(),
                    use_profile_dir,
                    hook.is_some(),
                );
                startup = Some((program, args));
            } else {
                if use_profile_dir && let Some(path) = resolved.cwd {
                    dir = crate::workspaces::expand_workspace_path(&path, cwd);
                    if !dir.is_dir() {
                        return Err(LaunchPtyError::Failed(format!(
                            "Invalid profile directory: {}",
                            dir.display()
                        )));
                    }
                }
                if let Some(hook_code) = hook.as_deref() {
                    if !args.is_empty() {
                        return Err(LaunchPtyError::Failed(
                            "Use a shell without arguments for startup hooks".into(),
                        ));
                    }
                    let orig_zdotdir = env.get("ZDOTDIR").map(String::as_str);
                    let plan = crate::pty::profile_shell_with(
                        &program,
                        self.config.terminal.shell_integration,
                        orig_zdotdir,
                        Some(hook_code),
                    )
                    .map_err(LaunchPtyError::Failed)?;
                    env.extend(plan.extra_env);
                    startup = Some((plan.program, plan.args));
                }
            }
            wsl_cwd = None;
            Some(id)
        } else {
            None
        };
        let command_owned = command
            .map(|(prog, args)| (prog.to_owned(), args.to_vec()))
            .or(startup);
        let target = self
            .resolve_launch_target_for(profile, command_owned.as_ref().map(|(p, _)| p.as_str()));
        let extra_env: Vec<(String, String)> = env.into_iter().collect();
        Ok(LaunchPtyRequest {
            pane_id: None,
            cwd: dir,
            wsl_cwd,
            shell_override: shell,
            command: command_owned,
            extra_env,
            size: crate::pty::TerminalSize {
                cols: 100,
                rows: 30,
                cell_w,
                cell_h,
            },
            shell_integration: self.config.terminal.shell_integration,
            allow_daemon: true,
            profile: profile.map(str::to_owned),
            group_name: None,
            target,
            skip_process_spawn_hook: false,
            actor_identity: edda::identity::ExecutionIdentity::human_user(),
            origin: edda::execution::ExecutionOrigin::InteractiveUi,
        })
    }

    fn launch_evaluation(
        &self,
        req: &LaunchPtyRequest,
        pane_id: PaneId,
        preview: &str,
        adapter: Option<&str>,
    ) -> (
        edda::execution::ExecutionRequest,
        Vec<edda::execution::ExecutionPolicy>,
        Vec<edda::policy::ScopedPolicyRule>,
    ) {
        use edda::execution::{ExecutionAction, ExecutionHookKind, ExecutionOrigin};
        let (hook, action, actor) = match adapter {
            Some(id) => (
                ExecutionHookKind::BeforeAdapterActivation,
                ExecutionAction::AdapterActivation,
                (
                    edda::identity::ExecutionIdentity::declared(
                        format!("adapter:{id}"),
                        edda::identity::ExecutionActorKind::AgentAdapter,
                    ),
                    ExecutionOrigin::AgentHook,
                ),
            ),
            None => (
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionAction::ProcessSpawn,
                (req.actor_identity.clone(), req.origin),
            ),
        };
        let request = self.build_execution_request_for_panes(
            hook,
            action,
            &[pane_id],
            actor,
            preview.as_bytes(),
            Some(preview),
        );
        let scope = super::PanePolicyScope {
            profile: req.profile.clone(),
            group: req.group_name.clone(),
        };
        let policies = Self::coverage_for_scope(
            &self.config,
            scope.profile.as_deref(),
            scope.group.as_deref(),
        );
        let rules = Self::rules_for_scopes(&self.config, hook, [scope]);
        (request, policies, rules)
    }

    /// Keep planned splits out of the visible layout until every asynchronous
    /// decision has returned. Denied leaves collapse just like failed PTYs.
    pub(super) fn launch_planned_tabs(
        &mut self,
        tabs: Vec<Tab>,
        launches: Vec<PlannedLaunch>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) -> bool {
        let finish = move |app: &mut Self, cx: &mut Context<Self>| {
            for mut tab in tabs {
                let mut missing = Vec::new();
                tab.root.for_each_leaf(&mut |id| {
                    if !app.panes.contains_key(&id) {
                        missing.push(id)
                    }
                });
                let Some(root) = missing.into_iter().try_fold(tab.root, PaneNode::remove) else {
                    continue;
                };
                tab.root = root;
                if !tab.root.contains(tab.focused_pane) {
                    tab.focused_pane = tab.root.first_leaf();
                }
                if tab.protection_override == edda::protection::ProtectionOverride::Inherit
                    && tab.protection_origin_hint == edda::protection::ProtectionOrigin::None
                    && super::session_io::root_has_migrated_profile(
                        &tab.root,
                        &app.panes,
                        &app.config.security,
                    )
                {
                    tab.protection_override = edda::protection::ProtectionOverride::Protected;
                    tab.protection_origin_hint =
                        edda::protection::ProtectionOrigin::MigratedProfile;
                }
                app.tabs.push(tab);
            }
            if !app.tabs.is_empty() {
                app.prune_empty_tab_groups();
                for idx in 0..app.tabs.len() {
                    app.sync_tab_panes_daemon_protection(idx);
                }
                done(app, cx);
                app.bump_protection_epoch();
                app.bump_layout_version();
                app.sync_bridge_snapshot();
                app.ensure_cursor_blink_task(cx);
                app.sync_titlebar(cx);
            }
            cx.notify();
        };
        if launches.is_empty() {
            finish(self, cx);
            return !self.tabs.is_empty() || self.pending_protection_confirm.is_some();
        }
        let pending = std::rc::Rc::new(std::cell::RefCell::new((launches.len(), Some(finish))));
        for PlannedLaunch { req, spawn } in launches {
            let pending = pending.clone();
            self.launch_supervised_pty_interactive(req, cx, move |app, result, cx| {
                match result {
                    Ok(_) => {}
                    Err(LaunchPtyError::NeedsConfirmation {
                        request,
                        verdict,
                        program,
                    }) => {
                        let placement = spawn
                            .group_id
                            .map_or(SpawnPlacement::NewTab, SpawnPlacement::TabInGroup);
                        app.enqueue_spawn_confirmation(
                            *request, *verdict, program, spawn, placement, cx,
                        );
                    }
                    Err(LaunchPtyError::Failed(reason)) => {
                        eprintln!("edda: {reason}");
                        app.show_toast(reason, cx);
                    }
                }
                let mut state = pending.borrow_mut();
                state.0 -= 1;
                if state.0 == 0
                    && let Some(finish) = state.1.take()
                {
                    finish(app, cx);
                }
            });
        }
        true
    }

    pub(super) fn plan_launch(
        &mut self,
        launches: &mut Vec<PlannedLaunch>,
        mut req: LaunchPtyRequest,
        spawn: edda::security_runtime::PendingSpawnRequest,
    ) -> PaneId {
        let id = PaneId(self.alloc_id());
        req.pane_id = Some(id);
        req.group_name = spawn
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .map(|g| g.name.clone());
        launches.push(PlannedLaunch { req, spawn });
        id
    }

    pub(super) fn spawn_tab_with_command(
        &mut self,
        cwd: &Path,
        command: Option<(&str, &[String])>,
        cx: &mut Context<Self>,
    ) -> Option<&mut Tab> {
        let wsl_cwd = self.active_wsl_cwd();
        let req = match self.build_configured_launch_request(
            cwd,
            wsl_cwd.clone(),
            command,
            None,
            false,
        ) {
            Ok(r) => r,
            Err(err) => {
                let msg = err.into_message();
                eprintln!("edda: {msg}");
                self.show_toast(
                    crate::i18n::strings(self.language())
                        .pty_spawn_failed
                        .to_owned(),
                    cx,
                );
                return None;
            }
        };
        let target = req.target.clone();
        let cwd_buf = cwd.to_path_buf();
        let cmd_owned = command.map(|(p, a)| (p.to_owned(), a.to_vec()));
        let spawned_sync = std::rc::Rc::new(std::cell::Cell::new(false));
        let spawned_sync_cb = std::rc::Rc::clone(&spawned_sync);
        self.launch_supervised_pty_interactive(req, cx, move |app, res, cx| match res {
            Ok(pane_id) => {
                app.push_pane_tab(pane_id);
                spawned_sync_cb.set(true);
                app.bump_layout_version();
                app.ensure_cursor_blink_task(cx);
                app.sync_titlebar(cx);
                cx.notify();
            }
            Err(LaunchPtyError::NeedsConfirmation {
                request,
                verdict,
                program,
            }) => {
                app.enqueue_spawn_confirmation(
                    *request,
                    *verdict,
                    program,
                    edda::security_runtime::PendingSpawnRequest {
                        cwd: cwd_buf,
                        wsl_cwd,
                        command: cmd_owned,
                        profile: None,
                        group_id: None,
                        use_profile_dir: false,
                        target,
                        title: None,
                    },
                    SpawnPlacement::NewTab,
                    cx,
                );
            }
            Err(LaunchPtyError::Failed(err)) => {
                eprintln!("edda: {err}");
                app.show_toast(
                    crate::i18n::strings(app.language())
                        .pty_spawn_failed
                        .to_owned(),
                    cx,
                );
            }
        });
        if spawned_sync.get() {
            self.tabs.last_mut()
        } else {
            None
        }
    }

    pub(super) fn push_pane_tab(&mut self, pane_id: PaneId) {
        let tab_id = self.alloc_id();
        self.tabs.push(Tab {
            keep_alive: false,
            id: tab_id,
            root: PaneNode::Leaf(pane_id),
            focused_pane: pane_id,
            zoomed: false,
            is_working: false,
            title_activity: Default::default(),
            needs_attention: false,
            progress: None,
            custom_title: None,
            active_process: None,
            group_id: None,
            protection_override: edda::protection::ProtectionOverride::Inherit,
            protection_origin_hint: edda::protection::ProtectionOrigin::None,
        });
        self.active_tab = self.tabs.len() - 1;
        self.bump_protection_epoch();
    }

    pub fn new_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
        if let Some(active_id) = self.active_pane_id()
            && let Some(&(gw_id, _)) = self.tmux_pane_map.get(&active_id)
        {
            self.send_tmux_cmd(gw_id, "new-window\n", TmuxPendingCmd::Ignore);
            return;
        }
        let cwd = self.active_cwd();
        self.spawn_tab_with_command(&cwd, None, cx);
        self.commit_layout_change(window, cx);
    }

    pub fn open_wsl_tab(&mut self, distro: &str, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
        let cwd = self.active_cwd();
        let args = vec!["-d".to_owned(), distro.to_owned()];
        self.spawn_tab_with_command(&cwd, Some(("wsl.exe", &args)), cx);
        self.commit_layout_change(window, cx);
    }

    pub fn split_wsl(
        &mut self,
        distro: &str,
        axis: SplitAxis,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let cwd = self.active_cwd();
        let args = vec!["-d".to_owned(), distro.to_owned()];
        self.split_active_with_command(
            axis,
            &cwd,
            Some(("wsl.exe", &args)),
            &Default::default(),
            window,
            cx,
        );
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

    pub fn select_tab_relative(
        &mut self,
        delta: isize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(target) = next_tab_index(&self.tabs, &self.tab_groups, self.active_tab, delta) {
            self.select_tab(target, window, cx);
        }
    }

    pub fn select_tab(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if idx < self.tabs.len() {
            self.active_tab = idx;
            if let Some(tab) = self.tabs.get_mut(idx) {
                tab.needs_attention = false;
                if tab.title_activity != crate::pty::TitleActivity::Working {
                    tab.title_activity = Default::default();
                }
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
            self.ime_marked_text = None;
            self.close_overlays(cx);
            self.commit_rename(cx);
            self.refresh_visible_snapshots();
            self.notify_tab_focused_plugin_event();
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

    pub fn focus_pane(&mut self, pane_id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        let changed = self.active_pane_id() != Some(pane_id);
        if self
            .live_filter
            .as_ref()
            .is_some_and(|f| f.pane_id != pane_id)
        {
            self.clear_live_filter();
        }
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.focused_pane = pane_id;
        }
        if changed {
            self.ime_marked_text = None;
            if self.search.is_some() {
                self.refresh_search(cx);
            }
            self.reset_cursor_blink(cx);
            self.sync_bridge_snapshot();
            self.sync_titlebar(cx);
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
        self.ensure_cursor_blink_task(cx);
        self.sync_titlebar(cx);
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
        let profile = self.profile_of(target).map(str::to_owned);
        self.prepare_profiles(profile, window, cx, move |app, window, cx, prepared| {
            if app.active_pane_id() == Some(target) {
                app.split_active_with_command(axis, &cwd, None, prepared, window, cx);
            }
        });
    }

    pub(crate) fn split_active_with_command(
        &mut self,
        axis: SplitAxis,
        cwd: &Path,
        command: Option<(&str, &[String])>,
        prepared: &super::profiles::Prepared,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = self.active_pane_id() else {
            return;
        };
        let split_id = SplitId(self.alloc_id());
        let (profile, missing_profile) = resolve_split_profile(
            self.profile_of(target),
            command.is_some(),
            &self.config.profiles,
        );
        let wsl_cwd = self.active_wsl_cwd();
        let mut req = match self.build_configured_launch_request(
            cwd,
            wsl_cwd.clone(),
            command,
            profile.as_deref().map(|id| (id, prepared)),
            false,
        ) {
            Ok(r) => r,
            Err(err) => {
                self.show_toast(err.into_message(), cx);
                return;
            }
        };
        let spawn_target = req.target.clone();
        let cwd_buf = cwd.to_path_buf();
        let cmd_owned = command.map(|(p, a)| (p.to_owned(), a.to_vec()));
        let active_tab = self.active_tab;
        let group_id = self.tabs.get(active_tab).and_then(|t| t.group_id);
        req.group_name = group_id
            .and_then(|id| self.tab_group(id))
            .map(|g| g.name.clone());
        let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_done_cb = std::rc::Rc::clone(&sync_done);
        let missing_for_cb = missing_profile.clone();
        self.launch_supervised_pty_interactive(req, cx, move |app, res, cx| match res {
            Ok(new_pane) => {
                sync_done_cb.set(true);
                let tab_idx = app
                    .tabs
                    .iter()
                    .position(|t| t.root.contains(target))
                    .unwrap_or(app.active_tab);
                if let Some(tab) = app.tabs.get_mut(tab_idx)
                    && tab.root.split(target, axis, split_id, new_pane)
                {
                    tab.focused_pane = new_pane;
                    tab.zoomed = false;
                }
                app.sync_tab_panes_daemon_protection(tab_idx);
                app.bump_protection_epoch();
                if let Some(missing) = missing_for_cb {
                    let msg = match app.language() {
                        crate::i18n::Language::En => {
                            format!("Profile '{missing}' was removed; split opened with default shell.")
                        }
                        crate::i18n::Language::Es => {
                            format!(
                                "El perfil '{missing}' fue eliminado; el panel se abrió con la shell por defecto."
                            )
                        }
                    };
                    app.show_toast(msg, cx);
                }
                app.reset_cursor_blink(cx);
                app.bump_layout_version();
                app.ensure_cursor_blink_task(cx);
                app.sync_titlebar(cx);
                cx.notify();
            }
            Err(LaunchPtyError::NeedsConfirmation {
                request,
                verdict,
                program,
            }) => {
                app.enqueue_spawn_confirmation(
                    *request,
                    *verdict,
                    program,
                    edda::security_runtime::PendingSpawnRequest {
                        cwd: cwd_buf,
                        wsl_cwd,
                        command: cmd_owned,
                        profile,
                        group_id,
                        use_profile_dir: false,
                        target: spawn_target,
                        title: None,
                    },
                    SpawnPlacement::Split {
                        target_pane: target,
                        axis,
                    },
                    cx,
                );
            }
            Err(LaunchPtyError::Failed(error)) => {
                app.show_toast(error, cx);
            }
        });
        if sync_done.get() {
            self.commit_layout_change(window, cx);
        }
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
                self.clear_live_filter();
            }
        }
        self.commit_layout_change(window, cx);
    }

    pub(super) fn has_exited_panes_to_prune(&self) -> bool {
        self.config.window.close_on_exit
            && self.pending_close.is_none()
            && self
                .panes
                .values()
                .any(|s| !s.is_virtual() && s.is_exited())
    }

    pub(super) fn prune_exited_panes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.config.window.close_on_exit || self.pending_close.is_some() {
            return;
        }
        let exited: Vec<PaneId> = self
            .panes
            .iter()
            .filter(|(_, s)| !s.is_virtual() && s.is_exited())
            .map(|(&id, _)| id)
            .collect();
        for pane_id in exited {
            if self.panes.contains_key(&pane_id) {
                self.force_close_pane_core(pane_id, Some(window), cx);
            }
        }
    }

    pub(super) fn prune_exited_panes_headless(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.config.window.close_on_exit || self.pending_close.is_some() {
            return false;
        }
        let exited: Vec<PaneId> = self
            .panes
            .iter()
            .filter(|(_, s)| !s.is_virtual() && s.is_exited())
            .map(|(&id, _)| id)
            .collect();
        let mut pruned = false;
        for pane_id in exited {
            if self.panes.contains_key(&pane_id) {
                self.force_close_pane_core(pane_id, None, cx);
                pruned = true;
            }
        }
        pruned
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
        let pane_protected = self.pane_protection(pane_id).protected;
        let has_running = self
            .panes
            .get(&pane_id)
            .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()));
        let host_confirm = has_running
            && (self.config.window.confirm_close_running
                || (self.config.security.confirm_close_protected_running && pane_protected));
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeClose)
            || self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeClose)
            || !self
                .collect_scoped_policy_rules(
                    edda::execution::ExecutionHookKind::BeforeClose,
                    &[pane_id],
                )
                .is_empty()
        {
            self.gate_close_with_policy(
                PendingClose::Pane(pane_id),
                vec![pane_id],
                has_running,
                host_confirm,
                window,
                cx,
            );
            return;
        }
        if host_confirm {
            self.set_pending_close(PendingClose::Pane(pane_id), cx);
            cx.notify();
            return;
        }
        self.force_close_pane(pane_id, window, cx);
    }

    fn record_closed_tab(
        &mut self,
        pane_id: PaneId,
        custom_title: Option<String>,
        group_id: Option<super::TabGroupId>,
    ) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        if session.is_virtual() {
            return;
        }
        let (protection_override, protection_origin_hint, was_effectively_protected) = self
            .tabs
            .iter()
            .enumerate()
            .find(|(_, t)| t.root.contains(pane_id))
            .map(|(idx, t)| {
                (
                    t.protection_override,
                    t.protection_origin_hint,
                    self.tab_protection(idx).protected,
                )
            })
            .unwrap_or((
                edda::protection::ProtectionOverride::Inherit,
                edda::protection::ProtectionOrigin::None,
                false,
            ));
        let cwd = session
            .current_cwd()
            .filter(|p| p.is_dir())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        let wsl_cwd = session.wsl_linux_cwd();
        self.closed_tabs.push(ClosedTabRecord {
            group_id,
            cwd,
            wsl_cwd,
            custom_title,
            profile: session.profile.clone(),
            protection_override,
            protection_origin_hint,
            was_effectively_protected,
        });
        if self.closed_tabs.len() > 16 {
            self.closed_tabs.remove(0);
        }
    }

    /// Reopens the most recently closed tab in its previous working directory (`Ctrl+Shift+U`).
    pub fn reopen_closed_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
        let (rec_opt, skipped) = pop_reopenable_tab(&mut self.closed_tabs, &self.config.profiles);
        let Some(rec) = rec_opt else {
            if let Some(id) = skipped {
                self.show_toast(format!("Unknown profile: {id}"), cx);
            }
            return;
        };
        self.prepare_profiles(
            rec.profile.clone(),
            window,
            cx,
            move |app, window, cx, prepared| {
                let dir = if rec.cwd.is_dir() {
                    rec.cwd.clone()
                } else {
                    app.active_cwd()
                };
                let mut req = match app.build_configured_launch_request(
                    &dir,
                    rec.wsl_cwd.clone(),
                    None,
                    rec.profile.as_deref().map(|id| (id, prepared)),
                    false,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        app.closed_tabs.push(rec);
                        app.show_toast(err.into_message(), cx);
                        return;
                    }
                };
                let target = req.target.clone();
                req.group_name = rec
                    .group_id
                    .and_then(|id| app.tab_group(id))
                    .map(|g| g.name.clone());
                let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
                let sync_done_cb = std::rc::Rc::clone(&sync_done);
                app.launch_supervised_pty_interactive(req, cx, move |app, res, cx| match res {
                    Ok(pane) => {
                        sync_done_cb.set(true);
                        app.push_pane_tab(pane);
                        let mut tab_idx = app.active_tab;
                        app.tabs[tab_idx].custom_title = rec.custom_title;
                        let dest_group = rec
                            .group_id
                            .filter(|id| app.tab_group(*id).is_some())
                            .or_else(|| {
                                rec.profile.as_deref().and_then(|id| app.profile_group(id))
                            });
                        if let Some(group) = dest_group {
                            app.assign_tab_to_group(tab_idx, Some(group), cx);
                            tab_idx = app.active_tab;
                        }
                        let dest_group_default = dest_group
                            .and_then(|gid| app.tab_group(gid))
                            .is_some_and(|g| g.default_protected);
                        let (ov, hint) = edda::protection::reopen_protection_for_destination(
                            rec.protection_override,
                            rec.protection_origin_hint,
                            rec.was_effectively_protected,
                            dest_group_default,
                        );
                        let old_eff = app.tab_protection(tab_idx);
                        if let Some(tab) = app.tabs.get_mut(tab_idx) {
                            tab.protection_override = ov;
                            tab.protection_origin_hint = hint;
                        }
                        let new_eff = app.tab_protection(tab_idx);
                        if new_eff != old_eff {
                            app.emit_tab_protection_changed(tab_idx, old_eff, new_eff);
                        }
                        app.sync_tab_panes_daemon_protection(tab_idx);
                        app.on_protection_topology_changed(cx);
                        app.bump_layout_version();
                        app.ensure_cursor_blink_task(cx);
                        app.sync_titlebar(cx);
                        cx.notify();
                    }
                    Err(LaunchPtyError::NeedsConfirmation {
                        request,
                        verdict,
                        program,
                    }) => {
                        app.enqueue_spawn_confirmation(
                            *request,
                            *verdict,
                            program,
                            edda::security_runtime::PendingSpawnRequest {
                                cwd: dir,
                                wsl_cwd: rec.wsl_cwd,
                                command: None,
                                profile: rec.profile,
                                group_id: rec.group_id,
                                use_profile_dir: false,
                                target,
                                title: rec.custom_title,
                            },
                            SpawnPlacement::NewTab,
                            cx,
                        );
                    }
                    Err(LaunchPtyError::Failed(error)) => {
                        app.closed_tabs.push(rec);
                        app.show_toast(error, cx);
                    }
                });
                if sync_done.get() {
                    app.commit_layout_change(window, cx);
                }
            },
        );
    }

    /// Detaches a split pane into its own standalone tab right after the current tab.
    pub fn detach_pane_to_tab(&mut self, pane_id: PaneId, window: &Window, cx: &mut Context<Self>) {
        if !can_detach_pane_to_tab(&self.tmux_pane_map, pane_id) {
            return;
        }
        let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains(pane_id)) else {
            return;
        };
        if self.tabs[tab_idx].root.leaf_count() <= 1 {
            return;
        }
        let old_tab = self.tabs.remove(tab_idx);
        let Some(new_root) = old_tab.root.remove(pane_id) else {
            return;
        };
        let next_focus = if old_tab.focused_pane == pane_id {
            new_root.first_leaf()
        } else {
            old_tab.focused_pane
        };
        let has_splits = matches!(new_root, PaneNode::Split { .. });
        let old_group_default = old_tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let source_effective = edda::protection::resolve_protection(
            old_tab.protection_override,
            old_tab.protection_origin_hint,
            old_group_default,
        );
        let (det_ov, det_hint) = edda::protection::detach_protection_for_destination(
            source_effective,
            old_group_default,
        );
        self.tabs.insert(
            tab_idx,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: old_tab.id,
                root: new_root,
                focused_pane: next_focus,
                zoomed: old_tab.zoomed && has_splits,
                is_working: old_tab.is_working,
                title_activity: old_tab.title_activity,
                needs_attention: old_tab.needs_attention,
                progress: old_tab.progress,
                custom_title: old_tab.custom_title,
                active_process: None,
                group_id: old_tab.group_id,
                protection_override: old_tab.protection_override,
                protection_origin_hint: old_tab.protection_origin_hint,
            },
        );
        let new_tab_id = self.alloc_id();
        let insert_at = (tab_idx + 1).min(self.tabs.len());
        self.tabs.insert(
            insert_at,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: new_tab_id,
                root: PaneNode::Leaf(pane_id),
                focused_pane: pane_id,
                zoomed: false,
                is_working: false,
                title_activity: Default::default(),
                needs_attention: false,
                progress: None,
                custom_title: None,
                active_process: None,
                group_id: old_tab.group_id,
                protection_override: det_ov,
                protection_origin_hint: det_hint,
            },
        );
        self.active_tab = insert_at;
        self.sync_tab_panes_daemon_protection(insert_at);
        self.bump_protection_epoch();
        self.refresh_visible_snapshots();
        self.commit_layout_change(window, cx);
    }

    pub(super) fn force_close_pane(
        &mut self,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.force_close_pane_core(pane_id, Some(window), cx);
    }

    pub(super) fn force_close_pane_core(
        &mut self,
        pane_id: PaneId,
        mut window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.tmux_gateways.contains_key(&pane_id) {
            self.send_tmux_cmd(pane_id, "detach-client\n", TmuxPendingCmd::Ignore);
            self.teardown_tmux_gateway(pane_id, None, cx);
        }
        if let Some(tab) = self.tabs.iter().find(|t| t.root.contains(pane_id))
            && tab.root.leaf_count() == 1
        {
            let title = tab.custom_title.clone();
            self.record_closed_tab(pane_id, title, tab.group_id);
        }
        self.cleanup_pane(pane_id);

        let Some(outcome) = detach_pane_from_tabs(
            pane_id,
            &mut self.tabs,
            &mut self.active_tab,
            &mut self.tmux_gateways,
        ) else {
            return;
        };

        self.bump_protection_epoch();
        match outcome {
            PaneCloseOutcome::SplitUpdated {
                tab_idx,
                focused_changed,
            } => {
                self.prune_stale_context_menu();
                if self
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| !self.panes.contains_key(&f.pane_id))
                {
                    self.retarget_live_filter(cx);
                }
                if focused_changed && tab_idx == self.active_tab && self.search.is_some() {
                    self.refresh_search(cx);
                }
                if let Some(win) = window.as_deref_mut() {
                    self.commit_layout_change(win, cx);
                } else {
                    self.needs_focus_on_render |= focused_changed && tab_idx == self.active_tab;
                    self.bump_layout_version();
                    self.ensure_cursor_blink_task(cx);
                    self.sync_titlebar(cx);
                    cx.notify();
                }
            }
            PaneCloseOutcome::TabRemoved { removed_active } => {
                self.finalize_after_tab_removal_core(removed_active, window, cx);
                if self
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| !self.panes.contains_key(&f.pane_id))
                {
                    self.retarget_live_filter(cx);
                }
            }
        }
    }

    pub fn close_tab(&mut self, tab_idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let tab_id = self.tabs[tab_idx].id;
        let tab_protected = self.tab_protection(tab_idx).protected;
        let mut check = crate::platform::close_child_check();
        let mut has_active = false;
        let mut pane_ids = Vec::new();
        self.tabs[tab_idx].root.for_each_leaf(&mut |id| {
            pane_ids.push(id);
            if !has_active
                && self
                    .panes
                    .get(&id)
                    .is_some_and(|s| s.has_running_job_with(&mut check))
            {
                has_active = true;
            }
        });
        let host_confirm = has_active
            && (self.config.window.confirm_close_running
                || (self.config.security.confirm_close_protected_running && tab_protected));
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeClose)
            || self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeClose)
            || !self
                .collect_scoped_policy_rules(
                    edda::execution::ExecutionHookKind::BeforeClose,
                    &pane_ids,
                )
                .is_empty()
        {
            self.gate_close_with_policy(
                PendingClose::Tab(tab_id),
                pane_ids,
                has_active,
                host_confirm,
                window,
                cx,
            );
            return;
        }
        if host_confirm {
            self.set_pending_close(PendingClose::Tab(tab_id), cx);
            cx.notify();
            return;
        }
        self.force_close_tab(tab_idx, window, cx);
    }

    pub(super) fn force_close_tab(
        &mut self,
        tab_idx: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let focused_pid = self.tabs[tab_idx].focused_pane;
        let title = self.tabs[tab_idx].custom_title.clone();
        self.record_closed_tab(focused_pid, title, self.tabs[tab_idx].group_id);
        let Some((removed, active_id, removed_active)) =
            remove_tab_for_close(&mut self.tabs, &mut self.active_tab, tab_idx)
        else {
            return;
        };
        let mut gw_panes = Vec::new();
        removed.root.for_each_leaf(&mut |id| {
            if self.tmux_gateways.contains_key(&id) {
                gw_panes.push(id);
            }
        });
        for gw_id in gw_panes {
            if self.panes.get(&gw_id).is_some_and(|s| !s.is_exited()) {
                self.send_tmux_cmd(gw_id, "detach-client\n", TmuxPendingCmd::Ignore);
            }
        }
        for gw in self.tmux_gateways.values_mut() {
            gw.window_to_tab_id.retain(|_, &mut tid| tid != removed.id);
        }
        self.cleanup_tab_panes(&removed);
        self.bump_protection_epoch();
        let removed_active = reconcile_active_tab_after_close(
            &self.tabs,
            &mut self.active_tab,
            active_id,
            removed_active,
        );
        self.finalize_after_tab_removal(removed_active, window, cx);
    }

    fn jobs_ending_on_close(&self) -> Vec<PaneId> {
        let mut check = crate::platform::close_child_check();
        let mut jobs = Vec::new();
        for (idx, tab) in self.tabs.iter().enumerate() {
            let needs_check = self.config.window.confirm_close_running
                || (self.config.security.confirm_close_protected_running
                    && self.tab_protection(idx).protected);
            if !needs_check {
                continue;
            }
            let keep = self.config.window.persist_sessions.keeps(tab.keep_alive);
            tab.root.for_each_leaf(&mut |id| {
                if let Some(session) = self.panes.get(&id)
                    && !(keep && session.daemon_pane_id().is_some())
                    && session.has_running_job_with(&mut check)
                {
                    jobs.push(id);
                }
            });
        }
        jobs
    }

    /// Both the native close request and the custom titlebar use this gate.
    pub(crate) fn prepare_window_close(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.pending_close.is_some() {
            return false;
        }
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeClose)
            || self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeClose)
            || !self
                .collect_scoped_policy_rules(
                    edda::execution::ExecutionHookKind::BeforeClose,
                    &self.panes.keys().copied().collect::<Vec<_>>(),
                )
                .is_empty()
        {
            let mut check = crate::platform::close_child_check();
            let mut all_panes = Vec::new();
            let mut any_running = false;
            for tab in &self.tabs {
                tab.root.for_each_leaf(&mut |id| {
                    all_panes.push(id);
                    if !any_running
                        && self
                            .panes
                            .get(&id)
                            .is_some_and(|s| s.has_running_job_with(&mut check))
                    {
                        any_running = true;
                    }
                });
            }
            if !all_panes.is_empty() {
                let jobs = self.jobs_ending_on_close();
                let host_confirm = (self.config.window.confirm_close_running
                    || self.config.security.confirm_close_protected_running)
                    && !jobs.is_empty();
                let pending = if jobs.is_empty() {
                    PendingClose::Window(all_panes.clone())
                } else {
                    PendingClose::Window(jobs)
                };
                window.focus(&self.focus, cx);
                self.gate_close_with_policy(
                    pending,
                    all_panes,
                    any_running,
                    host_confirm,
                    window,
                    cx,
                );
                return false;
            }
        }
        if (self.config.window.confirm_close_running
            || self.config.security.confirm_close_protected_running)
            && let jobs = self.jobs_ending_on_close()
            && !jobs.is_empty()
        {
            window.focus(&self.focus, cx);
            self.set_pending_close(PendingClose::Window(jobs), cx);
            cx.notify();
            return false;
        }
        self.emit_window_closed_plugin_event();
        self.save_before_close(window);
        true
    }

    pub(super) fn save_before_close(&self, window: &Window) {
        // The viewport can cover the entire monitor. Persist the floating size instead.
        let bounds = window.window_bounds();
        if !matches!(bounds, gpui::WindowBounds::Windowed(_)) || !window.is_maximized() {
            let size = bounds.get_bounds().size;
            crate::config::EddaConfig::save_window_size(size.width.into(), size.height.into());
        }
        self.save_workspace_session();
    }

    pub(crate) fn confirm_pending_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((pending, _)) = self.pending_close.take() else {
            return;
        };
        let elapsed_ms = self
            .pending_close_opened_at()
            .map(|opened| opened.elapsed().as_millis() as u64);
        self.pending_close_opened_at = None;
        let reval_state = self.pending_close_revalidation.take();
        let pane_ids = self.pending_close_pane_ids(&pending);
        let first_pane = match &pending {
            PendingClose::Pane(id) => Some(*id),
            PendingClose::Window(panes) => panes.first().copied(),
            PendingClose::Detached(_) => None,
            PendingClose::Tab(id) => Tab::index_by_id(&self.tabs, *id)
                .and_then(|idx| self.tabs.get(idx).map(|t| t.focused_pane)),
            PendingClose::Group(_) => self.active_pane_id(),
        };
        if let Some((exec_req, exec_verdict, reval)) = reval_state {
            let now = std::time::Instant::now();
            let current_digest_legacy = self.current_target_digest(&pane_ids);
            let current_scope_digest =
                if pane_ids.is_empty() && exec_req.context.scope_target_digest.scope_count == 0 {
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
            let current_epoch = self.current_policy_epoch();
            let current_policy_hash = self.resolved_config_policy_hash();
            let current_protected = pane_ids
                .iter()
                .any(|&pid| self.pane_protection(pid).protected);
            if let Err(err) = reval.validate_at(
                current_epoch,
                &current_scope_digest,
                &reval.payload_hash,
                &current_policy_hash,
                current_protected,
                now,
            ) {
                let err_msg = err.to_string();
                self.pending_close_protection = None;
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationRejected,
                    (
                        Some(edda::execution::ExecutionHookKind::BeforeClose),
                        Some(edda::execution::ExecutionAction::CloseSession),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    first_pane,
                    Some(exec_verdict.coverage_at_eval),
                    Some("pending_close".to_owned()),
                    Some(err_msg.clone()),
                );
                self.show_toast(format!("Close confirmation invalidated: {err_msg}"), cx);
                cx.notify();
                return;
            }
            let host_id = edda::execution::HostApplicationId::new("edda");
            let token = match self.execution_coordinator.issue_authorization_token(
                &exec_req,
                &exec_verdict,
                super::state::PendingProtectionConfirm::default_ttl(),
            ) {
                Ok(t) => t,
                Err(err) => {
                    self.pending_close_protection = None;
                    self.record_audit_event(
                        edda::audit::AuditEventKind::AuthorizationRejected,
                        (
                            Some(edda::execution::ExecutionHookKind::BeforeClose),
                            Some(edda::execution::ExecutionAction::CloseSession),
                            Some(edda::execution::ExecutionDecision::Deny),
                        ),
                        first_pane,
                        Some(exec_verdict.coverage_at_eval),
                        Some("pending_close".to_owned()),
                        Some(err.to_string()),
                    );
                    self.show_toast(format!("Close authorization failed: {err}"), cx);
                    cx.notify();
                    return;
                }
            };
            let binding = edda::execution::AuthorizationBinding {
                host_app_id: &host_id,
                action: exec_req.action,
                session_id: &exec_req.session_id,
                actor_id: &exec_req.actor.id,
                scope_target_digest: &current_scope_digest,
                payload_hash: &reval.payload_hash,
                policy_hash: &current_policy_hash,
                protection_protected: current_protected,
            };
            if let Err(err) = token.consume(&binding) {
                token.revoke();
                self.pending_close_protection = None;
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationRejected,
                    (
                        Some(edda::execution::ExecutionHookKind::BeforeClose),
                        Some(edda::execution::ExecutionAction::CloseSession),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    first_pane,
                    Some(exec_verdict.coverage_at_eval),
                    Some("pending_close".to_owned()),
                    Some(err.to_string()),
                );
                self.show_toast(format!("Close confirmation invalidated: {err}"), cx);
                cx.notify();
                return;
            }
            self.record_audit_event(
                edda::audit::AuditEventKind::AuthorizationConsumed,
                (
                    Some(edda::execution::ExecutionHookKind::BeforeClose),
                    Some(edda::execution::ExecutionAction::CloseSession),
                    Some(edda::execution::ExecutionDecision::Allow),
                ),
                first_pane,
                Some(exec_verdict.coverage_at_eval),
                Some("pending_close".to_owned()),
                elapsed_ms.map(|ms| format!("confirmed in {ms}ms")),
            );
        }
        self.emit_after_action(
            edda::execution::ExecutionAction::CloseSession,
            first_pane,
            "pending_close_confirmed",
        );
        if let Some(info) = self.pending_close_protection_info()
            && info.any_protected
        {
            self.record_agent_audit(
                None,
                "close_protected",
                format!(
                    "{} protected tab(s) ({:?})",
                    info.protected_tab_count, info.primary_origin
                ),
            );
        }
        self.pending_close_protection = None;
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PaneCloseOutcome {
    SplitUpdated {
        tab_idx: usize,
        focused_changed: bool,
    },
    TabRemoved {
        removed_active: bool,
    },
}

pub(super) fn detach_pane_from_tabs(
    pane_id: PaneId,
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    tmux_gateways: &mut HashMap<PaneId, super::TmuxGatewayState>,
) -> Option<PaneCloseOutcome> {
    let tab_idx = tabs.iter().position(|t| t.root.contains(pane_id))?;
    let old_tab = tabs.remove(tab_idx);
    if let Some(new_root) = old_tab.root.remove(pane_id) {
        let focused_changed = old_tab.focused_pane == pane_id;
        let next_focus = if focused_changed {
            new_root.first_leaf()
        } else {
            old_tab.focused_pane
        };
        let has_splits = matches!(new_root, PaneNode::Split { .. });
        tabs.insert(
            tab_idx,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: old_tab.id,
                root: new_root,
                focused_pane: next_focus,
                zoomed: old_tab.zoomed && has_splits,
                is_working: old_tab.is_working,
                title_activity: old_tab.title_activity,
                needs_attention: old_tab.needs_attention,
                progress: old_tab.progress,
                custom_title: old_tab.custom_title,
                active_process: None,
                group_id: old_tab.group_id,
                protection_override: old_tab.protection_override,
                protection_origin_hint: old_tab.protection_origin_hint,
            },
        );
        Some(PaneCloseOutcome::SplitUpdated {
            tab_idx,
            focused_changed,
        })
    } else {
        for gw in tmux_gateways.values_mut() {
            gw.window_to_tab_id.retain(|_, &mut tid| tid != old_tab.id);
        }
        let removed_active = tab_idx == *active_tab;
        if tab_idx < *active_tab {
            *active_tab -= 1;
        }
        Some(PaneCloseOutcome::TabRemoved { removed_active })
    }
}

pub(super) fn can_detach_pane_to_tab(
    tmux_pane_map: &HashMap<PaneId, (PaneId, u64)>,
    pane_id: PaneId,
) -> bool {
    !tmux_pane_map.contains_key(&pane_id)
}

pub(super) fn remove_tab_for_close(
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    tab_idx: usize,
) -> Option<(Tab, Option<u64>, bool)> {
    if tab_idx >= tabs.len() {
        return None;
    }
    let active_id = tabs.get(*active_tab).map(|t| t.id);
    let removed_active = tab_idx == *active_tab;
    let removed = tabs.remove(tab_idx);
    if tab_idx < *active_tab {
        *active_tab -= 1;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    Some((removed, active_id, removed_active))
}

pub(super) fn reconcile_active_tab_after_close(
    tabs: &[Tab],
    active_tab: &mut usize,
    active_id: Option<u64>,
    removed_active: bool,
) -> bool {
    let still_removed =
        removed_active || active_id.is_some_and(|aid| Tab::index_by_id(tabs, aid).is_none());
    if let Some(aid) = active_id
        && let Some(pos) = Tab::index_by_id(tabs, aid)
    {
        *active_tab = pos;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    still_removed
}
