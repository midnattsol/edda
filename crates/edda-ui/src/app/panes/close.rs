use super::*;

impl EddaApp {
    pub(in crate::app) fn force_close_pane(
        &mut self,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.force_close_pane_core(pane_id, Some(window), cx);
    }

    pub(in crate::app) fn force_close_pane_core(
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

    pub(in crate::app) fn force_close_tab(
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

    pub(super) fn jobs_ending_on_close(&self) -> Vec<PaneId> {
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

    pub(in crate::app) fn save_before_close(&self, window: &Window) {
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
                self.show_toast(
                    format!("{} · {err_msg}", self.ui_strings().close_invalid),
                    cx,
                );
                cx.notify();
                return;
            }
            let host_id = edda::execution::HostApplicationId::new("edda");
            let token = match self.execution_coordinator.issue_authorization_token(
                &exec_req,
                &exec_verdict,
                crate::app::state::PendingProtectionConfirm::default_ttl(),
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
                    self.show_toast(
                        format!("{} · {err}", self.ui_strings().close_auth_failed),
                        cx,
                    );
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
                self.show_toast(format!("{} · {err}", self.ui_strings().close_invalid), cx);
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
