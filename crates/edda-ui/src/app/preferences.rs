use super::*;

impl EddaApp {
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
                            app.ui_strings().update_confirm.to_owned(),
                            app.ui_strings().update_confirm_reason.to_owned(),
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
                        self.ui_strings().reload_confirm.to_owned(),
                        self.ui_strings().reload_confirm_reason.to_owned(),
                        "config.toml".to_owned(),
                        Vec::new(),
                    ),
                    PendingOperationKind::PolicyReload,
                    cx,
                );
                return;
            }
            edda::execution::ExecutionDecision::Deny => {
                self.show_toast(self.ui_strings().reload_denied.to_owned(), cx);
                return;
            }
        }
        self.apply_reloaded_config(cx);
        window.set_background_appearance(self.config.window.background_appearance());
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
        self.theme().sync_terminal_palette(&self.terminal_palette);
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
        if self.config.window.restore_session && !cfg.window.restore_session {
            self.clear_workspace_checkpoint();
        }
        self.config = cfg;
        self.sync_event_access(None);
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
}
