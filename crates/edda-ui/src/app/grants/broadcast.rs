use super::*;

impl EddaApp {
    pub(in crate::app) fn confirm_broadcast(
        &mut self,
        mode: Option<BroadcastMode>,
        targets: Vec<PaneId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let mut profiles = targets.iter().map(|&id| self.profile_of(id));
        let mixed = profiles
            .next()
            .is_some_and(|first| profiles.any(|p| p != first));
        if self.broadcast_guard.check(mode, targets, mixed) {
            return true;
        }
        self.show_toast(self.profile_warning(), cx);
        false
    }

    pub(super) fn set_broadcast(&mut self, mode: BroadcastMode, cx: &mut Context<Self>) {
        self.broadcast_protected_opt_in = None;
        let all_mode_panes: Vec<PaneId> = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id))
            .collect();
        let skipped_protected = if self.config.security.exclude_protected_from_broadcast {
            all_mode_panes
                .iter()
                .filter(|&&id| self.pane_protection(id).protected)
                .count()
        } else {
            0
        };
        let targets: Vec<PaneId> = all_mode_panes
            .into_iter()
            .filter(|&id| {
                !(self.config.security.exclude_protected_from_broadcast
                    && self.pane_protection(id).protected)
            })
            .collect();
        if mode != BroadcastMode::Off && targets.is_empty() && skipped_protected > 0 {
            self.request_broadcast_protected_opt_in(mode, cx);
            return;
        }
        if mode != BroadcastMode::Off
            && (targets.iter().any(|&id| self.pane_protection(id).protected)
                || self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeBroadcast))
        {
            self.gate_broadcast_mode_enable(mode, targets, skipped_protected, false, cx);
            return;
        }
        self.apply_confirmed_broadcast_mode(mode, targets, skipped_protected, cx);
    }

    pub(crate) fn apply_confirmed_broadcast_mode(
        &mut self,
        mode: BroadcastMode,
        targets: Vec<PaneId>,
        skipped_protected: usize,
        cx: &mut Context<Self>,
    ) {
        if self.confirm_broadcast(Some(mode), targets, cx) {
            self.broadcast = mode;
            if skipped_protected > 0 && mode != BroadcastMode::Off {
                let msg = if self.language() == crate::i18n::Language::Es {
                    format!("Difusión activa · {skipped_protected} protegidas excluidas")
                } else {
                    format!("Broadcast active · {skipped_protected} protected excluded")
                };
                self.show_toast(msg, cx);
            }
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub(super) fn gate_broadcast_mode_enable(
        &mut self,
        mode: BroadcastMode,
        targets: Vec<PaneId>,
        skipped_protected: usize,
        is_protected_opt_in: bool,
        cx: &mut Context<Self>,
    ) {
        let protected_panes: Vec<PaneId> = targets
            .iter()
            .copied()
            .filter(|&id| self.pane_protection(id).protected)
            .collect();
        let target_digest = self.current_target_digest(&targets);
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(b"");
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeBroadcast,
            source: edda::policy::WriteSource::Broadcast,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&targets),
            payload_hash: payload_hash.clone(),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: is_protected_opt_in,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeBroadcast) {
            let sync_verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.apply_broadcast_enable_verdict(
                    sync_verdict,
                    BroadcastEnableCtx {
                        mode,
                        targets,
                        protected_panes,
                        skipped_protected,
                        is_protected_opt_in,
                    },
                    cx,
                );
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
                    if app.current_target_digest(&targets) != verdict.target_digest {
                        let msg = if app.language() == crate::i18n::Language::Es {
                            "Los destinatarios protegidos cambiaron; difusión cancelada"
                        } else {
                            "Protected targets changed; broadcast cancelled"
                        };
                        app.show_toast(msg.to_owned(), cx);
                        return;
                    }
                    app.apply_broadcast_enable_verdict(
                        verdict,
                        BroadcastEnableCtx {
                            mode,
                            targets,
                            protected_panes,
                            skipped_protected,
                            is_protected_opt_in,
                        },
                        cx,
                    );
                });
            })
            .detach();
            return;
        }
        let verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
        self.apply_broadcast_enable_verdict(
            verdict,
            BroadcastEnableCtx {
                mode,
                targets,
                protected_panes,
                skipped_protected,
                is_protected_opt_in,
            },
            cx,
        );
    }

    fn apply_broadcast_enable_verdict(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        ctx: BroadcastEnableCtx,
        cx: &mut Context<Self>,
    ) {
        let BroadcastEnableCtx {
            mode,
            targets,
            protected_panes,
            skipped_protected,
            is_protected_opt_in,
        } = ctx;
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny && !is_protected_opt_in {
            self.show_toast(
                verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Broadcast denied by policy".to_owned()),
                cx,
            );
            return;
        }
        let plugin_denied = verdict.reasons.iter().any(|r| {
            r.decision == edda::policy::PolicyDecisionKind::Deny && r.source_label != "host"
        });
        if plugin_denied
            || (!is_protected_opt_in && verdict.decision == edda::policy::PolicyDecisionKind::Deny)
        {
            self.show_toast(
                verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Broadcast to protected targets denied".to_owned()),
                cx,
            );
            return;
        }
        let needs_confirm = !protected_panes.is_empty()
            && (is_protected_opt_in
                || self.config.security.require_broadcast_reconfirm
                || verdict.decision == edda::policy::PolicyDecisionKind::Confirm);
        if needs_confirm || verdict.decision == edda::policy::PolicyDecisionKind::Confirm {
            let protected_targets: Vec<_> = protected_panes
                .iter()
                .map(|&id| (id, self.pane_protection(id).origin))
                .collect();
            let target_digest = self.current_target_digest(&protected_panes);
            let token = edda::policy::ConfirmationToken::issue(
                target_digest.clone(),
                verdict.payload_hash,
                std::time::Duration::from_secs(120),
            );
            let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&protected_panes) else {
                self.show_toast("Confirmation already open in another window".to_owned(), cx);
                return;
            };
            let now = std::time::Instant::now();
            let first_pane = protected_panes.first().copied();
            let coverage = self
                .pane_execution_coverage(first_pane, edda::execution::CoverageDomain::CommandExec);
            let pending = crate::app::PendingProtectionConfirm {
                kind: crate::app::PendingProtectionKind::BroadcastOptIn,
                title: if self.language() == crate::i18n::Language::Es {
                    "Incluir pestañas protegidas en difusión".to_owned()
                } else {
                    "Include protected tabs in broadcast".to_owned()
                },
                summary: if self.language() == crate::i18n::Language::Es {
                    format!(
                        "{} panel(es) protegido(s) recibirán la difusión.",
                        protected_panes.len()
                    )
                } else {
                    format!(
                        "{} protected pane(s) will receive broadcast input.",
                        protected_panes.len()
                    )
                },
                reasons: verdict.reasons.iter().map(|r| r.reason.clone()).collect(),
                policy_reasons: verdict.reasons,
                line_count: 0,
                byte_len: 0,
                has_control_chars: false,
                preview: String::new(),
                target_panes: protected_panes.clone(),
                protected_targets,
                target_digest,
                token: Some(token),
                action: crate::app::PendingProtectionAction::EnableBroadcastProtected {
                    mode,
                    protected_panes: protected_panes.clone(),
                },
                session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                actor_display: "Human User (Broadcast)".to_owned(),
                coverage,
                expires_at: now + crate::app::PendingProtectionConfirm::default_ttl(),
                opened_at: now,
                confirm_focused: false,
                human_token: None,
                daemon_confirm_key: daemon_confirm_key.clone(),
            };
            if self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeBroadcast)
            {
                let first_pane_id = first_pane;
                let panes_for_eval = protected_panes.clone();
                self.evaluate_execution_hook_async(
                    (
                        edda::execution::ExecutionHookKind::BeforeBroadcast,
                        edda::execution::ExecutionAction::Broadcast,
                        first_pane_id,
                        (
                            edda::identity::ExecutionIdentity::human_user(),
                            edda::execution::ExecutionOrigin::InteractiveUi,
                        ),
                    ),
                    (
                        Vec::new(),
                        Some("Include protected tabs in broadcast".to_owned()),
                    ),
                    cx,
                    move |app, exec_req, exec_verdict, cx| {
                        if exec_verdict.decision == edda::execution::ExecutionDecision::Deny {
                            app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                            app.show_toast("Broadcast denied by execution policy".to_owned(), cx);
                            return;
                        }
                        let (exec_req, exec_verdict) = if exec_verdict.decision
                            == edda::execution::ExecutionDecision::Confirm
                        {
                            (exec_req, exec_verdict)
                        } else {
                            match app.build_host_confirm_eval(
                                (
                                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                                    edda::execution::ExecutionAction::Broadcast,
                                ),
                                &panes_for_eval,
                                b"",
                                Some("Include protected tabs in broadcast"),
                                "host:broadcast_protected_opt_in",
                                "Confirm including protected panes in broadcast",
                            ) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                                    app.show_toast(err, cx);
                                    return;
                                }
                            }
                        };
                        app.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
                    },
                );
                return;
            }
            let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                (
                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                    edda::execution::ExecutionAction::Broadcast,
                ),
                &protected_panes,
                b"",
                Some("Include protected tabs in broadcast"),
                "host:broadcast_protected_opt_in",
                "Confirm including protected panes in broadcast",
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                    self.show_toast(err, cx);
                    return;
                }
            };
            self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            return;
        }
        self.apply_confirmed_broadcast_mode(mode, targets, skipped_protected, cx);
    }

    pub fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        let mode = if self.broadcast != BroadcastMode::Off {
            BroadcastMode::Off
        } else if let Some(group) = self
            .active_pane_id()
            .and_then(|id| self.pane_groups.get(&id))
        {
            BroadcastMode::Group(*group)
        } else {
            BroadcastMode::Tab
        };
        self.set_broadcast(mode, cx);
    }

    pub fn toggle_broadcast_all(&mut self, cx: &mut Context<Self>) {
        self.set_broadcast(
            if self.broadcast == BroadcastMode::All {
                BroadcastMode::Off
            } else {
                BroadcastMode::All
            },
            cx,
        );
    }

    pub fn disable_broadcast(&mut self, cx: &mut Context<Self>) {
        self.broadcast_guard = Default::default();
        self.broadcast_protected_opt_in = None;
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }
}
