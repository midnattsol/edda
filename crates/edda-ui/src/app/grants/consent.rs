use super::*;

impl EddaApp {
    pub fn request_broadcast_protected_opt_in(
        &mut self,
        mode: BroadcastMode,
        cx: &mut Context<Self>,
    ) {
        if mode == BroadcastMode::Off {
            self.disable_broadcast(cx);
            return;
        }
        let protected_panes: Vec<PaneId> = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id) && self.pane_protection(id).protected)
            .collect();
        if protected_panes.is_empty() {
            self.set_broadcast(mode, cx);
            return;
        }
        self.gate_broadcast_mode_enable(mode, protected_panes, 0, true, cx);
    }

    pub fn request_mc_broadcast_protected_opt_in(&mut self, cx: &mut Context<Self>) {
        let Some(mc) = self.mission_control.as_ref() else {
            return;
        };
        let (cards, _) =
            crate::ui::mission_control::collect_mission_cards_with_counts(self, mc, self.theme());
        let all_panes: Vec<PaneId> = cards.iter().map(|c| c.pane_id).collect();
        let protected_panes: Vec<PaneId> = all_panes
            .into_iter()
            .filter(|&id| self.pane_protection(id).protected)
            .collect();
        if protected_panes.is_empty() {
            return;
        }
        let target_digest = self.current_target_digest(&protected_panes);
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(b"");
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeBroadcast,
            source: edda::policy::WriteSource::Broadcast,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&protected_panes),
            payload_hash: payload_hash.clone(),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: true,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeBroadcast) {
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
                    if app.current_target_digest(&protected_panes) != verdict.target_digest {
                        return;
                    }
                    app.finish_mc_broadcast_opt_in(verdict, protected_panes, cx);
                });
            })
            .detach();
            return;
        }
        let verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
        self.finish_mc_broadcast_opt_in(verdict, protected_panes, cx);
    }

    fn finish_mc_broadcast_opt_in(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        protected_panes: Vec<PaneId>,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == crate::i18n::Language::Es;
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny {
            self.show_toast(
                verdict
                    .reasons
                    .first()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .unwrap_or_else(|| {
                        if is_es {
                            "Difusión a destinos protegidos denegada".to_owned()
                        } else {
                            "Broadcast to protected targets denied".to_owned()
                        }
                    }),
                cx,
            );
            return;
        }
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
        let coverage =
            self.pane_execution_coverage(first_pane, edda::execution::CoverageDomain::CommandExec);
        let pending = crate::app::PendingProtectionConfirm {
            kind: crate::app::PendingProtectionKind::BroadcastOptIn,
            title: if is_es {
                "Incluir pestañas protegidas en difusión de Mission Control".to_owned()
            } else {
                "Include protected tabs in Mission Control broadcast".to_owned()
            },
            summary: if is_es {
                format!(
                    "{} panel(es) protegido(s) recibirán la difusión.",
                    protected_panes.len()
                )
            } else {
                format!(
                    "{} protected pane(s) will receive Mission Control broadcast.",
                    protected_panes.len()
                )
            },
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
            target_panes: protected_panes.clone(),
            protected_targets,
            target_digest,
            token: Some(token),
            action: crate::app::PendingProtectionAction::EnableMcBroadcastProtected {
                protected_panes: protected_panes.clone(),
            },
            session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
            actor_display: "Human User (Mission Control)".to_owned(),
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
            let panes_for_eval = protected_panes.clone();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                    edda::execution::ExecutionAction::Broadcast,
                    first_pane,
                    (
                        edda::identity::ExecutionIdentity::human_user(),
                        edda::execution::ExecutionOrigin::InteractiveUi,
                    ),
                ),
                (
                    Vec::new(),
                    Some("Include protected tabs in Mission Control broadcast".to_owned()),
                ),
                cx,
                move |app, exec_req, exec_verdict, cx| {
                    if exec_verdict.decision == edda::execution::ExecutionDecision::Deny {
                        app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                        app.show_toast("Broadcast denied by execution policy".to_owned(), cx);
                        return;
                    }
                    let (exec_req, exec_verdict) =
                        if exec_verdict.decision == edda::execution::ExecutionDecision::Confirm {
                            (exec_req, exec_verdict)
                        } else {
                            match app.build_host_confirm_eval(
                                (
                                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                                    edda::execution::ExecutionAction::Broadcast,
                                ),
                                &panes_for_eval,
                                b"",
                                Some("Include protected tabs in Mission Control broadcast"),
                                "host:mc_broadcast_protected_opt_in",
                                "Confirm including protected panes in Mission Control broadcast",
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
            Some("Include protected tabs in Mission Control broadcast"),
            "host:mc_broadcast_protected_opt_in",
            "Confirm including protected panes in Mission Control broadcast",
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                self.show_toast(err, cx);
                return;
            }
        };
        self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
    }

    pub fn revoke_mc_broadcast_protected_opt_in(&mut self, cx: &mut Context<Self>) {
        self.mc_broadcast_protected_opt_in = None;
        if let Some(mc) = self.mission_control.as_mut() {
            let protected: std::collections::HashSet<PaneId> = mc
                .broadcast_targets
                .iter()
                .copied()
                .filter(|&id| {
                    self.config.security.exclude_protected_from_broadcast
                        && self.tabs.iter().any(|t| {
                            t.root.contains(id) && {
                                let group_default = t
                                    .group_id
                                    .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid))
                                    .is_some_and(|g| g.default_protected);
                                edda::protection::resolve_protection(
                                    t.protection_override,
                                    t.protection_origin_hint,
                                    group_default,
                                )
                                .protected
                            }
                        })
                })
                .collect();
            mc.broadcast_targets.retain(|id| !protected.contains(id));
        }
        cx.notify();
    }
}
