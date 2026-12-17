use super::*;

impl EddaApp {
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

    pub(super) fn execute_pending_close_direct(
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
}
