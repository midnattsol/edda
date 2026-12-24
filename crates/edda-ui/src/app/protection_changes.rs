use super::*;

impl EddaApp {
    pub(super) fn apply_scoped_gate(
        &self,
        mut verdict: edda::policy::PolicyVerdict,
        panes: &[PaneId],
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
    ) -> edda::policy::PolicyVerdict {
        let rules = self.collect_scoped_policy_rules(hook, panes);
        let policies = self.coverage_for_panes(panes);
        if rules.is_empty() && policies.is_empty() {
            return verdict;
        }
        let mut req = self.build_execution_request_for_panes(
            hook,
            action,
            panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            b"",
            None,
        );
        req.payload_hash.clone_from(&verdict.payload_hash);
        let scoped = self
            .execution_coordinator
            .evaluate(&req, &policies, &rules, None);
        verdict.decision = verdict.decision.max(scoped.decision.into());
        verdict.host_decision = verdict.host_decision.max(scoped.host_decision.into());
        verdict.blocked_by_host |= scoped.blocked_by_host_mandatory;
        verdict.reasons.extend(scoped.reasons);
        verdict
    }

    pub(crate) fn gate_protection_downgrade(
        &mut self,
        panes: Vec<PaneId>,
        from_protected: bool,
        to_protected: bool,
        change: ProtectionChangeAction,
        cx: &mut Context<Self>,
    ) {
        if !from_protected || to_protected {
            self.apply_protection_change_action(change, cx);
            return;
        }
        let target_digest = self.current_target_digest(&panes);
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeProtectionChange,
            source: edda::policy::WriteSource::InteractiveKeyboard,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&panes),
            payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(b""),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process: panes.iter().any(|pid| {
                self.panes
                    .get(pid)
                    .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()))
            }),
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: Some(edda::policy::ProtectionChangeContext::new(
                from_protected,
                to_protected,
            )),
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        let sync_verdict = self.apply_scoped_gate(
            edda::policy::PolicyEngine::evaluate_sync(&req, &settings),
            &panes,
            edda::execution::ExecutionHookKind::BeforeProtectionChange,
            edda::execution::ExecutionAction::ProtectionChange,
        );
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeProtectionChange) {
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.finish_protection_downgrade(sync_verdict, panes, change, cx);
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
                    if app.current_target_digest(&panes) != verdict.target_digest {
                        let msg = if app.language() == Language::Es {
                            "El estado de protección cambió; cambio cancelado".to_owned()
                        } else {
                            "Protection state changed; protection change cancelled".to_owned()
                        };
                        app.show_toast(msg, cx);
                        return;
                    }
                    app.finish_protection_downgrade(
                        merge_write_verdicts(sync_verdict, verdict),
                        panes,
                        change,
                        cx,
                    );
                });
            })
            .detach();
            return;
        }
        self.finish_protection_downgrade(sync_verdict, panes, change, cx);
    }

    pub(super) fn finish_protection_downgrade(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        panes: Vec<PaneId>,
        change: ProtectionChangeAction,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == Language::Es;
        match verdict.decision {
            edda::policy::PolicyDecisionKind::Allow => {
                self.apply_protection_change_action(change, cx);
            }
            edda::policy::PolicyDecisionKind::Deny => {
                let msg = verdict
                    .reasons
                    .first()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .unwrap_or_else(|| {
                        if is_es {
                            "Cambio de protección denegado por la política".to_owned()
                        } else {
                            "Protection change denied by policy".to_owned()
                        }
                    });
                self.show_toast(msg, cx);
            }
            edda::policy::PolicyDecisionKind::Confirm => {
                let protected_targets: Vec<_> = panes
                    .iter()
                    .filter_map(|&pid| {
                        let prot = self.pane_protection(pid);
                        prot.protected.then_some((pid, prot.origin))
                    })
                    .collect();
                let target_digest = verdict.target_digest;
                let token = edda::policy::ConfirmationToken::issue(
                    target_digest.clone(),
                    verdict.payload_hash,
                    Duration::from_secs(120),
                );
                let title = if is_es {
                    "Confirmar reducción de protección".to_owned()
                } else {
                    "Confirm weakening Protected Mode".to_owned()
                };
                let summary = if is_es {
                    format!(
                        "Afecta a {} panel(es) protegido(s)",
                        protected_targets.len()
                    )
                } else {
                    format!("Affects {} protected pane(s)", protected_targets.len())
                };
                let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&panes) else {
                    self.show_toast("Confirmation already open in another window".to_owned(), cx);
                    return;
                };
                let now = Instant::now();
                let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                    (
                        edda::execution::ExecutionHookKind::BeforeProtectionChange,
                        edda::execution::ExecutionAction::ProtectionChange,
                    ),
                    &panes,
                    b"",
                    Some("weakening Protected Mode"),
                    "host:protection_downgrade",
                    &summary,
                ) {
                    Ok(pair) => pair,
                    Err(reason) => {
                        self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                        self.show_toast(reason, cx);
                        return;
                    }
                };
                let first_pane = panes.first().copied();
                let coverage = self.pane_execution_coverage(
                    first_pane,
                    edda::execution::CoverageDomain::CommandExec,
                );
                let pending = PendingProtectionConfirm {
                    kind: PendingProtectionKind::PolicyConfirm,
                    title,
                    summary,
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
                    target_panes: panes.clone(),
                    protected_targets,
                    target_digest,
                    token: Some(token),
                    action: PendingProtectionAction::ApplyProtectionChange { change },
                    session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                    actor_display: "Human User (UI)".to_owned(),
                    coverage,
                    expires_at: now + PendingProtectionConfirm::default_ttl(),
                    opened_at: now,
                    confirm_focused: false,
                    human_token: None,
                    daemon_confirm_key,
                };
                self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            }
        }
    }

    pub(crate) fn apply_protection_change_action(
        &mut self,
        change: ProtectionChangeAction,
        cx: &mut Context<Self>,
    ) {
        match change {
            ProtectionChangeAction::SetTabOverride {
                tab_id,
                override_mode,
                origin_hint,
            } => {
                let Some(tab_idx) = Tab::index_by_id(&self.tabs, tab_id) else {
                    return;
                };
                let old_eff = self.tab_protection(tab_idx);
                if let Some(tab) = self.tabs.get_mut(tab_idx) {
                    tab.protection_override = override_mode;
                    tab.protection_origin_hint = origin_hint;
                }
                let new_eff = self.tab_protection(tab_idx);
                if new_eff != old_eff {
                    self.emit_tab_protection_changed(tab_idx, old_eff, new_eff);
                }
                self.on_tab_protection_mutated(tab_idx, cx);
            }
            ProtectionChangeAction::SetGroupDefault { group_id, enabled } => {
                self.apply_set_group_default_protected(group_id, enabled, cx);
            }
            ProtectionChangeAction::UnprotectGroupAndInherited { group_id } => {
                self.apply_unprotect_group_and_inherited_tabs(group_id, cx);
            }
        }
    }
}
