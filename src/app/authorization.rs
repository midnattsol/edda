use super::*;

impl EddaApp {
    pub fn set_protection_confirm_focus(&mut self, confirm_focused: bool, cx: &mut Context<Self>) {
        if let Some(pending) = self.pending_protection_confirm.as_mut()
            && pending.confirm_focused != confirm_focused
        {
            pending.confirm_focused = confirm_focused;
            cx.notify();
        }
    }

    #[cfg(unix)]
    pub(crate) fn daemon_confirm_key_for_panes(&self, panes: &[PaneId]) -> Option<String> {
        let mut daemon_ids: Vec<u64> = panes
            .iter()
            .filter_map(|pid| self.panes.get(pid)?.daemon_pane_id())
            .collect();
        if daemon_ids.is_empty() {
            return None;
        }
        daemon_ids.sort_unstable();
        daemon_ids.dedup();
        Some(format!(
            "confirm:epoch:{}:panes:{}",
            self.protection_epoch,
            daemon_ids
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ))
    }

    #[cfg(not(unix))]
    pub(crate) fn daemon_confirm_key_for_panes(&self, _panes: &[PaneId]) -> Option<String> {
        None
    }

    pub(crate) fn try_claim_daemon_confirm(&self, panes: &[PaneId]) -> Result<Option<String>, ()> {
        #[cfg(unix)]
        {
            let Some(key) = self.daemon_confirm_key_for_panes(panes) else {
                return Ok(None);
            };
            let first_daemon_pane = panes
                .iter()
                .filter_map(|pid| self.panes.get(pid)?.daemon_pane_id())
                .next()
                .unwrap_or(0);
            let sock = crate::daemon::daemon_socket_path();
            match crate::daemon::client::claim_confirm_prompt_on_socket(
                &sock,
                &key,
                self.window_id,
                first_daemon_pane,
            ) {
                Ok(true) | Err(_) => Ok(Some(key)),
                Ok(false) => Err(()),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = panes;
            Ok(None)
        }
    }

    pub(crate) fn release_daemon_confirm_key(&self, key: Option<&str>) {
        #[cfg(unix)]
        if let Some(prompt_key) = key {
            let sock = crate::daemon::daemon_socket_path();
            let owned = prompt_key.to_owned();
            std::thread::Builder::new()
                .name("edda-confirm-release".to_owned())
                .spawn(move || {
                    let _ = crate::daemon::client::release_confirm_prompt_on_socket(&sock, &owned);
                })
                .ok();
        }
        #[cfg(not(unix))]
        let _ = key;
    }

    #[cfg(test)]
    pub(crate) fn issue_token_for_prepared_request(
        coordinator: &edda::execution::ExecutionCoordinator,
        req: &edda::execution::ExecutionRequest,
        policies: &[edda::execution::ExecutionPolicy],
        scoped_rules: &[edda::policy::ScopedPolicyRule],
        evaluator: Option<&dyn edda::execution::ExecutionPluginEvaluator>,
    ) -> Option<edda::execution::HumanAuthorizationToken> {
        let verdict = coordinator.evaluate(req, policies, scoped_rules, evaluator);
        match verdict.decision {
            edda::execution::ExecutionDecision::Deny => None,
            edda::execution::ExecutionDecision::Confirm => coordinator
                .issue_authorization_token(req, &verdict, PendingProtectionConfirm::default_ttl())
                .ok(),
            edda::execution::ExecutionDecision::Allow => {
                let mut host_confirm_rules = scoped_rules.to_vec();
                host_confirm_rules.push(edda::policy::ScopedPolicyRule {
                    rule_id: "host:pending_confirm".to_owned(),
                    scope_level: edda::policy::PolicyScopeLevel::Global,
                    scope_id: None,
                    enforcement: edda::policy::PolicyEnforcement::Mandatory,
                    decision: edda::policy::PolicyDecisionKind::Confirm,
                    reason: "Host confirmation gate".to_owned(),
                    reason_es: None,
                    code: Some("host_confirm".to_owned()),
                });
                let confirm_verdict =
                    coordinator.evaluate(req, policies, &host_confirm_rules, evaluator);
                if confirm_verdict.decision != edda::execution::ExecutionDecision::Confirm {
                    return None;
                }
                coordinator
                    .issue_authorization_token(
                        req,
                        &confirm_verdict,
                        PendingProtectionConfirm::default_ttl(),
                    )
                    .ok()
            }
        }
    }

    pub(crate) fn build_host_confirm_eval(
        &self,
        hook_action: (
            edda::execution::ExecutionHookKind,
            edda::execution::ExecutionAction,
        ),
        panes: &[PaneId],
        payload: &[u8],
        preview: Option<&str>,
        rule_id: &str,
        reason: &str,
    ) -> Result<
        (
            edda::execution::ExecutionRequest,
            edda::execution::ExecutionEvaluationVerdict,
        ),
        String,
    > {
        let (hook, action) = hook_action;
        let req = self.build_execution_request_for_panes(
            hook,
            action,
            panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            payload,
            preview,
        );
        let policies = self.coverage_for_panes(panes);
        let mut scoped_rules = self.collect_scoped_policy_rules(hook, panes);
        scoped_rules.push(edda::policy::ScopedPolicyRule {
            rule_id: rule_id.to_owned(),
            scope_level: edda::policy::PolicyScopeLevel::Global,
            scope_id: None,
            enforcement: edda::policy::PolicyEnforcement::Mandatory,
            decision: edda::policy::PolicyDecisionKind::Confirm,
            reason: reason.to_owned(),
            reason_es: None,
            code: Some(rule_id.to_owned()),
        });
        let verdict = self
            .execution_coordinator
            .evaluate(&req, &policies, &scoped_rules, None);
        if verdict.decision == edda::execution::ExecutionDecision::Deny {
            return Err(verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "Action denied by execution policy".to_owned()));
        }
        Ok((req, verdict))
    }

    pub(super) fn present_protection_confirm(
        &mut self,
        pending: PendingProtectionConfirm,
        cx: &mut Context<Self>,
    ) {
        let opened_at = pending.opened_at;
        self.protection_details_open = false;
        self.pending_protection_confirm = Some(pending);
        cx.notify();

        // Idle terminals may not produce another frame when the button becomes available.
        cx.spawn(async move |this, cx| {
            let delay = PendingProtectionConfirm::ARM_DELAY.saturating_sub(opened_at.elapsed());
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |app, cx| {
                if app
                    .pending_protection_confirm
                    .as_ref()
                    .is_some_and(|p| p.opened_at == opened_at)
                {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn open_legacy_protection_confirm(
        &mut self,
        pending: PendingProtectionConfirm,
        exec_req: edda::execution::ExecutionRequest,
        exec_verdict: edda::execution::ExecutionEvaluationVerdict,
        cx: &mut Context<Self>,
    ) {
        let expires_at = pending.expires_at;
        let coverage_breakdown = pending.target_panes.first().copied().map(|pid| {
            self.session_coverage_snapshot(Some(pid))
                .aggregate_coverage_headline()
        });
        let op = PendingOperation::new(
            exec_req,
            exec_verdict,
            PendingOperationKind::LegacyConfirm,
            expires_at,
            coverage_breakdown,
        );
        let op_id = op.id;
        self.dismiss_pending_protection(cx);
        self.pending_operations.insert(op_id, op);
        self.active_pending_op_id = Some(op_id);
        self.present_protection_confirm(pending, cx);
    }

    pub(crate) fn pending_close_opened_at(&self) -> Option<Instant> {
        self.pending_close_opened_at
    }

    /// Evaluates `BeforePolicyChange` (async via `PluginHost` if interested) before executing a
    /// policy/security settings mutation closure, routing `Confirm` through `PendingProtectionConfirm`.
    pub(crate) fn request_policy_mutation(
        &mut self,
        summary: String,
        preview: String,
        apply: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        self.evaluate_execution_hook_async(
            (
                edda::execution::ExecutionHookKind::BeforePolicyChange,
                edda::execution::ExecutionAction::PolicyChange,
                None,
                actor,
            ),
            (preview.as_bytes().to_vec(), Some(preview.clone())),
            cx,
            move |app, req, verdict, cx| match verdict.decision {
                edda::execution::ExecutionDecision::Allow => {
                    apply(app, cx);
                    app.emit_after_action(
                        edda::execution::ExecutionAction::PolicyChange,
                        None,
                        &summary,
                    );
                }
                edda::execution::ExecutionDecision::Confirm => {
                    let title = "Confirm security policy change".to_owned();
                    app.enqueue_pending_operation(
                        req,
                        verdict,
                        (title, summary.clone(), preview, Vec::new()),
                        PendingOperationKind::PolicyMutation {
                            summary,
                            apply: Box::new(apply),
                        },
                        cx,
                    );
                }
                edda::execution::ExecutionDecision::Deny => {
                    let msg = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| "Security policy change blocked by policy".to_owned());
                    app.show_toast(msg, cx);
                }
            },
        );
    }
}
