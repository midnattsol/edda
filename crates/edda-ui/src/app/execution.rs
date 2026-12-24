use super::*;

impl EddaApp {
    pub(super) fn collect_scoped_policy_rules(
        &self,
        hook: edda::execution::ExecutionHookKind,
        panes: &[PaneId],
    ) -> Vec<edda::policy::ScopedPolicyRule> {
        Self::rules_for_scopes(
            &self.config,
            hook,
            panes.iter().map(|&pid| self.pane_policy_scope(pid)),
        )
    }

    pub(super) fn rules_for_scopes(
        config: &EddaConfig,
        hook: edda::execution::ExecutionHookKind,
        scopes: impl IntoIterator<Item = PanePolicyScope>,
    ) -> Vec<edda::policy::ScopedPolicyRule> {
        let mut out = Vec::new();
        let push_block = |dst: &mut Vec<edda::policy::ScopedPolicyRule>,
                          block: &crate::config::ScopedPolicyConfig,
                          level: edda::policy::PolicyScopeLevel,
                          scope_id: Option<String>| {
            if block.enabled == Some(false) {
                return;
            }
            for rule in &block.rules {
                if rule.applies_to_hook(Some(hook)) {
                    dst.push(rule.to_scoped_rule(level, scope_id.clone()));
                }
            }
        };
        push_block(
            &mut out,
            &config.security.policy,
            edda::policy::PolicyScopeLevel::Global,
            None,
        );
        let mut groups = std::collections::BTreeSet::new();
        let mut profiles = std::collections::BTreeSet::new();
        for scope in scopes {
            groups.extend(scope.group);
            profiles.extend(scope.profile);
        }
        for name in groups {
            if let Some(pol) = config.groups.get(&name).and_then(|g| g.policy.as_ref()) {
                push_block(
                    &mut out,
                    pol,
                    edda::policy::PolicyScopeLevel::Group,
                    Some(name),
                );
            }
        }
        for id in profiles {
            if let Some(pol) = config.profiles.get(&id).and_then(|p| p.policy.as_ref()) {
                push_block(
                    &mut out,
                    pol,
                    edda::policy::PolicyScopeLevel::Profile,
                    Some(id),
                );
            }
        }
        out
    }

    pub(crate) fn build_execution_request_for_panes(
        &self,
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
        panes: &[PaneId],
        actor: (
            edda::identity::ExecutionIdentity,
            edda::execution::ExecutionOrigin,
        ),
        payload: &[u8],
        preview: Option<&str>,
    ) -> edda::execution::ExecutionRequest {
        let (identity, origin) = actor;
        let first_pane = panes.first().copied();
        let session_id = self.pane_execution_session_id(first_pane);
        let domain = match hook {
            edda::execution::ExecutionHookKind::BeforePaste
            | edda::execution::ExecutionHookKind::BeforeBroadcast
            | edda::execution::ExecutionHookKind::BeforeAgentWrite
            | edda::execution::ExecutionHookKind::BeforeExternalWrite
            | edda::execution::ExecutionHookKind::BeforeCommand => {
                edda::execution::CoverageDomain::CommandExec
            }
            edda::execution::ExecutionHookKind::BeforeToolCall
            | edda::execution::ExecutionHookKind::BeforeAgentAction
            | edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                edda::execution::CoverageDomain::ToolCall
            }
            edda::execution::ExecutionHookKind::BeforeFileRead
            | edda::execution::ExecutionHookKind::BeforeFileWrite
            | edda::execution::ExecutionHookKind::BeforeFileDelete => {
                edda::execution::CoverageDomain::FileSystem
            }
            edda::execution::ExecutionHookKind::BeforeNetworkRequest => {
                edda::execution::CoverageDomain::Network
            }
            edda::execution::ExecutionHookKind::BeforeProcessSpawn
            | edda::execution::ExecutionHookKind::BeforeClose
            | edda::execution::ExecutionHookKind::BeforePrivilegeChange => {
                edda::execution::CoverageDomain::ProcessTree
            }
            edda::execution::ExecutionHookKind::BeforeSecretAccess => {
                edda::execution::CoverageDomain::CredentialAccess
            }
            edda::execution::ExecutionHookKind::BeforeProtectionChange
            | edda::execution::ExecutionHookKind::BeforePolicyChange
            | edda::execution::ExecutionHookKind::AfterAction => {
                edda::execution::CoverageDomain::CommandExec
            }
        };
        let observed_coverage = self.pane_execution_coverage(first_pane, domain);
        let target_digest = self.current_target_digest(panes);
        let scope = edda::execution::ScopeRef::new(
            edda::execution::ScopeKind::Custom("window".to_owned()),
            edda::protection::format_external_id(edda::protection::ExternalEntityId::window(
                self.window_id,
            )),
        );
        let scope_digest = edda::protection::ScopeTargetDigest {
            epoch: target_digest.epoch,
            scope_count: target_digest.target_count,
            sha256_hex: target_digest.sha256_hex.clone(),
        };
        let targets = panes
            .iter()
            .map(|&pid| {
                let prot = self.pane_protection(pid);
                let tab_id = self
                    .tabs
                    .iter()
                    .find(|t| t.root.contains(pid))
                    .map_or(0, |t| t.id);
                edda::execution::ExecutionTarget::Pane {
                    window_id: self.window_id,
                    tab_id,
                    pane_id: pid.0,
                    protection: prot,
                }
            })
            .collect();
        let any_protected = panes.iter().any(|&pid| self.pane_protection(pid).protected);
        let exec_actor = edda::identity::ExecutionActor {
            id: identity.actor_id.clone(),
            kind: identity.actor_kind,
            display_name: identity.executable_path.clone(),
        };
        let policy_hash = self.resolved_config_policy_hash();
        edda::execution::ExecutionRequest {
            request_id: edda::execution::ExecutionRequestId::next(),
            hook,
            action,
            session_id,
            actor: exec_actor,
            identity,
            context: edda::execution::ExecutionContext {
                host_app_id: edda::execution::HostApplicationId::new("edda"),
                host_capabilities: Vec::new(),
                origin,
                scopes: vec![scope.clone()],
                active_scope: Some(scope),
                scope_target_digest: scope_digest,
                policy_epoch: self.protection_epoch,
                snapshot: None,
            },
            targets,
            resources: Vec::new(),
            required_capability: None,
            payload_hash: edda::execution::ExecutionRequest::hash_payload(payload),
            payload_bytes: payload.len(),
            preview: preview.map(str::to_owned),
            coverage_domain: domain,
            observed_coverage,
            policy_hash,
            any_protected,
            shell_capable_preexec: false,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        }
    }

    pub(crate) fn evaluate_execution_hook_full(
        &self,
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
        pane_id: Option<PaneId>,
        actor: (
            edda::identity::ExecutionIdentity,
            edda::execution::ExecutionOrigin,
        ),
        payload: &[u8],
        preview: Option<&str>,
    ) -> (
        edda::execution::ExecutionRequest,
        edda::execution::ExecutionEvaluationVerdict,
    ) {
        let panes: Vec<PaneId> = pane_id.into_iter().collect();
        let req =
            self.build_execution_request_for_panes(hook, action, &panes, actor, payload, preview);
        let policies = self.effective_minimum_coverage_policies(pane_id, None);
        let scoped_rules = self.collect_scoped_policy_rules(hook, &panes);
        // Never execute synchronous PluginHost IPC on the GPUI thread; plugin-interested hooks
        // should dispatch through `evaluate_execution_hook_async`.
        let verdict = self
            .execution_coordinator
            .evaluate(&req, &policies, &scoped_rules, None);
        (req, verdict)
    }

    pub(crate) fn evaluate_execution_hook_async(
        &self,
        target_ctx: (
            edda::execution::ExecutionHookKind,
            edda::execution::ExecutionAction,
            Option<PaneId>,
            (
                edda::identity::ExecutionIdentity,
                edda::execution::ExecutionOrigin,
            ),
        ),
        payload_ctx: (Vec<u8>, Option<String>),
        cx: &mut Context<Self>,
        on_verdict: impl FnOnce(
            &mut Self,
            edda::execution::ExecutionRequest,
            edda::execution::ExecutionEvaluationVerdict,
            &mut Context<Self>,
        ) + 'static,
    ) {
        let (hook, action, pane_id, actor) = target_ctx;
        let (payload, preview) = payload_ctx;
        let panes: Vec<PaneId> = pane_id.into_iter().collect();
        let native_allows = !pane_id.is_some_and(|pid| self.pane_protection(pid).protected);
        let policies = self.effective_minimum_coverage_policies(pane_id, None);
        let scoped_rules = self.collect_scoped_policy_rules(hook, &panes);
        let req = self.build_execution_request_for_panes(
            hook,
            action,
            &panes,
            actor,
            &payload,
            preview.as_deref(),
        );
        if scoped_rules.is_empty()
            && policies.is_empty()
            && matches!(
                self.execution_coordinator
                    .evaluate_fast_or_skip(hook, native_allows),
                edda::execution::FastPathOutcome::AllowNoAlloc
            )
        {
            let verdict = self
                .execution_coordinator
                .evaluate(&req, &policies, &scoped_rules, None);
            let deferred = (req, verdict);
            cx.spawn(async move |this, cx| {
                let _ = this.update(cx, |app, cx| {
                    on_verdict(app, deferred.0, deferred.1, cx);
                });
            })
            .detach();
            return;
        }
        if !self.execution_coordinator.is_hook_interested(hook) {
            let verdict = self
                .execution_coordinator
                .evaluate(&req, &policies, &scoped_rules, None);
            cx.spawn(async move |this, cx| {
                let _ = this.update(cx, |app, cx| {
                    on_verdict(app, req, verdict, cx);
                });
            })
            .detach();
            return;
        }
        let coord = Arc::clone(&self.execution_coordinator);
        cx.spawn(async move |this, cx| {
            let (req, verdict) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: &dyn edda::execution::ExecutionPluginEvaluator =
                        edda::plugin_host::global_plugin_host();
                    let verdict = coord.evaluate(&req, &policies, &scoped_rules, Some(evaluator));
                    (req, verdict)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.record_audit_event(
                    edda::audit::AuditEventKind::ExecutionEvaluated,
                    (Some(hook), Some(action), Some(verdict.decision)),
                    pane_id,
                    Some(verdict.coverage_at_eval),
                    preview.clone(),
                    verdict.reasons.first().map(|r| r.reason.clone()),
                );
                on_verdict(app, req, verdict, cx);
            });
        })
        .detach();
    }

    pub(crate) fn record_audit_event(
        &self,
        event_kind: edda::audit::AuditEventKind,
        outcome: (
            Option<edda::execution::ExecutionHookKind>,
            Option<edda::execution::ExecutionAction>,
            Option<edda::execution::ExecutionDecision>,
        ),
        pane_id: Option<PaneId>,
        coverage: Option<edda::execution::ExecutionCoverage>,
        target_summary: Option<String>,
        reason: Option<String>,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let (hook, action, decision) = outcome;
        let mut rec = edda::audit::AuditRecord::new("edda", event_kind);
        rec.session_id = pane_id.map(|pid| self.pane_execution_session_id(Some(pid)));
        rec.hook = hook;
        rec.action = action;
        rec.decision = decision;
        rec.coverage = coverage;
        rec.target_summary = target_summary;
        rec.reason = reason;
        let _ = log.record(rec);
    }

    pub(crate) fn emit_after_action(
        &self,
        action: edda::execution::ExecutionAction,
        pane_id: Option<PaneId>,
        summary: &str,
    ) {
        if matches!(
            self.execution_coordinator
                .evaluate_fast_or_skip(edda::execution::ExecutionHookKind::AfterAction, true),
            edda::execution::FastPathOutcome::AllowNoAlloc
        ) {
            return;
        }
        let panes: Vec<PaneId> = pane_id.into_iter().collect();
        let req = self.build_execution_request_for_panes(
            edda::execution::ExecutionHookKind::AfterAction,
            action,
            &panes,
            (
                edda::identity::ExecutionIdentity::human_user(),
                edda::execution::ExecutionOrigin::InteractiveUi,
            ),
            summary.as_bytes(),
            Some(summary),
        );
        let policies = self.effective_minimum_coverage_policies(pane_id, None);
        let scoped_rules = self
            .collect_scoped_policy_rules(edda::execution::ExecutionHookKind::AfterAction, &panes);
        let coord = Arc::clone(&self.execution_coordinator);
        if coord.is_hook_interested(edda::execution::ExecutionHookKind::AfterAction) {
            let _ = std::thread::Builder::new()
                .name("edda-after-action".to_owned())
                .spawn(move || {
                    let evaluator: &dyn edda::execution::ExecutionPluginEvaluator =
                        edda::plugin_host::global_plugin_host();
                    let _ = coord.evaluate(&req, &policies, &scoped_rules, Some(evaluator));
                });
        } else {
            let _ = coord.evaluate(&req, &policies, &scoped_rules, None);
        }
    }

    /// Evaluates `BeforeAdapterActivation` locally (non-blocking) for an adapter launch.
    /// Updates `CoverageRegistry` (and daemon metadata when applicable) with
    /// `CoverageDomain::ToolCall = Cooperative` after a consented adapter pane spawns.
    pub(crate) fn record_adapter_activation_coverage(
        &self,
        adapter_id: &str,
        pane_id: PaneId,
        session_id: &edda::execution::ExecutionSessionId,
    ) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        let mut snap = session.execution_coverage_snapshot();
        snap.update(
            edda::execution::CoverageDomain::ToolCall,
            edda::execution::ExecutionCoverage::Cooperative,
            format!("adapter '{adapter_id}' attached"),
        );
        self.execution_coordinator
            .coverage_registry()
            .set_session_snapshot(session_id.clone(), snap.clone());
        #[cfg(unix)]
        if let Some(daemon_id) = session.daemon_pane_id() {
            let _ = crate::daemon::client::set_pane_coverage_sync(daemon_id, snap);
        }
        #[cfg(not(unix))]
        let _ = snap;
    }

    /// Evaluates path access against `FsMediator` (`BeforeFileRead`/`BeforeFileWrite`).
    pub(crate) fn check_fs_mediation(
        &self,
        path: &std::path::Path,
        access: edda::fs_mediation::FsAccessKind,
    ) -> Result<(), String> {
        match self.fs_mediator.check_access(path, access) {
            Ok(edda::fs_mediation::FsMediationDecision::Allowed { .. }) => Ok(()),
            Ok(edda::fs_mediation::FsMediationDecision::Denied { reason, .. }) => Err(reason),
            Ok(edda::fs_mediation::FsMediationDecision::RequiresConfirmation {
                reason, ..
            }) => Err(reason),
            Err(err) => Err(err.to_string()),
        }
    }
}
