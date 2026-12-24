use super::*;

impl EddaApp {
    pub(super) fn record_control_audit(
        &self,
        event_kind: edda::audit::AuditEventKind,
        outcome: (
            Option<edda::execution::ExecutionHookKind>,
            Option<edda::execution::ExecutionAction>,
            Option<edda::execution::ExecutionDecision>,
            Option<edda::execution::ExecutionCoverage>,
        ),
        exec_ctx: &ControlExecCtx<'_>,
        reason: Option<String>,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let (hook, action, decision, coverage) = outcome;
        let mut rec = edda::audit::AuditRecord::new("edda", event_kind);
        rec.session_id =
            Some(self.pane_execution_session_id(exec_ctx.targets.panes.first().copied()));
        rec.actor_id = Some(exec_ctx.identity.actor_id.clone());
        rec.actor_kind = Some(exec_ctx.identity.actor_kind);
        rec.hook = hook;
        rec.action = action;
        rec.decision = decision;
        rec.coverage = coverage;
        rec.target_summary = exec_ctx.meta.args_preview.clone().or_else(|| {
            Some(format!(
                "{} panes={:?} groups={:?}",
                exec_ctx.meta.operation, exec_ctx.targets.panes, exec_ctx.targets.group_names
            ))
        });
        rec.reason = reason;
        rec.metadata
            .insert("origin".to_owned(), exec_ctx.meta.origin_label.clone());
        rec.metadata
            .insert("operation".to_owned(), exec_ctx.meta.operation.clone());
        rec.metadata.insert(
            "correlation_id".to_owned(),
            exec_ctx.meta.correlation_id.clone(),
        );
        rec.metadata.insert(
            "args_truncated".to_owned(),
            exec_ctx.meta.args_truncated.to_string(),
        );
        if let Some(ref tool) = exec_ctx.meta.tool_name {
            rec.metadata.insert("tool_name".to_owned(), tool.clone());
        }
        if let Some(ref prov) = exec_ctx.meta.provider {
            rec.metadata.insert("provider".to_owned(), prov.clone());
        }
        if let Some(ref vci) = exec_ctx.meta.verified_caller_identity {
            rec.metadata
                .insert("verified_caller_identity".to_owned(), vci.clone());
        }
        if let Some(ref sha) = exec_ctx.meta.payload_sha256 {
            rec.metadata
                .insert("payload_sha256".to_owned(), sha.clone());
        }
        let _ = log.record(rec);
    }

    pub(super) fn emit_control_after_action(
        &self,
        action: edda::execution::ExecutionAction,
        exec_ctx: &ControlExecCtx<'_>,
        req: &ControlRequest,
        cx: &Context<Self>,
    ) {
        if !self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::AfterAction)
        {
            return;
        }
        let exec_req = self.build_control_execution_request(
            req,
            exec_ctx,
            edda::execution::ExecutionHookKind::AfterAction,
            action,
            None,
            None,
        );
        let coordinator = Arc::clone(&self.execution_coordinator);
        let policies = self.effective_control_minimum_coverage_policies(exec_ctx.targets);
        let rules = self.collect_control_scoped_policy_rules(
            edda::execution::ExecutionHookKind::AfterAction,
            exec_ctx.targets,
        );
        cx.background_executor()
            .spawn(async move {
                let _ = coordinator.evaluate(
                    &exec_req,
                    &policies,
                    &rules,
                    Some(edda::plugin_host::global_plugin_host()),
                );
            })
            .detach();
    }
}
