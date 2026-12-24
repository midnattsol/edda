use super::*;

impl HeadlessWorkspaceHost {
    /// Revalidates live host state (`scope_target_digest`, `any_protected`, `policy_hash`,
    /// session/actor/payload bindings) and atomically consumes `pending.token` before executing.
    pub fn approve_and_execute(
        &self,
        pending: &PendingHeadlessAuthorization,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<Option<Arc<SecretLease>>, HeadlessHostError> {
        let live_req = self.build_execution_request(&pending.request.session_id, &pending.spec)?;
        let lease = if let HeadlessActionSpec::SecretAccess {
            ref_id,
            ttl,
            single_use,
        } = &pending.spec
        {
            let lease_req = SecretLeaseRequest {
                ref_id: ref_id.clone(),
                session_id: live_req.session_id.clone(),
                actor: live_req.actor.clone(),
                identity: live_req.identity.clone(),
                context: live_req.context.clone(),
                scope: self.workspace_scope(),
                sensitivity: SensitivityTier::Restricted,
                observed_coverage: live_req.observed_coverage,
                policy_hash: live_req.policy_hash.clone(),
                any_protected: live_req.any_protected,
                ttl: *ttl,
                single_use: *single_use,
            };
            let policies = self
                .policies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let rules = self
                .scoped_rules
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let lease = self.credential_broker.request_secret_lease(
                &lease_req,
                &policies,
                &rules,
                Some(&self.plugin_host),
                Some(&pending.token),
            )?;
            Some(lease)
        } else {
            let binding = AuthorizationBinding {
                host_app_id: &self.app_config.app_id,
                action: live_req.action,
                session_id: &live_req.session_id,
                actor_id: &live_req.actor.id,
                scope_target_digest: &live_req.context.scope_target_digest,
                payload_hash: &live_req.payload_hash,
                policy_hash: &live_req.policy_hash,
                protection_protected: live_req.any_protected,
            };
            if let Err(err) = pending.token.consume(&binding) {
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::AuthorizationRejected,
                );
                rec.session_id = Some(live_req.session_id.clone());
                rec.actor_id = Some(live_req.actor.id.clone());
                rec.hook = Some(live_req.hook);
                rec.action = Some(live_req.action);
                rec.decision = Some(ExecutionDecision::Deny);
                rec.coverage = Some(live_req.observed_coverage);
                rec.target_summary = live_req.preview.clone();
                rec.reason = Some(err.to_string());
                rec.outcome_code = Some("human_authorization_rejected".to_owned());
                self.audit_log.record(rec);
                return Err(HeadlessHostError::Authorization(err));
            }
            None
        };

        executor.apply(&pending.spec, &live_req);

        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationConsumed,
        );
        rec.session_id = Some(live_req.session_id.clone());
        rec.actor_id = Some(live_req.actor.id.clone());
        rec.hook = Some(live_req.hook);
        rec.action = Some(live_req.action);
        rec.decision = Some(ExecutionDecision::Confirm);
        rec.coverage = Some(live_req.observed_coverage);
        rec.target_summary = live_req.preview.clone();
        rec.outcome_code = Some("human_authorization_consumed".to_owned());
        self.audit_log.record(rec);

        self.emit_after_action(
            &live_req,
            ExecutionDecision::Confirm,
            true,
            "human_authorization_consumed",
        );

        Ok(lease)
    }

    pub(super) fn compute_live_policy_hash(&self, scope_digest_hex: &str) -> String {
        let policies = self
            .policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let rules = self
            .scoped_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let payload = serde_json::json!({
            "scope_digest": scope_digest_hex,
            "plugin_epoch": self.plugin_host.policy_epoch(),
            "coord_rev": self.coordinator.policy_revision(),
            "policies": policies,
            "rules": rules,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        edda_security_core::protection::sha256_hex(&bytes)
    }

    pub fn reject_pending(&self, pending: &PendingHeadlessAuthorization, reason: &str) {
        pending.token.revoke();
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationRejected,
        );
        rec.session_id = Some(pending.request.session_id.clone());
        rec.actor_id = Some(pending.request.actor.id.clone());
        rec.hook = Some(pending.request.hook);
        rec.action = Some(pending.request.action);
        rec.decision = Some(ExecutionDecision::Deny);
        rec.reason = Some(reason.to_owned());
        rec.outcome_code = Some("human_authorization_rejected".to_owned());
        self.audit_log.record(rec);
    }

    fn workspace_scope(&self) -> ScopeRef {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.workspace.workspace_scope()
    }

    pub(super) fn record_audit(
        &self,
        req: &ExecutionRequest,
        decision: ExecutionDecision,
        reason: Option<&str>,
        code: &str,
    ) {
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::ExecutionEvaluated,
        );
        rec.session_id = Some(req.session_id.clone());
        rec.scope = req.context.active_scope.clone();
        rec.actor_id = Some(req.actor.id.clone());
        rec.actor_kind = Some(req.actor.kind);
        rec.hook = Some(req.hook);
        rec.action = Some(req.action);
        rec.decision = Some(decision);
        rec.coverage = Some(req.observed_coverage);
        rec.target_summary = req.preview.clone();
        rec.reason = reason.map(str::to_owned);
        rec.outcome_code = Some(code.to_owned());
        self.audit_log.record(rec);
    }

    pub(super) fn emit_after_action(
        &self,
        original_req: &ExecutionRequest,
        decision: ExecutionDecision,
        executed: bool,
        outcome_code: &str,
    ) {
        let mut after_req = original_req.clone();
        after_req.request_id = ExecutionRequestId::next();
        after_req.hook = ExecutionHookKind::AfterAction;
        let _ = self
            .coordinator
            .evaluate(&after_req, &[], &[], Some(&self.plugin_host));

        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::ExecutionEvaluated,
        );
        rec.session_id = Some(original_req.session_id.clone());
        rec.actor_id = Some(ActorId::new(original_req.actor.id.as_str()));
        rec.hook = Some(ExecutionHookKind::AfterAction);
        rec.action = Some(original_req.action);
        rec.decision = Some(decision);
        rec.coverage = Some(original_req.observed_coverage);
        rec.outcome_code = Some(outcome_code.to_owned());
        rec.metadata
            .insert("executed".to_owned(), executed.to_string());
        self.audit_log.record(rec);
    }

    pub fn shutdown(&self) {
        self.plugin_host.shutdown_all();
        let _ = self.audit_log.flush();
        self.audit_log.shutdown();
    }
}
