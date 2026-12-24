use super::*;

impl HeadlessSpaceHost {
    pub fn submit_action(
        &self,
        session_id: &ExecutionSessionId,
        spec: HeadlessActionSpec,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        self.submit_with_origin(session_id, spec, ExecutionOrigin::HeadlessHost, executor)
    }

    /// Evaluates a synthetic ACP (Agent Client Protocol) request targeting a specific
    /// `Workspace` and `Agent` inside the `Space`.
    pub fn submit_acp_request(
        &self,
        acp: SyntheticAcpRequest,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mapped_ws = guard.session_to_workspace.get(&acp.session_id);
            if mapped_ws.map(String::as_str) != Some(acp.workspace_id.as_str()) {
                return Err(HeadlessHostError::InvalidState(format!(
                    "ACP session '{}' does not belong to workspace '{}'",
                    acp.session_id, acp.workspace_id
                )));
            }
        }
        let spec = HeadlessActionSpec::ToolCall {
            tool_name: acp.tool_name,
            command_preview: format!("[acp:{} id={}] {}", acp.method, acp.request_id, acp.preview),
            resource_id: acp.resource_id,
            next_state: acp.next_state,
        };
        self.submit_with_origin(&acp.session_id, spec, ExecutionOrigin::AgentHook, executor)
    }

    fn submit_with_origin(
        &self,
        session_id: &ExecutionSessionId,
        spec: HeadlessActionSpec,
        origin: ExecutionOrigin,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        let PreparedSpaceExecution {
            req,
            ws_id,
            agent_mode,
            policies,
            rules,
        } = self.build_space_request(session_id, &spec, origin)?;

        if let HeadlessActionSpec::FileWrite { path, .. } = &spec {
            let fs_decision = {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = guard
                    .workspaces
                    .get(&ws_id)
                    .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{ws_id}'")))?;
                entry.fs_mediator.check_access(path, FsAccessKind::Write)
            };
            if let Ok(FsMediationDecision::Denied {
                reason,
                host_mandatory,
                ..
            }) = fs_decision
            {
                let verdict = ExecutionEvaluationVerdict {
                    request_id: req.request_id,
                    decision: ExecutionDecision::Deny,
                    host_decision: ExecutionDecision::Deny,
                    blocked_by_host_mandatory: host_mandatory,
                    coverage_at_eval: req.observed_coverage,
                    coverage_deficit: false,
                    reasons: Vec::new(),
                    scope_target_digest: req.context.scope_target_digest.clone(),
                    payload_hash: req.payload_hash.clone(),
                    policy_hash: req.policy_hash.clone(),
                };
                executor.blocked_request_ids.push(req.request_id);
                return Ok(HeadlessSubmissionOutcome::Blocked {
                    request: req,
                    verdict,
                    reason,
                });
            }
        }

        let verdict =
            self.coordinator
                .evaluate(&req, &policies, &rules, Some(self.plugin_host.as_ref()));

        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Denied by Space/Workspace policy".to_owned());
                executor.blocked_request_ids.push(req.request_id);
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::ExecutionEvaluated,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.decision = Some(ExecutionDecision::Deny);
                rec.reason = Some(reason.clone());
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::Blocked {
                    request: req,
                    verdict,
                    reason,
                })
            }
            ExecutionDecision::Confirm => {
                let token = self.coordinator.issue_authorization_token(
                    &req,
                    &verdict,
                    DEFAULT_TOKEN_TTL,
                )?;
                let pending = PendingHeadlessAuthorization {
                    request: req.clone(),
                    verdict: verdict.clone(),
                    spec,
                    token,
                };
                if agent_mode == AgentExecutionMode::Interactive {
                    let confirm_cb = self
                        .confirm_handler
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    if let Some(cb) = confirm_cb
                        && cb(&req, &verdict)
                    {
                        let lease = self.approve_and_execute(&pending, executor)?;
                        return Ok(HeadlessSubmissionOutcome::Executed {
                            request: req,
                            verdict,
                            secret_lease: lease,
                        });
                    }
                }
                // Autonomous agents NEVER invoke/auto-approve human confirmation:
                // they ALWAYS stop at RequiresHumanApproval / fail closed.
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::AuthorizationIssued,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.decision = Some(ExecutionDecision::Confirm);
                rec.outcome_code = Some(match agent_mode {
                    AgentExecutionMode::Autonomous => "autonomous_confirm_fail_closed".to_owned(),
                    AgentExecutionMode::Interactive => "authorization_pending_human".to_owned(),
                });
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                    pending,
                )))
            }
            ExecutionDecision::Allow => {
                if let HeadlessActionSpec::SecretAccess { .. } = &spec {
                    let confirm_verdict = ExecutionEvaluationVerdict {
                        decision: ExecutionDecision::Confirm,
                        ..verdict.clone()
                    };
                    let token = self.coordinator.issue_authorization_token(
                        &req,
                        &confirm_verdict,
                        DEFAULT_TOKEN_TTL,
                    )?;
                    return Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                        PendingHeadlessAuthorization {
                            request: req,
                            verdict: confirm_verdict,
                            spec,
                            token,
                        },
                    )));
                }
                executor.apply(&spec, &req);
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::ExecutionEvaluated,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.hook = Some(req.hook);
                rec.action = Some(req.action);
                rec.decision = Some(ExecutionDecision::Allow);
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::Executed {
                    request: req,
                    verdict,
                    secret_lease: None,
                })
            }
        }
    }

    /// Autonomous-agent boundary: autonomous agents CANNOT approve `PendingHeadlessAuthorization`
    /// (fails closed with [`HeadlessHostError::Authorization`]). Only explicit human callers may
    /// call [`Self::approve_and_execute`].
    pub fn attempt_autonomous_self_approve(
        &self,
        pending: &PendingHeadlessAuthorization,
    ) -> Result<(), HeadlessHostError> {
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationRejected,
        );
        rec.session_id = Some(pending.request.session_id.clone());
        rec.actor_id = Some(pending.request.actor.id.clone());
        rec.decision = Some(ExecutionDecision::Deny);
        rec.outcome_code = Some("autonomous_self_approval_denied".to_owned());
        rec.reason = Some("autonomous agent cannot self-approve Confirm decision".to_owned());
        self.audit_log.record(rec);
        Err(HeadlessHostError::InvalidState(
            "AuthorizationRequired: autonomous agent cannot approve human confirmation".to_owned(),
        ))
    }

    pub fn approve_and_execute(
        &self,
        pending: &PendingHeadlessAuthorization,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<Option<Arc<SecretLease>>, HeadlessHostError> {
        let PreparedSpaceExecution {
            req: live_req,
            ws_id,
            agent_mode: _mode,
            policies,
            rules,
        } = self.build_space_request(
            &pending.request.session_id,
            &pending.spec,
            pending.request.context.origin,
        )?;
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
                scope: ScopeRef::workspace(&ws_id),
                sensitivity: SensitivityTier::Restricted,
                observed_coverage: live_req.observed_coverage,
                policy_hash: live_req.policy_hash.clone(),
                any_protected: live_req.any_protected,
                ttl: *ttl,
                single_use: *single_use,
            };
            let lease = self.credential_broker.request_secret_lease(
                &lease_req,
                &policies,
                &rules,
                Some(self.plugin_host.as_ref()),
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
            pending.token.consume(&binding)?;
            None
        };
        executor.apply(&pending.spec, &live_req);
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationConsumed,
        );
        rec.session_id = Some(live_req.session_id.clone());
        rec.decision = Some(ExecutionDecision::Confirm);
        self.audit_log.record(rec);
        Ok(lease)
    }

    pub fn run_workflow(
        &self,
        steps: Vec<SpaceWorkflowStep>,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<SpaceWorkflowResult, HeadlessHostError> {
        let mut completed_steps = Vec::new();
        for step in steps {
            let outcome = self.submit_action(&step.session_id, step.spec, executor)?;
            if outcome.was_executed() {
                completed_steps.push(step.step_id);
            } else {
                return Ok(SpaceWorkflowResult {
                    completed_steps,
                    halted_at_step: Some(step.step_id),
                    halted_outcome: Some(outcome),
                });
            }
        }
        Ok(SpaceWorkflowResult {
            completed_steps,
            halted_at_step: None,
            halted_outcome: None,
        })
    }

    pub fn shutdown(&self) {
        if let Some(bridge) = self
            .adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            bridge.shutdown();
        }
        self.plugin_host.shutdown_all();
        let _ = self.audit_log.flush();
        self.audit_log.shutdown();
    }
}
