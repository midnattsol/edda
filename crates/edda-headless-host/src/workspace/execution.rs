use super::*;

impl HeadlessWorkspaceHost {
    pub fn build_execution_request(
        &self,
        session_id: &ExecutionSessionId,
        spec: &HeadlessActionSpec,
    ) -> Result<ExecutionRequest, HeadlessHostError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws = &guard.workspace;
        let ses = ws
            .sessions
            .get(session_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{session_id}'")))?;
        let agent = ws
            .agents
            .get(&ses.agent_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{}'", ses.agent_id)))?;
        let ws_scope = ws.workspace_scope();
        let agent_scope = ScopeRef::agent(&agent.agent_id);
        let ses_scope = ScopeRef::session(ses.session_id.as_str());
        let any_protected =
            ws.protection.protected || agent.protection.protected || ses.protection.protected;
        let digest = ws.scope_target_digest();
        let agent_protection = agent.protection;
        let ses_agent_id = ses.agent_id.clone();
        let ses_identity = ses.identity.clone();
        let snapshot = drop_lock_and_snapshot(&self.context_provider, guard);

        let (hook, action, domain, targets, resources, req_cap, preview) = match spec {
            HeadlessActionSpec::ToolCall {
                tool_name,
                command_preview,
                ..
            } => (
                ExecutionHookKind::BeforeToolCall,
                ExecutionAction::ToolCall,
                CoverageDomain::ToolCall,
                vec![ExecutionTarget::Scope {
                    scope: agent_scope.clone(),
                    protection: agent_protection,
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Tool,
                    tool_name,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::InvokeTool),
                Some(command_preview.clone()),
            ),
            HeadlessActionSpec::ProcessSpawn { program, args } => (
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionAction::ProcessSpawn,
                CoverageDomain::ProcessTree,
                vec![ExecutionTarget::Process {
                    pid: 0,
                    program: program.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Process,
                    program,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::SpawnProcess),
                Some(format!("{program} {}", args.join(" ")).trim().to_owned()),
            ),
            HeadlessActionSpec::FileWrite { path, .. } => (
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                vec![self.fs_mediator.to_execution_target(path)],
                vec![ExecutionResource::sanitized(
                    ResourceKind::File,
                    &path.display().to_string(),
                    ws_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::AccessFile),
                Some(format!("write {}", path.display())),
            ),
            HeadlessActionSpec::NetworkRequest { scheme, host, port } => (
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network,
                vec![ExecutionTarget::NetworkEndpoint {
                    host: host.clone(),
                    port: *port,
                    scheme: scheme.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::NetworkEndpoint,
                    &format!("{scheme}://{host}:{port}"),
                    ws_scope.clone(),
                    SensitivityTier::Confidential,
                )],
                Some(ExecutionCapability::AccessNetwork),
                Some(format!("{scheme}://{host}:{port}")),
            ),
            HeadlessActionSpec::SecretAccess { ref_id, .. } => (
                ExecutionHookKind::BeforeSecretAccess,
                ExecutionAction::SecretAccess,
                CoverageDomain::CredentialAccess,
                vec![ExecutionTarget::SecretRef {
                    ref_id: ref_id.as_str().to_owned(),
                    scope: ws_scope.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::SecretRef,
                    ref_id.as_str(),
                    ws_scope.clone(),
                    SensitivityTier::Restricted,
                )],
                Some(ExecutionCapability::BrokerSecretRef),
                Some(format!("secret_ref:{}", ref_id.as_str())),
            ),
        };

        let cov_snap = self.coordinator.coverage_registry().snapshot(session_id);
        let observed_coverage = cov_snap.get(domain);
        let (payload_hash, payload_bytes) = match spec {
            HeadlessActionSpec::SecretAccess { ref_id, .. } => {
                let raw = ref_id.as_str().as_bytes();
                (ExecutionRequest::hash_payload(raw), raw.len())
            }
            _ => {
                let payload_str = preview.as_deref().unwrap_or("");
                (
                    ExecutionRequest::hash_payload(payload_str.as_bytes()),
                    payload_str.len(),
                )
            }
        };
        let policy_hash = self.compute_live_policy_hash(&digest.sha256_hex);

        Ok(ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: session_id.clone(),
            actor: ExecutionActor::new(
                format!("agent:{ses_agent_id}"),
                ExecutionActorKind::AgentAdapter,
            ),
            identity: ses_identity,
            context: ExecutionContext {
                host_app_id: self.app_config.app_id.clone(),
                host_capabilities: self.app_config.host_capabilities.clone(),
                origin: ExecutionOrigin::HeadlessHost,
                scopes: vec![ws_scope, agent_scope.clone(), ses_scope],
                active_scope: Some(agent_scope),
                scope_target_digest: digest,
                policy_epoch: snapshot.policy_epoch,
                snapshot: Some(snapshot),
            },
            targets,
            resources,
            required_capability: req_cap,
            payload_hash,
            payload_bytes,
            preview,
            coverage_domain: domain,
            observed_coverage,
            policy_hash,
            any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        })
    }

    /// Evaluates `spec` through `FsMediator` (for file writes), `ExecutionCoordinator` + active
    /// policy plugins (`PluginHost`), issuing a single-use `HumanAuthorizationToken` if `Confirm`
    /// is required. Never auto-approves `Confirm` verdicts.
    pub fn submit_action(
        &self,
        session_id: &ExecutionSessionId,
        spec: HeadlessActionSpec,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        let req = self.build_execution_request(session_id, &spec)?;

        // Host-mandatory FS boundary check before plugin evaluation.
        if let HeadlessActionSpec::FileWrite { path, .. } = &spec {
            match self.fs_mediator.check_access(path, FsAccessKind::Write) {
                Ok(FsMediationDecision::Denied {
                    reason,
                    host_mandatory,
                    ..
                }) => {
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
                    self.record_audit(
                        &req,
                        ExecutionDecision::Deny,
                        Some(&reason),
                        "fs_mediator_denied",
                    );
                    return Ok(HeadlessSubmissionOutcome::Blocked {
                        request: req,
                        verdict,
                        reason,
                    });
                }
                Err(err) => {
                    let reason = err.to_string();
                    let verdict = ExecutionEvaluationVerdict {
                        request_id: req.request_id,
                        decision: ExecutionDecision::Deny,
                        host_decision: ExecutionDecision::Deny,
                        blocked_by_host_mandatory: true,
                        coverage_at_eval: req.observed_coverage,
                        coverage_deficit: false,
                        reasons: Vec::new(),
                        scope_target_digest: req.context.scope_target_digest.clone(),
                        payload_hash: req.payload_hash.clone(),
                        policy_hash: req.policy_hash.clone(),
                    };
                    executor.blocked_request_ids.push(req.request_id);
                    self.record_audit(
                        &req,
                        ExecutionDecision::Deny,
                        Some(&reason),
                        "fs_mediator_error",
                    );
                    return Ok(HeadlessSubmissionOutcome::Blocked {
                        request: req,
                        verdict,
                        reason,
                    });
                }
                Ok(
                    FsMediationDecision::Allowed { .. }
                    | FsMediationDecision::RequiresConfirmation { .. },
                ) => {}
            }
        }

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

        let verdict = self
            .coordinator
            .evaluate(&req, &policies, &rules, Some(&self.plugin_host));

        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Denied by security policy".to_owned());
                executor.blocked_request_ids.push(req.request_id);
                self.record_audit(
                    &req,
                    ExecutionDecision::Deny,
                    Some(&reason),
                    "execution_denied",
                );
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
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::AuthorizationIssued,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.actor_id = Some(req.actor.id.clone());
                rec.hook = Some(req.hook);
                rec.action = Some(req.action);
                rec.decision = Some(ExecutionDecision::Confirm);
                rec.coverage = Some(req.observed_coverage);
                rec.target_summary = req.preview.clone();
                rec.outcome_code = Some("authorization_pending_human".to_owned());
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                    PendingHeadlessAuthorization {
                        request: req,
                        verdict,
                        spec,
                        token,
                    },
                )))
            }
            ExecutionDecision::Allow => {
                if let HeadlessActionSpec::SecretAccess { .. } = &spec {
                    let token = self.coordinator.issue_authorization_token(
                        &req,
                        &ExecutionEvaluationVerdict {
                            decision: ExecutionDecision::Confirm,
                            ..verdict.clone()
                        },
                        DEFAULT_TOKEN_TTL,
                    )?;
                    return Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                        PendingHeadlessAuthorization {
                            request: req,
                            verdict: ExecutionEvaluationVerdict {
                                decision: ExecutionDecision::Confirm,
                                ..verdict
                            },
                            spec,
                            token,
                        },
                    )));
                }

                executor.apply(&spec, &req);
                self.record_audit(&req, ExecutionDecision::Allow, None, "execution_allowed");
                self.emit_after_action(&req, ExecutionDecision::Allow, true, "execution_allowed");
                Ok(HeadlessSubmissionOutcome::Executed {
                    request: req,
                    verdict,
                    secret_lease: None,
                })
            }
        }
    }
}
