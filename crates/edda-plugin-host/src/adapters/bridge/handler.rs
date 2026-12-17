use super::*;

impl<B: BridgeHostBackend> HostAdapterBridgeHandler<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            token_registry: None,
            require_scoped_token: false,
        }
    }

    pub fn with_scoped_tokens(backend: B, token_registry: Arc<ScopedAdapterTokenRegistry>) -> Self {
        Self {
            backend,
            token_registry: Some(token_registry),
            require_scoped_token: true,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub(super) fn verify_peer_and_scope(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method: &str,
        claimed_adapter_id: Option<&str>,
        claimed_session_id: Option<&ExecutionSessionId>,
        accepted_caps: &[PluginCapability],
    ) -> Result<(), RpcErrorObject> {
        #[cfg(unix)]
        if peer.os_uid.is_none() || peer.os_pid.is_none() || !peer.trust.is_verified() {
            let reason = "missing verified OS peer credentials";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        let Some(grant) = auth else {
            if self.require_scoped_token {
                let reason = "scoped adapter token required";
                self.backend
                    .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                        peer_uid: peer.os_uid,
                        peer_pid: peer.os_pid,
                        adapter_id: claimed_adapter_id,
                        session_id: claimed_session_id,
                        method,
                        reason,
                    });
                return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
            }
            return Ok(());
        };

        if grant.revoked || Instant::now() > grant.expires_at {
            let reason = "scoped adapter token expired or revoked";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        if let Some(adapter_id) = claimed_adapter_id
            && adapter_id != grant.adapter_id
        {
            let reason = "adapter_id mismatch against scoped token";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: Some(adapter_id),
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        if let Some(session_id) = claimed_session_id
            && session_id != &grant.session_id
        {
            let reason = "session_id mismatch against scoped token";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: Some(session_id),
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        if !accepted_caps.is_empty()
            && !accepted_caps
                .iter()
                .any(|cap| grant.granted_capabilities.contains(cap))
        {
            let reason = "scoped token lacks required adapter capability";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        Ok(())
    }

    pub(super) fn normalize_execution_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        mut req: ExecutionRequest,
    ) -> ExecutionRequest {
        let host_cfg = self.backend.host_app_config();
        let host_snap = self.backend.host_snapshot();
        let coord = self.backend.coordinator();

        let effective_adapter_id = auth
            .map(|g| g.adapter_id.clone())
            .or_else(|| req.identity.adapter_id.clone())
            .unwrap_or_else(|| req.actor.id.as_str().to_owned());
        if let Some(grant) = auth {
            req.session_id = grant.session_id.clone();
        }

        req.actor = ExecutionActor::new(
            format!("adapter:{effective_adapter_id}"),
            ExecutionActorKind::AgentAdapter,
        );
        req.identity = ExecutionIdentity {
            actor_id: ActorId::new(format!("adapter:{effective_adapter_id}")),
            actor_kind: ExecutionActorKind::AgentAdapter,
            trust: peer.trust,
            os_pid: peer.os_pid,
            process_start_time: None,
            parent_pid: None,
            executable_path: None,
            channel_id: req.identity.channel_id.clone(),
            adapter_id: Some(effective_adapter_id.clone()),
        };

        let mut scopes: Vec<ScopeRef> = host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
        let session_scope = ScopeRef::session(req.session_id.as_str());
        if !scopes.contains(&session_scope) {
            scopes.push(session_scope);
        }
        let agent_scope = ScopeRef::agent(&effective_adapter_id);
        if !scopes.contains(&agent_scope) {
            scopes.push(agent_scope);
        }

        let target_protected = req.targets.iter().any(|t| {
            matches!(
                t,
                ExecutionTarget::Scope { protection, .. }
                    | ExecutionTarget::Pane { protection, .. }
                    if protection.protected
            )
        });
        req.any_protected = host_snap.any_protected() || target_protected;
        req.context = ExecutionContext {
            host_app_id: host_cfg.app_id.clone(),
            host_capabilities: host_cfg.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes,
            active_scope: host_snap.active_scope.clone(),
            scope_target_digest: host_snap.scope_digest(),
            policy_epoch: host_snap.policy_epoch,
            snapshot: Some(host_snap),
        };

        let reg_cov = coord
            .coverage_registry()
            .snapshot(&req.session_id)
            .get(req.coverage_domain);
        req.observed_coverage = if reg_cov != ExecutionCoverage::Unknown {
            reg_cov
        } else if req.observed_coverage == ExecutionCoverage::Enforced {
            ExecutionCoverage::Cooperative
        } else {
            req.observed_coverage
        };
        req.is_protection_downgrade = false;
        req
    }

    pub(super) fn evaluate_with_secondary_tool_hook(
        &self,
        req: &ExecutionRequest,
    ) -> ExecutionEvaluationVerdict {
        let coord = self.backend.coordinator();
        let evaluator = self.backend.plugin_evaluator();
        let (policies, rules) = self.backend.collect_policies_and_rules(req);
        let primary = coord.evaluate(req, &policies, &rules, evaluator);

        let should_also_check_tool_call = req.hook == ExecutionHookKind::BeforeCommand
            || (req.hook != ExecutionHookKind::BeforeToolCall
                && coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));

        if !should_also_check_tool_call {
            return primary;
        }

        let mut secondary_req = req.clone();
        secondary_req.request_id = ExecutionRequestId::next();
        secondary_req.hook = ExecutionHookKind::BeforeToolCall;
        secondary_req.action = ExecutionAction::ToolCall;
        secondary_req.coverage_domain = CoverageDomain::ToolCall;
        let (sec_policies, sec_rules) = self.backend.collect_policies_and_rules(&secondary_req);
        let secondary = coord.evaluate(&secondary_req, &sec_policies, &sec_rules, evaluator);

        fold_bridge_verdicts(primary, secondary)
    }
}

pub(super) fn fold_bridge_verdicts(
    mut primary: ExecutionEvaluationVerdict,
    secondary: ExecutionEvaluationVerdict,
) -> ExecutionEvaluationVerdict {
    primary.decision = primary.decision.max(secondary.decision);
    primary.host_decision = primary.host_decision.max(secondary.host_decision);
    primary.blocked_by_host_mandatory |= secondary.blocked_by_host_mandatory;
    primary.coverage_deficit |= secondary.coverage_deficit;
    if secondary.coverage_at_eval.strength_rank() < primary.coverage_at_eval.strength_rank() {
        primary.coverage_at_eval = secondary.coverage_at_eval;
    }
    primary.reasons.extend(secondary.reasons);
    primary
}

pub(super) fn is_forbidden_adapter_method(method: &str) -> bool {
    let m = method.trim().to_ascii_lowercase();
    m.starts_with("policy.")
        || m.starts_with("policy/")
        || m.starts_with("config.")
        || m.starts_with("config/")
        || m.starts_with("protection.")
        || m.starts_with("protection/")
        || m.starts_with("credential.")
        || m.starts_with("credential/")
        || m.starts_with("authorization.")
        || m.starts_with("authorization/")
        || matches!(
            m.as_str(),
            "terminal.write" | "terminal.send" | "terminal.propose_send" | "reload_config"
        )
}

pub(super) fn is_forbidden_adapter_hook(hook: ExecutionHookKind) -> bool {
    matches!(
        hook,
        ExecutionHookKind::BeforePolicyChange
            | ExecutionHookKind::BeforeProtectionChange
            | ExecutionHookKind::BeforePrivilegeChange
    )
}
