use super::*;

impl<B: BridgeHostBackend> HostAdapterBridgeHandler<B> {
    pub(super) fn handle_authorize(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentAuthorizeParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        if is_forbidden_adapter_hook(req.request.hook) || req.request.is_protection_downgrade {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "adapters cannot evaluate policy, protection, or privilege mutation hooks",
            ));
        }
        let claimed_adapter = req.request.identity.adapter_id.as_deref();
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            claimed_adapter,
            Some(&req.request.session_id),
            &[PluginCapability::AgentAuthorize],
        )?;

        let mut norm_req = self.normalize_execution_request(peer, auth, req.request);
        if norm_req.hook == ExecutionHookKind::BeforeToolCall
            && norm_req.action == ExecutionAction::ShellCommand
        {
            norm_req.hook = ExecutionHookKind::BeforeCommand;
            norm_req.coverage_domain = CoverageDomain::CommandExec;
        }
        let verdict = self.evaluate_with_secondary_tool_hook(&norm_req);

        let mut pending_id: Option<String> = None;
        let (decision, authorized, authorization_id, reason, code) = match verdict.decision {
            ExecutionDecision::Allow => (
                ExecutionDecision::Allow,
                true,
                None,
                verdict.reasons.first().map(|r| r.reason.clone()),
                verdict.reasons.first().and_then(|r| r.code.clone()),
            ),
            ExecutionDecision::Deny => (
                ExecutionDecision::Deny,
                false,
                None,
                verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .or_else(|| Some("Blocked by Edda execution security policy".to_owned())),
                verdict
                    .reasons
                    .first()
                    .and_then(|r| r.code.clone())
                    .or_else(|| Some("policy_denied".to_owned())),
            ),
            ExecutionDecision::Confirm => match self.backend.handle_confirm(&norm_req, &verdict) {
                BridgeConfirmResolution::Approved {
                    authorization_id,
                    reason,
                } => (
                    ExecutionDecision::Confirm,
                    true,
                    authorization_id,
                    reason.or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                    Some("human_authorized".to_owned()),
                ),
                BridgeConfirmResolution::Pending {
                    pending_id: pid,
                    reason,
                } => {
                    pending_id = Some(pid);
                    (
                        ExecutionDecision::Confirm,
                        false,
                        None,
                        reason.or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                        Some("confirmation_required".to_owned()),
                    )
                }
                BridgeConfirmResolution::Denied { reason, code } => (
                    ExecutionDecision::Deny,
                    false,
                    None,
                    Some(reason),
                    code.or_else(|| Some("confirmation_denied".to_owned())),
                ),
                BridgeConfirmResolution::FailClosed { reason } => (
                    ExecutionDecision::Confirm,
                    false,
                    None,
                    reason.or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                    Some("confirmation_required".to_owned()),
                ),
            },
        };

        self.backend
            .on_bridge_audit(BridgeAuditEvent::ExecutionEvaluated {
                request: &norm_req,
                decision,
                coverage: verdict.coverage_at_eval,
                reason: reason.as_deref(),
                outcome_code: code.as_deref(),
                pending_id: pending_id.as_deref(),
            });

        let res = AgentAuthorizeResult {
            decision,
            authorized,
            authorization_id,
            reason,
            code,
            coverage: verdict.coverage_at_eval,
        };
        let mut val = serde_json::to_value(&res)
            .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
        if let (Some(pid), Some(obj)) = (pending_id, val.as_object_mut()) {
            obj.insert("pending_id".to_owned(), serde_json::Value::String(pid));
        }
        Ok(val)
    }

    pub(super) fn handle_tool_call(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentToolCallParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            Some(&req.session_id),
            &[PluginCapability::AgentToolCall],
        )?;

        let _permit = self
            .backend
            .adapter_registry()
            .try_acquire_request_slot(&req.adapter_id)
            .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;

        let (hook, action, domain, required_cap) =
            classify_tool_call_hooks(&req.tool_name, &req.targets, &req.resources);

        let raw_req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: req.session_id.clone(),
            actor: ExecutionActor::new(
                format!("adapter:{}", req.adapter_id),
                ExecutionActorKind::AgentAdapter,
            ),
            identity: ExecutionIdentity::declared(
                format!("adapter:{}", req.adapter_id),
                ExecutionActorKind::AgentAdapter,
            ),
            context: ExecutionContext {
                host_app_id: self.backend.host_app_config().app_id.clone(),
                host_capabilities: self.backend.host_app_config().host_capabilities.clone(),
                origin: ExecutionOrigin::AgentHook,
                scopes: Vec::new(),
                active_scope: None,
                scope_target_digest: ScopeTargetDigest::compute(0, &[]),
                policy_epoch: 0,
                snapshot: None,
            },
            targets: req.targets,
            resources: req.resources,
            required_capability: required_cap,
            payload_hash: req.payload_hash,
            payload_bytes: req.payload_bytes,
            preview: Some(format!("{}: {}", req.tool_name, req.arguments_preview)),
            coverage_domain: domain,
            observed_coverage: req.coverage,
            policy_hash: String::new(),
            any_protected: false,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let norm_req = self.normalize_execution_request(peer, auth, raw_req);
        let verdict = self.evaluate_with_secondary_tool_hook(&norm_req);

        let mut pending_id: Option<String> = None;
        let (decision, allowed, reason, code) = match verdict.decision {
            ExecutionDecision::Allow => (
                ExecutionDecision::Allow,
                true,
                verdict.reasons.first().map(|r| r.reason.clone()),
                verdict.reasons.first().and_then(|r| r.code.clone()),
            ),
            ExecutionDecision::Deny => (
                ExecutionDecision::Deny,
                false,
                verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .or_else(|| Some("Blocked by Edda execution security policy".to_owned())),
                verdict
                    .reasons
                    .first()
                    .and_then(|r| r.code.clone())
                    .or_else(|| Some("policy_denied".to_owned())),
            ),
            ExecutionDecision::Confirm => match self.backend.handle_confirm(&norm_req, &verdict) {
                BridgeConfirmResolution::Approved { reason, .. } => (
                    ExecutionDecision::Confirm,
                    true,
                    reason.or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                    Some("human_authorized".to_owned()),
                ),
                BridgeConfirmResolution::Pending {
                    pending_id: pid,
                    reason,
                } => {
                    pending_id = Some(pid);
                    (
                        ExecutionDecision::Confirm,
                        false,
                        reason.or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                        Some("confirmation_required".to_owned()),
                    )
                }
                BridgeConfirmResolution::Denied { reason, code } => (
                    ExecutionDecision::Deny,
                    false,
                    Some(reason),
                    code.or_else(|| Some("confirmation_denied".to_owned())),
                ),
                BridgeConfirmResolution::FailClosed { reason } => (
                    ExecutionDecision::Confirm,
                    false,
                    reason.or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                    Some("confirmation_required".to_owned()),
                ),
            },
        };

        self.backend
            .on_bridge_audit(BridgeAuditEvent::ExecutionEvaluated {
                request: &norm_req,
                decision,
                coverage: verdict.coverage_at_eval,
                reason: reason.as_deref(),
                outcome_code: code.as_deref(),
                pending_id: pending_id.as_deref(),
            });

        let res = AgentToolCallResult {
            decision,
            allowed,
            reason,
            code,
            coverage: verdict.coverage_at_eval,
        };
        let mut val = serde_json::to_value(&res)
            .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
        if let (Some(pid), Some(obj)) = (pending_id, val.as_object_mut()) {
            obj.insert("pending_id".to_owned(), serde_json::Value::String(pid));
        }
        Ok(val)
    }
}
