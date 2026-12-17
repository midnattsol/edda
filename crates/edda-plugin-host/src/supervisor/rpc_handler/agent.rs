use super::*;

impl HostRpcBridge {
    pub(super) fn agent_register(
        &self,
        params: serde_json::Value,
        plugin_kind: PluginKind,
        host_provider: &dyn HostContextProvider,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentRegisterParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        let coord = {
            let guard = self
                .shared
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        if coord.is_hook_interested(ExecutionHookKind::BeforeAdapterActivation) {
            let host_snap = host_provider.host_snapshot();
            let mut scopes: Vec<ScopeRef> =
                host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
            scopes.push(ScopeRef::agent(&req.adapter_id));
            let act_req = ExecutionRequest {
                request_id: ExecutionRequestId::next(),
                hook: ExecutionHookKind::BeforeAdapterActivation,
                action: ExecutionAction::AdapterActivation,
                session_id: edda_security_core::execution::ExecutionSessionId::new(format!(
                    "register:{}",
                    req.adapter_id
                )),
                actor: ExecutionActor::new(
                    format!("adapter:{}", req.adapter_id),
                    ExecutionActorKind::AgentAdapter,
                ),
                identity: ExecutionIdentity::declared(
                    format!("adapter:{}", req.adapter_id),
                    ExecutionActorKind::AgentAdapter,
                ),
                context: ExecutionContext {
                    host_app_id: self.shared.app_config.app_id.clone(),
                    host_capabilities: self.shared.app_config.host_capabilities.clone(),
                    origin: edda_security_core::execution::ExecutionOrigin::AgentHook,
                    scopes,
                    active_scope: host_snap.active_scope.clone(),
                    scope_target_digest: host_snap.scope_digest(),
                    policy_epoch: host_snap.policy_epoch,
                    snapshot: Some(host_snap),
                },
                targets: vec![edda_security_core::execution::ExecutionTarget::Adapter {
                    adapter_id: req.adapter_id.clone(),
                }],
                resources: vec![],
                required_capability: Some(
                    edda_security_core::execution::ExecutionCapability::RegisterAdapter,
                ),
                payload_hash: ExecutionRequest::hash_payload(req.adapter_id.as_bytes()),
                payload_bytes: req.adapter_id.len(),
                preview: Some(format!("{} ({})", req.agent_name, req.adapter_id)),
                coverage_domain: CoverageDomain::ToolCall,
                observed_coverage: if plugin_kind == PluginKind::Adapter
                    && req.reported_coverage == ExecutionCoverage::Enforced
                {
                    ExecutionCoverage::Cooperative
                } else {
                    req.reported_coverage
                },
                policy_hash: String::new(),
                any_protected: false,
                shell_capable_preexec: true,
                is_protection_downgrade: false,
                legacy_policy_request: None,
            };
            let verdict = self.evaluate_execution_with_host(&act_req);
            if verdict.decision != ExecutionDecision::Allow {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "BeforeAdapterActivation blocked adapter '{}' ({:?})",
                            req.adapter_id, verdict.decision
                        )
                    });
                return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
            }
        }
        let res = self
            .shared
            .adapters
            .register_adapter(plugin_kind, &req)
            .map_err(|e| RpcErrorObject::new(ERR_CAPABILITY_DENIED, e.to_string()))?;
        let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
        self.shared
            .bus
            .publish_with(PluginEventKind::AdapterLifecycleChanged, || {
                PluginEventPayload::AdapterLifecycleChanged {
                    schema_version: 1,
                    host_app_id,
                    adapter_id: req.adapter_id,
                    session_id: None,
                    phase: AdapterLifecyclePhase::Registered,
                    coverage: res.coverage,
                    detail: None,
                }
            });
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn agent_session(
        &self,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentSessionParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        let coord = {
            let guard = self
                .shared
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        let (res, cov_events) = self
            .shared
            .adapters
            .handle_session(&req, coord.coverage_registry())
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
        for ev in cov_events {
            self.shared
                .bus
                .publish_with(PluginEventKind::ExecutionCoverageChanged, || {
                    PluginEventPayload::ExecutionCoverageChanged {
                        schema_version: 1,
                        host_app_id: host_app_id.clone(),
                        session_id: ev.session_id.as_str().to_owned(),
                        domain: ev.transition.domain,
                        previous: ev.transition.previous,
                        current: ev.transition.current,
                        is_downgrade: ev.transition.is_downgrade,
                        reason: ev.transition.reason,
                    }
                });
        }
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn agent_observe(
        &self,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentObserveParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        let coord = {
            let guard = self
                .shared
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        if let Some(ev) = self
            .shared
            .adapters
            .record_observation_with_coverage(
                &req.adapter_id,
                &req.session_id,
                coord.coverage_registry(),
            )
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?
        {
            let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
            self.shared
                .bus
                .publish_with(PluginEventKind::ExecutionCoverageChanged, || {
                    PluginEventPayload::ExecutionCoverageChanged {
                        schema_version: 1,
                        host_app_id,
                        session_id: ev.session_id.as_str().to_owned(),
                        domain: ev.transition.domain,
                        previous: ev.transition.previous,
                        current: ev.transition.current,
                        is_downgrade: ev.transition.is_downgrade,
                        reason: ev.transition.reason,
                    }
                });
        }
        let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
        self.shared
            .bus
            .publish_with(PluginEventKind::ExecutionDecisionRecorded, || {
                PluginEventPayload::ExecutionDecisionRecorded {
                    schema_version: 1,
                    host_app_id,
                    request_id: 0,
                    hook: req.hook,
                    action: req.action,
                    decision: ExecutionDecision::Allow,
                    coverage_at_eval: ExecutionCoverage::Observed,
                    outcome_code: req.outcome_code,
                }
            });
        serde_json::to_value(&AgentObserveResult { recorded: true })
            .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn agent_authorize(
        &self,
        params: serde_json::Value,
        plugin_kind: PluginKind,
        host_provider: &dyn HostContextProvider,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentAuthorizeParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        if matches!(
            req.request.hook,
            ExecutionHookKind::BeforePolicyChange
                | ExecutionHookKind::BeforeProtectionChange
                | ExecutionHookKind::BeforePrivilegeChange
        ) || req.request.is_protection_downgrade
        {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "adapters cannot invoke policy, protection, or privilege mutation hooks",
            ));
        }
        let mut norm_req = req.request;
        let host_snap = host_provider.host_snapshot();
        norm_req.any_protected = norm_req.any_protected || host_snap.any_protected();
        norm_req.context.host_app_id = self.shared.app_config.app_id.clone();
        norm_req.context.host_capabilities = self.shared.app_config.host_capabilities.clone();
        norm_req.context.origin = edda_security_core::execution::ExecutionOrigin::AgentHook;
        norm_req.context.scope_target_digest = host_snap.scope_digest();
        norm_req.context.policy_epoch = host_snap.policy_epoch;
        norm_req.context.snapshot = Some(host_snap);
        if plugin_kind == PluginKind::Adapter
            && norm_req.observed_coverage == ExecutionCoverage::Enforced
        {
            norm_req.observed_coverage = ExecutionCoverage::Cooperative;
        }
        let verdict = self.evaluate_execution_with_host(&norm_req);
        let first_reason = verdict.reasons.first().map(|r| r.reason.clone());
        let first_code = verdict.reasons.first().and_then(|r| r.code.clone());
        let (authorized, reason, code) = match verdict.decision {
            ExecutionDecision::Allow => (true, first_reason, first_code),
            ExecutionDecision::Confirm => (
                false,
                first_reason.or_else(|| {
                    Some("Human confirmation required before executing operation".to_owned())
                }),
                Some("confirmation_required".to_owned()),
            ),
            ExecutionDecision::Deny => (
                false,
                first_reason.or_else(|| Some("Blocked by execution policy".to_owned())),
                first_code.or_else(|| Some("policy_denied".to_owned())),
            ),
        };
        let res = AgentAuthorizeResult {
            decision: verdict.decision,
            authorized,
            authorization_id: None,
            reason,
            code,
            coverage: verdict.coverage_at_eval,
        };
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn agent_tool_call(
        &self,
        params: serde_json::Value,
        plugin_kind: PluginKind,
        host_provider: &dyn HostContextProvider,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentToolCallParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        let _permit = self
            .shared
            .adapters
            .try_acquire_request_slot(&req.adapter_id)
            .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
        let host_snap = host_provider.host_snapshot();
        let scope_target_digest = host_snap.scope_digest();
        let any_protected = host_snap.any_protected()
            || req.targets.iter().any(|t| {
                matches!(
                    t,
                    edda_security_core::execution::ExecutionTarget::Scope {
                        protection,
                        ..
                    } | edda_security_core::execution::ExecutionTarget::Pane {
                        protection,
                        ..
                    } if protection.protected
                )
            });
        let mut scopes: Vec<ScopeRef> = host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
        let agent_scope = ScopeRef::agent(&req.adapter_id);
        if !scopes.contains(&agent_scope) {
            scopes.push(agent_scope);
        }
        let (hook, action, coverage_domain, required_capability) =
            classify_tool_call_hooks(&req.tool_name, &req.targets, &req.resources);
        let observed_coverage =
            if plugin_kind == PluginKind::Adapter && req.coverage == ExecutionCoverage::Enforced {
                ExecutionCoverage::Cooperative
            } else {
                req.coverage
            };
        let exec_req = ExecutionRequest {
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
                host_app_id: self.shared.app_config.app_id.clone(),
                host_capabilities: self.shared.app_config.host_capabilities.clone(),
                origin: edda_security_core::execution::ExecutionOrigin::AgentHook,
                scopes,
                active_scope: host_snap.active_scope.clone(),
                scope_target_digest,
                policy_epoch: host_snap.policy_epoch,
                snapshot: Some(host_snap),
            },
            targets: req.targets,
            resources: req.resources,
            required_capability,
            payload_hash: req.payload_hash,
            payload_bytes: req.payload_bytes,
            preview: Some(format!("{}: {}", req.tool_name, req.arguments_preview)),
            coverage_domain,
            observed_coverage,
            policy_hash: String::new(),
            any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let verdict = self.evaluate_execution_with_host(&exec_req);
        let first_reason = verdict.reasons.first().map(|r| r.reason.clone());
        let first_code = verdict.reasons.first().and_then(|r| r.code.clone());
        let (allowed, reason, code) = match verdict.decision {
            ExecutionDecision::Allow => (true, first_reason, first_code),
            ExecutionDecision::Confirm => (
                false,
                first_reason.or_else(|| {
                    Some("Human confirmation required before executing tool call".to_owned())
                }),
                Some("confirmation_required".to_owned()),
            ),
            ExecutionDecision::Deny => (
                false,
                first_reason.or_else(|| Some("Blocked by execution policy".to_owned())),
                first_code.or_else(|| Some("policy_denied".to_owned())),
            ),
        };
        let res = AgentToolCallResult {
            decision: verdict.decision,
            allowed,
            reason,
            code,
            coverage: verdict.coverage_at_eval,
        };
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }
}
