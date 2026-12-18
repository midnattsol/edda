use super::*;

impl<B: BridgeHostBackend> HostAdapterBridgeHandler<B> {
    pub(super) fn handle_register(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentRegisterParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            None,
            &[PluginCapability::AgentRegister],
        )?;

        if !self.backend.is_adapter_consented(&req.adapter_id) {
            let reason = format!("adapter '{}' lacks host consent", req.adapter_id);
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AdapterRegistered {
                    adapter_id: &req.adapter_id,
                    kind: PluginKind::Adapter,
                    coverage: ExecutionCoverage::Unavailable,
                    decision: ExecutionDecision::Deny,
                    reason: Some(&reason),
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        let host_cfg = self.backend.host_app_config();
        let host_snap = self.backend.host_snapshot();
        let coord = self.backend.coordinator();
        let mut scopes: Vec<ScopeRef> = host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
        scopes.push(ScopeRef::agent(&req.adapter_id));
        let activation_req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeAdapterActivation,
            action: ExecutionAction::AdapterActivation,
            session_id: auth
                .map(|g| g.session_id.clone())
                .unwrap_or_else(|| ExecutionSessionId::new(format!("register:{}", req.adapter_id))),
            actor: ExecutionActor::new(
                format!("adapter:{}", req.adapter_id),
                ExecutionActorKind::AgentAdapter,
            ),
            identity: ExecutionIdentity {
                actor_id: ActorId::new(format!("adapter:{}", req.adapter_id)),
                actor_kind: ExecutionActorKind::AgentAdapter,
                trust: peer.trust,
                os_pid: peer.os_pid,
                process_start_time: None,
                parent_pid: None,
                executable_path: None,
                channel_id: Some("adapter_bridge".to_owned()),
                adapter_id: Some(req.adapter_id.clone()),
            },
            context: ExecutionContext {
                host_app_id: host_cfg.app_id.clone(),
                host_capabilities: host_cfg.host_capabilities.clone(),
                origin: ExecutionOrigin::AgentHook,
                scopes,
                active_scope: host_snap.active_scope.clone(),
                scope_target_digest: host_snap.scope_digest(),
                policy_epoch: host_snap.policy_epoch,
                snapshot: Some(host_snap),
            },
            targets: vec![ExecutionTarget::Adapter {
                adapter_id: req.adapter_id.clone(),
            }],
            resources: vec![],
            required_capability: Some(ExecutionCapability::RegisterAdapter),
            payload_hash: ExecutionRequest::hash_payload(req.adapter_id.as_bytes()),
            payload_bytes: req.adapter_id.len(),
            preview: Some(format!("{} ({})", req.agent_name, req.adapter_id)),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: if req.reported_coverage == ExecutionCoverage::Enforced {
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
        let (policies, rules) = self.backend.collect_policies_and_rules(&activation_req);
        let verdict = coord.evaluate(
            &activation_req,
            &policies,
            &rules,
            self.backend.plugin_evaluator(),
        );
        if verdict.decision != ExecutionDecision::Allow {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| {
                    format!(
                        "BeforeAdapterActivation blocked registration for '{}' ({:?})",
                        req.adapter_id, verdict.decision
                    )
                });
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AdapterRegistered {
                    adapter_id: &req.adapter_id,
                    kind: PluginKind::Adapter,
                    coverage: verdict.coverage_at_eval,
                    decision: verdict.decision,
                    reason: Some(&reason),
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        let mut negotiated_req = req.clone();
        if let Some(grant) = auth {
            let allowed_names: Vec<String> = grant
                .granted_capabilities
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect();
            if negotiated_req.capabilities.is_empty() {
                negotiated_req.capabilities = allowed_names;
            } else {
                negotiated_req
                    .capabilities
                    .retain(|c| allowed_names.iter().any(|a| a == c));
            }
        }

        let res = self
            .backend
            .adapter_registry()
            .register_adapter(PluginKind::Adapter, &negotiated_req)
            .map_err(|e| RpcErrorObject::new(ERR_CAPABILITY_DENIED, e.to_string()))?;
        let host_app_id = host_cfg.app_id.as_str().to_owned();
        self.backend
            .event_bus()
            .publish_with(PluginEventKind::AdapterLifecycleChanged, || {
                PluginEventPayload::AdapterLifecycleChanged {
                    schema_version: 1,
                    host_app_id,
                    adapter_id: negotiated_req.adapter_id.clone(),
                    session_id: auth.map(|g| g.session_id.as_str().to_owned()),
                    phase: AdapterLifecyclePhase::Registered,
                    coverage: res.coverage,
                    detail: None,
                }
            });
        self.backend
            .on_bridge_audit(BridgeAuditEvent::AdapterRegistered {
                adapter_id: &negotiated_req.adapter_id,
                kind: PluginKind::Adapter,
                coverage: res.coverage,
                decision: ExecutionDecision::Allow,
                reason: None,
            });
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn handle_session(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentSessionParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            Some(&req.session_id),
            &[PluginCapability::AgentSession],
        )?;

        let coord = self.backend.coordinator();
        let cov_reg = coord.coverage_registry();
        let (res, cov_events) = self
            .backend
            .adapter_registry()
            .handle_session(&req, cov_reg)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;

        let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
        for ev in cov_events {
            self.backend.event_bus().publish_with(
                PluginEventKind::ExecutionCoverageChanged,
                || PluginEventPayload::ExecutionCoverageChanged {
                    schema_version: 1,
                    host_app_id: host_app_id.clone(),
                    session_id: ev.session_id.as_str().to_owned(),
                    domain: ev.transition.domain,
                    previous: ev.transition.previous,
                    current: ev.transition.current,
                    is_downgrade: ev.transition.is_downgrade,
                    reason: ev.transition.reason,
                },
            );
        }

        let phase = match req.action {
            AgentSessionAction::Start | AgentSessionAction::Update => {
                AdapterLifecyclePhase::SessionStarted
            }
            AgentSessionAction::Close => AdapterLifecyclePhase::SessionClosed,
        };
        self.backend
            .event_bus()
            .publish_with(PluginEventKind::AdapterLifecycleChanged, || {
                PluginEventPayload::AdapterLifecycleChanged {
                    schema_version: 1,
                    host_app_id,
                    adapter_id: req.adapter_id.clone(),
                    session_id: Some(req.session_id.as_str().to_owned()),
                    phase,
                    coverage: res.aggregate_coverage,
                    detail: None,
                }
            });

        if req.action == AgentSessionAction::Close
            && let Some(grant) = auth
        {
            self.backend.report_turn(grant, AgentTurnState::Closed);
        }
        if req.action == AgentSessionAction::Close
            && let Some(reg) = &self.token_registry
        {
            let _ = reg.revoke_session(Some(&req.adapter_id), &req.session_id);
        }

        self.backend
            .on_bridge_audit(BridgeAuditEvent::SessionLifecycle {
                adapter_id: &req.adapter_id,
                session_id: &req.session_id,
                action: req.action,
                coverage: res.aggregate_coverage,
            });

        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn handle_observe(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentObserveParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            Some(&req.session_id),
            &[PluginCapability::AgentObserve],
        )?;

        let coord = self.backend.coordinator();
        let cov_ev = self
            .backend
            .adapter_registry()
            .record_observation_with_coverage(
                &req.adapter_id,
                &req.session_id,
                coord.coverage_registry(),
            )
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
        if let Some(ev) = cov_ev {
            self.backend.event_bus().publish_with(
                PluginEventKind::ExecutionCoverageChanged,
                || PluginEventPayload::ExecutionCoverageChanged {
                    schema_version: 1,
                    host_app_id: host_app_id.clone(),
                    session_id: ev.session_id.as_str().to_owned(),
                    domain: ev.transition.domain,
                    previous: ev.transition.previous,
                    current: ev.transition.current,
                    is_downgrade: ev.transition.is_downgrade,
                    reason: ev.transition.reason,
                },
            );
        }
        self.backend
            .event_bus()
            .publish_with(PluginEventKind::ExecutionDecisionRecorded, || {
                PluginEventPayload::ExecutionDecisionRecorded {
                    schema_version: 1,
                    host_app_id,
                    request_id: 0,
                    hook: req.hook,
                    action: req.action,
                    decision: ExecutionDecision::Allow,
                    coverage_at_eval: ExecutionCoverage::Observed,
                    outcome_code: req.outcome_code.clone(),
                }
            });
        self.backend
            .on_bridge_audit(BridgeAuditEvent::ObservationRecorded {
                adapter_id: &req.adapter_id,
                session_id: &req.session_id,
                hook: req.hook,
                action: req.action,
                summary: &req.summary,
                outcome_code: &req.outcome_code,
                coverage: ExecutionCoverage::Observed,
            });
        serde_json::to_value(&AgentObserveResult { recorded: true })
            .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }
}
