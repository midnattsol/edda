use super::*;

impl<B: BridgeHostBackend> HostAdapterBridgeHandler<B> {
    pub(super) fn handle_cancel(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentCancelParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            Some(&req.session_id),
            &[
                PluginCapability::AgentAuthorize,
                PluginCapability::AgentToolCall,
                PluginCapability::AgentSession,
            ],
        )?;
        self.backend.on_cancel_operation(
            &req.adapter_id,
            &req.session_id,
            req.pending_id.as_deref(),
            req.reason.as_deref(),
        );
        self.backend
            .on_bridge_audit(BridgeAuditEvent::OperationCancelled {
                adapter_id: &req.adapter_id,
                session_id: &req.session_id,
                pending_id: req.pending_id.as_deref(),
                reason: req.reason.as_deref(),
            });
        serde_json::to_value(&AgentCancelResult {
            cancelled: true,
            session_id: req.session_id,
            pending_id: req.pending_id,
        })
        .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn handle_complete(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentCompleteParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            Some(&req.session_id),
            &[
                PluginCapability::AgentObserve,
                PluginCapability::AgentSession,
            ],
        )?;

        let coord = self.backend.coordinator();
        let cov_reg = coord.coverage_registry();
        let _ = self
            .backend
            .adapter_registry()
            .record_observation_with_coverage(&req.adapter_id, &req.session_id, cov_reg);
        self.backend
            .on_bridge_audit(BridgeAuditEvent::ObservationRecorded {
                adapter_id: &req.adapter_id,
                session_id: &req.session_id,
                hook: ExecutionHookKind::AfterAction,
                action: ExecutionAction::AgentAction,
                summary: &req.summary,
                outcome_code: &req.outcome_code,
                coverage: ExecutionCoverage::Observed,
            });

        let mut session_closed = false;
        if req.close_session {
            let close_params = AgentSessionParams {
                session_id: req.session_id.clone(),
                adapter_id: req.adapter_id.clone(),
                action: AgentSessionAction::Close,
                primary_scope: ScopeRef::agent(&req.adapter_id),
                scopes: Vec::new(),
                identity: ExecutionIdentity::declared(
                    format!("adapter:{}", req.adapter_id),
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: Default::default(),
            };
            if self
                .backend
                .adapter_registry()
                .handle_session(&close_params, cov_reg)
                .is_ok()
            {
                session_closed = true;
                let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
                self.backend.event_bus().publish_with(
                    PluginEventKind::AdapterLifecycleChanged,
                    || PluginEventPayload::AdapterLifecycleChanged {
                        schema_version: 1,
                        host_app_id,
                        adapter_id: req.adapter_id.clone(),
                        session_id: Some(req.session_id.as_str().to_owned()),
                        phase: AdapterLifecyclePhase::SessionClosed,
                        coverage: ExecutionCoverage::Unknown,
                        detail: None,
                    },
                );
            }
        }

        if let Some(grant) = auth {
            self.backend.report_turn(
                grant,
                if req.close_session || req.revoke_token {
                    AgentTurnState::Closed
                } else {
                    AgentTurnState::Completed
                },
            );
        }
        let mut token_revoked = false;
        if (req.close_session || req.revoke_token)
            && let Some(reg) = &self.token_registry
        {
            token_revoked = reg.revoke_session(Some(&req.adapter_id), &req.session_id) > 0;
        }

        serde_json::to_value(&AgentCompleteResult {
            completed: true,
            session_closed,
            token_revoked,
        })
        .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn handle_confirm_status(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: AgentConfirmStatusParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            Some(&req.adapter_id),
            Some(&req.session_id),
            &[
                PluginCapability::AgentAuthorize,
                PluginCapability::AgentToolCall,
            ],
        )?;

        let resolution =
            self.backend
                .check_confirm_status(&req.adapter_id, &req.session_id, &req.pending_id);
        let res = match resolution {
            BridgeConfirmResolution::Pending { pending_id, reason } => AgentConfirmStatusResult {
                pending_id,
                status: "pending".to_owned(),
                decision: ExecutionDecision::Confirm,
                authorized: false,
                authorization_id: None,
                reason,
                code: Some("confirmation_required".to_owned()),
            },
            BridgeConfirmResolution::Approved {
                authorization_id,
                reason,
            } => AgentConfirmStatusResult {
                pending_id: req.pending_id,
                status: "approved".to_owned(),
                decision: ExecutionDecision::Confirm,
                authorized: true,
                authorization_id,
                reason,
                code: Some("human_authorized".to_owned()),
            },
            BridgeConfirmResolution::Denied { reason, code } => AgentConfirmStatusResult {
                pending_id: req.pending_id,
                status: "denied".to_owned(),
                decision: ExecutionDecision::Deny,
                authorized: false,
                authorization_id: None,
                reason: Some(reason),
                code: code.or_else(|| Some("confirmation_denied".to_owned())),
            },
            BridgeConfirmResolution::FailClosed { reason } => AgentConfirmStatusResult {
                pending_id: req.pending_id,
                status: "expired".to_owned(),
                decision: ExecutionDecision::Deny,
                authorized: false,
                authorization_id: None,
                reason,
                code: Some("confirmation_required".to_owned()),
            },
        };
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }

    pub(super) fn handle_coverage(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method_trimmed: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let req: ExecutionCoverageParams = serde_json::from_value(params)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
        self.verify_peer_and_scope(
            peer,
            auth,
            method_trimmed,
            req.adapter_id.as_deref(),
            req.session_id.as_ref(),
            &[PluginCapability::ExecutionCoverage],
        )?;

        let coord = self.backend.coordinator();
        let cov_reg = coord.coverage_registry();
        if let (Some(sid), Some(domain), Some(new_cov)) =
            (&req.session_id, req.domain, req.coverage)
        {
            if domain != CoverageDomain::ToolCall
                && matches!(
                    new_cov,
                    ExecutionCoverage::Cooperative | ExecutionCoverage::Enforced
                )
            {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("adapters cannot promote OS domain '{domain:?}' to '{new_cov}'"),
                ));
            }
            let reason = req.reason.as_deref().unwrap_or("adapter coverage update");
            if let Ok(Some(ev)) = self
                .backend
                .adapter_registry()
                .update_session_coverage(sid, domain, new_cov, reason, cov_reg)
            {
                let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
                self.backend.event_bus().publish_with(
                    PluginEventKind::ExecutionCoverageChanged,
                    || PluginEventPayload::ExecutionCoverageChanged {
                        schema_version: 1,
                        host_app_id,
                        session_id: ev.session_id.as_str().to_owned(),
                        domain: ev.transition.domain,
                        previous: ev.transition.previous,
                        current: ev.transition.current,
                        is_downgrade: ev.transition.is_downgrade,
                        reason: ev.transition.reason,
                    },
                );
            }
        }
        let (snapshot, aggregate_coverage) = if let Some(sid) = &req.session_id {
            let snap = cov_reg.snapshot(sid);
            let min = snap.minimum_coverage();
            (Some(snap), min)
        } else {
            (None, ExecutionCoverage::Unknown)
        };
        let res = ExecutionCoverageResult {
            session_id: req.session_id,
            snapshot,
            aggregate_coverage,
        };
        serde_json::to_value(&res).map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
    }
}
