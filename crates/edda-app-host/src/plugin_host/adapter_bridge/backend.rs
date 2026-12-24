use super::*;

/// [`BridgeHostBackend`] implementation bridging [`HostAdapterBridgeHandler`] into Edda's
/// [`ProductionSecurityRuntime`].
pub struct EddaBridgeBackend {
    context: Arc<EddaBridgeContext>,
}

impl EddaBridgeBackend {
    pub fn new(context: Arc<EddaBridgeContext>) -> Self {
        Self { context }
    }

    pub fn context(&self) -> &Arc<EddaBridgeContext> {
        &self.context
    }
}

impl BridgeHostBackend for EddaBridgeBackend {
    fn host_app_config(&self) -> &HostAppConfig {
        &self.context.host_config
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        Arc::clone(&self.context.coordinator)
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.context.plugin_host.as_host().adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self.context.plugin_host.as_host())
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        let guard = self
            .context
            .host_snapshot_provider
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(provider) = guard.as_ref() {
            provider()
        } else {
            self.context.plugin_host.as_host().host_snapshot()
        }
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(self.context.plugin_host.as_host() as &dyn ExecutionPluginEvaluator)
    }

    fn collect_policies_and_rules(
        &self,
        req: &ExecutionRequest,
    ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
        let guard = self
            .context
            .policy_provider
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(provider) = guard.as_ref() {
            provider(req)
        } else {
            (Vec::new(), Vec::new())
        }
    }

    fn is_adapter_consented(&self, adapter_id: &str) -> bool {
        self.context.is_adapter_consented(adapter_id)
    }

    fn handle_confirm(
        &self,
        req: &ExecutionRequest,
        verdict: &ExecutionEvaluationVerdict,
    ) -> BridgeConfirmResolution {
        let callback = {
            let guard = self
                .context
                .confirm_callback
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let Some(callback) = callback else {
            return BridgeConfirmResolution::FailClosed {
                reason: Some("interactive confirmation handler unavailable".to_owned()),
            };
        };
        let confirm_req = AdapterConfirmRequest {
            request: req.clone(),
            verdict: verdict.clone(),
            tool_name: None,
            preview: req.preview.clone(),
        };
        callback(&confirm_req)
    }

    fn check_confirm_status(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        pending_id: &str,
    ) -> BridgeConfirmResolution {
        let callback = {
            let guard = self
                .context
                .confirm_status_callback
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let Some(callback) = callback else {
            return BridgeConfirmResolution::Pending {
                pending_id: pending_id.to_owned(),
                reason: Some("confirmation still pending".to_owned()),
            };
        };
        callback(adapter_id, session_id, pending_id)
    }

    fn on_cancel_operation(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        pending_id: Option<&str>,
        reason: Option<&str>,
    ) {
        let mut guard = self
            .context
            .recent_cancellations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_RETAINED_CANCELLATIONS {
            guard.remove(0);
        }
        guard.push(AdapterCancelRecord {
            adapter_id: adapter_id.to_owned(),
            session_id: session_id.clone(),
            pending_id: pending_id.map(str::to_owned),
            reason: reason.map(str::to_owned),
        });
    }

    fn report_turn(&self, grant: &ScopedTokenGrant, state: AgentTurnState) -> bool {
        let monitor = self
            .context
            .turns
            .lock()
            .ok()
            .and_then(|map| map.get(&grant.token_id)?.upgrade());
        let Some(monitor) = monitor else { return false };
        monitor.set(state);
        true
    }

    fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
        let app_id = self.context.host_config.app_id.clone();
        let record = match event {
            BridgeAuditEvent::AdapterRegistered {
                adapter_id,
                kind,
                coverage,
                decision,
                reason,
            } => {
                let event_kind = if decision == ExecutionDecision::Allow {
                    AuditEventKind::Custom("adapter_registered".to_owned())
                } else {
                    AuditEventKind::AuthorizationRejected
                };
                let mut rec = AuditRecord::new(app_id, event_kind);
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.decision = Some(decision);
                rec.coverage = Some(coverage);
                rec.target_summary = Some(format!("adapter:{adapter_id}"));
                rec.reason = reason.map(str::to_owned);
                rec.metadata
                    .insert("adapter_kind".to_owned(), format!("{kind:?}"));
                rec
            }
            BridgeAuditEvent::SessionLifecycle {
                adapter_id,
                session_id,
                action,
                coverage,
            } => {
                let mut rec =
                    AuditRecord::new(app_id, AuditEventKind::Custom("adapter_session".to_owned()));
                rec.session_id = Some(session_id.clone());
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.coverage = Some(coverage);
                rec.target_summary = Some(format!("adapter:{adapter_id}"));
                rec.outcome_code = Some(format!("{action:?}").to_lowercase());
                rec
            }
            BridgeAuditEvent::ExecutionEvaluated {
                request,
                decision,
                coverage,
                reason,
                outcome_code,
                pending_id,
            } => {
                let mut rec = AuditRecord::new(app_id, AuditEventKind::ExecutionEvaluated);
                rec.session_id = Some(request.session_id.clone());
                rec.scope = request.context.active_scope.clone();
                rec.actor_id = Some(request.actor.id.clone());
                rec.actor_kind = Some(request.actor.kind);
                rec.hook = Some(request.hook);
                rec.action = Some(request.action);
                rec.decision = Some(decision);
                rec.coverage = Some(coverage);
                rec.target_summary = request.preview.clone();
                rec.reason = reason.map(str::to_owned);
                rec.outcome_code = outcome_code.map(str::to_owned);
                if let Some(pid) = pending_id {
                    rec.metadata.insert("pending_id".to_owned(), pid.to_owned());
                }
                rec
            }
            BridgeAuditEvent::OperationCancelled {
                adapter_id,
                session_id,
                pending_id,
                reason,
            } => {
                let mut rec = AuditRecord::new(
                    app_id,
                    AuditEventKind::Custom("adapter_operation_cancelled".to_owned()),
                );
                rec.session_id = Some(session_id.clone());
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.reason = reason.map(str::to_owned);
                if let Some(pid) = pending_id {
                    rec.metadata.insert("pending_id".to_owned(), pid.to_owned());
                }
                rec
            }
            BridgeAuditEvent::ObservationRecorded {
                adapter_id,
                session_id,
                hook,
                action,
                summary,
                outcome_code,
                coverage,
            } => {
                let mut rec = AuditRecord::new(app_id, AuditEventKind::ExecutionEvaluated);
                rec.session_id = Some(session_id.clone());
                rec.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.hook = Some(hook);
                rec.action = Some(action);
                rec.coverage = Some(coverage);
                rec.target_summary = Some(summary.to_owned());
                rec.outcome_code = Some(outcome_code.to_owned());
                rec
            }
            BridgeAuditEvent::AuthRejected {
                peer_uid,
                peer_pid,
                adapter_id,
                session_id,
                method,
                reason,
            } => {
                let mut rec = AuditRecord::new(app_id, AuditEventKind::AuthorizationRejected);
                rec.session_id = session_id.cloned();
                rec.actor_id = adapter_id.map(|id| ActorId::new(format!("adapter:{id}")));
                rec.actor_kind = Some(ExecutionActorKind::AgentAdapter);
                rec.decision = Some(ExecutionDecision::Deny);
                rec.reason = Some(reason.to_owned());
                rec.outcome_code = Some(method.to_owned());
                if let Some(uid) = peer_uid {
                    rec.metadata.insert("peer_uid".to_owned(), uid.to_string());
                }
                if let Some(pid) = peer_pid {
                    rec.metadata.insert("peer_pid".to_owned(), pid.to_string());
                }
                rec
            }
        };
        let _ = self.context.audit_log.record(record.redacted());
    }
}

/// Production [`AdapterBridgeHandler`] backed by [`HostAdapterBridgeHandler`] and
/// [`EddaBridgeContext`].
pub struct EddaAdapterBridgeHandler {
    inner: HostAdapterBridgeHandler<EddaBridgeBackend>,
}

impl EddaAdapterBridgeHandler {
    pub fn new(context: Arc<EddaBridgeContext>) -> Self {
        let token_registry = Arc::clone(context.token_registry());
        let backend = EddaBridgeBackend::new(context);
        Self {
            inner: HostAdapterBridgeHandler::with_scoped_tokens(backend, token_registry),
        }
    }

    pub fn context(&self) -> &Arc<EddaBridgeContext> {
        self.inner.backend().context()
    }
}

impl AdapterBridgeHandler for EddaAdapterBridgeHandler {
    fn handle_bridge_request(
        &self,
        peer: &BridgePeerIdentity,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        self.inner.handle_bridge_request(peer, method, params)
    }

    fn handle_authenticated_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&crate::plugin_host::adapters::ScopedTokenGrant>,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        if auth.is_some_and(|grant| edda_agents::catalog::turns_only(&grant.adapter_id))
            && method.trim() != "agent/turn"
        {
            return Err(RpcErrorObject::new(
                crate::plugin_host::ERR_CAPABILITY_DENIED,
                "turn telemetry only",
            ));
        }
        self.inner
            .handle_authenticated_request(peer, auth, method, params)
    }
}
