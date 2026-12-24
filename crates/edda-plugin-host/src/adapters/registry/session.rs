use super::*;

impl AdapterRegistry {
    /// Starts, updates, or closes an adapter session and updates `CoverageRegistry`.
    pub fn handle_session(
        &self,
        params: &AgentSessionParams,
        coverage_registry: &CoverageRegistry,
    ) -> Result<(AgentSessionResult, Vec<CoverageChangeEvent>), AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(adapter) = guard.adapters.get_mut(&params.adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                params.adapter_id.clone(),
            ));
        };
        if matches!(
            adapter.record.state,
            AdapterState::Degraded | AdapterState::CleanedUp
        ) {
            return Err(AdapterRegistryError::AdapterDegraded {
                adapter_id: params.adapter_id.clone(),
                reason: adapter
                    .record
                    .degraded_reason
                    .clone()
                    .unwrap_or_else(|| "adapter degraded".to_owned()),
            });
        }

        let adapter_kind = adapter.record.kind;
        let reported_cov = adapter.record.reported_coverage;
        let mut events = Vec::new();
        match params.action {
            AgentSessionAction::Start | AgentSessionAction::Update => {
                if !adapter
                    .record
                    .active_session_ids
                    .contains(&params.session_id)
                {
                    adapter
                        .record
                        .active_session_ids
                        .push(params.session_id.clone());
                }
                adapter.record.state = AdapterState::SessionActive;
                let existing_snapshot = coverage_registry.snapshot(&params.session_id);
                let mut snapshot = if params.coverage.domains.is_empty() {
                    SessionCoverageSnapshot::with_uniform(reported_cov)
                } else {
                    params.coverage.clone()
                };
                if adapter_kind == PluginKind::Adapter {
                    // Adapters may only report cooperative coverage for `ToolCall`; OS domains
                    // (`ProcessTree`, `CommandExec`, `FileSystem`, `Network`, `CredentialAccess`)
                    // can NEVER be promoted to `Cooperative` or `Enforced` by an adapter.
                    for domain in CoverageDomain::ALL {
                        let existing = existing_snapshot.get(domain);
                        if domain == CoverageDomain::ToolCall {
                            let requested = snapshot.get(domain);
                            let capped = if requested == ExecutionCoverage::Enforced {
                                ExecutionCoverage::Cooperative
                            } else {
                                requested
                            };
                            if existing != ExecutionCoverage::Enforced {
                                snapshot.domains.insert(domain, capped);
                            }
                        } else {
                            let requested = snapshot.get(domain);
                            let safe = if existing == ExecutionCoverage::Enforced {
                                ExecutionCoverage::Enforced
                            } else if matches!(
                                requested,
                                ExecutionCoverage::Degraded | ExecutionCoverage::Unavailable
                            ) {
                                requested
                            } else {
                                existing
                            };
                            snapshot.domains.insert(domain, safe);
                        }
                    }
                } else {
                    // Preserve any OS-enforced coverage already recorded by the host sandbox.
                    for domain in CoverageDomain::ALL {
                        let existing = existing_snapshot.get(domain);
                        if existing == ExecutionCoverage::Enforced {
                            snapshot.domains.insert(domain, ExecutionCoverage::Enforced);
                        }
                    }
                }
                for (&domain, &cov) in &snapshot.domains {
                    if let Some(ev) = coverage_registry.update_domain(
                        &params.session_id,
                        domain,
                        cov,
                        format!("adapter {} session {:?}", params.adapter_id, params.action),
                    ) {
                        events.push(ev);
                    }
                }
                let aggregate_coverage = snapshot.minimum_coverage();
                guard.sessions.insert(
                    params.session_id.clone(),
                    AdapterSessionRecord {
                        session_id: params.session_id.clone(),
                        adapter_id: params.adapter_id.clone(),
                        primary_scope: params.primary_scope.clone(),
                        scopes: params.scopes.clone(),
                        identity: params.identity.clone(),
                        coverage: snapshot,
                        aggregate_coverage,
                    },
                );
                Ok((
                    AgentSessionResult {
                        ok: true,
                        session_id: params.session_id.clone(),
                        aggregate_coverage,
                    },
                    events,
                ))
            }
            AgentSessionAction::Close => {
                adapter
                    .record
                    .active_session_ids
                    .retain(|s| s != &params.session_id);
                if adapter.record.active_session_ids.is_empty()
                    && adapter.record.state == AdapterState::SessionActive
                {
                    adapter.record.state = AdapterState::Registered;
                }
                guard.sessions.remove(&params.session_id);
                let existing_snapshot = coverage_registry.snapshot(&params.session_id);
                let has_os_enforced = [
                    CoverageDomain::ProcessTree,
                    CoverageDomain::FileSystem,
                    CoverageDomain::Network,
                    CoverageDomain::CommandExec,
                    CoverageDomain::CredentialAccess,
                ]
                .into_iter()
                .any(|d| existing_snapshot.get(d) == ExecutionCoverage::Enforced);
                if has_os_enforced {
                    if let Some(ev) = coverage_registry.update_domain(
                        &params.session_id,
                        CoverageDomain::ToolCall,
                        ExecutionCoverage::Unavailable,
                        format!("adapter {} session closed", params.adapter_id),
                    ) {
                        events.push(ev);
                    }
                } else {
                    coverage_registry.remove_session(&params.session_id);
                }
                Ok((
                    AgentSessionResult {
                        ok: true,
                        session_id: params.session_id.clone(),
                        aggregate_coverage: ExecutionCoverage::Unknown,
                    },
                    events,
                ))
            }
        }
    }

    pub fn record_observation(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
    ) -> Result<(), AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.sessions.contains_key(session_id) {
            return Err(AdapterRegistryError::SessionNotFound(session_id.clone()));
        }
        let Some(adapter) = guard.adapters.get_mut(adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                adapter_id.to_owned(),
            ));
        };
        adapter.record.observed_events = adapter.record.observed_events.saturating_add(1);
        Ok(())
    }

    /// Records a post-hoc `agent.observe` telemetry event and advances `CoverageDomain::ToolCall`
    /// to `Observed` when weaker than `Observed` (and not `Degraded`).
    ///
    /// Security invariant: `agent.observe` NEVER promotes `CoverageDomain::ProcessTree` or
    /// `CoverageDomain::CommandExec` (or any domain) to `Cooperative` or `Enforced`.
    pub fn record_observation_with_coverage(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        coverage_registry: &CoverageRegistry,
    ) -> Result<Option<CoverageChangeEvent>, AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(adapter) = guard.adapters.get_mut(adapter_id) else {
            return Err(AdapterRegistryError::AdapterNotRegistered(
                adapter_id.to_owned(),
            ));
        };
        adapter.record.observed_events = adapter.record.observed_events.saturating_add(1);

        let current_tool_cov = coverage_registry
            .snapshot(session_id)
            .get(CoverageDomain::ToolCall);
        let mut event = None;
        if matches!(
            current_tool_cov,
            ExecutionCoverage::Unknown
                | ExecutionCoverage::Unsupported
                | ExecutionCoverage::Unavailable
        ) {
            event = coverage_registry.update_domain(
                session_id,
                CoverageDomain::ToolCall,
                ExecutionCoverage::Observed,
                format!("adapter {adapter_id} post-hoc observation"),
            );
            if let Some(session) = guard.sessions.get_mut(session_id) {
                let _ = session.coverage.update(
                    CoverageDomain::ToolCall,
                    ExecutionCoverage::Observed,
                    "post-hoc observation",
                );
                session.aggregate_coverage = session.coverage.minimum_coverage();
            }
        }
        Ok(event)
    }

    /// Updates a specific coverage domain for a session and returns any transition event.
    /// Plain `Adapter` instances cannot self-promote any domain to `Enforced`.
    pub fn update_session_coverage(
        &self,
        session_id: &ExecutionSessionId,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: &str,
        coverage_registry: &CoverageRegistry,
    ) -> Result<Option<CoverageChangeEvent>, AdapterRegistryError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let adapter_id = guard
            .sessions
            .get(session_id)
            .map(|s| s.adapter_id.clone())
            .ok_or_else(|| AdapterRegistryError::SessionNotFound(session_id.clone()))?;
        let is_plain_adapter = guard
            .adapters
            .get(&adapter_id)
            .is_some_and(|a| a.record.kind == PluginKind::Adapter);
        if is_plain_adapter
            && domain != CoverageDomain::ToolCall
            && matches!(
                new_coverage,
                ExecutionCoverage::Cooperative | ExecutionCoverage::Enforced
            )
        {
            return Err(AdapterRegistryError::CoveragePromotionForbidden {
                domain,
                requested: new_coverage,
            });
        }
        let effective_coverage = if is_plain_adapter && new_coverage == ExecutionCoverage::Enforced
        {
            ExecutionCoverage::Cooperative
        } else {
            new_coverage
        };
        let Some(session) = guard.sessions.get_mut(session_id) else {
            return Err(AdapterRegistryError::SessionNotFound(session_id.clone()));
        };
        let _ = session.coverage.update(domain, effective_coverage, reason);
        session.aggregate_coverage = session.coverage.minimum_coverage();
        Ok(coverage_registry.update_domain(session_id, domain, effective_coverage, reason))
    }
}
