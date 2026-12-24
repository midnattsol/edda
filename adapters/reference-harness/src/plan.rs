use super::*;

/// Executes a deterministic plan of harness steps against an authenticated Edda bridge
/// and an offline [`FakeToolExecutor`], mediating every step and emitting `after_action`
/// observations.
pub fn run_harness_plan<B: BridgeRpcCaller>(
    bridge: &mut B,
    profile: &HostProfile,
    steps: &[HarnessStep],
    executor: &mut FakeToolExecutor,
) -> Result<HarnessRunReport, ClientError> {
    let reported_cov = profile.reported_coverage();

    // 1. agent/register
    let reg_params = AgentRegisterParams {
        adapter_id: ADAPTER_ID.to_owned(),
        agent_name: AGENT_NAME.to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_hooks: HARNESS_HOOKS.to_vec(),
        reported_coverage: reported_cov,
        capabilities: vec![
            PluginCapability::AgentRegister.as_str().to_owned(),
            PluginCapability::AgentSession.as_str().to_owned(),
            PluginCapability::AgentObserve.as_str().to_owned(),
            PluginCapability::AgentAuthorize.as_str().to_owned(),
            PluginCapability::AgentToolCall.as_str().to_owned(),
            PluginCapability::ExecutionEvaluate.as_str().to_owned(),
            PluginCapability::ExecutionCoverage.as_str().to_owned(),
        ],
        os_pid: Some(std::process::id()),
        executable_path: None,
    };
    let reg_raw = bridge.call_bridge(
        METHOD_AGENT_REGISTER,
        serde_json::to_value(&reg_params).map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let _reg_res: AgentRegisterResult =
        serde_json::from_value(reg_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    // 2. agent/session (Start)
    let scopes = profile.build_scopes();
    let primary_scope = scopes
        .first()
        .cloned()
        .unwrap_or_else(|| ScopeRef::agent(ADAPTER_SHORT_ID));
    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());

    let session_id = effective_session_id(profile.session_id.as_str());
    let start_params = AgentSessionParams {
        session_id: session_id.clone(),
        adapter_id: ADAPTER_ID.to_owned(),
        action: AgentSessionAction::Start,
        primary_scope: primary_scope.clone(),
        scopes: scopes.clone(),
        identity: identity.clone(),
        coverage: SessionCoverageSnapshot::with_uniform(reported_cov),
    };
    let start_raw = bridge.call_bridge(
        METHOD_AGENT_SESSION,
        serde_json::to_value(&start_params).map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let _start_res: AgentSessionResult =
        serde_json::from_value(start_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    let mut step_reports = Vec::with_capacity(steps.len());
    let mut observed_count = 0usize;

    // 3. Mediate each step
    for step in steps {
        let req = build_execution_request(step, profile);

        if step.hook == ExecutionHookKind::AfterAction {
            let obs = AgentObserveParams {
                session_id: req.session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: req.action,
                summary: format!("harness {}: {}", step.step_id, step.preview),
                outcome_code: "observed".to_owned(),
                duration_ms: 1,
                coverage: ExecutionCoverage::Observed,
            };
            let obs_raw = bridge.call_bridge(
                METHOD_AGENT_OBSERVE,
                serde_json::to_value(&obs).map_err(|e| ClientError::Serialize(e.to_string()))?,
            )?;
            let obs_res: AgentObserveResult = serde_json::from_value(obs_raw)
                .map_err(|e| ClientError::Deserialize(e.to_string()))?;
            if obs_res.recorded {
                observed_count += 1;
            }
            step_reports.push(HarnessStepReport {
                step_id: step.step_id.clone(),
                hook: step.hook,
                decision: ExecutionDecision::Allow,
                executed: false,
                outcome_code: "observed_only".to_owned(),
                coverage: ExecutionCoverage::Observed,
                reason: Some("after_action is strictly Observed telemetry".to_owned()),
            });
            continue;
        }

        let auth_params = AgentAuthorizeParams {
            request: req.clone(),
            require_human_confirm: true,
        };
        let auth_val = serde_json::to_value(&auth_params)
            .map_err(|e| ClientError::Serialize(e.to_string()))?;

        let (decision, human_confirmed, cov_at_eval, reason) =
            match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, auth_val) {
                Ok(raw) => {
                    let auth: AgentAuthorizeResult = serde_json::from_value(raw)
                        .map_err(|e| ClientError::Deserialize(e.to_string()))?;
                    let confirmed = match auth.decision {
                        ExecutionDecision::Allow => false,
                        ExecutionDecision::Confirm => auth.authorized,
                        ExecutionDecision::Deny => false,
                    };
                    (auth.decision, confirmed, auth.coverage, auth.reason)
                }
                Err(err) => {
                    // Fail closed on bridge timeout / disconnect / auth error!
                    (
                        ExecutionDecision::Deny,
                        false,
                        ExecutionCoverage::Degraded,
                        Some(format!("bridge error failed closed: {err}")),
                    )
                }
            };

        let outcome = executor.execute_with_decision(
            &req,
            decision,
            human_confirmed,
            &step.tool_name,
            step.args.clone(),
        );
        let outcome_code = match &outcome {
            ToolExecutionOutcome::Executed { .. } => "executed",
            ToolExecutionOutcome::Blocked { .. } => "blocked",
            ToolExecutionOutcome::AwaitingConfirmation { .. } => "awaiting_confirmation",
        };

        let obs = AgentObserveParams {
            session_id: req.session_id.clone(),
            adapter_id: ADAPTER_ID.to_owned(),
            hook: ExecutionHookKind::AfterAction,
            action: req.action,
            summary: format!("{}: {outcome_code}", step.tool_name),
            outcome_code: outcome_code.to_owned(),
            duration_ms: 1,
            coverage: ExecutionCoverage::Observed,
        };
        if let Ok(obs_val) = serde_json::to_value(&obs)
            && let Ok(obs_raw) = bridge.call_bridge(METHOD_AGENT_OBSERVE, obs_val)
            && let Ok(obs_res) = serde_json::from_value::<AgentObserveResult>(obs_raw)
            && obs_res.recorded
        {
            observed_count += 1;
        }

        step_reports.push(HarnessStepReport {
            step_id: step.step_id.clone(),
            hook: step.hook,
            decision,
            executed: outcome.was_executed(),
            outcome_code: outcome_code.to_owned(),
            coverage: cov_at_eval,
            reason,
        });
    }

    // 4. agent/session (Close)
    let close_params = AgentSessionParams {
        session_id: session_id.clone(),
        adapter_id: ADAPTER_ID.to_owned(),
        action: AgentSessionAction::Close,
        primary_scope,
        scopes,
        identity,
        coverage: SessionCoverageSnapshot::with_uniform(reported_cov),
    };
    let _ = bridge.call_bridge(
        METHOD_AGENT_SESSION,
        serde_json::to_value(&close_params).map_err(|e| ClientError::Serialize(e.to_string()))?,
    );

    Ok(HarnessRunReport {
        host_app_id: profile.host_app_id.clone(),
        session_id: session_id.as_str().to_owned(),
        reported_coverage: reported_cov,
        step_reports,
        executed_count: executor.executed_count(),
        blocked_count: executor.blocked_count(),
        observed_count,
    })
}
