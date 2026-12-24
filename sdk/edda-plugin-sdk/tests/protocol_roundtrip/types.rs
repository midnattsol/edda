use super::*;

#[test]
fn v1_1_protocol_types_roundtrip_all_hooks_capabilities_and_frames() {
    assert!(is_supported_protocol_version("1.0"));
    assert!(is_supported_protocol_version("1.1"));
    assert!(!is_supported_protocol_version("2.0"));

    assert_eq!(ExecutionHookKind::ALL.len(), 19);
    let mut mask = 0usize;
    for hook in ExecutionHookKind::ALL {
        assert_eq!(ExecutionHookKind::from_str_name(hook.as_str()), Some(hook));
        let json = serde_json::to_string(&hook).unwrap();
        let back: ExecutionHookKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, hook);
        assert_eq!(mask & hook.bit(), 0);
        mask |= hook.bit();
    }
    assert_eq!(mask.count_ones(), 19);
    assert!(ExecutionHookKind::AfterAction.is_post_hoc());

    assert_eq!(PluginCapability::ALL.len(), 18);
    for cap in PluginCapability::ALL {
        assert_eq!(PluginCapability::from_str_name(cap.as_str()), Some(cap));
        let json = serde_json::to_string(&cap).unwrap();
        let back: PluginCapability = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cap);
    }

    for kind in [
        PluginKind::Adapter,
        PluginKind::PolicyPlugin,
        PluginKind::UtilityPlugin,
        PluginKind::SupervisedExecutionBackend,
    ] {
        let json = serde_json::to_string(&kind).unwrap();
        let back: PluginKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, kind);
    }

    // InitializeParamsV11 accepts both v1.0 JSON (without host_app_id/host_capabilities) and v1.1 JSON
    let v10_json = serde_json::json!({
        "protocol_version": "1.0",
        "edda_version": "0.2.0",
        "plugin_id": "com.edda.legacy",
        "granted_capabilities": ["context.read"],
        "subscribed_events": [],
        "settings": {},
        "locale": "en"
    });
    let parsed_v10: InitializeParamsV11 = serde_json::from_value(v10_json).unwrap();
    assert_eq!(parsed_v10.host_app_id, None);
    assert!(parsed_v10.host_capabilities.is_empty());

    // Scope & HostContextSnapshot roundtrip
    let snap = fixtures::sample_host_snapshot(
        "headless-workspace-host",
        fixtures::headless_workspace_capabilities(),
        true,
    );
    assert!(snap.has_capability(HostCapability::WORKSPACE));
    assert!(!snap.has_capability(HostCapability::TAB));
    let snap_roundtrip: HostContextSnapshot =
        serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
    assert_eq!(snap_roundtrip, snap);
    assert_eq!(snap_roundtrip.scope_digest(), snap.scope_digest());

    // ScopeKind::Custom roundtrip
    let custom_scope = ScopeRef::custom("space", "eu-west");
    let custom_rt: ScopeRef =
        serde_json::from_value(serde_json::to_value(&custom_scope).unwrap()).unwrap();
    assert_eq!(custom_rt.kind, ScopeKind::Custom("space".to_owned()));

    // ExecutionEvaluateParams / ExecutionVerdictResult / ExecutionResult roundtrip
    let req =
        fixtures::sample_aws_destructive_request("edda", fixtures::edda_host_capabilities(), true);
    let eval_params = ExecutionEvaluateParams {
        request: req.clone(),
        timeout_ms: Some(1500),
    };
    let eval_rt: ExecutionEvaluateParams =
        serde_json::from_value(serde_json::to_value(&eval_params).unwrap()).unwrap();
    assert_eq!(eval_rt, eval_params);

    let verdict = ExecutionVerdictResult::deny("destructive aws call", "aws_deny")
        .with_coverage(ExecutionCoverage::Cooperative);
    let verdict_rt: ExecutionVerdictResult =
        serde_json::from_value(serde_json::to_value(&verdict).unwrap()).unwrap();
    assert_eq!(verdict_rt, verdict);

    let exec_res = ExecutionResult {
        request_id: ExecutionRequestId(7),
        decision: ExecutionDecision::Deny,
        executed: false,
        outcome_code: "blocked".to_owned(),
        coverage_at_eval: ExecutionCoverage::Cooperative,
        duration_ms: 4,
    };
    let exec_res_rt: ExecutionResult =
        serde_json::from_value(serde_json::to_value(&exec_res).unwrap()).unwrap();
    assert_eq!(exec_res_rt, exec_res);

    // Agent* & ExecutionCoverage* & Bridge frames roundtrip
    let reg = AgentRegisterParams {
        adapter_id: "codex".to_owned(),
        agent_name: "Codex".to_owned(),
        agent_version: "0.117.0".to_owned(),
        supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
        reported_coverage: ExecutionCoverage::Cooperative,
        capabilities: vec!["agent.register".to_owned()],
        os_pid: Some(1234),
        executable_path: Some("/usr/bin/codex".to_owned()),
    };
    let reg_rt: AgentRegisterParams =
        serde_json::from_value(serde_json::to_value(&reg).unwrap()).unwrap();
    assert_eq!(reg_rt, reg);

    let reg_res = AgentRegisterResult {
        registered: true,
        adapter_id: "codex".to_owned(),
        host_app_id: HostApplicationId::new("edda").0,
        coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentRegisterResult>(serde_json::to_value(&reg_res).unwrap())
            .unwrap(),
        reg_res
    );

    let ses = AgentSessionParams {
        session_id: ExecutionSessionId::new("ses-1"),
        adapter_id: "codex".to_owned(),
        action: AgentSessionAction::Start,
        primary_scope: ScopeRef::agent("codex"),
        scopes: vec![ScopeRef::workspace("ws-1")],
        identity: ExecutionIdentity {
            actor_id: ActorId::new("adapter:codex"),
            actor_kind: edda_plugin_sdk::ExecutionActorKind::AgentAdapter,
            trust: IdentityTrust::VerifiedChannel,
            os_pid: Some(1234),
            process_start_time: Some(99),
            parent_pid: None,
            executable_path: None,
            channel_id: Some("uds".to_owned()),
            adapter_id: Some("codex".to_owned()),
        },
        coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
    };
    assert_eq!(
        serde_json::from_value::<AgentSessionParams>(serde_json::to_value(&ses).unwrap()).unwrap(),
        ses
    );
    let ses_res = AgentSessionResult {
        ok: true,
        session_id: ExecutionSessionId::new("ses-1"),
        aggregate_coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentSessionResult>(serde_json::to_value(&ses_res).unwrap())
            .unwrap(),
        ses_res
    );

    let obs = AgentObserveParams {
        session_id: ExecutionSessionId::new("ses-1"),
        adapter_id: "codex".to_owned(),
        hook: ExecutionHookKind::AfterAction,
        action: ExecutionAction::ToolCall,
        summary: "ran ls".to_owned(),
        outcome_code: "ok".to_owned(),
        duration_ms: 12,
        coverage: ExecutionCoverage::Observed,
    };
    assert_eq!(
        serde_json::from_value::<AgentObserveParams>(serde_json::to_value(&obs).unwrap()).unwrap(),
        obs
    );
    let obs_res = AgentObserveResult { recorded: true };
    assert_eq!(
        serde_json::from_value::<AgentObserveResult>(serde_json::to_value(&obs_res).unwrap())
            .unwrap(),
        obs_res
    );

    let auth = AgentAuthorizeParams {
        request: req,
        require_human_confirm: true,
    };
    assert_eq!(
        serde_json::from_value::<AgentAuthorizeParams>(serde_json::to_value(&auth).unwrap())
            .unwrap(),
        auth
    );
    let auth_res = AgentAuthorizeResult {
        decision: ExecutionDecision::Confirm,
        authorized: false,
        authorization_id: Some(AuthorizationId(42)),
        reason: Some("confirm".to_owned()),
        code: Some("confirm_required".to_owned()),
        coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentAuthorizeResult>(serde_json::to_value(&auth_res).unwrap())
            .unwrap(),
        auth_res
    );

    let tool_call = fixtures::sample_tool_call_params(
        "codex",
        "ses-1",
        "shell",
        "aws s3 ls",
        ExecutionCoverage::Cooperative,
    );
    assert_eq!(
        serde_json::from_value::<AgentToolCallParams>(serde_json::to_value(&tool_call).unwrap())
            .unwrap(),
        tool_call
    );
    let tool_res = AgentToolCallResult {
        decision: ExecutionDecision::Allow,
        allowed: true,
        reason: None,
        code: None,
        coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentToolCallResult>(serde_json::to_value(&tool_res).unwrap())
            .unwrap(),
        tool_res
    );

    let cov_params = ExecutionCoverageParams {
        session_id: Some(ExecutionSessionId::new("ses-1")),
        adapter_id: Some("codex".to_owned()),
        domain: Some(CoverageDomain::ToolCall),
        coverage: Some(ExecutionCoverage::Cooperative),
        reason: Some("hook active".to_owned()),
    };
    assert_eq!(
        serde_json::from_value::<ExecutionCoverageParams>(
            serde_json::to_value(&cov_params).unwrap()
        )
        .unwrap(),
        cov_params
    );
    let cov_res = ExecutionCoverageResult {
        session_id: Some(ExecutionSessionId::new("ses-1")),
        snapshot: Some(SessionCoverageSnapshot::with_uniform(
            ExecutionCoverage::Cooperative,
        )),
        aggregate_coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<ExecutionCoverageResult>(serde_json::to_value(&cov_res).unwrap())
            .unwrap(),
        cov_res
    );

    let bridge_req = BridgeRequestFrame::new(
        RpcId::Number(9),
        "tok-abc",
        METHOD_AGENT_TOOL_CALL,
        serde_json::json!({}),
    );
    let bridge_rt: BridgeRequestFrame =
        serde_json::from_value(serde_json::to_value(&bridge_req).unwrap()).unwrap();
    assert_eq!(bridge_rt, bridge_req);

    let bridge_resp = BridgeResponseFrame::ok(RpcId::Number(9), serde_json::json!({"ok": true}));
    let encoded = encode_ndjson_frame(&bridge_resp).unwrap();
    let parsed_resp = parse_bridge_response_line(&encoded).unwrap();
    assert_eq!(parsed_resp, bridge_resp);

    // v1.1 Event payload roundtrip
    let ev = DispatchedEvent {
        seq: 5,
        topic: PluginEventKind::AdapterLifecycleChanged,
        payload: PluginEventPayload::AdapterLifecycleChanged {
            schema_version: 1,
            host_app_id: "headless-workspace-host".to_owned(),
            adapter_id: "codex".to_owned(),
            session_id: Some("ses-1".to_owned()),
            phase: AdapterLifecyclePhase::Registered,
            coverage: ExecutionCoverage::Cooperative,
            detail: None,
        },
    };
    assert_eq!(
        serde_json::from_value::<DispatchedEvent>(serde_json::to_value(&ev).unwrap()).unwrap(),
        ev
    );
}
