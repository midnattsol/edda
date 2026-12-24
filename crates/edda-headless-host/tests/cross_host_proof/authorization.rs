use super::*;

#[test]
fn protection_or_policy_change_between_submit_and_approve_invalidates_token() {
    let tmp = temp_dir("token-revalidation");
    let host_root = tmp.path().join("host-state");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws_dir).expect("create workspace dir");

    let host = HeadlessWorkspaceHost::new(&host_root, "ws-reval", "Reval Space", ws_dir)
        .expect("init headless host");
    // Agent is unprotected; workspace starts protected, so live `any_protected == true`.
    host.register_agent("agent-reval", "Reval Worker", false);
    let ses_id = ExecutionSessionId::new("ses-reval-1");
    host.start_session(
        ses_id.clone(),
        "agent-reval",
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
    )
    .expect("start session");

    let secret_ref = host
        .secret_store()
        .insert_literal("sec:ws-reval:api_key", "synthetic-secret-reval")
        .expect("insert secret");

    host.set_scoped_rules(vec![ScopedPolicyRule {
        rule_id: "confirm-tool".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-reval".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: edda_security_core::policy::PolicyDecisionKind::Confirm,
        reason: "Human confirmation required".to_owned(),
        reason_es: None,
        code: Some("confirm_tool".to_owned()),
    }]);

    let mut executor = HeadlessToolExecutor::new().with_seed_resource("svc:prod", "v1");

    // 1. Submit ToolCall while workspace is protected -> pending token bound to protected state.
    let pending_tool = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::ToolCall {
                tool_name: "deploy".to_owned(),
                command_preview: "deploy svc:prod v2".to_owned(),
                resource_id: Some("svc:prod".to_owned()),
                next_state: Some("v2".to_owned()),
            },
            &mut executor,
        )
        .expect("submit tool call")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected RequiresHumanApproval, got {other:?}"),
    };

    // Submit SecretAccess while workspace is protected as well.
    let pending_secret = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::SecretAccess {
                ref_id: secret_ref,
                ttl: Duration::from_secs(30),
                single_use: true,
            },
            &mut executor,
        )
        .expect("submit secret access")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected RequiresHumanApproval, got {other:?}"),
    };

    // Mutate workspace protection between submit_action and approve_and_execute!
    host.set_workspace_protection(false);

    let tool_err = host
        .approve_and_execute(&pending_tool, &mut executor)
        .expect_err("workspace protection change must invalidate pending tool token");
    assert!(matches!(
        tool_err,
        HeadlessHostError::Authorization(
            AuthorizationError::TargetDigestMismatch | AuthorizationError::ProtectionChanged
        )
    ));
    assert_eq!(
        executor.cloud_resources.get("svc:prod").map(String::as_str),
        Some("v1")
    );
    assert!(executor.executed_request_ids.is_empty());

    let secret_err = host
        .approve_and_execute(&pending_secret, &mut executor)
        .expect_err("workspace protection change must invalidate pending secret token");
    assert!(matches!(
        secret_err,
        HeadlessHostError::Credential(_) | HeadlessHostError::Authorization(_)
    ));
    assert!(executor.issued_secret_refs.is_empty());

    // 2. Also prove policy rule change between submit_action and approve_and_execute invalidates token.
    host.set_workspace_protection(true);
    let pending_tool_2 = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::ToolCall {
                tool_name: "deploy".to_owned(),
                command_preview: "deploy svc:prod v2".to_owned(),
                resource_id: Some("svc:prod".to_owned()),
                next_state: Some("v2".to_owned()),
            },
            &mut executor,
        )
        .expect("submit tool call 2")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected RequiresHumanApproval, got {other:?}"),
    };

    host.set_scoped_rules(vec![ScopedPolicyRule {
        rule_id: "confirm-tool-v2".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-reval".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: edda_security_core::policy::PolicyDecisionKind::Confirm,
        reason: "Updated policy".to_owned(),
        reason_es: None,
        code: Some("confirm_tool_v2".to_owned()),
    }]);

    let policy_err = host
        .approve_and_execute(&pending_tool_2, &mut executor)
        .expect_err("policy rule change must invalidate pending token");
    assert!(matches!(
        policy_err,
        HeadlessHostError::Authorization(AuthorizationError::PolicyMismatch)
    ));
    assert_eq!(
        executor.cloud_resources.get("svc:prod").map(String::as_str),
        Some("v1")
    );
    assert!(executor.executed_request_ids.is_empty());

    host.shutdown();
}

#[test]
fn cynamon_space_multi_workspace_concurrent_agents_workflow_acp_and_aws_shield() {
    use edda_exec_runtime::process_supervision::ProcessSupervisor;
    use edda_headless_host::{
        AgentExecutionMode, HeadlessSpaceHost, SpaceWorkflowStep, SpaceWorkspaceSpec,
        SyntheticAcpRequest,
    };
    use edda_plugin_host::adapters::AdapterBridgeClient;
    use edda_plugin_host::rpc::METHOD_EXECUTION_COVERAGE;
    use edda_security_core::policy::PolicyDecisionKind;
    use std::sync::Arc;

    let tmp = temp_dir("cynamon-space");
    let plugins_dir = tmp.path().join("plugins");
    let (_staged, binary_sha256) = build_and_stage_aws_shield(&plugins_dir);

    // Leave room for the bridge's Unix socket name even with seven-digit PIDs.
    let space_root = tmp.path().join("space");
    let ws_a_dir = tmp.path().join("ws-alpha");
    let ws_b_dir = tmp.path().join("ws-beta");

    let space = HeadlessSpaceHost::new(&space_root, "cynamon", "space-main", "Cynamon Main Space")
        .expect("create HeadlessSpaceHost");

    // Global Space policy: require at least Cooperative minimum coverage across the Space.
    space.set_global_policies(vec![ExecutionPolicy::new(
        "space-min-cov-cooperative",
        ExecutionScope::Global,
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Cooperative),
    )]);
    space.set_global_rules(vec![ScopedPolicyRule {
        rule_id: "space-global-baseline-allow".to_owned(),
        scope_level: PolicyScopeLevel::Global,
        scope_id: None,
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Allow,
        reason: "Global Space baseline allows non-destructive ops".to_owned(),
        reason_es: None,
        code: Some("space_baseline_allow".to_owned()),
    }]);

    // Workspace A (protected, strict Confirm for ToolCall) and Workspace B (unprotected, Allow).
    space
        .add_workspace(SpaceWorkspaceSpec {
            workspace_id: "ws-a".to_owned(),
            name: "Workspace Alpha".to_owned(),
            root_dir: ws_a_dir.clone(),
            protected: true,
            policies: vec![],
            scoped_rules: vec![ScopedPolicyRule {
                rule_id: "ws-a-confirm-tools".to_owned(),
                scope_level: PolicyScopeLevel::Workspace,
                scope_id: Some("ws-a".to_owned()),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Confirm,
                reason: "Workspace A requires human confirm".to_owned(),
                reason_es: None,
                code: Some("ws_a_confirm".to_owned()),
            }],
        })
        .expect("add ws-a");
    space
        .add_workspace(SpaceWorkspaceSpec {
            workspace_id: "ws-b".to_owned(),
            name: "Workspace Beta".to_owned(),
            root_dir: ws_b_dir.clone(),
            protected: false,
            policies: vec![],
            scoped_rules: vec![],
        })
        .expect("add ws-b");

    // Load exact same aws-shield binary into Cynamon Space host with isolated consent/store.
    let settings = BTreeMap::from([(
        "com.edda.aws-shield".to_owned(),
        BTreeMap::from([
            (
                "strict_destructive_block".to_owned(),
                serde_json::json!(true),
            ),
            ("monitor_kubectl".to_owned(), serde_json::json!(true)),
            ("coverage_strict_mode".to_owned(), serde_json::json!(false)),
        ]),
    )]);
    space
        .reload_plugins_with_settings(vec![plugins_dir], "en", settings)
        .expect("reload aws-shield in space");
    let snap = space
        .plugin_host()
        .plugin_snapshot("com.edda.aws-shield")
        .expect("aws-shield snapshot");
    assert_eq!(
        snap.entrypoint_sha256.as_deref(),
        Some(binary_sha256.as_str())
    );
    space
        .approve_plugin_consent("com.edda.aws-shield")
        .expect("approve aws-shield in cynamon space");

    // Register two concurrent agents in Workspace A (one Interactive, one Autonomous) + one in Workspace B.
    space
        .register_agent_in_workspace(
            "ws-a",
            "agent-interactive",
            "Interactive Planner",
            true,
            AgentExecutionMode::Interactive,
        )
        .expect("register interactive agent");
    space
        .register_agent_in_workspace(
            "ws-a",
            "agent-auto",
            "Autonomous Runner",
            true,
            AgentExecutionMode::Autonomous,
        )
        .expect("register autonomous agent");
    space
        .register_agent_in_workspace(
            "ws-b",
            "agent-beta",
            "Beta Worker",
            false,
            AgentExecutionMode::Interactive,
        )
        .expect("register beta agent");

    let ses_inter = ExecutionSessionId::new("ses-space-inter");
    let ses_auto = ExecutionSessionId::new("ses-space-auto");
    let ses_beta = ExecutionSessionId::new("ses-space-beta");
    for (ws, sid, aid) in [
        ("ws-a", &ses_inter, "agent-interactive"),
        ("ws-a", &ses_auto, "agent-auto"),
        ("ws-b", &ses_beta, "agent-beta"),
    ] {
        space
            .start_session_in_workspace(
                ws,
                sid.clone(),
                aid,
                SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
            )
            .expect("start session");
    }

    // Verify Space hierarchy in HostContextSnapshot has zero Edda terminal/tab/group nodes.
    let host_snap = space.host_snapshot();
    assert_eq!(host_snap.host_app_id.as_str(), "cynamon");
    assert!(
        host_snap
            .scopes
            .iter()
            .any(|n| n.scope == ScopeRef::custom("space", "space-main"))
    );
    assert!(
        host_snap
            .scopes
            .iter()
            .any(|n| n.scope == ScopeRef::workspace("ws-a"))
    );
    assert!(
        host_snap
            .scopes
            .iter()
            .any(|n| n.scope == ScopeRef::workspace("ws-b"))
    );
    assert!(host_snap.scopes.iter().all(|n| !matches!(
        n.scope.kind,
        ScopeKind::Terminal | ScopeKind::Tab | ScopeKind::Group
    )));

    // Verify isolated AdapterBridge with scoped per-(adapter, session) token works in Cynamon Space.
    let bridge_ep = space.start_adapter_bridge().expect("start space bridge");
    let tok_auto = space
        .issue_adapter_token("com.edda.adapter.codex", &ses_auto)
        .expect("issue scoped token");
    let cov_res = AdapterBridgeClient::call(
        &bridge_ep,
        tok_auto.expose_token(),
        METHOD_EXECUTION_COVERAGE,
        serde_json::json!({ "session_id": ses_auto.as_str() }),
        Duration::from_secs(2),
    )
    .expect("bridge coverage query");
    assert_eq!(cov_res["aggregate_coverage"], "enforced");

    // Verify ProcessSupervisor tracks live OS process inside Cynamon Space.
    let reg = space
        .register_live_process(&ses_inter, std::process::id(), "cynamon-worker", true)
        .expect("register live pid");
    assert_eq!(reg.fingerprint.pid, std::process::id());
    assert!(ProcessSupervisor::verify_supervised(space.process_supervisor(), &ses_inter).is_ok());

    let mut executor = HeadlessToolExecutor::new()
        .with_seed_resource("ws-a:db", "online")
        .with_seed_resource("ws-b:cache", "cold");

    // 1. Synthetic ACP request against protected Workspace A: destructive iac blocked by aws-shield.
    let acp_destroy = space
        .submit_acp_request(
            SyntheticAcpRequest {
                request_id: "acp-1".to_owned(),
                workspace_id: "ws-a".to_owned(),
                session_id: ses_inter.clone(),
                agent_id: "agent-interactive".to_owned(),
                method: "acp/tools/call".to_owned(),
                tool_name: "terraform".to_owned(),
                preview: "terraform destroy -auto-approve".to_owned(),
                resource_id: Some("ws-a:db".to_owned()),
                next_state: Some("destroyed".to_owned()),
            },
            &mut executor,
        )
        .expect("submit acp destroy");
    assert!(acp_destroy.was_blocked());
    assert_eq!(
        executor.cloud_resources.get("ws-a:db").map(String::as_str),
        Some("online")
    );

    // 2. Autonomous agent hits Confirm rule in Workspace A -> CANNOT self-approve (fails closed!).
    let approved_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let approved_flag_cb = Arc::clone(&approved_flag);
    space.set_human_confirm_handler(Some(Arc::new(move |_req, _verdict| {
        approved_flag_cb.store(true, Ordering::SeqCst);
        true
    })));
    let auto_out = space
        .submit_action(
            &ses_auto,
            HeadlessActionSpec::ToolCall {
                tool_name: "deploy".to_owned(),
                command_preview: "deploy ws-a v2".to_owned(),
                resource_id: Some("ws-a:db".to_owned()),
                next_state: Some("v2".to_owned()),
            },
            &mut executor,
        )
        .expect("submit autonomous action");
    let auto_pending = match auto_out {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("autonomous agent must stop at RequiresHumanApproval, got {other:?}"),
    };
    assert!(
        !approved_flag.load(Ordering::SeqCst),
        "autonomous agent must never trigger automatic human confirm callback"
    );
    let self_approve_err = space
        .attempt_autonomous_self_approve(&auto_pending)
        .unwrap_err();
    assert!(
        self_approve_err
            .to_string()
            .contains("AuthorizationRequired")
    );

    // 3. Interactive agent uses Cynamon's own human confirmation handler and executes once.
    let inter_out = space
        .submit_action(
            &ses_inter,
            HeadlessActionSpec::ToolCall {
                tool_name: "deploy".to_owned(),
                command_preview: "deploy ws-a v2".to_owned(),
                resource_id: Some("ws-a:db".to_owned()),
                next_state: Some("v2".to_owned()),
            },
            &mut executor,
        )
        .expect("submit interactive action");
    assert!(inter_out.was_executed());
    assert!(approved_flag.load(Ordering::SeqCst));
    assert_eq!(
        executor.cloud_resources.get("ws-a:db").map(String::as_str),
        Some("v2")
    );

    // 4. Multi-step workflow: Step 1 in unprotected Workspace B executes; Step 2 hits Workspace A Confirm
    //    without human callback (handler cleared) -> halts workflow before Step 3!
    space.set_human_confirm_handler(None);
    let wf = space
        .run_workflow(
            vec![
                SpaceWorkflowStep {
                    step_id: "step-1-ws-b".to_owned(),
                    session_id: ses_beta.clone(),
                    spec: HeadlessActionSpec::ToolCall {
                        tool_name: "cache_warm".to_owned(),
                        command_preview: "warm ws-b cache".to_owned(),
                        resource_id: Some("ws-b:cache".to_owned()),
                        next_state: Some("warm".to_owned()),
                    },
                },
                SpaceWorkflowStep {
                    step_id: "step-2-ws-a-confirm".to_owned(),
                    session_id: ses_inter.clone(),
                    spec: HeadlessActionSpec::NetworkRequest {
                        scheme: "https".to_owned(),
                        host: "127.0.0.1".to_owned(),
                        port: 8443,
                    },
                },
                SpaceWorkflowStep {
                    step_id: "step-3-never-reached".to_owned(),
                    session_id: ses_beta,
                    spec: HeadlessActionSpec::FileWrite {
                        path: ws_b_dir.join("after-halt.txt"),
                        content: "should-not-exist".to_owned(),
                    },
                },
            ],
            &mut executor,
        )
        .expect("run workflow");
    assert_eq!(wf.completed_steps, vec!["step-1-ws-b"]);
    assert_eq!(wf.halted_at_step.as_deref(), Some("step-2-ws-a-confirm"));
    assert!(
        wf.halted_outcome
            .as_ref()
            .is_some_and(|o| o.requires_human_approval())
    );
    assert!(
        !executor
            .files
            .contains_key(&ws_b_dir.join("after-halt.txt").display().to_string())
    );
    assert_eq!(
        executor
            .cloud_resources
            .get("ws-b:cache")
            .map(String::as_str),
        Some("warm")
    );

    // Cross-workspace FS isolation: Workspace B session cannot write into Workspace A root.
    let cross_ws_write = space
        .submit_action(
            &ses_auto,
            HeadlessActionSpec::FileWrite {
                path: ws_b_dir.join("cross-ws-escape.txt"),
                content: "escape".to_owned(),
            },
            &mut executor,
        )
        .expect("submit cross-workspace write");
    assert!(cross_ws_write.was_blocked());

    let audit_records = space
        .audit_log()
        .query(&AuditFilter::default())
        .expect("query space audit")
        .records;
    assert!(
        audit_records
            .iter()
            .any(|r| r.outcome_code.as_deref() == Some("autonomous_self_approval_denied"))
    );

    space.shutdown();
}
