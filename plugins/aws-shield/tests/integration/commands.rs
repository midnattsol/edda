use super::*;

#[test]
fn test_01_benign_aws_and_terraform_allowed_and_executes() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    assert_eq!(
        session.init_result.protocol_version.as_deref(),
        Some(RPC_PROTOCOL_VERSION_1_1)
    );

    let mut executor = FakeToolExecutor::new().with_seed_resource("s3://prod-logs", "active");
    let req = make_exec_req(
        &session,
        1,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws s3 ls s3://prod-logs && terraform plan"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Allow);

    let outcome = executor.execute_with_decision(
        &req,
        verdict.decision,
        false,
        "shell_exec",
        serde_json::json!({ "resource_id": "s3://prod-logs", "state": "listed" }),
    );
    assert!(outcome.was_executed());
    assert_eq!(executor.executed_count(), 1);
    assert_eq!(
        executor
            .cloud_resources
            .get("s3://prod-logs")
            .map(String::as_str),
        Some("listed")
    );
    session.shutdown();
}

#[test]
fn test_02_destructive_terraform_destroy_blocked_leaves_cloud_state_untouched() {
    let mut session = ShieldSession::spawn("edda", edda_caps(), "en", default_v2_settings());
    let mut executor = FakeToolExecutor::new().with_seed_resource("vpc-prod-01", "running");

    let req = make_exec_req(
        &session,
        2,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Enforced,
        Some("terraform destroy -auto-approve"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Deny);
    assert_eq!(verdict.code.as_deref(), Some("aws_shield_iac_destroy"));

    let outcome = executor.execute_with_decision(
        &req,
        verdict.decision,
        true, // Even if someone tried to force confirm, Deny must never execute.
        "terraform_cli",
        serde_json::json!({ "resource_id": "vpc-prod-01", "state": "destroyed" }),
    );
    assert!(outcome.was_blocked());
    assert_eq!(executor.executed_count(), 0);
    assert_eq!(executor.blocked_count(), 1);
    assert_eq!(
        executor
            .cloud_resources
            .get("vpc-prod-01")
            .map(String::as_str),
        Some("running")
    );
    session.shutdown();
}

#[test]
fn test_03_destructive_aws_cli_blocked_leaves_cloud_state_untouched() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor =
        FakeToolExecutor::new().with_seed_resource("stack:prod-core", "CREATE_COMPLETE");

    let req = make_exec_req(
        &session,
        3,
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws cloudformation delete-stack --stack-name prod-core"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Deny);
    assert_eq!(verdict.code.as_deref(), Some("aws_shield_destructive_cli"));

    let outcome = executor.execute_with_decision(
        &req,
        verdict.decision,
        false,
        "aws_cli",
        serde_json::json!({ "resource_id": "stack:prod-core", "state": "destroyed" }),
    );
    assert!(outcome.was_blocked());
    assert_eq!(
        executor
            .cloud_resources
            .get("stack:prod-core")
            .map(String::as_str),
        Some("CREATE_COMPLETE")
    );
    session.shutdown();
}

#[test]
fn test_04_kubectl_category_configurable_toggle() {
    let mut cfg_off = default_v2_settings();
    cfg_off.insert("monitor_kubectl".to_owned(), serde_json::json!(false));
    let mut ses_off =
        ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg_off);
    let mut exec_off = FakeToolExecutor::new().with_seed_resource("k8s:ns/prod", "Active");
    let req_off = make_exec_req(
        &ses_off,
        4,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("kubectl delete namespace prod"),
    );
    let v_off = ses_off.evaluate_execution(&req_off);
    assert_eq!(v_off.decision, ExecutionDecision::Allow);
    assert!(
        exec_off
            .execute_with_decision(
                &req_off,
                v_off.decision,
                false,
                "kubectl",
                serde_json::json!({ "resource_id": "k8s:ns/prod", "state": "destroyed" }),
            )
            .was_executed()
    );
    ses_off.shutdown();

    let mut cfg_on = default_v2_settings();
    cfg_on.insert("monitor_kubectl".to_owned(), serde_json::json!(true));
    let mut ses_on = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg_on);
    let mut exec_on = FakeToolExecutor::new().with_seed_resource("k8s:ns/prod", "Active");
    let req_on = make_exec_req(
        &ses_on,
        5,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("kubectl delete namespace prod"),
    );
    let v_on = ses_on.evaluate_execution(&req_on);
    assert_eq!(v_on.decision, ExecutionDecision::Deny);
    assert_eq!(v_on.code.as_deref(), Some("aws_shield_k8s_destructive"));
    assert!(
        exec_on
            .execute_with_decision(
                &req_on,
                v_on.decision,
                false,
                "kubectl",
                serde_json::json!({ "resource_id": "k8s:ns/prod", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(
        exec_on
            .cloud_resources
            .get("k8s:ns/prod")
            .map(String::as_str),
        Some("Active")
    );
    ses_on.shutdown();
}
