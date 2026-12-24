use super::*;

#[test]
fn test_09_coverage_strict_mode_denies_observed_degraded_and_unavailable() {
    let mut cfg = default_v2_settings();
    cfg.insert("coverage_strict_mode".to_owned(), serde_json::json!(true));
    let mut session = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg);
    let mut executor = FakeToolExecutor::new();

    for (idx, cov, expected_code) in [
        (
            14,
            ExecutionCoverage::Observed,
            "aws_shield_coverage_strict_observed",
        ),
        (
            15,
            ExecutionCoverage::Degraded,
            "aws_shield_coverage_strict_unavailable",
        ),
        (
            16,
            ExecutionCoverage::Unavailable,
            "aws_shield_coverage_strict_unavailable",
        ),
    ] {
        let req = make_exec_req(
            &session,
            idx,
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            true,
            cov,
            Some("aws s3 ls"),
        );
        let verdict = session.evaluate_execution(&req);
        assert_eq!(verdict.decision, ExecutionDecision::Deny);
        assert_eq!(verdict.code.as_deref(), Some(expected_code));
        assert_eq!(verdict.coverage_at_eval, Some(cov));
        assert!(
            executor
                .execute_with_decision(
                    &req,
                    verdict.decision,
                    true,
                    "aws_s3_ls",
                    serde_json::json!({ "resource_id": "bucket", "state": "listed" }),
                )
                .was_blocked()
        );
    }
    assert_eq!(executor.executed_count(), 0);
    assert_eq!(executor.blocked_count(), 3);

    let enforced_req = make_exec_req(
        &session,
        17,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Enforced,
        Some("aws s3 ls"),
    );
    let enforced_verdict = session.evaluate_execution(&enforced_req);
    assert_eq!(enforced_verdict.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &enforced_req,
                enforced_verdict.decision,
                false,
                "aws_s3_ls",
                serde_json::json!({}),
            )
            .was_executed()
    );
    session.shutdown();
}

#[test]
fn test_10_non_strict_confirm_requires_human_approval_before_state_mutation() {
    let mut cfg = default_v2_settings();
    cfg.insert(
        "strict_destructive_block".to_owned(),
        serde_json::json!(false),
    );
    let mut session = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg);
    let mut executor = FakeToolExecutor::new().with_seed_resource("s3://temp-bucket", "present");

    let req = make_exec_req(
        &session,
        18,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws s3 rb s3://temp-bucket --force"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(verdict.code.as_deref(), Some("aws_shield_destructive_cli"));

    assert!(
        executor
            .execute_with_decision(
                &req,
                verdict.decision,
                false,
                "s3_rb",
                serde_json::json!({ "resource_id": "s3://temp-bucket", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(
        executor
            .cloud_resources
            .get("s3://temp-bucket")
            .map(String::as_str),
        Some("present")
    );

    assert!(
        executor
            .execute_with_decision(
                &req,
                verdict.decision,
                true,
                "s3_rb",
                serde_json::json!({ "resource_id": "s3://temp-bucket", "state": "destroyed" }),
            )
            .was_executed()
    );
    assert!(!executor.cloud_resources.contains_key("s3://temp-bucket"));
    session.shutdown();
}

#[test]
fn test_11_custom_keywords_and_after_action_non_blocking_observation() {
    let mut cfg = default_v2_settings();
    cfg.insert(
        "custom_deny_keywords".to_owned(),
        serde_json::json!("drop database, truncate table"),
    );
    let mut session = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg);
    let mut executor = FakeToolExecutor::new();

    let kw_req = make_exec_req(
        &session,
        19,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("psql -c 'DROP DATABASE production;'"),
    );
    let kw_verdict = session.evaluate_execution(&kw_req);
    assert_eq!(kw_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        kw_verdict.code.as_deref(),
        Some("aws_shield_custom_keyword")
    );
    assert!(
        executor
            .execute_with_decision(
                &kw_req,
                kw_verdict.decision,
                false,
                "psql",
                serde_json::json!({}),
            )
            .was_blocked()
    );

    let after_req = make_exec_req(
        &session,
        20,
        ExecutionHookKind::AfterAction,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Observed,
        Some("terraform destroy -auto-approve"),
    );
    let after_verdict = session.evaluate_execution(&after_req);
    assert_eq!(after_verdict.decision, ExecutionDecision::Allow);

    let audit_info = session.execute_command("audit_rules");
    assert_eq!(audit_info["observations"], serde_json::json!(1));
    assert_eq!(audit_info["evaluations"], serde_json::json!(1));
    session.shutdown();
}

#[test]
fn test_12_cross_host_capability_negotiation_edda_vs_headless_workspace() {
    let mut edda_session = ShieldSession::spawn("edda", edda_caps(), "en", default_v2_settings());
    let mut headless_session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );

    let edda_req = make_exec_req(
        &edda_session,
        21,
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws ec2 terminate-instances --instance-ids i-abc"),
    );
    let headless_req = make_exec_req(
        &headless_session,
        22,
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws ec2 terminate-instances --instance-ids i-abc"),
    );

    let v_edda = edda_session.evaluate_execution(&edda_req);
    let v_headless = headless_session.evaluate_execution(&headless_req);

    assert_eq!(v_edda.decision, ExecutionDecision::Deny);
    assert_eq!(v_headless.decision, ExecutionDecision::Deny);
    assert_eq!(v_edda.code, v_headless.code);
    assert!(
        v_edda
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("protected terminal"))
    );
    assert!(
        v_headless
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("protected workspace/agent"))
    );

    let mut exec_edda = FakeToolExecutor::new().with_seed_resource("i-abc", "running");
    let mut exec_headless = FakeToolExecutor::new().with_seed_resource("i-abc", "running");
    assert!(
        exec_edda
            .execute_with_decision(
                &edda_req,
                v_edda.decision,
                false,
                "ec2",
                serde_json::json!({ "resource_id": "i-abc", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert!(
        exec_headless
            .execute_with_decision(
                &headless_req,
                v_headless.decision,
                false,
                "ec2",
                serde_json::json!({ "resource_id": "i-abc", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(exec_edda.cloud_resources, exec_headless.cloud_resources);

    edda_session.shutdown();
    headless_session.shutdown();
}

#[test]
fn test_13_incomplete_truncated_preview_requires_confirmation() {
    let mut session = ShieldSession::spawn("edda", edda_caps(), "en", default_v2_settings());
    let mut executor = FakeToolExecutor::new();

    let legacy_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforePaste,
        source: WriteSource::Paste,
        target_digest: ProtectionTargetDigest {
            epoch: 2,
            target_count: 1,
            sha256_hex: "aa".repeat(32),
        },
        targets: vec![ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection: protected_status(true),
        }],
        payload_hash: "bb".repeat(32),
        payload_bytes: 8192,
        paste_scan: Some(PasteScanResult {
            total_bytes: 8192,
            scanned_bytes: 4096,
            line_count: 50,
            is_multiline: true,
            has_dangerous_control: false,
            truncated_scan: true,
            truncated_preview: true,
            preview: String::new(),
        }),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: true,
        plugin_id_actor: None,
    };

    let legacy_verdict = session.evaluate_legacy(&legacy_req);
    assert_eq!(legacy_verdict.decision, PolicyDecisionKind::Confirm);
    assert_eq!(
        legacy_verdict.code.as_deref(),
        Some("aws_shield_incomplete_preview")
    );

    let mut exec_req = make_exec_req(
        &session,
        23,
        ExecutionHookKind::BeforePaste,
        ExecutionAction::Paste,
        true,
        ExecutionCoverage::Cooperative,
        Some(""),
    );
    exec_req.payload_bytes = 8192;
    let v11_verdict = session.evaluate_execution(&exec_req);
    assert_eq!(v11_verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(
        v11_verdict.code.as_deref(),
        Some("aws_shield_incomplete_preview")
    );
    assert!(
        executor
            .execute_with_decision(
                &exec_req,
                v11_verdict.decision,
                false,
                "paste",
                serde_json::json!({}),
            )
            .was_blocked()
    );
    session.shutdown();
}

#[test]
fn test_14_spanish_localization_and_commands_offline_self_check() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "es",
        default_v2_settings(),
    );

    let req = make_exec_req(
        &session,
        24,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("terraform destroy -auto-approve"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Deny);
    assert!(
        verdict
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("bloqueó"))
    );

    let sample_res = session.execute_command("evaluate_sample");
    assert_eq!(sample_res["offline_synthetic"], serde_json::json!(true));
    assert_eq!(
        sample_res["host_app_id"],
        serde_json::json!("headless-workspace-host")
    );
    assert_eq!(sample_res["samples"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        sample_res["v11_sample"]["decision"],
        serde_json::json!("deny")
    );
    session.shutdown();
}
