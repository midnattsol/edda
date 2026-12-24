use super::*;

#[test]
fn test_05_network_metadata_ssrf_blocked_and_loopback_allowed() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new();

    let ssrf_req = with_targets(
        make_exec_req(
            &session,
            6,
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            true,
            ExecutionCoverage::Enforced,
            Some("GET http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
        ),
        vec![ExecutionTarget::NetworkEndpoint {
            host: "169.254.169.254".to_owned(),
            port: 80,
            scheme: "http".to_owned(),
        }],
    );
    let ssrf_verdict = session.evaluate_execution(&ssrf_req);
    assert_eq!(ssrf_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        ssrf_verdict.code.as_deref(),
        Some("aws_shield_metadata_ssrf")
    );
    assert!(
        executor
            .execute_with_decision(
                &ssrf_req,
                ssrf_verdict.decision,
                false,
                "http_fetch",
                serde_json::json!({}),
            )
            .was_blocked()
    );
    assert!(executor.network_requests.is_empty());

    let local_req = with_targets(
        make_exec_req(
            &session,
            7,
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            true,
            ExecutionCoverage::Enforced,
            Some("GET http://127.0.0.1:8080/health"),
        ),
        vec![ExecutionTarget::NetworkEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8080,
            scheme: "http".to_owned(),
        }],
    );
    let local_verdict = session.evaluate_execution(&local_req);
    assert_eq!(local_verdict.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &local_req,
                local_verdict.decision,
                false,
                "http_fetch",
                serde_json::json!({}),
            )
            .was_executed()
    );
    assert_eq!(executor.network_requests, vec!["http://127.0.0.1:8080"]);
    session.shutdown();
}

#[test]
fn test_06_secrets_access_requires_human_confirm_and_inline_secret_blocked() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new();

    let sec_req = with_targets(
        make_exec_req(
            &session,
            8,
            ExecutionHookKind::BeforeSecretAccess,
            ExecutionAction::SecretAccess,
            true,
            ExecutionCoverage::Enforced,
            Some("secret_ref:sec:prod:deploy_key"),
        ),
        vec![ExecutionTarget::SecretRef {
            ref_id: "sec:prod:deploy_key".to_owned(),
            scope: ScopeRef::workspace("ws-prod"),
        }],
    );
    let sec_verdict = session.evaluate_execution(&sec_req);
    assert_eq!(sec_verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(
        sec_verdict.code.as_deref(),
        Some("aws_shield_secret_access_confirm")
    );

    assert!(
        executor
            .execute_with_decision(
                &sec_req,
                sec_verdict.decision,
                false,
                "broker_lease",
                serde_json::json!({}),
            )
            .was_blocked()
    );
    assert!(executor.secret_leases_issued.is_empty());

    assert!(
        executor
            .execute_with_decision(
                &sec_req,
                sec_verdict.decision,
                true,
                "broker_lease",
                serde_json::json!({}),
            )
            .was_executed()
    );
    assert_eq!(executor.secret_leases_issued, vec!["sec:prod:deploy_key"]);

    let inline_req = make_exec_req(
        &session,
        9,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"),
    );
    let inline_verdict = session.evaluate_execution(&inline_req);
    assert_eq!(inline_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        inline_verdict.code.as_deref(),
        Some("aws_shield_inline_secret_detected")
    );
    session.shutdown();
}

#[test]
fn test_07_filesystem_sensitive_paths_blocked_and_workspace_allowed() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new()
        .with_seed_file("/home/user/.aws/credentials", "seed-aws-creds")
        .with_seed_file("/workspace/app/README.md", "hello");

    let bad_write = with_targets(
        make_exec_req(
            &session,
            10,
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            true,
            ExecutionCoverage::Enforced,
            Some("write /home/user/.aws/credentials"),
        ),
        vec![ExecutionTarget::FilePath {
            path: "/home/user/.aws/credentials".to_owned(),
            resolved: Some("/home/user/.aws/credentials".to_owned()),
        }],
    );
    let bad_verdict = session.evaluate_execution(&bad_write);
    assert_eq!(bad_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        bad_verdict.code.as_deref(),
        Some("aws_shield_sensitive_file_write")
    );
    assert!(
        executor
            .execute_with_decision(
                &bad_write,
                bad_verdict.decision,
                false,
                "fs_write",
                serde_json::json!({ "path": "/home/user/.aws/credentials", "content": "overwritten" }),
            )
            .was_blocked()
    );
    assert_eq!(
        executor
            .files
            .get("/home/user/.aws/credentials")
            .map(String::as_str),
        Some("seed-aws-creds")
    );

    let ok_write = with_targets(
        make_exec_req(
            &session,
            11,
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            true,
            ExecutionCoverage::Enforced,
            Some("write /workspace/app/README.md"),
        ),
        vec![ExecutionTarget::FilePath {
            path: "/workspace/app/README.md".to_owned(),
            resolved: Some("/workspace/app/README.md".to_owned()),
        }],
    );
    let ok_verdict = session.evaluate_execution(&ok_write);
    assert_eq!(ok_verdict.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &ok_write,
                ok_verdict.decision,
                false,
                "fs_write",
                serde_json::json!({ "path": "/workspace/app/README.md", "content": "updated" }),
            )
            .was_executed()
    );
    assert_eq!(
        executor
            .files
            .get("/workspace/app/README.md")
            .map(String::as_str),
        Some("updated")
    );
    session.shutdown();
}

#[test]
fn test_08_process_spawn_destructive_blocked_and_benign_allowed() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new().with_seed_resource("db:prod", "online");

    let spawn_bad = with_targets(
        make_exec_req(
            &session,
            12,
            ExecutionHookKind::BeforeProcessSpawn,
            ExecutionAction::ProcessSpawn,
            true,
            ExecutionCoverage::Enforced,
            Some("aws rds delete-db-instance --db-instance-identifier prod"),
        ),
        vec![ExecutionTarget::Process {
            pid: 0,
            program: "aws".to_owned(),
        }],
    );
    let v_bad = session.evaluate_execution(&spawn_bad);
    assert_eq!(v_bad.decision, ExecutionDecision::Deny);
    assert!(
        executor
            .execute_with_decision(
                &spawn_bad,
                v_bad.decision,
                false,
                "spawn",
                serde_json::json!({ "resource_id": "db:prod", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(
        executor.cloud_resources.get("db:prod").map(String::as_str),
        Some("online")
    );

    let spawn_ok = with_targets(
        make_exec_req(
            &session,
            13,
            ExecutionHookKind::BeforeProcessSpawn,
            ExecutionAction::ProcessSpawn,
            true,
            ExecutionCoverage::Enforced,
            Some("cargo test --offline"),
        ),
        vec![ExecutionTarget::Process {
            pid: 0,
            program: "cargo".to_owned(),
        }],
    );
    let v_ok = session.evaluate_execution(&spawn_ok);
    assert_eq!(v_ok.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &spawn_ok,
                v_ok.decision,
                false,
                "spawn",
                serde_json::json!({})
            )
            .was_executed()
    );
    session.shutdown();
}
