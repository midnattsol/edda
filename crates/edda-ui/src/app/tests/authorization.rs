use super::*;

#[test]
fn m6_human_authorization_token_single_use_policy_and_protection_revocation() {
    use edda::execution::{
        AuthorizationBinding, AuthorizationError, ExecutionAction, ExecutionCoordinator,
    };
    let coord = ExecutionCoordinator::new();
    let (req, verdict) = confirmation_fixture();
    let token = coord
        .issue_authorization_token(&req, &verdict, std::time::Duration::from_secs(60))
        .unwrap();

    // Policy mismatch rejected without consuming token.
    let bad_policy = AuthorizationBinding {
        host_app_id: &req.context.host_app_id,
        action: ExecutionAction::Paste,
        session_id: &req.session_id,
        actor_id: &req.identity.actor_id,
        scope_target_digest: &req.context.scope_target_digest,
        payload_hash: &req.payload_hash,
        policy_hash: "policy-v2",
        protection_protected: true,
    };
    assert_eq!(
        token.consume(&bad_policy),
        Err(AuthorizationError::PolicyMismatch)
    );

    // Protection change rejected without consuming token.
    let bad_prot = AuthorizationBinding {
        policy_hash: "policy-v1",
        protection_protected: false,
        ..bad_policy.clone()
    };
    assert_eq!(
        token.consume(&bad_prot),
        Err(AuthorizationError::ProtectionChanged)
    );

    // Valid binding consumes once; replay fails closed.
    let valid = AuthorizationBinding {
        protection_protected: true,
        ..bad_prot
    };
    assert!(token.consume(&valid).is_ok());
    assert_eq!(
        token.consume(&valid),
        Err(AuthorizationError::AlreadyConsumed)
    );

    // Explicit revoke invalidates unused tokens immediately.
    let token2 = coord
        .issue_authorization_token(&req, &verdict, std::time::Duration::from_secs(60))
        .unwrap();
    token2.revoke();
    assert_eq!(token2.consume(&valid), Err(AuthorizationError::Revoked));
}

#[test]
fn m6_hot_reload_preserves_shells_and_enforces_scope_precedence() {
    let dir = std::env::temp_dir().join(format!("edda-m6-hotreload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.toml");

    std::fs::write(
        &cfg_path,
        r#"
theme = "nord"
[security.policy]
[[security.policy.rules]]
id = "global-confirm"
enforcement = "mandatory"
decision = "confirm"
reason = "Global requires confirm"

[workspaces.prod]
root = "/tmp"
[workspaces.prod.policy]
[[workspaces.prod.policy.rules]]
id = "ws-allow-attempt"
enforcement = "mandatory"
decision = "allow"
reason = "Workspace tries allow"
"#,
    )
    .unwrap();

    let current = EddaConfig::default();
    let (next, delta) = current.prepare_hot_reload_from(&cfg_path).unwrap();
    assert!(
        !delta.requires_shell_restart,
        "hot-reload must not require killing shells"
    );
    assert!(delta.security_changed || delta.policy_revision_bump_needed);

    // Global Mandatory Confirm outranks lower-scope Workspace Allow.
    let ctx = crate::config::PolicyResolutionContext {
        workspace: Some("prod"),
        ..Default::default()
    };
    let outcome = next.resolve_scoped_policy(&ctx);
    assert_eq!(outcome.decision, edda::policy::PolicyDecisionKind::Confirm);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m6_zero_alloc_hot_path_and_all_19_hooks_coverage_and_audit() {
    use edda::audit::{AuditConfig, AuditEventKind, AuditFilter, AuditLog, AuditRecord};
    use edda::execution::{ExecutionCoordinator, ExecutionHookKind, FastPathOutcome};

    let coord = ExecutionCoordinator::new();
    for hook in ExecutionHookKind::ALL {
        assert_eq!(
            coord.evaluate_fast_or_skip(hook, true),
            FastPathOutcome::AllowNoAlloc,
            "uninterested hook {hook:?} must take AllowNoAlloc zero-alloc fast path"
        );
    }

    coord.set_interested_hooks_mask(ExecutionHookKind::BeforeFileWrite.bit());
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileWrite, true),
        FastPathOutcome::EvaluateFull
    );
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforePaste, true),
        FastPathOutcome::AllowNoAlloc
    );

    // Verify shell transports report honest coverage and never claim pre-exec prevention.
    for transport in [
        crate::pty::ShellTransport::Zsh,
        crate::pty::ShellTransport::Bash,
        crate::pty::ShellTransport::Ssh,
        crate::pty::ShellTransport::Tmux,
        crate::pty::ShellTransport::Wsl,
    ] {
        let matrix = crate::pty::resolve_shell_capability_matrix(transport, true, None);
        assert!(!matrix.can_prevent_command_exec);
        let cov = matrix.execution_coverage_snapshot(false);
        assert!(
            !cov.get(edda::execution::CoverageDomain::CommandExec)
                .can_block_pre_exec()
        );
    }

    // Verify AuditLog redacts secrets during export.
    let audit_dir = std::env::temp_dir().join(format!("edda-m6-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&audit_dir);
    let log = AuditLog::open(AuditConfig::new(audit_dir.clone(), "edda")).unwrap();
    let mut rec = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
    rec.reason = Some("token=sk-proj-1234567890abcdefghijklmnop".to_owned());
    assert!(log.record(rec));
    let exported = log.export_redacted_ndjson(&AuditFilter::default()).unwrap();
    assert!(!exported.contains("sk-proj-1234567890abcdefghijklmnop"));
    let _ = std::fs::remove_dir_all(&audit_dir);
}

#[test]
fn m6_repair_issue_token_never_converts_deny_to_confirm_and_enforces_minimum_coverage() {
    use edda::execution::{
        CoverageDomain, EnforcementLevel, ExecutionAction, ExecutionContext, ExecutionCoordinator,
        ExecutionCoverage, ExecutionHookKind, ExecutionOrigin, ExecutionPolicy, ExecutionRequest,
        ExecutionRequestId, ExecutionScope, ExecutionSessionId, HostApplicationId, ScopeKind,
        ScopeRef,
    };
    use edda::identity::{ExecutionActor, ExecutionIdentity};
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use edda::protection::ScopeTargetDigest;

    let coord = ExecutionCoordinator::new();
    let identity = ExecutionIdentity::human_user();
    let digest = ScopeTargetDigest {
        epoch: 1,
        scope_count: 2,
        sha256_hex: "f".repeat(64),
    };
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforePaste,
        action: ExecutionAction::Paste,
        session_id: ExecutionSessionId::new("edda:win:1:pane:1"),
        actor: ExecutionActor::new(identity.actor_id.clone(), identity.actor_kind),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: Vec::new(),
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")],
            active_scope: Some(ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")),
            scope_target_digest: digest.clone(),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"rm -rf /tmp/x"),
        payload_bytes: 13,
        preview: Some("rm -rf /tmp/x".to_owned()),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "rev:1:epoch:1".to_owned(),
        any_protected: true,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };

    // 1. Deny MUST return None (never converted into Confirm).
    let deny_rules = vec![ScopedPolicyRule {
        rule_id: "deny-prod".to_owned(),
        scope_level: PolicyScopeLevel::Global,
        scope_id: None,
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "Denied".to_owned(),
        reason_es: None,
        code: None,
    }];
    assert!(
        EddaApp::issue_token_for_prepared_request(&coord, &req, &[], &deny_rules, None).is_none(),
        "Deny verdict must never be coerced into a HumanAuthorizationToken"
    );

    // 2. HostMandatory minimum_coverage above Observed also produces Deny -> None.
    let mandatory_cov_policy = vec![ExecutionPolicy::new(
        "min-cov",
        ExecutionScope::Global,
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Enforced),
    )];
    assert!(
        EddaApp::issue_token_for_prepared_request(&coord, &req, &mandatory_cov_policy, &[], None)
            .is_none(),
        "HostMandatory minimum_coverage deficit must deny and never issue token"
    );

    // 3. Mandatory minimum_coverage above Observed produces Confirm -> valid token matching invariants.
    let confirm_cov_policy = vec![ExecutionPolicy::new(
        "min-cov-mandatory",
        ExecutionScope::Global,
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Enforced),
    )];
    let token =
        EddaApp::issue_token_for_prepared_request(&coord, &req, &confirm_cov_policy, &[], None)
            .expect("Mandatory coverage deficit should issue Confirm token");
    assert_eq!(token.scope_target_digest, digest);
    assert_eq!(token.payload_hash, req.payload_hash);

    // 4. Native host Confirm gate (Allow baseline) genuinely evaluates Confirm with matching binding.
    let host_token = EddaApp::issue_token_for_prepared_request(&coord, &req, &[], &[], None)
        .expect("Host confirm gate should issue single-use token");
    assert_eq!(host_token.scope_target_digest, digest);
    assert!(host_token.protection_protected);
}

#[test]
fn m6_repair_strict_sandbox_refuses_pty_and_audit_config_is_honored() {
    use edda::execution::{CoverageDomain, ExecutionCoverage};
    use edda::sandbox::{ExecutionSandbox, SandboxLevel, SandboxPolicy};

    // 1. Strict sandbox inside WSL guest / without OS PTY confinement refuses launch cleanly.
    let sb = ExecutionSandbox::new("edda");
    let mut policy = SandboxPolicy::strict_offline_workspace(std::env::temp_dir());
    policy.level = SandboxLevel::Strict;
    policy.target_is_wsl_guest = true;
    let plan = sb.evaluate_policy(&policy);
    assert!(!plan.can_launch, "WSL Strict sandbox must refuse launch");

    // Interactive PTY coverage snapshot never claims FileSystem or Network Enforced.
    let matrix =
        crate::pty::resolve_shell_capability_matrix(crate::pty::ShellTransport::Zsh, true, None);
    let snap = matrix.execution_coverage_snapshot(false);
    assert_ne!(
        snap.get(CoverageDomain::FileSystem),
        ExecutionCoverage::Enforced
    );
    assert_ne!(
        snap.get(CoverageDomain::Network),
        ExecutionCoverage::Enforced
    );

    // 2. [security.audit] settings map into AuditConfig and enabled=false disables AuditLog.
    let dir = std::env::temp_dir().join(format!("edda-m6-audit-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut host_cfg = edda::plugin_host::HostAppConfig::edda_default();
    host_cfg.config_dir = dir.join("cfg");
    host_cfg.data_root = dir.join("data");
    host_cfg.runtime_dir = dir.join("rt");
    let mut audit_sec = crate::config::AuditRetentionConfig {
        enabled: true,
        max_file_mb: 7,
        max_rotated_files: 9,
        retention_days: 14,
        redact_on_ingest: false,
    };
    let built = EddaApp::build_audit_config(&audit_sec, &host_cfg);
    assert_eq!(built.max_file_bytes, 7 * 1024 * 1024);
    assert_eq!(built.max_rotated_files, 9);
    assert_eq!(built.max_age_secs, 14 * 86_400);
    assert!(!built.redact_on_ingest);
    assert!(EddaApp::audit_log_from_config(&audit_sec, &host_cfg).is_some());

    audit_sec.enabled = false;
    assert!(EddaApp::audit_log_from_config(&audit_sec, &host_cfg).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m6_repair_confirm_never_allows_on_control_or_fs_mediation() {
    use edda::execution::{
        CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoordinator, ExecutionCoverage,
        ExecutionDecision, ExecutionHookKind, ExecutionOrigin, ExecutionRequest,
        ExecutionRequestId, ExecutionSessionId, HostApplicationId, ScopeKind, ScopeRef,
    };
    use edda::fs_mediation::{FsAccessKind, FsMediationDecision, FsMediator, FsPolicyConfig};
    use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use edda::protection::ScopeTargetDigest;

    let coord = ExecutionCoordinator::new();
    let ident = ExecutionIdentity::declared("mcp:client", ExecutionActorKind::McpClient);
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("edda:win:1:pane:1"),
        actor: ExecutionActor::new(ident.actor_id.clone(), ident.actor_kind),
        identity: ident,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: Vec::new(),
            origin: ExecutionOrigin::McpStdio,
            scopes: vec![ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")],
            active_scope: Some(ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")),
            scope_target_digest: ScopeTargetDigest {
                epoch: 1,
                scope_count: 1,
                sha256_hex: "0".repeat(64),
            },
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"mcp_tool"),
        payload_bytes: 8,
        preview: Some("mcp_tool".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "rev:1:epoch:1".to_owned(),
        any_protected: false,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let confirm_rule = vec![ScopedPolicyRule {
        rule_id: "confirm-mcp".to_owned(),
        scope_level: PolicyScopeLevel::Global,
        scope_id: None,
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "MCP call requires confirmation".to_owned(),
        reason_es: None,
        code: None,
    }];
    let verdict = coord.evaluate(&req, &[], &confirm_rule, None);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    let resp = match verdict.decision {
        ExecutionDecision::Allow => crate::control::ControlResponse::ok(serde_json::json!({})),
        ExecutionDecision::Confirm => {
            crate::control::ControlResponse::requires_confirmation("requires confirmation")
        }
        ExecutionDecision::Deny => crate::control::ControlResponse::protected_denied("denied"),
    };
    assert_eq!(resp.error_code_str(), Some("requires_confirmation"));

    // FsMediator RequiresConfirmation / Denied fails closed (not treated as Allowed).
    let root = std::env::temp_dir().join(format!("edda-m6-fs-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let agent_dir = root.join(".claude");
    std::fs::create_dir_all(&agent_dir).unwrap();
    let cfg = FsPolicyConfig {
        allowed_roots: vec![root.clone()],
        agent_config_dirs: vec![agent_dir.clone()],
        ..Default::default()
    };
    let mediator = FsMediator::new(cfg);
    let decision = mediator
        .check_access(&agent_dir.join("settings.json"), FsAccessKind::Read)
        .unwrap();
    assert!(matches!(
        decision,
        FsMediationDecision::Denied { .. } | FsMediationDecision::RequiresConfirmation { .. }
    ));
    let _ = std::fs::remove_dir_all(&root);
}
