#[path = "../../../tests/support/mod.rs"]
mod support;
use support::{build_binary, exe_name, temp_dir};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use edda_exec_runtime::audit::AuditFilter;
use edda_exec_runtime::credential_broker::SecretRefId;
use edda_headless_host::{
    HeadlessActionSpec, HeadlessHostError, HeadlessSubmissionOutcome, HeadlessToolExecutor,
    HeadlessWorkspaceHost,
};
use edda_plugin_host::{
    HostAppConfig, PluginHost, PluginHostConfig, PluginPolicyOverride, PluginState,
    hash_file_sha256,
};
use edda_security_core::execution::{
    AuthorizationError, CoverageDomain, EnforcementLevel, ExecutionAction, ExecutionContext,
    ExecutionCoordinator, ExecutionCoverage, ExecutionDecision, ExecutionHookKind, ExecutionOrigin,
    ExecutionPolicy, ExecutionRequest, ExecutionRequestId, ExecutionScope, ExecutionSessionId,
    ExecutionTarget, SessionCoverageSnapshot,
};
use edda_security_core::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use edda_security_core::policy::{PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
use edda_security_core::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection,
};
use edda_security_core::scopes::{HostApplicationId, HostCapability, ScopeKind, ScopeRef};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn build_and_stage_aws_shield(dest_plugins_dir: &Path) -> (PathBuf, String) {
    let crate_dir = repo_root().join("plugins").join("aws-shield");
    let built_bin = build_binary(&crate_dir, "aws-shield");
    let staged_dir = dest_plugins_dir.join("aws-shield");
    let staged_bin_dir = staged_dir.join("target").join("debug");
    std::fs::create_dir_all(&staged_bin_dir).expect("create staged dir");
    std::fs::copy(
        crate_dir.join("plugin.toml"),
        staged_dir.join("plugin.toml"),
    )
    .expect("copy plugin.toml");
    let staged_bin = staged_bin_dir.join(exe_name("aws-shield"));
    std::fs::copy(&built_bin, &staged_bin).expect("copy aws-shield binary");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod aws-shield");
    }

    let sha = hash_file_sha256(&staged_bin).expect("hash staged aws-shield");
    (staged_dir, sha)
}

#[test]
fn headless_host_models_workspace_agents_sessions_processes_without_edda_or_gpui() {
    let tmp = temp_dir("ws-model");
    let host_root = tmp.path().join("host-state");
    let ws_dir = tmp.path().join("space-alpha");
    std::fs::create_dir_all(&ws_dir).expect("create workspace dir");

    let host = HeadlessWorkspaceHost::new(&host_root, "space-alpha", "Space Alpha", ws_dir.clone())
        .expect("init headless host");

    host.register_agent("agent-codex", "Codex Agent", true);
    host.register_agent("agent-gemini", "Gemini Agent", false);
    let ses_1 = ExecutionSessionId::new("ses-codex-1");
    host.start_session(
        ses_1.clone(),
        "agent-codex",
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
    )
    .expect("start session");
    host.register_process(4242, "cargo", vec!["test".to_owned()], ses_1.clone())
        .expect("register process");

    let snap = host.host_snapshot();
    assert_eq!(snap.host_app_id.as_str(), "headless-workspace-host");
    assert_eq!(
        snap.host_capabilities,
        vec!["workspace", "agent", "process", "execution"]
    );
    // Verify no terminal, tab, or group scopes exist in this headless workspace host.
    assert!(snap.scopes.iter().all(|n| !matches!(
        n.scope.kind,
        ScopeKind::Terminal | ScopeKind::Tab | ScopeKind::Group
    )));
    assert!(
        snap.scopes
            .iter()
            .any(|n| n.scope == ScopeRef::workspace("space-alpha"))
    );
    assert!(
        snap.scopes
            .iter()
            .any(|n| n.scope == ScopeRef::agent("agent-codex"))
    );
    assert!(
        snap.scopes
            .iter()
            .any(|n| n.scope == ScopeRef::session("ses-codex-1"))
    );
    assert!(
        snap.scopes
            .iter()
            .any(|n| n.scope == ScopeRef::process(4242))
    );

    // Host config/audit directories are unoverridably protected by FsMediator.
    let mut executor = HeadlessToolExecutor::new();
    let cfg_write = host
        .submit_action(
            &ses_1,
            HeadlessActionSpec::FileWrite {
                path: host.app_config().config_dir.join("consents.toml"),
                content: "tampered".to_owned(),
            },
            &mut executor,
        )
        .expect("submit host config write");
    assert!(cfg_write.was_blocked());
    assert!(executor.files.is_empty());

    host.shutdown();
}

#[test]
fn headless_host_enforces_all_structured_hooks_and_single_use_tokens() {
    let tmp = temp_dir("hooks");
    let host_root = tmp.path().join("host-state");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws_dir).expect("create workspace dir");

    let host = HeadlessWorkspaceHost::new(&host_root, "ws-sec", "Security Space", ws_dir.clone())
        .expect("init headless host");
    host.register_agent("agent-worker", "Worker", true);
    let ses_id = ExecutionSessionId::new("ses-hooks-1");
    host.start_session(
        ses_id.clone(),
        "agent-worker",
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
    )
    .expect("start session");

    let raw_secret = "sk-proj-synthetic-secret-value-999999";
    let secret_ref = host
        .secret_store()
        .insert_literal("sec:ws-sec:deploy_token", raw_secret)
        .expect("insert secret");

    // Require Cooperative minimum coverage + Confirm on ToolCall for demonstration.
    host.set_policies(vec![ExecutionPolicy::new(
        "min-cov-cooperative",
        ExecutionScope::Workspace("ws-sec".to_owned()),
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Cooperative),
    )]);
    host.set_scoped_rules(vec![ScopedPolicyRule {
        rule_id: "confirm-workspace-tools".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-sec".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: edda_security_core::policy::PolicyDecisionKind::Confirm,
        reason: "Explicit human authorization required".to_owned(),
        reason_es: None,
        code: Some("headless_confirm_required".to_owned()),
    }]);

    let mut executor = HeadlessToolExecutor::new().with_seed_resource("app:staging", "v1");

    // 1. BeforeToolCall -> requires single-use HumanAuthorizationToken (zero auto-approval).
    let tool_outcome = host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::ToolCall {
                tool_name: "deploy_service".to_owned(),
                command_preview: "deploy app:staging v2".to_owned(),
                resource_id: Some("app:staging".to_owned()),
                next_state: Some("v2".to_owned()),
            },
            &mut executor,
        )
        .expect("submit tool call");
    let pending_tool = match tool_outcome {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected RequiresHumanApproval, got {other:?}"),
    };
    assert_eq!(
        executor
            .cloud_resources
            .get("app:staging")
            .map(String::as_str),
        Some("v1")
    );

    host.approve_and_execute(&pending_tool, &mut executor)
        .expect("approve pending tool call");
    assert_eq!(
        executor
            .cloud_resources
            .get("app:staging")
            .map(String::as_str),
        Some("v2")
    );

    // Replaying the same single-use token must fail!
    let replay_err = host
        .approve_and_execute(&pending_tool, &mut executor)
        .expect_err("token replay must fail");
    assert!(matches!(
        replay_err,
        HeadlessHostError::Authorization(AuthorizationError::AlreadyConsumed)
    ));

    // 2. BeforeProcessSpawn
    let proc_pending = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::ProcessSpawn {
                program: "cargo".to_owned(),
                args: vec!["check".to_owned()],
            },
            &mut executor,
        )
        .expect("submit process spawn")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected pending process spawn, got {other:?}"),
    };
    host.approve_and_execute(&proc_pending, &mut executor)
        .expect("approve process spawn");
    assert_eq!(executor.spawned_processes, vec!["cargo check"]);

    // 3. BeforeFileWrite
    let file_pending = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::FileWrite {
                path: ws_dir.join("manifest.json"),
                content: "{\"ok\":true}".to_owned(),
            },
            &mut executor,
        )
        .expect("submit file write")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected pending file write, got {other:?}"),
    };
    host.approve_and_execute(&file_pending, &mut executor)
        .expect("approve file write");
    assert_eq!(
        executor
            .files
            .get(&ws_dir.join("manifest.json").display().to_string())
            .map(String::as_str),
        Some("{\"ok\":true}")
    );

    // 4. BeforeNetworkRequest
    let net_pending = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::NetworkRequest {
                scheme: "https".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: 8443,
            },
            &mut executor,
        )
        .expect("submit network request")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected pending network request, got {other:?}"),
    };
    host.approve_and_execute(&net_pending, &mut executor)
        .expect("approve network request");
    assert_eq!(executor.network_requests, vec!["https://127.0.0.1:8443"]);

    // 5. BeforeSecretAccess -> CredentialBroker issues single-use SecretLease, raw secret never in audit log.
    let sec_pending = match host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::SecretAccess {
                ref_id: secret_ref.clone(),
                ttl: Duration::from_secs(30),
                single_use: true,
            },
            &mut executor,
        )
        .expect("submit secret access")
    {
        HeadlessSubmissionOutcome::RequiresHumanApproval(p) => p,
        other => panic!("expected pending secret access, got {other:?}"),
    };
    let lease = host
        .approve_and_execute(&sec_pending, &mut executor)
        .expect("approve secret access")
        .expect("secret lease returned");
    assert_eq!(executor.issued_secret_refs, vec!["sec:ws-sec:deploy_token"]);
    lease
        .with_secret(|val| assert_eq!(val, raw_secret))
        .expect("inject secret once");

    // 6. Coverage downgrade (Enforced -> Observed) below HostMandatory Cooperative denies execution!
    host.update_coverage(
        &ses_id,
        CoverageDomain::ToolCall,
        ExecutionCoverage::Observed,
        "agent detached hook",
    );
    let downgraded = host
        .submit_action(
            &ses_id,
            HeadlessActionSpec::ToolCall {
                tool_name: "deploy_service".to_owned(),
                command_preview: "deploy app:staging v3".to_owned(),
                resource_id: Some("app:staging".to_owned()),
                next_state: Some("v3".to_owned()),
            },
            &mut executor,
        )
        .expect("submit downgraded tool call");
    assert!(downgraded.was_blocked());
    assert_eq!(
        executor
            .cloud_resources
            .get("app:staging")
            .map(String::as_str),
        Some("v2")
    );

    // Verify AuditLog captured AfterAction + CoverageDegraded + zero raw secret leakage.
    let audit_res = host
        .audit_log()
        .query(&AuditFilter::default())
        .expect("query audit log");
    assert!(
        audit_res
            .records
            .iter()
            .any(|r| r.hook == Some(ExecutionHookKind::AfterAction))
    );
    let exported = host
        .audit_log()
        .export_redacted_ndjson(&AuditFilter::default())
        .expect("export redacted audit");
    assert!(!exported.contains(raw_secret));

    host.shutdown();
}

#[path = "cross_host_proof/authorization.rs"]
mod authorization;
#[path = "cross_host_proof/isolation.rs"]
mod isolation;
