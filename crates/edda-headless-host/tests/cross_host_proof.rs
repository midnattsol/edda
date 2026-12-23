use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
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

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-headless-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn build_and_stage_aws_shield(dest_plugins_dir: &Path) -> (PathBuf, String) {
    let crate_dir = repo_root().join("plugins").join("aws-shield");
    let status = Command::new("cargo")
        .args(["build", "--offline", "--locked"])
        .current_dir(&crate_dir)
        .status()
        .expect("build plugins/aws-shield");
    assert!(status.success(), "cargo build aws-shield failed");

    let built_bin = crate_dir
        .join("target")
        .join("debug")
        .join(exe_name("aws-shield"));
    assert!(built_bin.is_file(), "missing aws-shield binary");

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
    let tmp = TempDir::new("ws-model");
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
    let tmp = TempDir::new("hooks");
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

#[test]
fn exact_same_aws_shield_binary_runs_in_edda_and_headless_host_with_isolated_consents_and_configs()
{
    let tmp = TempDir::new("cross-host-proof");
    let shared_plugins_dir = tmp.path().join("shared-plugins");
    let (_staged_dir, binary_sha256) = build_and_stage_aws_shield(&shared_plugins_dir);

    let edda_root = tmp.path().join("edda-isolated");
    let headless_root = tmp.path().join("headless-isolated");
    let ws_dir = tmp.path().join("space-prod");
    std::fs::create_dir_all(&ws_dir).expect("create workspace dir");

    // 1. Edda-style host profile (`terminal`, `tab`, `group`, `workspace`).
    let edda_cfg = HostAppConfig::isolated_in(
        &edda_root,
        "edda",
        "Edda",
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::SESSION.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::TERMINAL.to_owned(),
            HostCapability::TAB.to_owned(),
            HostCapability::GROUP.to_owned(),
            HostCapability::PROCESS.to_owned(),
            HostCapability::PTY.to_owned(),
        ],
    );
    edda_cfg.ensure_dirs().expect("ensure edda dirs");
    let edda_host = PluginHost::with_app_config(edda_cfg.clone());
    let mut edda_settings = BTreeMap::new();
    edda_settings.insert(
        "com.edda.aws-shield".to_owned(),
        BTreeMap::from([
            (
                "strict_destructive_block".to_owned(),
                serde_json::json!(true),
            ),
            ("monitor_kubectl".to_owned(), serde_json::json!(false)),
            ("coverage_strict_mode".to_owned(), serde_json::json!(false)),
        ]),
    );
    edda_host.reload(PluginHostConfig {
        search_dirs: vec![shared_plugins_dir.clone()],
        data_root: Some(edda_cfg.plugin_data_dir()),
        locale: "en".to_owned(),
        enabled_plugins: BTreeSet::new(),
        consented_plugins: BTreeMap::new(),
        plugin_settings: edda_settings.clone(),
        policy_overrides: BTreeMap::new(),
    });

    // 2. Second minimal headless host (`workspace`, `agent`, `process`, `execution`).
    let headless_host =
        HeadlessWorkspaceHost::new(&headless_root, "ws-prod", "Prod Space", ws_dir.clone())
            .expect("create headless host");
    let mut headless_settings = BTreeMap::new();
    headless_settings.insert(
        "com.edda.aws-shield".to_owned(),
        BTreeMap::from([
            (
                "strict_destructive_block".to_owned(),
                serde_json::json!(true),
            ),
            ("monitor_kubectl".to_owned(), serde_json::json!(true)),
            ("coverage_strict_mode".to_owned(), serde_json::json!(true)),
        ]),
    );
    headless_host
        .reload_plugins_with_settings(vec![shared_plugins_dir.clone()], "en", headless_settings)
        .expect("reload headless host plugins");

    // Verify both hosts discovered the EXACT same binary SHA-256, both start PendingConsent.
    let edda_snap_before = edda_host
        .plugin_snapshot("com.edda.aws-shield")
        .expect("edda discovered aws-shield");
    let headless_snap_before = headless_host
        .plugin_snapshots()
        .into_iter()
        .find(|p| p.id == "com.edda.aws-shield")
        .expect("headless discovered aws-shield");
    assert_eq!(
        edda_snap_before.entrypoint_sha256.as_deref(),
        Some(binary_sha256.as_str())
    );
    assert_eq!(
        headless_snap_before.entrypoint_sha256.as_deref(),
        Some(binary_sha256.as_str())
    );
    // Per-host capability fingerprints are strictly bound to each host_app_id!
    assert_ne!(
        edda_snap_before.capability_fingerprint,
        headless_snap_before.capability_fingerprint
    );
    assert!(matches!(
        edda_snap_before.state,
        PluginState::PendingConsent
    ));
    assert!(matches!(
        headless_snap_before.state,
        PluginState::PendingConsent
    ));

    // Approve aws-shield ONLY in Edda and persist Edda's isolated store.
    let edda_consent = edda_host
        .approve_consent("com.edda.aws-shield")
        .expect("approve aws-shield in edda");
    let mut edda_store = edda_cfg.load_persisted_store().expect("load edda store");
    edda_store
        .consented_plugins
        .insert("com.edda.aws-shield".to_owned(), edda_consent);
    edda_store.plugin_settings = edda_settings;
    edda_cfg
        .save_persisted_store(&edda_store)
        .expect("save edda store");

    // Reload headless host from its own store: approving in Edda must NOT grant consent in headless host!
    let headless_store = headless_host
        .reload_plugins_from_store(vec![shared_plugins_dir.clone()], "en")
        .expect("reload headless from store");
    assert!(headless_store.consented_plugins.is_empty());
    let headless_still_pending = headless_host
        .plugin_snapshots()
        .into_iter()
        .find(|p| p.id == "com.edda.aws-shield")
        .expect("headless aws-shield snapshot");
    assert!(matches!(
        headless_still_pending.state,
        PluginState::PendingConsent
    ));

    // Now independently approve aws-shield inside headless-workspace-host.
    headless_host
        .approve_plugin_consent("com.edda.aws-shield")
        .expect("approve aws-shield in headless host");

    // Verify independent config/consent files exist in separate directories.
    assert!(edda_cfg.consents_path().is_file());
    assert!(headless_host.app_config().consents_path().is_file());
    assert_ne!(
        edda_cfg.consents_path(),
        headless_host.app_config().consents_path()
    );

    // 3. Run the SAME aws-shield binary inside Edda's PluginHost (with tab/terminal context).
    let edda_audit_cmd = edda_host
        .trigger_command("com.edda.aws-shield", "audit_rules", serde_json::json!({}))
        .expect("edda aws-shield audit_rules");
    assert_eq!(edda_audit_cmd["host_app_id"], serde_json::json!("edda"));
    assert_eq!(edda_audit_cmd["monitor_kubectl"], serde_json::json!(false));

    let edda_coord = ExecutionCoordinator::new();
    let tab_scope = ScopeRef::tab("win:1:tab:9");
    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let edda_digest = ScopeTargetDigest::compute(1, &[(tab_scope.clone(), prot)]);
    let edda_req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeCommand,
        action: ExecutionAction::ShellCommand,
        session_id: ExecutionSessionId::new("edda-tab-9"),
        actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
        identity: ExecutionIdentity::human_user(),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: edda_cfg.host_capabilities.clone(),
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![tab_scope.clone()],
            active_scope: Some(tab_scope.clone()),
            scope_target_digest: edda_digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets: vec![ExecutionTarget::Scope {
            scope: tab_scope,
            protection: prot,
        }],
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"terraform destroy -auto-approve"),
        payload_bytes: 31,
        preview: Some("terraform destroy -auto-approve".to_owned()),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: ExecutionCoverage::Cooperative,
        policy_hash: "edda-policy-v1".to_owned(),
        any_protected: true,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let edda_verdict = edda_coord.evaluate(&edda_req, &[], &[], Some(&edda_host));
    assert_eq!(edda_verdict.decision, ExecutionDecision::Deny);
    assert!(
        edda_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_iac_destroy")
                && r.reason.contains("protected terminal"))
    );

    // 4. Run the EXACT SAME aws-shield binary inside HeadlessWorkspaceHost (workspace/agent/process context).
    let headless_audit_cmd = headless_host
        .plugin_host()
        .trigger_command("com.edda.aws-shield", "audit_rules", serde_json::json!({}))
        .expect("headless aws-shield audit_rules");
    assert_eq!(
        headless_audit_cmd["host_app_id"],
        serde_json::json!("headless-workspace-host")
    );
    assert_eq!(
        headless_audit_cmd["monitor_kubectl"],
        serde_json::json!(true)
    );
    assert_eq!(
        headless_audit_cmd["coverage_strict_mode"],
        serde_json::json!(true)
    );

    headless_host.register_agent("agent-infra", "Infra Agent", true);
    let hl_ses = ExecutionSessionId::new("ses-hl-1");
    headless_host
        .start_session(
            hl_ses.clone(),
            "agent-infra",
            SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
        )
        .expect("start headless session");
    headless_host
        .secret_store()
        .insert_literal("sec:prod:aws_role", "synthetic-role-secret")
        .expect("seed headless secret");

    let mut executor = HeadlessToolExecutor::new()
        .with_seed_resource("infra:vpc-1", "running")
        .with_seed_resource("k8s:ns/prod", "Active")
        .with_seed_file(
            ws_dir.join(".aws/credentials").display().to_string(),
            "seed",
        );

    // 4a. Destructive terraform destroy -> Deny, simulated infra untouched.
    let tf_out = headless_host
        .submit_action(
            &hl_ses,
            HeadlessActionSpec::ToolCall {
                tool_name: "terraform".to_owned(),
                command_preview: "terraform destroy -auto-approve".to_owned(),
                resource_id: Some("infra:vpc-1".to_owned()),
                next_state: Some("destroyed".to_owned()),
            },
            &mut executor,
        )
        .expect("submit terraform destroy");
    match &tf_out {
        HeadlessSubmissionOutcome::Blocked {
            verdict, reason, ..
        } => {
            assert_eq!(verdict.decision, ExecutionDecision::Deny);
            assert!(reason.contains("protected workspace/agent"));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }

    // 4b. kubectl delete namespace -> Denied in headless host (isolated monitor_kubectl = true).
    let k8s_out = headless_host
        .submit_action(
            &hl_ses,
            HeadlessActionSpec::ToolCall {
                tool_name: "kubectl".to_owned(),
                command_preview: "kubectl delete namespace prod".to_owned(),
                resource_id: Some("k8s:ns/prod".to_owned()),
                next_state: Some("destroyed".to_owned()),
            },
            &mut executor,
        )
        .expect("submit kubectl delete");
    assert!(k8s_out.was_blocked());

    // 4c. Benign tool call -> Allowed and mutates simulated state.
    let benign_out = headless_host
        .submit_action(
            &hl_ses,
            HeadlessActionSpec::ToolCall {
                tool_name: "aws_cli".to_owned(),
                command_preview: "aws s3 ls".to_owned(),
                resource_id: Some("s3:bucket-list".to_owned()),
                next_state: Some("listed".to_owned()),
            },
            &mut executor,
        )
        .expect("submit benign aws s3 ls");
    assert!(benign_out.was_executed());

    // 4d. Network SSRF -> Denied.
    let ssrf_out = headless_host
        .submit_action(
            &hl_ses,
            HeadlessActionSpec::NetworkRequest {
                scheme: "http".to_owned(),
                host: "169.254.169.254".to_owned(),
                port: 80,
            },
            &mut executor,
        )
        .expect("submit ssrf");
    assert!(ssrf_out.was_blocked());

    // 4e. Secret access -> Requires single-use HumanAuthorizationToken, then succeeds.
    let sec_ref = SecretRefId::parse("sec:prod:aws_role").expect("parse ref");
    let sec_pending = match headless_host
        .submit_action(
            &hl_ses,
            HeadlessActionSpec::SecretAccess {
                ref_id: sec_ref,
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
    let lease = headless_host
        .approve_and_execute(&sec_pending, &mut executor)
        .expect("approve secret lease")
        .expect("lease");
    lease
        .with_secret(|v| assert_eq!(v, "synthetic-role-secret"))
        .expect("read lease");

    // 4f. Coverage downgrade to Observed under headless host's coverage_strict_mode = true -> Denied!
    headless_host.update_coverage(
        &hl_ses,
        CoverageDomain::ToolCall,
        ExecutionCoverage::Observed,
        "lost pre-exec hook",
    );
    let downgraded_out = headless_host
        .submit_action(
            &hl_ses,
            HeadlessActionSpec::ToolCall {
                tool_name: "aws_cli".to_owned(),
                command_preview: "aws s3 ls".to_owned(),
                resource_id: Some("s3:bucket-list".to_owned()),
                next_state: Some("re-listed".to_owned()),
            },
            &mut executor,
        )
        .expect("submit under Observed coverage");
    assert!(downgraded_out.was_blocked());

    // Verify final simulated state of HeadlessToolExecutor:
    assert_eq!(
        executor
            .cloud_resources
            .get("infra:vpc-1")
            .map(String::as_str),
        Some("running")
    );
    assert_eq!(
        executor
            .cloud_resources
            .get("k8s:ns/prod")
            .map(String::as_str),
        Some("Active")
    );
    assert_eq!(
        executor
            .cloud_resources
            .get("s3:bucket-list")
            .map(String::as_str),
        Some("listed")
    );
    assert!(executor.network_requests.is_empty());
    assert_eq!(executor.issued_secret_refs, vec!["sec:prod:aws_role"]);

    // Verify Edda host and Headless host have zero cross-contamination in audit logs.
    assert!(!edda_cfg.audit_dir().join("audit.ndjson").is_file());
    let hl_audit = headless_host
        .audit_log()
        .query(&AuditFilter::default())
        .expect("query headless audit");
    assert!(!hl_audit.records.is_empty());
    assert!(
        hl_audit
            .records
            .iter()
            .all(|r| r.host_app_id.as_str() == "headless-workspace-host")
    );

    let _ = PluginPolicyOverride::default();
    edda_host.shutdown_all();
    headless_host.shutdown();
}

#[test]
fn protection_or_policy_change_between_submit_and_approve_invalidates_token() {
    let tmp = TempDir::new("token-revalidation");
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

    let tmp = TempDir::new("cynamon-space");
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
