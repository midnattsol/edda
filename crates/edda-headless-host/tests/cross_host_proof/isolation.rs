use super::*;

#[test]
fn exact_same_aws_shield_binary_runs_in_edda_and_headless_host_with_isolated_consents_and_configs()
{
    let tmp = temp_dir("cross-host-proof");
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
