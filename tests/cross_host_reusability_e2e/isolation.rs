use super::*;

#[test]
fn same_aws_shield_binary_runs_on_edda_and_headless_host_with_independent_stores() {
    let tmp = temp_dir("same-binary");
    let shared_plugins_dir = tmp.path().join("shared-plugins");
    let (_staged_dir, binary_sha256) = build_aws_shield_once_and_stage(&shared_plugins_dir);

    let edda_base_cfg = tmp.path().join("edda-xdg/config");
    let edda_base_data = tmp.path().join("edda-xdg/data");
    let edda_base_run = tmp.path().join("edda-xdg/runtime");
    let headless_root = tmp.path().join("headless-root");

    // 1. Edda host configuration (terminal, tab, group, pty, workspace).
    let edda_cfg = HostAppConfig::from_base_dirs(
        "edda",
        "Edda",
        HostAppConfig::edda_default().host_capabilities,
        &edda_base_cfg,
        &edda_base_data,
        &edda_base_run,
    );
    edda_cfg.ensure_dirs().expect("ensure edda dirs");

    // 2. Independent headless workspace host configuration (workspace, agent, process, execution — NO terminal/tab/group).
    let headless_cfg = HostAppConfig::isolated_in(
        &headless_root,
        "headless-workspace-host",
        "Headless Workspace Host",
        vec![
            "workspace".to_owned(),
            "agent".to_owned(),
            "process".to_owned(),
            "execution".to_owned(),
        ],
    );
    headless_cfg.ensure_dirs().expect("ensure headless dirs");

    let edda_host = PluginHost::with_app_config(edda_cfg.clone());
    let headless_host = PluginHost::with_app_config(headless_cfg.clone());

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
        plugin_settings: edda_settings.clone(),
        ..Default::default()
    });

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
    headless_host.reload(PluginHostConfig {
        search_dirs: vec![shared_plugins_dir.clone()],
        data_root: Some(headless_cfg.plugin_data_dir()),
        locale: "en".to_owned(),
        plugin_settings: headless_settings.clone(),
        ..Default::default()
    });

    // Both hosts loaded the EXACT same compiled binary SHA-256, both start PendingConsent,
    // and their capability fingerprints are distinct because host_app_id differs.
    let edda_snap = edda_host
        .plugin_snapshot("com.edda.aws-shield")
        .expect("edda discovered aws-shield");
    let hl_snap = headless_host
        .plugin_snapshot("com.edda.aws-shield")
        .expect("headless discovered aws-shield");
    assert_eq!(
        edda_snap.entrypoint_sha256.as_deref(),
        Some(binary_sha256.as_str())
    );
    assert_eq!(
        hl_snap.entrypoint_sha256.as_deref(),
        Some(binary_sha256.as_str())
    );
    assert_ne!(
        edda_snap.capability_fingerprint,
        hl_snap.capability_fingerprint
    );
    assert!(matches!(edda_snap.state, PluginState::PendingConsent));
    assert!(matches!(hl_snap.state, PluginState::PendingConsent));

    // Approve ONLY in Edda and save Edda's store.
    let edda_consent = edda_host
        .approve_consent("com.edda.aws-shield")
        .expect("approve in edda");
    let edda_store = HostPersistedStore {
        app_id: "edda".to_owned(),
        consented_plugins: BTreeMap::from([("com.edda.aws-shield".to_owned(), edda_consent)]),
        plugin_settings: edda_settings.clone(),
        policy_overrides: BTreeMap::new(),
    };
    edda_cfg
        .save_persisted_store(&edda_store)
        .expect("save edda store");

    // Verify headless host's persisted store remains completely empty (zero cross-host leak).
    let hl_store_before = headless_cfg
        .load_persisted_store()
        .expect("load headless store");
    assert!(hl_store_before.consented_plugins.is_empty());
    assert!(matches!(
        headless_host
            .plugin_snapshot("com.edda.aws-shield")
            .expect("hl snapshot")
            .state,
        PluginState::PendingConsent
    ));

    // Now independently approve in headless host and save its separate store.
    let hl_consent = headless_host
        .approve_consent("com.edda.aws-shield")
        .expect("approve in headless");
    let hl_store = HostPersistedStore {
        app_id: "headless-workspace-host".to_owned(),
        consented_plugins: BTreeMap::from([("com.edda.aws-shield".to_owned(), hl_consent)]),
        plugin_settings: headless_settings.clone(),
        policy_overrides: BTreeMap::new(),
    };
    headless_cfg
        .save_persisted_store(&hl_store)
        .expect("save headless store");
    assert!(edda_cfg.consents_path().is_file());
    assert!(headless_cfg.consents_path().is_file());
    assert_ne!(edda_cfg.consents_path(), headless_cfg.consents_path());

    // Execute the exact same binary in both hosts and verify host-specific behavior:
    // 1. Negotiated host_app_id and settings differ cleanly.
    let edda_audit_rules = edda_host
        .trigger_command("com.edda.aws-shield", "audit_rules", serde_json::json!({}))
        .expect("edda audit_rules");
    assert_eq!(edda_audit_rules["host_app_id"], serde_json::json!("edda"));
    assert_eq!(
        edda_audit_rules["monitor_kubectl"],
        serde_json::json!(false)
    );

    let hl_audit_rules = headless_host
        .trigger_command("com.edda.aws-shield", "audit_rules", serde_json::json!({}))
        .expect("headless audit_rules");
    assert_eq!(
        hl_audit_rules["host_app_id"],
        serde_json::json!("headless-workspace-host")
    );
    assert_eq!(hl_audit_rules["monitor_kubectl"], serde_json::json!(true));

    // 2. Evaluate `kubectl delete namespace prod` on both hosts:
    //    - Edda (monitor_kubectl=false): Allow
    //    - Headless host (monitor_kubectl=true): Deny ("protected workspace/agent")
    let edda_coord = ExecutionCoordinator::new();
    let tab_scope = ScopeRef::tab("win:1:tab:5");
    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let edda_req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("edda-tab-5"),
        actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
        identity: ExecutionIdentity::human_user(),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: edda_cfg.host_capabilities.clone(),
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![tab_scope.clone()],
            active_scope: Some(tab_scope.clone()),
            scope_target_digest: ScopeTargetDigest::compute(1, &[(tab_scope.clone(), prot)]),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: vec![ExecutionTarget::Scope {
            scope: tab_scope,
            protection: prot,
        }],
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"kubectl delete namespace prod"),
        payload_bytes: 29,
        preview: Some("kubectl delete namespace prod".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "edda-policy".to_owned(),
        any_protected: true,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let edda_k8s_verdict = edda_coord.evaluate(&edda_req, &[], &[], Some(&edda_host));
    assert_eq!(edda_k8s_verdict.decision, ExecutionDecision::Allow);

    let hl_coord = ExecutionCoordinator::new();
    let ws_scope = ScopeRef::workspace("space-prod");
    let hl_req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("hl-ses-1"),
        actor: ExecutionActor::new("agent:codex", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("headless-workspace-host"),
            host_capabilities: headless_cfg.host_capabilities.clone(),
            origin: ExecutionOrigin::HeadlessHost,
            scopes: vec![ws_scope.clone()],
            active_scope: Some(ws_scope.clone()),
            scope_target_digest: ScopeTargetDigest::compute(1, &[(ws_scope.clone(), prot)]),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: vec![ExecutionTarget::Scope {
            scope: ws_scope,
            protection: prot,
        }],
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"kubectl delete namespace prod"),
        payload_bytes: 29,
        preview: Some("kubectl delete namespace prod".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: "hl-policy".to_owned(),
        any_protected: true,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let hl_k8s_verdict = hl_coord.evaluate(&hl_req, &[], &[], Some(&headless_host));
    assert_eq!(hl_k8s_verdict.decision, ExecutionDecision::Deny);
    assert!(
        hl_k8s_verdict
            .reasons
            .iter()
            .any(|r| r.reason.contains("protected workspace/agent"))
    );

    // 2b. Coverage downgrade to Observed under headless host's `coverage_strict_mode = true` fails closed!
    let mut hl_obs_req = hl_req;
    hl_obs_req.observed_coverage = ExecutionCoverage::Observed;
    hl_obs_req.preview = Some("aws s3 ls".to_owned());
    let hl_obs_verdict = hl_coord.evaluate(&hl_obs_req, &[], &[], Some(&headless_host));
    assert_eq!(hl_obs_verdict.decision, ExecutionDecision::Deny);
    assert!(
        hl_obs_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_coverage_strict_observed"))
    );

    // 3. Verify independent audit logs between hosts.
    let edda_audit =
        AuditLog::open(AuditConfig::new(edda_cfg.audit_dir(), "edda")).expect("open edda audit");
    let hl_audit = AuditLog::open(AuditConfig::new(
        headless_cfg.audit_dir(),
        "headless-workspace-host",
    ))
    .expect("open hl audit");

    let mut rec_edda = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
    rec_edda.decision = Some(edda_k8s_verdict.decision);
    edda_audit.record(rec_edda);

    let mut rec_hl = AuditRecord::new(
        "headless-workspace-host",
        AuditEventKind::ExecutionEvaluated,
    );
    rec_hl.decision = Some(hl_k8s_verdict.decision);
    hl_audit.record(rec_hl);

    let edda_records = edda_audit
        .query(&AuditFilter::default())
        .expect("query edda audit")
        .records;
    let hl_records = hl_audit
        .query(&AuditFilter::default())
        .expect("query hl audit")
        .records;
    assert!(
        edda_records
            .iter()
            .all(|r| r.host_app_id.as_str() == "edda")
    );
    assert!(
        hl_records
            .iter()
            .all(|r| r.host_app_id.as_str() == "headless-workspace-host")
    );

    edda_audit.shutdown();
    hl_audit.shutdown();
    edda_host.shutdown_all();
    headless_host.shutdown_all();

    // 4. If `edda-headless-host` binary is built in target/, execute it offline to prove
    //    standalone zero-GPUI execution end-to-end as well.
    if let Ok(cur_exe) = std::env::current_exe()
        && let Some(target_dir) = cur_exe.ancestors().find(|p| {
            p.file_name()
                .is_some_and(|n| n == "debug" || n == "release")
        })
    {
        let headless_bin = target_dir.join(exe_name("edda-headless-host"));
        if headless_bin.is_file() {
            let bin_out = Command::new(&headless_bin)
                .env("HOME", tmp.path().join("bin-iso"))
                .env_remove("WAYLAND_DISPLAY")
                .env_remove("DISPLAY")
                .output()
                .expect("run edda-headless-host binary");
            assert!(
                bin_out.status.success(),
                "edda-headless-host failed: {}",
                String::from_utf8_lossy(&bin_out.stderr)
            );
            let stdout = String::from_utf8_lossy(&bin_out.stdout);
            assert!(stdout.contains("headless-host app_id=headless-workspace-host"));
        }
    }
}
