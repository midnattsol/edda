use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use edda::audit::{AuditConfig, AuditEventKind, AuditFilter, AuditLog, AuditRecord};
use edda::execution::{
    AuthorizationBinding, AuthorizationError, CoverageDomain, ExecutionAction, ExecutionContext,
    ExecutionCoordinator, ExecutionCoverage, ExecutionDecision, ExecutionHookKind, ExecutionOrigin,
    ExecutionRequest, ExecutionRequestId, ExecutionSessionId, ExecutionTarget, HostApplicationId,
    ScopeRef,
};
use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use edda::plugin_host::{
    HostAppConfig, HostPersistedStore, PluginHost, PluginHostConfig, PluginState, hash_file_sha256,
};
use edda::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-cross-host-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create isolated cross-host dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn collect_toml_dep_names(table: &toml::map::Map<String, toml::Value>, out: &mut BTreeSet<String>) {
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = table.get(section).and_then(|v| v.as_table()) {
            for k in deps.keys() {
                out.insert(k.clone());
            }
        }
    }
    if let Some(targets) = table.get("target").and_then(|v| v.as_table()) {
        for target_val in targets.values() {
            if let Some(target_tbl) = target_val.as_table() {
                collect_toml_dep_names(target_tbl, out);
            }
        }
    }
}

fn build_aws_shield_once_and_stage(dest_plugins_dir: &Path) -> (PathBuf, String) {
    let crate_dir = repo_root().join("plugins").join("aws-shield");
    let status = Command::new("cargo")
        .args(["build", "--locked", "--offline"])
        .current_dir(&crate_dir)
        .status()
        .expect("build plugins/aws-shield offline");
    assert!(
        status.success(),
        "cargo build --locked --offline failed for plugins/aws-shield"
    );

    let built_bin = crate_dir
        .join("target")
        .join("debug")
        .join(exe_name("aws-shield"));
    assert!(
        built_bin.is_file(),
        "missing built aws-shield binary at {}",
        built_bin.display()
    );

    let staged_dir = dest_plugins_dir.join("aws-shield");
    let staged_bin_dir = staged_dir.join("target").join("debug");
    std::fs::create_dir_all(&staged_bin_dir).expect("create staged aws-shield dir");
    std::fs::copy(
        crate_dir.join("plugin.toml"),
        staged_dir.join("plugin.toml"),
    )
    .expect("copy aws-shield plugin.toml");
    let staged_bin = staged_bin_dir.join(exe_name("aws-shield"));
    std::fs::copy(&built_bin, &staged_bin).expect("copy aws-shield binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod aws-shield");
    }

    let sha256 = hash_file_sha256(&staged_bin).expect("hash staged aws-shield");
    (staged_dir, sha256)
}

#[test]
fn core_workspace_crates_have_zero_gpui_edda_pty_vt_tieline_or_tokio_dependencies() {
    let forbidden = [
        "gpui",
        "gpui-pre",
        "gpui-platform",
        "gpui-pre-linux",
        "edda",
        "portable-pty",
        "rio-vt",
        "rio-graphics",
        "tieline",
        "tokio",
    ];

    for crate_rel in [
        "crates/edda-security-core/Cargo.toml",
        "crates/edda-plugin-host/Cargo.toml",
        "crates/edda-exec-runtime/Cargo.toml",
        "crates/edda-headless-host/Cargo.toml",
    ] {
        let raw = std::fs::read_to_string(repo_root().join(crate_rel))
            .expect("read workspace crate Cargo.toml");
        let parsed: toml::Value = toml::from_str(&raw).expect("parse Cargo.toml");
        let table = parsed.as_table().expect("Cargo.toml table");
        let mut deps = BTreeSet::new();
        collect_toml_dep_names(table, &mut deps);

        for bad in forbidden {
            assert!(
                !deps.contains(bad),
                "{crate_rel} must NOT depend on '{bad}', found deps: {deps:?}"
            );
        }
    }

    // Also confirm root Cargo.toml workspace excludes stay free of tokio.
    let root_raw =
        std::fs::read_to_string(repo_root().join("Cargo.toml")).expect("read root Cargo.toml");
    let root_parsed: toml::Value = toml::from_str(&root_raw).expect("parse root Cargo.toml");
    let mut root_deps = BTreeSet::new();
    collect_toml_dep_names(
        root_parsed.as_table().expect("root Cargo.toml table"),
        &mut root_deps,
    );
    assert!(!root_deps.contains("tokio"));
}

#[test]
fn same_aws_shield_binary_runs_on_edda_and_headless_host_with_independent_stores() {
    let tmp = TempTestDir::new("same-binary");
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

#[test]
fn cross_host_stale_authorization_token_rejected_when_protection_or_policy_changes() {
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use std::time::Duration;

    for (host_id, host_caps, scope) in [
        (
            "edda",
            vec!["workspace".to_owned(), "tab".to_owned()],
            ScopeRef::tab("tab:1"),
        ),
        (
            "headless-workspace-host",
            vec!["workspace".to_owned(), "agent".to_owned()],
            ScopeRef::workspace("ws-headless-1"),
        ),
    ] {
        let coord = ExecutionCoordinator::new();
        let prot_true = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let prot_false = resolve_protection(
            ProtectionOverride::Unprotected,
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let digest_prot = ScopeTargetDigest::compute(1, &[(scope.clone(), prot_true)]);
        let digest_unprot = ScopeTargetDigest::compute(2, &[(scope.clone(), prot_false)]);

        let rule_v1 = vec![ScopedPolicyRule {
            rule_id: "confirm-v1".to_owned(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some(scope.id.clone()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "confirm".to_owned(),
            reason_es: None,
            code: Some("confirm_v1".to_owned()),
        }];

        let req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeToolCall,
            action: ExecutionAction::ToolCall,
            session_id: ExecutionSessionId::new(format!("ses-{host_id}")),
            actor: ExecutionActor::new("agent:worker", ExecutionActorKind::AgentAdapter),
            identity: ExecutionIdentity::declared("agent:worker", ExecutionActorKind::AgentAdapter),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new(host_id),
                host_capabilities: host_caps,
                origin: ExecutionOrigin::HeadlessHost,
                scopes: vec![scope.clone()],
                active_scope: Some(scope.clone()),
                scope_target_digest: digest_prot.clone(),
                policy_epoch: 1,
                snapshot: None,
            },
            targets: vec![ExecutionTarget::Scope {
                scope: scope.clone(),
                protection: prot_true,
            }],
            resources: Vec::new(),
            required_capability: None,
            payload_hash: ExecutionRequest::hash_payload(b"deploy prod"),
            payload_bytes: 11,
            preview: Some("deploy prod".to_owned()),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: ExecutionCoverage::Enforced,
            policy_hash: "policy-v1".to_owned(),
            any_protected: true,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };

        let verdict = coord.evaluate(&req, &[], &rule_v1, None);
        assert_eq!(verdict.decision, ExecutionDecision::Confirm);
        let tok = coord
            .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
            .expect("issue confirm token");

        // 1. Toggling workspace protection (`any_protected` / `scope_target_digest`) invalidates stale token.
        assert_eq!(
            tok.consume(&AuthorizationBinding {
                host_app_id: &req.context.host_app_id,
                action: req.action,
                session_id: &req.session_id,
                actor_id: &req.actor.id,
                scope_target_digest: &digest_unprot,
                payload_hash: &req.payload_hash,
                policy_hash: &req.policy_hash,
                protection_protected: false,
            }),
            Err(AuthorizationError::TargetDigestMismatch)
        );

        // 2. Changing scoped policy hash invalidates stale token.
        assert_eq!(
            tok.consume(&AuthorizationBinding {
                host_app_id: &req.context.host_app_id,
                action: req.action,
                session_id: &req.session_id,
                actor_id: &req.actor.id,
                scope_target_digest: &digest_prot,
                payload_hash: &req.payload_hash,
                policy_hash: "policy-v2",
                protection_protected: true,
            }),
            Err(AuthorizationError::PolicyMismatch)
        );

        // 3. Cross-host replay (`edda` token replayed into `headless-workspace-host` or vice versa) is also rejected.
        let other_host = HostApplicationId::new(if host_id == "edda" {
            "headless-workspace-host"
        } else {
            "edda"
        });
        assert_eq!(
            tok.consume(&AuthorizationBinding {
                host_app_id: &other_host,
                action: req.action,
                session_id: &req.session_id,
                actor_id: &req.actor.id,
                scope_target_digest: &digest_prot,
                payload_hash: &req.payload_hash,
                policy_hash: &req.policy_hash,
                protection_protected: true,
            }),
            Err(AuthorizationError::HostMismatch)
        );
    }
}

#[test]
fn cynamon_space_host_enforces_workspace_isolation_and_autonomous_fail_closed() {
    use edda::plugin_host::adapters::{
        AdapterBridge, AdapterBridgeClient, AdapterBridgeHandler, BridgeConfirmResolution,
        BridgeHostBackend, HostAdapterBridgeHandler, ScopedAdapterTokenRegistry, ScopedTokenSpec,
    };
    use edda::plugin_host::{PluginCapability, PluginEventBus};
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use edda_security_core::execution::ExecutionEvaluationVerdict;
    use edda_security_core::scopes::HostContextSnapshot;
    use std::sync::Arc;
    use std::time::Duration;

    struct CynamonSpaceBridgeBackend {
        cfg: HostAppConfig,
        coord: Arc<ExecutionCoordinator>,
        plugin_host: Arc<PluginHost>,
        rules: Vec<ScopedPolicyRule>,
    }

    impl BridgeHostBackend for CynamonSpaceBridgeBackend {
        fn host_app_config(&self) -> &HostAppConfig {
            &self.cfg
        }
        fn coordinator(&self) -> Arc<ExecutionCoordinator> {
            Arc::clone(&self.coord)
        }
        fn adapter_registry(&self) -> &edda::plugin_host::AdapterRegistry {
            self.plugin_host.adapters()
        }
        fn event_bus(&self) -> &PluginEventBus {
            PluginHost::event_bus(self.plugin_host.as_ref())
        }
        fn host_snapshot(&self) -> HostContextSnapshot {
            HostContextSnapshot::new(
                self.cfg.app_id.clone(),
                self.cfg.host_capabilities.clone(),
                1,
            )
        }
        fn plugin_evaluator(&self) -> Option<&dyn edda::execution::ExecutionPluginEvaluator> {
            Some(self.plugin_host.as_ref() as &dyn edda::execution::ExecutionPluginEvaluator)
        }
        fn collect_policies_and_rules(
            &self,
            req: &ExecutionRequest,
        ) -> (Vec<edda::execution::ExecutionPolicy>, Vec<ScopedPolicyRule>) {
            if req.hook == ExecutionHookKind::BeforeAdapterActivation {
                (Vec::new(), Vec::new())
            } else {
                (Vec::new(), self.rules.clone())
            }
        }
        fn handle_confirm(
            &self,
            _req: &ExecutionRequest,
            _verdict: &ExecutionEvaluationVerdict,
        ) -> BridgeConfirmResolution {
            BridgeConfirmResolution::FailClosed {
                reason: Some("autonomous agent cannot self-approve in cynamon space".to_owned()),
            }
        }
    }

    let tmp = TempTestDir::new("cynamon-space-e2e");
    let plugins_dir = tmp.path().join("plugins");
    let (_staged, _sha) = build_aws_shield_once_and_stage(&plugins_dir);

    let cynamon_cfg = HostAppConfig::isolated_in(
        &tmp.path().join("cynamon-root"),
        "cynamon",
        "Cynamon Space Host",
        vec![
            "space".to_owned(),
            "workspace".to_owned(),
            "agent".to_owned(),
            "workflow".to_owned(),
        ],
    );
    cynamon_cfg.ensure_dirs().expect("ensure cynamon dirs");
    let plugin_host = Arc::new(PluginHost::with_app_config(cynamon_cfg.clone()));
    plugin_host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(cynamon_cfg.plugin_data_dir()),
        locale: "en".to_owned(),
        plugin_settings: BTreeMap::from([(
            "com.edda.aws-shield".to_owned(),
            BTreeMap::from([(
                "strict_destructive_block".to_owned(),
                serde_json::json!(true),
            )]),
        )]),
        ..Default::default()
    });
    let consent = plugin_host
        .approve_consent("com.edda.aws-shield")
        .expect("approve aws-shield in cynamon");
    let mut cfg = PluginHostConfig {
        search_dirs: vec![tmp.path().join("plugins")],
        data_root: Some(cynamon_cfg.plugin_data_dir()),
        locale: "en".to_owned(),
        plugin_settings: BTreeMap::from([(
            "com.edda.aws-shield".to_owned(),
            BTreeMap::from([(
                "strict_destructive_block".to_owned(),
                serde_json::json!(true),
            )]),
        )]),
        ..Default::default()
    };
    cfg.enabled_plugins.insert("com.edda.aws-shield".to_owned());
    cfg.consented_plugins
        .insert("com.edda.aws-shield".to_owned(), consent);
    plugin_host.reload(cfg);

    let coord = Arc::new(ExecutionCoordinator::new());
    let token_reg = Arc::new(ScopedAdapterTokenRegistry::new());
    let backend = CynamonSpaceBridgeBackend {
        cfg: cynamon_cfg.clone(),
        coord: Arc::clone(&coord),
        plugin_host: Arc::clone(&plugin_host),
        rules: vec![ScopedPolicyRule {
            rule_id: "ws-alpha-confirm".to_owned(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("ws-alpha".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Workspace Alpha requires human confirm".to_owned(),
            reason_es: None,
            code: Some("alpha_confirm".to_owned()),
        }],
    };
    let handler: Arc<dyn AdapterBridgeHandler> = Arc::new(
        HostAdapterBridgeHandler::with_scoped_tokens(backend, Arc::clone(&token_reg)),
    );
    let bridge =
        AdapterBridge::start_scoped(&cynamon_cfg, Arc::clone(&token_reg), handler).expect("bridge");

    let ses = ExecutionSessionId::new("ses-cynamon-auto");
    let tok = token_reg
        .issue_token(ScopedTokenSpec::for_session(
            "com.edda.adapter.codex",
            ses.clone(),
            vec![
                PluginCapability::AgentRegister,
                PluginCapability::AgentSession,
                PluginCapability::AgentToolCall,
                PluginCapability::ExecutionCoverage,
            ],
        ))
        .expect("issue scoped token");
    let reg_params = edda::plugin_host::rpc::AgentRegisterParams {
        adapter_id: "com.edda.adapter.codex".to_owned(),
        agent_name: "Codex".to_owned(),
        agent_version: "1.0.0".to_owned(),
        supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
        reported_coverage: ExecutionCoverage::Cooperative,
        capabilities: vec![
            "agent.tool_call".to_owned(),
            "execution.evaluate".to_owned(),
        ],
        os_pid: Some(std::process::id()),
        executable_path: None,
    };
    let reg_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        tok.expose_token(),
        edda::plugin_host::METHOD_AGENT_REGISTER,
        serde_json::to_value(&reg_params).expect("serialize register"),
        Duration::from_secs(2),
    )
    .expect("register adapter in cynamon bridge");
    assert_eq!(reg_res["registered"], true);

    let tool_params = edda::plugin_host::rpc::AgentToolCallParams {
        session_id: ses.clone(),
        adapter_id: "com.edda.adapter.codex".to_owned(),
        tool_name: "deploy".to_owned(),
        arguments_preview: "deploy ws-alpha v2".to_owned(),
        payload_hash: ExecutionRequest::hash_payload(b"deploy ws-alpha v2"),
        payload_bytes: 18,
        targets: Vec::new(),
        resources: Vec::new(),
        coverage: ExecutionCoverage::Cooperative,
    };
    let tool_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        tok.expose_token(),
        edda::plugin_host::METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(&tool_params).expect("serialize tool_call"),
        Duration::from_secs(2),
    )
    .expect("tool_call under Confirm rule");
    assert_eq!(tool_res["allowed"], false);
    assert_eq!(tool_res["decision"], "confirm");
    assert_eq!(tool_res["code"], "confirmation_required");

    // Edda config dir in tmp was never touched.
    assert!(!tmp.path().join("edda").exists());

    bridge.shutdown();
    plugin_host.shutdown_all();
}
