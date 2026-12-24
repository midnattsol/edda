mod support;
use support::{build_binary, exe_name, temp_dir};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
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
    let built_bin = build_binary(&crate_dir, "aws-shield");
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

    let tmp = temp_dir("cynamon-space-e2e");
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

#[path = "cross_host_reusability_e2e/isolation.rs"]
mod isolation;
