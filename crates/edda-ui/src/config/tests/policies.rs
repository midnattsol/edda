use super::*;

#[test]
fn production_profile_migration_is_idempotent_and_preserves_user_opt_out() {
    let dir = std::env::temp_dir().join(format!("edda-prod-mig-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");

    std::fs::write(
        &path,
        r#"
[profiles.prod]
name = "Prod"
production = true

[profiles.dev]
name = "Dev"
production = false
"#,
    )
    .unwrap();

    // First load migrates `prod` into both sets.
    let mut loaded = EddaConfig::load_existing_at(&path);
    assert!(loaded.security.auto_protect_profile_ids.contains("prod"));
    assert!(
        loaded
            .security
            .migrated_production_profiles
            .contains("prod")
    );
    assert!(!loaded.security.auto_protect_profile_ids.contains("dev"));

    // User opts out by removing `prod` from `auto_protect_profile_ids`, keeping `production = true`.
    loaded.security.auto_protect_profile_ids.remove("prod");
    loaded.save_to(&path).unwrap();

    // Reloading must NOT re-add `prod` to `auto_protect_profile_ids`.
    let reloaded = EddaConfig::load_existing_at(&path);
    assert!(!reloaded.security.auto_protect_profile_ids.contains("prod"));
    assert!(
        reloaded
            .security
            .migrated_production_profiles
            .contains("prod")
    );
    assert!(reloaded.profiles["prod"].production);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn separates_profile_group_protected_mode_policy_and_sandbox_cleanly() {
    let raw = r#"
config_schema_version = 2

[security]
external_write_policy = "confirm"

[security.sandbox]
mode = "observe"
network = "loopback_only"
allowed_hosts = ["api.internal"]

[[security.policy.rules]]
rule_id = "global-confirm"
enforcement = "mandatory"
decision = "confirm"
reason = "Global gate"

[groups.backend]
color = 2
default_protected = true

[groups.backend.sandbox]
mode = "restricted"

[[groups.backend.policy.rules]]
rule_id = "group-deny-delete"
enforcement = "mandatory"
decision = "deny"
reason = "No file delete in backend group"
hooks = ["before_file_delete"]

[profiles.deploy]
name = "Deploy"
secrets = ["DEPLOY_TOKEN"]

[profiles.deploy.sandbox]
mode = "strict"

[workspaces.prod]
root = "/srv/prod"

[[workspaces.prod.tabs]]
title = "App"
profile = "deploy"
group = "backend"
protected = true
"#;
    let cfg: EddaConfig = toml::from_str(raw).expect("valid separated schema");
    assert_eq!(cfg.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
    assert_eq!(cfg.security.sandbox.mode, SandboxModeConfig::Observe);
    assert_eq!(
        cfg.security.sandbox.network,
        SandboxNetworkMode::LoopbackOnly
    );
    assert_eq!(cfg.groups["backend"].default_protected, Some(true));
    assert_eq!(
        cfg.groups["backend"].sandbox.as_ref().unwrap().mode,
        SandboxModeConfig::Restricted
    );
    assert_eq!(
        cfg.profiles["deploy"].sandbox.as_ref().unwrap().mode,
        SandboxModeConfig::Strict
    );
    assert_eq!(
        cfg.profiles["deploy"].secrets,
        vec!["DEPLOY_TOKEN".to_owned()]
    );
    assert_eq!(cfg.workspaces["prod"].tabs[0].protected, Some(true));

    let eff_sb = cfg.effective_sandbox(Some("prod"), Some("deploy"), Some("backend"), None);
    assert_eq!(eff_sb.mode, SandboxModeConfig::Strict);
    assert_eq!(eff_sb.network, SandboxNetworkMode::LoopbackOnly);

    // Lower scope attempting to downgrade Strict -> Off cannot weaken effective sandbox.
    let weaker_tab = SandboxConfig {
        mode: SandboxModeConfig::Off,
        network: SandboxNetworkMode::BrokeredEndpoints,
        ..Default::default()
    };
    let still_strict = cfg.effective_sandbox(
        Some("prod"),
        Some("deploy"),
        Some("backend"),
        Some(&weaker_tab),
    );
    assert_eq!(still_strict.mode, SandboxModeConfig::Strict);
    assert_eq!(still_strict.network, SandboxNetworkMode::LoopbackOnly);
}

#[test]
fn deterministic_policy_precedence_forbids_weakening_mandatory_rules() {
    let mut cfg = EddaConfig::default();
    cfg.security.policy.rules.push(PolicyRuleConfig {
        rule_id: "global-mandatory-confirm".to_owned(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Global requires confirmation".to_owned(),
        reason_es: None,
        code: Some("global_confirm".to_owned()),
        hooks: vec![ExecutionHookKind::BeforeCommand],
    });
    let prof = crate::profiles::Profile {
        policy: Some(ScopedPolicyConfig {
            rules: vec![PolicyRuleConfig {
                rule_id: "profile-allow".to_owned(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Allow,
                reason: "Profile tries to allow".to_owned(),
                reason_es: None,
                code: None,
                hooks: vec![ExecutionHookKind::BeforeCommand],
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    cfg.profiles.insert("dev".to_owned(), prof);

    // Lower scope Allow must NOT weaken Global Confirm.
    let ctx = PolicyResolutionContext {
        hook: Some(ExecutionHookKind::BeforeCommand),
        profile: Some("dev"),
        plugin_rules: vec![ScopedPolicyRule {
            rule_id: "plugin-allow".to_owned(),
            scope_level: PolicyScopeLevel::Plugin,
            scope_id: Some("p1".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        }],
        ..Default::default()
    };
    let out = cfg.resolve_scoped_policy(&ctx);
    assert_eq!(out.decision, PolicyDecisionKind::Confirm);
    assert!(!out.blocked_by_host_mandatory);

    // Lower scope CAN tighten Confirm -> Deny, and HostMandatory Deny short-circuits.
    let mut tightened_ctx = ctx;
    tightened_ctx.session_rules.push(ScopedPolicyRule {
        rule_id: "session-deny".to_owned(),
        scope_level: PolicyScopeLevel::Session,
        scope_id: Some("s1".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "Session denies command".to_owned(),
        reason_es: None,
        code: None,
    });
    assert_eq!(
        cfg.resolve_scoped_policy(&tightened_ctx).decision,
        PolicyDecisionKind::Deny
    );

    tightened_ctx.host_mandatory_rules.push(ScopedPolicyRule {
        rule_id: "host-mandatory-deny".to_owned(),
        scope_level: PolicyScopeLevel::HostMandatory,
        scope_id: None,
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Deny,
        reason: "Host mandatory block".to_owned(),
        reason_es: None,
        code: Some("host_deny".to_owned()),
    });
    let host_out = cfg.resolve_scoped_policy(&tightened_ctx);
    assert_eq!(host_out.decision, PolicyDecisionKind::Deny);
    assert!(host_out.blocked_by_host_mandatory);
}

#[test]
fn versioned_migrations_are_idempotent_and_preserve_user_settings() {
    let legacy_raw = r#"
theme = "tokyo-night"
language = "en"

[plugins]
search_paths = ["  ", "  /opt/edda-plugins  "]

[security.sandbox]
allowed_hosts = [" API.Example.COM ", "api.example.com", ""]

[security.audit]
max_file_mb = 999
max_rotated_files = 0

[profiles.prod]
name = "Production"
production = true
cwd = "/srv/app"

[workspaces.ops]
root = "/srv/ops"
[[workspaces.ops.tabs]]
title = "Console"
profile = "prod"
"#;
    let mut cfg: EddaConfig = toml::from_str(legacy_raw).expect("parse legacy config");
    assert_eq!(cfg.config_schema_version, 0);

    let report1 = cfg.migrate();
    assert!(report1.changed);
    assert_eq!(report1.from_version, 0);
    assert_eq!(report1.to_version, CURRENT_CONFIG_SCHEMA_VERSION);
    assert_eq!(report1.migrated_profiles, vec!["prod".to_owned()]);
    assert_eq!(cfg.theme, "tokyo-night");
    assert_eq!(cfg.language, Language::En);
    assert_eq!(cfg.plugins.search_paths, vec!["/opt/edda-plugins"]);
    assert_eq!(cfg.security.sandbox.allowed_hosts, vec!["api.example.com"]);
    assert_eq!(cfg.security.audit.max_file_mb, 256);
    assert_eq!(cfg.security.audit.max_rotated_files, 1);
    assert!(cfg.workspaces.contains_key("ops"));
    assert!(cfg.security.auto_protect_profile_ids.contains("prod"));

    // Second migration pass must be a strict no-op.
    let report2 = cfg.migrate();
    assert!(!report2.changed);
    assert!(report2.migrated_profiles.is_empty());
    assert_eq!(report2.normalized_fields, 0);
}

#[test]
fn refuses_to_persist_plaintext_secrets_and_supports_safe_hot_reload() {
    let dir = std::env::temp_dir().join(format!("edda-cfg-sec-reload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.toml");

    let mut cfg = EddaConfig::default();
    let mut prof = crate::profiles::Profile::default();
    prof.common.env.insert(
        "OPENAI_API_KEY".to_owned(),
        "sk-proj-1234567890abcdefghijklmnop".to_owned(),
    );
    cfg.profiles.insert("ai".to_owned(), prof);

    // Save must refuse plaintext secret and leave disk untouched.
    let err = cfg.save_to(&cfg_path).unwrap_err();
    assert!(err.contains("plaintext"));
    assert!(!cfg_path.exists());

    // Redacting in memory allows clean persistence with zero secret bytes on disk.
    assert!(cfg.redact_plaintext_secrets() > 0);
    cfg.save_to(&cfg_path).unwrap();
    let on_disk = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(!on_disk.contains("sk-proj-1234567890"));

    // Hot reload with updated theme and security policy bumps policy revision without restarting shells.
    let live = EddaConfig::load_existing_at(&cfg_path);
    let mut updated = live.clone();
    updated.theme = "nord".to_owned();
    updated.security.external_write_policy = ExternalWritePolicy::Deny;
    updated.save_to(&cfg_path).unwrap();

    let (reloaded, delta) = live.prepare_hot_reload_from(&cfg_path).unwrap();
    assert_eq!(reloaded.theme, "nord");
    assert!(delta.theme_changed);
    assert!(delta.security_changed);
    assert!(delta.policy_revision_bump_needed);
    assert!(!delta.requires_shell_restart);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn effective_sandbox_intersects_allowed_hosts_and_never_widens() {
    let mut cfg = EddaConfig::default();
    cfg.security.sandbox = SandboxConfig {
        mode: SandboxModeConfig::Restricted,
        network: SandboxNetworkMode::BrokeredEndpoints,
        allowed_hosts: vec!["api.internal".to_owned(), "logs.internal".to_owned()],
        allow_workspace_writes: true,
        minimum_coverage: Some(ExecutionCoverage::Cooperative),
        ..Default::default()
    };
    cfg.profiles.insert(
        "narrow".to_owned(),
        crate::profiles::Profile {
            sandbox: Some(SandboxConfig {
                mode: SandboxModeConfig::Observe,
                network: SandboxNetworkMode::BrokeredEndpoints,
                allowed_hosts: vec!["api.internal".to_owned(), "evil.example".to_owned()],
                allow_workspace_writes: true,
                minimum_coverage: Some(ExecutionCoverage::Observed),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    cfg.profiles.insert(
        "disjoint".to_owned(),
        crate::profiles::Profile {
            sandbox: Some(SandboxConfig {
                mode: SandboxModeConfig::Restricted,
                network: SandboxNetworkMode::BrokeredEndpoints,
                allowed_hosts: vec!["evil.example".to_owned()],
                ..Default::default()
            }),
            ..Default::default()
        },
    );

    let eff_narrow = cfg.effective_sandbox(None, Some("narrow"), None, None);
    assert_eq!(eff_narrow.mode, SandboxModeConfig::Restricted);
    assert_eq!(eff_narrow.network, SandboxNetworkMode::BrokeredEndpoints);
    assert_eq!(eff_narrow.allowed_hosts, vec!["api.internal".to_owned()]);
    assert_eq!(
        eff_narrow.minimum_coverage,
        Some(ExecutionCoverage::Cooperative)
    );

    // Disjoint non-empty allowlist intersects to zero hosts and fails closed to Disabled.
    let eff_disjoint = cfg.effective_sandbox(None, Some("disjoint"), None, None);
    assert_eq!(eff_disjoint.network, SandboxNetworkMode::Disabled);
    assert!(eff_disjoint.allowed_hosts.is_empty());

    // When higher scope has no allowed_hosts restriction, lower scope can tighten by setting it.
    cfg.security.sandbox.allowed_hosts.clear();
    let eff_from_unrestricted = cfg.effective_sandbox(None, Some("narrow"), None, None);
    assert_eq!(
        eff_from_unrestricted.allowed_hosts,
        vec!["api.internal".to_owned(), "evil.example".to_owned()]
    );
}

#[test]
fn consented_plugin_record_deserializes_legacy_and_v11_execution_hooks() {
    let legacy: ConsentedPluginRecord = toml::from_str(
        r#"
capability_fingerprint = "fp1"
granted_policies = ["before_paste"]
entrypoint_sha256 = "abc"
"#,
    )
    .expect("legacy consent record without granted_execution_hooks");
    assert!(legacy.granted_execution_hooks.is_empty());
    assert_eq!(legacy.granted_policies, vec![PolicyHookKind::BeforePaste]);

    let v11: ConsentedPluginRecord = toml::from_str(
        r#"
capability_fingerprint = "fp2"
granted_policies = ["before_paste"]
granted_execution_hooks = ["before_tool_call", "before_secret_access"]
entrypoint_sha256 = "def"
"#,
    )
    .expect("v1.1 consent record with granted_execution_hooks");
    assert_eq!(
        v11.granted_execution_hooks,
        vec![
            ExecutionHookKind::BeforeToolCall,
            ExecutionHookKind::BeforeSecretAccess
        ]
    );
}

#[test]
fn effective_sandbox_tightens_resource_limits_and_preserves_consented_adapters() {
    let mut cfg = toml::from_str::<EddaConfig>(
        r#"
[plugins]
consented_adapters = ["claude-code"]

[security.sandbox]
mode = "restricted"
max_memory_bytes = 1073741824
max_open_files = 1024

[profiles.tight.sandbox]
max_memory_bytes = 536870912
max_open_files = 2048
max_processes = 64
"#,
    )
    .expect("valid sandbox/adapter config");
    cfg.clamp();
    assert!(cfg.plugins.consented_adapters.contains("claude-code"));

    let eff = cfg.effective_sandbox(None, Some("tight"), None, None);
    assert_eq!(eff.max_memory_bytes, Some(536_870_912));
    assert_eq!(eff.max_open_files, Some(1024));
    assert_eq!(eff.max_processes, Some(64));
}
