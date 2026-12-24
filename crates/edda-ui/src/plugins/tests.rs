use super::*;

#[test]
fn discovers_executable_plugins_and_strips_edda_prefix() {
    let tmp = std::env::temp_dir().join(format!("edda-plugins-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let p1 = tmp.join("edda-arcade");
    let p2 = tmp.join("notes.txt");
    std::fs::write(&p1, "#!/bin/sh\n").unwrap();
    std::fs::write(&p2, "readme").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p1, std::fs::Permissions::from_mode(0o755)).unwrap();
        let found = discover_plugins_in(&tmp);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "arcade");
        assert_eq!(found[0].path, p1);
    }

    assert_eq!(
        plugin_name_from_path(Path::new("/x/edda-arcade.exe")),
        Some("arcade".to_owned())
    );
    assert_eq!(
        plugin_name_from_path(Path::new("/x/edda-mame")),
        Some("mame".to_owned())
    );
    assert_eq!(plugin_name_from_path(Path::new("/x/.hidden")), None);
    assert_eq!(find_plugin(""), None);
    assert_eq!(find_plugin("../escape"), None);
    assert_eq!(find_plugin("-flag"), None);
    assert_eq!(find_plugin("sub/dir"), None);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn plugins_cli_validates_target_directory() {
    let tmp = std::env::temp_dir().join(format!("edda-plugins-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("bin")).unwrap();

    let bin_rel = if cfg!(windows) { "bin/p.bat" } else { "bin/p" };
    let bin_path = tmp.join(bin_rel);
    std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        tmp.join("plugin.toml"),
        format!(
            r#"
schema_version = 1
id = "com.example.cli"
name = "CLI Test"
version = "0.1.0"
author = "Test"
description = "Valid manifest"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "{bin_rel}"
"#
        ),
    )
    .unwrap();

    assert_eq!(
        run_plugins_cli(&["validate".to_owned(), tmp.display().to_string()]),
        0
    );
    assert_eq!(
        run_plugins_cli(&["validate".to_owned(), "/nonexistent/path".to_owned()]),
        1
    );
    assert_eq!(run_plugins_cli(&["unknown-sub".to_owned()]), 2);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn build_plugin_host_config_merges_v11_execution_hooks_and_legacy_policies() {
    use crate::config::ConsentedPluginRecord;
    use crate::policy::PolicyHookKind;
    use edda::execution::ExecutionHookKind;

    let mut cfg = EddaConfig::default();
    cfg.plugins.consented_plugins.insert(
        "com.example.v11".to_owned(),
        ConsentedPluginRecord {
            capability_fingerprint: "fp".to_owned(),
            granted_capabilities: vec![PluginCapability::ExecutionEvaluate.as_str().to_owned()],
            granted_events: vec![],
            granted_policies: vec![PolicyHookKind::BeforeCommand],
            granted_execution_hooks: vec![
                ExecutionHookKind::BeforeCommand,
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeAgentAction,
            ],
            entrypoint_sha256: "sha".to_owned(),
            entrypoint_path: None,
        },
    );

    let host_cfg = build_plugin_host_config(&cfg);
    let rec = host_cfg
        .consented_plugins
        .get("com.example.v11")
        .expect("consented plugin record present");
    assert_eq!(
        rec.granted_execution_hooks,
        vec![
            ExecutionHookKind::BeforeCommand,
            ExecutionHookKind::BeforeToolCall,
            ExecutionHookKind::BeforeAgentAction,
        ]
    );
}

#[test]
fn adapter_consent_check_matches_persisted_consented_adapters() {
    let mut cfg = EddaConfig::default();
    assert!(!is_adapter_consented(&cfg, "claude-code"));
    assert!(!is_adapter_consented(&cfg, ""));

    assert_eq!(
        canonical_adapter_id("claude-code"),
        "com.edda.adapter.claude-code"
    );
    assert_eq!(
        canonical_adapter_id("gemini"),
        "com.edda.adapter.gemini-cli"
    );
    assert_eq!(
        canonical_adapter_id("edda-adapter-codex"),
        "com.edda.adapter.codex"
    );
    assert_eq!(
        canonical_adapter_id("reference-harness"),
        "com.edda.adapter.reference-harness"
    );

    cfg.plugins
        .consented_adapters
        .insert("claude-code".to_owned());
    assert!(is_adapter_consented(&cfg, "claude-code"));
    assert!(is_adapter_consented(&cfg, " claude-code "));
    assert!(is_adapter_consented(&cfg, "com.edda.adapter.claude-code"));
    assert!(is_adapter_consented(&cfg, "claude"));
    assert!(!is_adapter_consented(&cfg, "codex"));
    assert!(!is_adapter_consented(&cfg, "com.edda.adapter.codex"));
}
