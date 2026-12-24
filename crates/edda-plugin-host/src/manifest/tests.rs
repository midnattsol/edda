use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-manifest-test-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_dummy_exec(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn valid_manifest_toml(entrypoint: &str, min_proto: &str, max_proto: &str, caps: &str) -> String {
    format!(
        r#"
schema_version = 1
id = "com.example.hello-edda"
name = "Hello Edda"
version = "0.1.0"
author = "Example Contributors"
description = "Minimal reference plugin"
min_edda_protocol = "{min_proto}"
max_edda_protocol = "{max_proto}"

[entrypoints]
entrypoint = "{entrypoint}"
args = ["--stdio"]

[activation]
on_startup = false
on_command = true
on_protected_mode = true
on_event = ["tab.protection_changed"]

[capabilities]
requested = [{caps}]
events = ["tab.protection_changed"]
policies = ["before_paste"]

[contributions]
[[contributions.commands]]
id = "greet"
title_en = "Hello Edda: Inspect"
title_es = "Hello Edda: Inspeccionar"

[[contributions.context_menu]]
target = "tab"
command_id = "greet"
title_en = "Inspect Tab"
title_es = "Inspeccionar pestaña"
when_protected = "protected"

[[contributions.settings]]
key = "strict"
kind = "bool"
default = true
label_en = "Strict mode"
label_es = "Modo estricto"
"#
    )
}

#[test]
fn validates_valid_manifest_and_negotiates_v1_0_and_v1_1_ranges() {
    let root = fresh_temp_dir("valid");
    let plugin_dir = root.join("hello-edda");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let bin_rel = if cfg!(windows) {
        "bin/hello.bat"
    } else {
        "bin/hello"
    };
    write_dummy_exec(&plugin_dir.join(bin_rel));

    // Legacy 1.0..1.0 defaults kind to UtilityPlugin and negotiates "1.0".
    let toml_v10 = valid_manifest_toml(
        bin_rel,
        "1.0",
        "1.0",
        r#""context.read", "commands.register", "policy.evaluate""#,
    );
    std::fs::write(plugin_dir.join("plugin.toml"), toml_v10).unwrap();

    let validated = load_and_validate_manifest(&plugin_dir).expect("manifest should validate");
    assert_eq!(validated.manifest.id, "com.example.hello-edda");
    assert_eq!(validated.manifest.kind, PluginKind::UtilityPlugin);
    assert_eq!(validated.negotiated_protocol, (1, 0));
    assert_eq!(validated.negotiated_protocol_str, "1.0");
    assert_eq!(validated.capabilities.len(), 3);
    assert_eq!(
        validated.events,
        vec![PluginEventKind::TabProtectionChanged]
    );
    assert_eq!(validated.policies, vec![PolicyHookKind::BeforePaste]);
    assert_eq!(
        validated.execution_policies,
        vec![ExecutionHookKind::BeforePaste]
    );
    assert_eq!(validated.entrypoint_sha256.len(), 64);

    // 1.0..1.1 negotiates "1.1".
    let toml_range = valid_manifest_toml(
        bin_rel,
        "1.0",
        "1.1",
        r#""context.read", "commands.register", "policy.evaluate""#,
    );
    let v_range =
        parse_and_validate_manifest(&toml_range, &plugin_dir, &plugin_dir.join("plugin.toml"))
            .unwrap();
    assert_eq!(v_range.negotiated_protocol, (1, 1));
    assert_eq!(v_range.negotiated_protocol_str, "1.1");

    // 1.1..1.5 negotiates "1.1".
    let toml_v11 = valid_manifest_toml(
        bin_rel,
        "1.1",
        "1.5",
        r#""context.read", "commands.register", "execution.evaluate""#,
    );
    let v11 = parse_and_validate_manifest(&toml_v11, &plugin_dir, &plugin_dir.join("plugin.toml"))
        .unwrap();
    assert_eq!(v11.negotiated_protocol, (1, 1));
    assert_eq!(v11.negotiated_protocol_str, "1.1");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn parses_all_plugin_kinds_and_all_nineteen_execution_hooks() {
    let root = fresh_temp_dir("hooks19");
    let plugin_dir = root.join("adapter");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let bin_rel = if cfg!(windows) {
        "bin/adapter.bat"
    } else {
        "bin/adapter"
    };
    write_dummy_exec(&plugin_dir.join(bin_rel));

    let all_hooks_toml: String = ExecutionHookKind::ALL
        .iter()
        .map(|h| format!("\"{}\"", h.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let policy_conf_blocks: String = ExecutionHookKind::ALL
        .iter()
        .map(|h| {
            format!(
                r#"
[[contributions.policy_confirmations]]
hook = "{}"
title_en = "Confirm {}"
title_es = "Confirmar {}"
detail_en = "Detail EN"
detail_es = "Detalle ES"
"#,
                h.as_str(),
                h.as_str(),
                h.as_str()
            )
        })
        .collect();

    for (kind_str, expected_kind) in [
        ("adapter", PluginKind::Adapter),
        ("policy_plugin", PluginKind::PolicyPlugin),
        ("utility_plugin", PluginKind::UtilityPlugin),
        (
            "supervised_execution_backend",
            PluginKind::SupervisedExecutionBackend,
        ),
    ] {
        let toml = format!(
            r#"
schema_version = 1
id = "com.example.full-adapter"
name = "Full Adapter"
version = "0.1.0"
author = "Edda"
description = "All 19 hooks and role taxonomy"
kind = "{kind_str}"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "{bin_rel}"

[capabilities]
requested = ["agent.register", "agent.session", "agent.observe", "agent.authorize", "agent.tool_call", "execution.evaluate", "execution.observe", "execution.coverage", "credential.broker_ref"]
policies = [{all_hooks_toml}]

[contributions]
{policy_conf_blocks}
"#
        );
        let validated =
            parse_and_validate_manifest(&toml, &plugin_dir, &plugin_dir.join("plugin.toml"))
                .expect("all 19 hooks and R3 caps should validate");
        assert_eq!(validated.manifest.kind, expected_kind);
        assert_eq!(validated.execution_policies.len(), 19);
        assert_eq!(validated.policies.len(), 7);
        assert_eq!(validated.capabilities.len(), 9);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rejects_unknown_fields_bad_schema_unknown_caps_and_incompatible_protocol() {
    let root = fresh_temp_dir("invalid");
    let plugin_dir = root.join("bad");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let bin_rel = if cfg!(windows) { "bin/p.bat" } else { "bin/p" };
    write_dummy_exec(&plugin_dir.join(bin_rel));

    // Unknown field rejected by deny_unknown_fields.
    let unknown_field = format!(
        "{}\nextra_unknown = 42\n",
        valid_manifest_toml(bin_rel, "1.0", "1.0", r#""context.read""#)
    );
    assert!(matches!(
        parse_and_validate_manifest(&unknown_field, &plugin_dir, &plugin_dir.join("plugin.toml")),
        Err(ManifestError::Parse(_))
    ));

    // Bad schema_version.
    let bad_schema = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""context.read""#)
        .replace("schema_version = 1", "schema_version = 99");
    assert!(matches!(
        parse_and_validate_manifest(&bad_schema, &plugin_dir, &plugin_dir.join("plugin.toml")),
        Err(ManifestError::UnsupportedSchemaVersion(99))
    ));

    // Unknown capability.
    let unknown_cap = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""root.shell""#);
    assert!(matches!(
        parse_and_validate_manifest(&unknown_cap, &plugin_dir, &plugin_dir.join("plugin.toml")),
        Err(ManifestError::UnknownCapability(_))
    ));

    // Incompatible protocol version.
    let incompat = valid_manifest_toml(
        bin_rel,
        "2.0",
        "2.5",
        r#""context.read", "policy.evaluate""#,
    );
    let err = parse_and_validate_manifest(&incompat, &plugin_dir, &plugin_dir.join("plugin.toml"))
        .unwrap_err();
    assert!(err.is_incompatible());

    // Missing policy capability for declared policy hooks.
    let missing_policy_cap = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""context.read""#);
    assert!(matches!(
        parse_and_validate_manifest(
            &missing_policy_cap,
            &plugin_dir,
            &plugin_dir.join("plugin.toml")
        ),
        Err(ManifestError::InvalidField(_))
    ));

    // Missing context.read capability for declared events.
    let missing_event_cap = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""policy.evaluate""#);
    assert!(matches!(
        parse_and_validate_manifest(
            &missing_event_cap,
            &plugin_dir,
            &plugin_dir.join("plugin.toml")
        ),
        Err(ManifestError::InvalidField(_))
    ));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rejects_remote_urls_dotdot_traversal_and_symlink_escapes() {
    let root = fresh_temp_dir("escape");
    let plugin_dir = root.join("plugin");
    let outside = root.join("outside-bin");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    write_dummy_exec(&outside);

    for bad_ep in [
        "https://evil.example.com/plugin",
        "http://127.0.0.1/plugin",
        "file:///tmp/plugin",
        "../outside-bin",
        "/bin/sh",
    ] {
        let toml =
            valid_manifest_toml(bad_ep, "1.0", "1.0", r#""context.read", "policy.evaluate""#);
        assert!(matches!(
            parse_and_validate_manifest(&toml, &plugin_dir, &plugin_dir.join("plugin.toml")),
            Err(ManifestError::UnsafeEntrypointPath(_))
        ));
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, plugin_dir.join("escaped-link")).unwrap();
        let toml = valid_manifest_toml(
            "escaped-link",
            "1.0",
            "1.0",
            r#""context.read", "policy.evaluate""#,
        );
        assert!(matches!(
            parse_and_validate_manifest(&toml, &plugin_dir, &plugin_dir.join("plugin.toml")),
            Err(ManifestError::UnsafeEntrypointPath(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn detects_duplicate_ids_and_supports_local_install_update_uninstall() {
    let root = fresh_temp_dir("lifecycle");
    let src_a = root.join("src_a");
    let src_b = root.join("src_b");
    let plugins_dir = root.join("installed");
    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let bin_rel = if cfg!(windows) { "bin/p.bat" } else { "bin/p" };
    write_dummy_exec(&src_a.join(bin_rel));
    write_dummy_exec(&src_b.join(bin_rel));

    let toml_v1 = valid_manifest_toml(
        bin_rel,
        "1.0",
        "1.0",
        r#""context.read", "policy.evaluate""#,
    );
    let toml_v2 = valid_manifest_toml(
        bin_rel,
        "1.0",
        "1.0",
        r#""context.read", "policy.evaluate""#,
    )
    .replace("0.1.0", "0.2.0");
    std::fs::write(src_a.join("plugin.toml"), &toml_v1).unwrap();
    std::fs::write(src_b.join("plugin.toml"), &toml_v2).unwrap();

    // Install v1.
    let installed = install_local_plugin(&src_a, &plugins_dir).unwrap();
    assert_eq!(installed.manifest.version, "0.1.0");
    assert!(matches!(
        install_local_plugin(&src_a, &plugins_dir),
        Err(ManifestError::AlreadyInstalled(_))
    ));

    // Update to v2.
    let updated = update_local_plugin(&src_b, &plugins_dir).unwrap();
    assert_eq!(updated.manifest.version, "0.2.0");

    // Duplicate discovery across two search dirs flags second entry.
    let dup_dir = root.join("dup_search");
    std::fs::create_dir_all(dup_dir.join("copy")).unwrap();
    write_dummy_exec(&dup_dir.join("copy").join(bin_rel));
    std::fs::write(dup_dir.join("copy").join("plugin.toml"), &toml_v1).unwrap();
    let discovered = discover_manifests_in_dirs(&[plugins_dir.clone(), dup_dir]);
    assert_eq!(discovered.len(), 2);
    assert!(matches!(discovered[0], DiscoveredManifestEntry::Valid(_)));
    assert!(matches!(
        &discovered[1],
        DiscoveredManifestEntry::Invalid(invalid)
            if matches!(invalid.error, ManifestError::DuplicatePluginId { .. })
    ));

    // Uninstall removes installed dir safely and rejects traversal.
    assert!(uninstall_local_plugin("../escape", &plugins_dir).is_err());
    uninstall_local_plugin("com.example.hello-edda", &plugins_dir).unwrap();
    assert!(!plugins_dir.join("com.example.hello-edda").exists());

    #[cfg(unix)]
    {
        // Directory symlink cycle inside source plugin is rejected cleanly without infinite recursion.
        std::os::unix::fs::symlink(&src_a, src_a.join("cycle")).unwrap();
        assert!(matches!(
            install_local_plugin(&src_a, &plugins_dir),
            Err(ManifestError::UnsafeEntrypointPath(_))
        ));
    }

    assert!(validate_semver("0.1.0+build.1").is_ok());
    assert!(validate_semver("0.1.0-alpha.1+build.2").is_ok());

    let _ = std::fs::remove_dir_all(&root);
}
