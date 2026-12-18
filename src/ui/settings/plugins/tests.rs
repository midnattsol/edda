use super::consent_to_config;
use edda::execution::ExecutionHookKind;
use edda::plugin_host::ConsentRecord;
use edda::policy::PolicyHookKind;

#[test]
fn consent_to_config_preserves_v11_granted_execution_hooks() {
    let rec = ConsentRecord {
        capability_fingerprint: "fp-v11".to_owned(),
        granted_capabilities: vec!["ui.toast".to_owned()],
        granted_events: vec!["pane.closed".to_owned()],
        granted_policies: vec![PolicyHookKind::BeforePaste],
        granted_execution_hooks: vec![
            ExecutionHookKind::BeforeToolCall,
            ExecutionHookKind::BeforeSecretAccess,
        ],
        entrypoint_sha256: "deadbeef".to_owned(),
        entrypoint_path: Some("/opt/plugins/aws-shield".to_owned()),
    };

    let cfg = consent_to_config(rec);
    assert_eq!(cfg.capability_fingerprint, "fp-v11");
    assert_eq!(cfg.granted_capabilities, vec!["ui.toast".to_owned()]);
    assert_eq!(cfg.granted_events, vec!["pane.closed".to_owned()]);
    assert_eq!(cfg.granted_policies, vec![PolicyHookKind::BeforePaste]);
    assert_eq!(
        cfg.granted_execution_hooks,
        vec![
            ExecutionHookKind::BeforeToolCall,
            ExecutionHookKind::BeforeSecretAccess,
        ]
    );
    assert_eq!(cfg.entrypoint_sha256, "deadbeef");
    assert_eq!(
        cfg.entrypoint_path.as_deref(),
        Some("/opt/plugins/aws-shield")
    );
}

#[test]
fn adapter_install_builds_real_adapter_hook_command() {
    use crate::adapter_config::Adapter;

    let entry = Adapter::find("claude")
        .unwrap()
        .hook_entry_for(std::path::Path::new("/opt/edda/edda-adapter-claude-code"))
        .unwrap();
    let hook = &entry["hooks"][0];
    assert!(
        hook["command"]
            .as_str()
            .unwrap()
            .ends_with("edda-adapter-claude-code' managed-hook")
    );
    assert_eq!(hook["onFailure"], "block");
}

#[test]
fn installer_distinguishes_new_matching_and_conflicting_destinations() {
    use super::installer::inspect;
    use std::fs;

    let root = std::env::temp_dir().join(format!("edda-install-preview-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let source = root.join("package");
    let target = root.join("plugins");
    let bin = source.join("target/debug");
    fs::create_dir_all(&bin).unwrap();
    assert!(inspect(&source, &target, false).is_err());
    let exe = bin.join(format!("hello-edda{}", std::env::consts::EXE_SUFFIX));
    fs::write(&exe, b"test").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(
        source.join("plugin.toml"),
        include_str!("../../../../plugins/hello-edda/plugin.toml"),
    )
    .unwrap();
    assert!(!inspect(&source, &target, true).unwrap().update);
    let installed = edda::plugin_host::install_local_plugin(&source, &target).unwrap();
    assert!(inspect(&source, &target, false).unwrap().update);
    fs::write(installed.manifest_path, "id = 'another.plugin'").unwrap();
    assert!(inspect(&source, &target, true).is_err());
    fs::remove_dir_all(root).unwrap();
}
