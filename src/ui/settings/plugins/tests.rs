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

    let cases = [
        ("claude", "edda-adapter-claude-code"),
        ("gemini", "edda-adapter-gemini-cli"),
        ("codex", "edda-adapter-codex"),
    ];
    for (target, expected_bin) in cases {
        let cmd = Adapter::find(target).unwrap().hook_command();
        assert!(
            !cmd.contains("edda ctl describe"),
            "adapter {target} must never emit legacy ctl describe command: {cmd}"
        );
        let fallback = format!("{expected_bin} hook");
        let exe_suffix = format!("{expected_bin}{} hook", std::env::consts::EXE_SUFFIX);
        assert!(
            cmd == fallback || cmd.ends_with(&exe_suffix),
            "unexpected hook command for {target}: {cmd}"
        );

        let entry = Adapter::find(target).unwrap().hook_entry();
        let entry_cmd = entry["hooks"][0]["command"].as_str().unwrap_or_default();
        assert_eq!(entry_cmd, cmd);
        assert_ne!(entry_cmd, "edda ctl describe");
    }
}
