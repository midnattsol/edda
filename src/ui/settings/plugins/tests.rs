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

    let entry = Adapter::find("claude").unwrap().hook_entry().unwrap();
    let hook = &entry["hooks"][0];
    assert!(
        hook["command"]
            .as_str()
            .unwrap()
            .ends_with(" adapters claude-hook")
    );
    assert_eq!(hook["onFailure"], "block");
}
