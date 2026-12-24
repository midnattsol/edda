use super::*;

struct FailingBridge;

impl BridgeRpcCaller for FailingBridge {
    fn call_bridge(
        &mut self,
        _method: &str,
        _params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        Err(ClientError::TransportClosed)
    }
}

#[test]
fn gemini_multi_hook_classification_maps_shell_fs_delete_and_web() {
    let opts = GeminiHookOptions::default();

    let shell_req = build_execution_request(
        &GeminiHookInput {
            session_id: Some("g-1".to_owned()),
            cwd: None,
            hook_event_name: "BeforeTool".to_owned(),
            tool_name: Some("run_shell_command".to_owned()),
            tool_input: Some(serde_json::json!({"command": "echo hi"})),
            args: None,
            prompt: None,
            tool_response: None,
        },
        &opts,
    );
    assert_eq!(shell_req.hook, ExecutionHookKind::BeforeCommand);
    assert_eq!(shell_req.action, ExecutionAction::ShellCommand);
    assert_eq!(shell_req.observed_coverage, ExecutionCoverage::Cooperative);

    let del_req = build_execution_request(
        &GeminiHookInput {
            session_id: Some("g-1".to_owned()),
            cwd: None,
            hook_event_name: "BeforeTool".to_owned(),
            tool_name: Some("delete_file".to_owned()),
            tool_input: Some(serde_json::json!({"file_path": "/tmp/rm.txt"})),
            args: None,
            prompt: None,
            tool_response: None,
        },
        &opts,
    );
    assert_eq!(del_req.hook, ExecutionHookKind::BeforeFileDelete);
    assert_eq!(del_req.action, ExecutionAction::FileDelete);
}

#[test]
fn gemini_before_agent_degrades_honestly_when_bridge_unreachable() {
    let mut bridge = FailingBridge;
    let outcome = process_gemini_hook(
        &mut bridge,
        &GeminiHookInput {
            session_id: Some("g-2".to_owned()),
            cwd: None,
            hook_event_name: "BeforeAgent".to_owned(),
            tool_name: None,
            tool_input: None,
            args: None,
            prompt: Some("hi".to_owned()),
            tool_response: None,
        },
        &GeminiHookOptions::default(),
    );
    assert_eq!(outcome.coverage, ExecutionCoverage::Degraded);
}

#[test]
fn gemini_effective_session_id_prefers_env_override() {
    assert_eq!(
        effective_session_id_with(Some("edda-exec-gemini"), Some("g-native")),
        ExecutionSessionId::new("edda-exec-gemini")
    );
    assert_eq!(
        effective_session_id_with(None, Some("g-native")),
        ExecutionSessionId::new("g-native")
    );
}
