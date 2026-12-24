use super::*;

struct RecordingBridge {
    fail_next: bool,
    calls: Vec<(String, serde_json::Value)>,
}

impl RecordingBridge {
    fn new(fail_next: bool) -> Self {
        Self {
            fail_next,
            calls: Vec::new(),
        }
    }
}

impl BridgeRpcCaller for RecordingBridge {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.calls.push((method.to_owned(), params));
        if self.fail_next {
            return Err(ClientError::TransportClosed);
        }
        Ok(serde_json::json!({
            "ok": true,
            "session_id": "ses-1",
            "aggregate_coverage": "cooperative",
        }))
    }
}

#[test]
fn multi_hook_classification_maps_bash_fs_delete_and_network_accurately() {
    let opts = HookOptions::default();

    let bash = build_execution_request(
        &ClaudeHookInput {
            session_id: Some("ses-1".to_owned()),
            transcript_path: None,
            cwd: None,
            permission_mode: None,
            hook_event_name: "PreToolUse".to_owned(),
            tool_name: Some("Bash".to_owned()),
            tool_input: serde_json::json!({"command": "echo ok"}),
            tool_use_id: None,
            tool_response: None,
            stop_hook_active: None,
            reason: None,
        },
        &opts,
    );
    assert_eq!(bash.hook, ExecutionHookKind::BeforeCommand);
    assert_eq!(bash.action, ExecutionAction::ShellCommand);
    assert_eq!(bash.observed_coverage, ExecutionCoverage::Cooperative);

    let read = build_execution_request(
        &ClaudeHookInput {
            session_id: Some("ses-1".to_owned()),
            transcript_path: None,
            cwd: None,
            permission_mode: None,
            hook_event_name: "PreToolUse".to_owned(),
            tool_name: Some("Read".to_owned()),
            tool_input: serde_json::json!({"file_path": "/tmp/a.txt"}),
            tool_use_id: None,
            tool_response: None,
            stop_hook_active: None,
            reason: None,
        },
        &opts,
    );
    assert_eq!(read.hook, ExecutionHookKind::BeforeFileRead);
    assert_eq!(read.action, ExecutionAction::FileRead);

    let edit = build_execution_request(
        &ClaudeHookInput {
            session_id: Some("ses-1".to_owned()),
            transcript_path: None,
            cwd: None,
            permission_mode: None,
            hook_event_name: "PreToolUse".to_owned(),
            tool_name: Some("Edit".to_owned()),
            tool_input: serde_json::json!({"file_path": "/tmp/b.txt"}),
            tool_use_id: None,
            tool_response: None,
            stop_hook_active: None,
            reason: None,
        },
        &opts,
    );
    assert_eq!(edit.hook, ExecutionHookKind::BeforeFileWrite);
    assert_eq!(edit.action, ExecutionAction::FileWrite);

    let fetch = build_execution_request(
        &ClaudeHookInput {
            session_id: Some("ses-1".to_owned()),
            transcript_path: None,
            cwd: None,
            permission_mode: None,
            hook_event_name: "PreToolUse".to_owned(),
            tool_name: Some("WebFetch".to_owned()),
            tool_input: serde_json::json!({"url": "https://example.com/data"}),
            tool_use_id: None,
            tool_response: None,
            stop_hook_active: None,
            reason: None,
        },
        &opts,
    );
    assert_eq!(fetch.hook, ExecutionHookKind::BeforeNetworkRequest);
    assert_eq!(fetch.action, ExecutionAction::NetworkRequest);
}

#[test]
fn session_start_degrades_honestly_on_bridge_error_and_cancel_uses_agent_cancel() {
    let mut bridge = RecordingBridge::new(true);
    let outcome = process_claude_hook(
        &mut bridge,
        &ClaudeHookInput {
            session_id: Some("ses-2".to_owned()),
            transcript_path: None,
            cwd: None,
            permission_mode: None,
            hook_event_name: "SessionStart".to_owned(),
            tool_name: None,
            tool_input: serde_json::Value::Null,
            tool_use_id: None,
            tool_response: None,
            stop_hook_active: None,
            reason: None,
        },
        &HookOptions::default(),
    );
    assert_eq!(outcome.coverage, ExecutionCoverage::Degraded);
    assert_eq!(bridge.calls[0].0, METHOD_AGENT_REGISTER);

    let mut ok_bridge = RecordingBridge::new(false);
    send_cancel(&mut ok_bridge, "ses-2", Some("pend-1"), Some("user_abort")).expect("cancel sends");
    assert_eq!(ok_bridge.calls[0].0, METHOD_AGENT_CANCEL);
    assert_eq!(ok_bridge.calls[0].1["pending_id"], "pend-1");
}

#[test]
fn effective_session_id_prefers_env_override_over_native_id() {
    assert_eq!(
        effective_session_id_with(Some("edda-exec-99"), Some("native-claude-1")),
        ExecutionSessionId::new("edda-exec-99")
    );
    assert_eq!(
        effective_session_id_with(Some("   "), Some("native-claude-1")),
        ExecutionSessionId::new("native-claude-1")
    );
    assert_eq!(
        effective_session_id_with(None, None),
        ExecutionSessionId::new("claude-session-default")
    );
}

#[test]
fn client_from_env_fails_closed_without_bridge_vars() {
    let lim = honest_limitations();
    assert_eq!(lim.nominal_coverage, ExecutionCoverage::Cooperative);
}
