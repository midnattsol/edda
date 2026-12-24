use super::*;

struct RecordingBridge {
    calls: Vec<(String, serde_json::Value)>,
}

impl BridgeRpcCaller for RecordingBridge {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.calls.push((method.to_owned(), params));
        Ok(serde_json::json!({ "cancelled": true }))
    }
}

#[test]
fn classify_codex_tool_covers_command_fs_delete_network_and_tool_call() {
    assert_eq!(
        classify_codex_tool("Bash"),
        (
            ExecutionHookKind::BeforeCommand,
            ExecutionAction::ShellCommand,
            CoverageDomain::CommandExec
        )
    );
    assert_eq!(
        classify_codex_tool("Read"),
        (
            ExecutionHookKind::BeforeFileRead,
            ExecutionAction::FileRead,
            CoverageDomain::FileSystem
        )
    );
    assert_eq!(
        classify_codex_tool("apply_patch"),
        (
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            CoverageDomain::FileSystem
        )
    );
    assert_eq!(
        classify_codex_tool("delete_file"),
        (
            ExecutionHookKind::BeforeFileDelete,
            ExecutionAction::FileDelete,
            CoverageDomain::FileSystem
        )
    );
    assert_eq!(
        classify_codex_tool("WebFetch"),
        (
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            CoverageDomain::Network
        )
    );
}

#[test]
fn app_server_cancellation_notification_emits_agent_cancel() {
    let mut bridge = RecordingBridge { calls: Vec::new() };
    let line = br#"{"jsonrpc":"2.0","method":"turn/aborted","params":{"threadId":"thr-1","itemId":"itm-9"}}"#;
    let out = handle_app_server_line(&mut bridge, line, &CodexBridgeOptions::default())
        .expect("handled cleanly");
    assert!(out.is_none());
    assert_eq!(bridge.calls[0].0, METHOD_AGENT_CANCEL);
    assert_eq!(bridge.calls[0].1["session_id"], "thr-1");
    assert_eq!(bridge.calls[0].1["pending_id"], "itm-9");
}

#[test]
fn codex_effective_session_id_prefers_env_override() {
    assert_eq!(
        effective_session_id_with(Some("edda-exec-codex"), Some("thr-native")),
        ExecutionSessionId::new("edda-exec-codex")
    );
    assert_eq!(
        effective_session_id_with(None, Some("thr-native")),
        ExecutionSessionId::new("thr-native")
    );
}
