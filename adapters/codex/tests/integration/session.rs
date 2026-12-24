use super::*;

fn run_codex_bin(mode: &str, env: &[(&str, &str)], stdin_bytes: &[u8]) -> std::process::Output {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda-adapter-codex"));
    cmd.arg(mode);
    for key in [
        "EDDA_ADAPTER_BRIDGE",
        "EDDA_ADAPTER_TOKEN",
        "EDDA_EXECUTION_SESSION_ID",
        "EDDA_HOST_APP_ID",
        "EDDA_ADAPTER_ENDPOINT",
        "EDDA_ADAPTER_SOCKET",
        "EDDA_PROTECTED_SCOPE",
        "EDDA_CODEX_APPROVAL_POLICY",
        "EDDA_SOCKET",
        "EDDA_PANE_ID",
    ] {
        cmd.env_remove(key);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn edda-adapter-codex");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("wait child")
}

#[test]
fn codex_session_start_emits_additional_context_iff_edda_socket_or_pane_id_set() {
    let mut bridge = MockBridge::new();
    let start_in: CodexHookInput =
        serde_json::from_str(&fixture_str("hook_session_start.json")).unwrap();

    let edda_env = EddaSessionEnv {
        edda_socket: Some("/tmp/edda-codex.sock".to_owned()),
        edda_pane_id: Some("11".to_owned()),
        execution_session_id: None,
    };
    let in_edda = process_codex_hook_with_env(
        &mut bridge,
        &start_in,
        &CodexBridgeOptions::default(),
        &edda_env,
    );
    assert_eq!(in_edda.exit_code, 0);
    assert_eq!(in_edda.stdout_json["continue"], true);
    assert_eq!(
        in_edda.stdout_json["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let ctx = in_edda.stdout_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext must be present");
    assert!(ctx.contains("EDDA_PANE_ID=11"));
    assert!(ctx.contains("EDDA_SOCKET=/tmp/edda-codex.sock"));

    let outside = process_codex_hook_with_env(
        &mut bridge,
        &start_in,
        &CodexBridgeOptions::default(),
        &EddaSessionEnv::default(),
    );
    assert_eq!(outside.exit_code, 0);
    assert_eq!(outside.stdout_json["continue"], true);
    assert!(outside.stdout_json.get("hookSpecificOutput").is_none());

    let post_in: CodexHookInput =
        serde_json::from_str(&fixture_str("hook_post_tool_use.json")).unwrap();
    let post_out = process_codex_hook_with_env(
        &mut bridge,
        &post_in,
        &CodexBridgeOptions::default(),
        &edda_env,
    );
    assert_eq!(post_out.exit_code, 0);
    assert!(post_out.stdout_json.get("hookSpecificOutput").is_none());
}

#[test]
fn codex_binary_turn_hook_and_unbridged_session_start_vs_fail_closed() {
    let session_start = fixture_str("hook_session_start.json");
    let pre_tool_use = fixture_str("hook_pre_tool_use_deny.json");

    // 1. turn-hook emits SessionStart additionalContext iff EDDA_SOCKET/EDDA_PANE_ID is set
    let turn_in_edda = run_codex_bin(
        "turn-hook",
        &[("EDDA_SOCKET", "/tmp/codex.sock"), ("EDDA_PANE_ID", "5")],
        session_start.as_bytes(),
    );
    assert!(turn_in_edda.status.success());
    let turn_json: serde_json::Value = serde_json::from_slice(&turn_in_edda.stdout).unwrap();
    assert_eq!(
        turn_json["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert!(
        turn_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(
                |s| s.contains("EDDA_PANE_ID=5") && s.contains("EDDA_SOCKET=/tmp/codex.sock")
            )
    );

    let turn_outside = run_codex_bin("turn-hook", &[], session_start.as_bytes());
    assert!(turn_outside.status.success());
    assert!(turn_outside.stdout.is_empty());

    // 2. Unbridged hook: SessionStart exits 0 with context iff EDDA_SOCKET/EDDA_PANE_ID set
    let hook_start_in_edda =
        run_codex_bin("hook", &[("EDDA_PANE_ID", "12")], session_start.as_bytes());
    assert!(hook_start_in_edda.status.success());
    let hook_json: serde_json::Value = serde_json::from_slice(&hook_start_in_edda.stdout).unwrap();
    assert!(
        hook_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|s| s.contains("EDDA_PANE_ID=12"))
    );

    let hook_start_outside = run_codex_bin("hook", &[], session_start.as_bytes());
    assert!(hook_start_outside.status.success());
    let hook_outside_json: serde_json::Value =
        serde_json::from_slice(&hook_start_outside.stdout).unwrap();
    assert!(hook_outside_json.get("hookSpecificOutput").is_none());
    assert_eq!(hook_outside_json["continue"], true);

    // 3. PreToolUse and malformed JSON stay strictly fail-closed (exit 2)
    let pre_fail = run_codex_bin("hook", &[("EDDA_PANE_ID", "12")], pre_tool_use.as_bytes());
    assert_eq!(pre_fail.status.code(), Some(2));

    let bad_fail = run_codex_bin("hook", &[("EDDA_PANE_ID", "12")], b"{malformed");
    assert_eq!(bad_fail.status.code(), Some(2));
}
