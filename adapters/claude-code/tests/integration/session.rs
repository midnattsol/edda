use super::*;

fn run_claude_bin(mode: &str, env: &[(&str, &str)], stdin_bytes: &[u8]) -> std::process::Output {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda-adapter-claude-code"));
    cmd.arg(mode);
    for key in [
        "EDDA_ADAPTER_BRIDGE",
        "EDDA_ADAPTER_TOKEN",
        "EDDA_EXECUTION_SESSION_ID",
        "EDDA_HOST_APP_ID",
        "EDDA_ADAPTER_ENDPOINT",
        "EDDA_ADAPTER_SOCKET",
        "EDDA_PROTECTED_SCOPE",
        "EDDA_CLAUDE_DEFER",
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
        .expect("spawn edda-adapter-claude-code");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("wait child")
}

#[test]
fn session_start_emits_additional_context_iff_edda_socket_or_pane_id_set() {
    let mut bridge = MockBridge::new();
    let start_in = ClaudeHookInput {
        session_id: Some("ses-start".to_owned()),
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
    };

    // Inside Edda (socket + pane) -> emits hookSpecificOutput.additionalContext
    let edda_env = EddaSessionEnv {
        edda_socket: Some("/run/user/1000/edda.sock".to_owned()),
        edda_pane_id: Some("7".to_owned()),
        execution_session_id: None,
    };
    let in_edda =
        process_claude_hook_with_env(&mut bridge, &start_in, &HookOptions::default(), &edda_env);
    assert_eq!(in_edda.exit_code, 0);
    assert_eq!(in_edda.stdout_json["continue"], true);
    assert_eq!(
        in_edda.stdout_json["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let ctx = in_edda.stdout_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext must be present");
    assert!(ctx.contains("EDDA_PANE_ID=7"));
    assert!(ctx.contains("EDDA_SOCKET=/run/user/1000/edda.sock"));

    // Outside Edda (both unset) -> omits hookSpecificOutput and additionalContext
    let outside = process_claude_hook_with_env(
        &mut bridge,
        &start_in,
        &HookOptions::default(),
        &EddaSessionEnv::default(),
    );
    assert_eq!(outside.exit_code, 0);
    assert_eq!(outside.stdout_json["continue"], true);
    assert!(outside.stdout_json.get("hookSpecificOutput").is_none());

    // Non-SessionStart events (e.g. SessionEnd, PostToolUse) -> never emit additionalContext
    let mut end_in = start_in;
    end_in.hook_event_name = "SessionEnd".to_owned();
    let end_out =
        process_claude_hook_with_env(&mut bridge, &end_in, &HookOptions::default(), &edda_env);
    assert_eq!(end_out.exit_code, 0);
    assert!(end_out.stdout_json.get("hookSpecificOutput").is_none());
}

#[test]
fn claude_binary_turn_hook_managed_hook_and_unbridged_fail_closed_invariants() {
    let session_start = br#"{"hook_event_name":"SessionStart","session_id":"ses-1"}"#;
    let pre_tool_use = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#;
    let perm_req = br#"{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#;
    let stop = br#"{"hook_event_name":"Stop","session_id":"ses-1"}"#;

    // 1. turn-hook emits SessionStart additionalContext iff EDDA_SOCKET/EDDA_PANE_ID is set
    let turn_in_edda = run_claude_bin(
        "turn-hook",
        &[("EDDA_SOCKET", "/tmp/edda-1.sock"), ("EDDA_PANE_ID", "4")],
        session_start,
    );
    assert!(turn_in_edda.status.success());
    let turn_json: serde_json::Value =
        serde_json::from_slice(&turn_in_edda.stdout).expect("valid json from turn-hook");
    assert_eq!(
        turn_json["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert!(
        turn_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(
                |s| s.contains("EDDA_PANE_ID=4") && s.contains("EDDA_SOCKET=/tmp/edda-1.sock")
            )
    );

    let turn_outside = run_claude_bin("turn-hook", &[], session_start);
    assert!(turn_outside.status.success());
    assert!(turn_outside.stdout.is_empty());

    let turn_stop = run_claude_bin(
        "turn-hook",
        &[("EDDA_SOCKET", "/tmp/edda-1.sock"), ("EDDA_PANE_ID", "4")],
        stop,
    );
    assert!(turn_stop.status.success());
    assert!(turn_stop.stdout.is_empty());

    // 2. EDDA_SOCKET and EDDA_PANE_ID MUST stay out of managed-hook's scoped list:
    // manual shells inside Edda panes keep PreToolUse unscoped (exit 0, silent).
    let manual_pre = run_claude_bin(
        "managed-hook",
        &[("EDDA_SOCKET", "/tmp/edda-1.sock"), ("EDDA_PANE_ID", "4")],
        pre_tool_use,
    );
    assert!(manual_pre.status.success());
    assert!(manual_pre.stdout.is_empty());
    assert!(manual_pre.stderr.is_empty());

    // 3. Partial bridge session without EDDA_ADAPTER_TOKEN:
    // PreToolUse, PermissionRequest, and malformed JSON MUST fail closed (exit 2),
    // while valid SessionStart emits context and exits 0.
    for payload in [pre_tool_use.as_slice(), perm_req.as_slice(), b"{malformed"] {
        let out = run_claude_bin(
            "managed-hook",
            &[("EDDA_EXECUTION_SESSION_ID", "ses-partial")],
            payload,
        );
        assert_eq!(out.status.code(), Some(2));
    }

    let managed_start = run_claude_bin(
        "managed-hook",
        &[
            ("EDDA_EXECUTION_SESSION_ID", "ses-partial"),
            ("EDDA_PANE_ID", "9"),
        ],
        session_start,
    );
    assert!(managed_start.status.success());
    let managed_json: serde_json::Value = serde_json::from_slice(&managed_start.stdout).unwrap();
    assert!(
        managed_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|s| s.contains("EDDA_PANE_ID=9"))
    );

    // 4. Standalone `hook` without EDDA_ADAPTER_TOKEN:
    // PreToolUse, PermissionRequest, and malformed JSON fail closed (exit 2);
    // valid SessionStart emits context (or continue: true) and exits 0.
    for payload in [pre_tool_use.as_slice(), perm_req.as_slice(), b"{malformed"] {
        let out = run_claude_bin("hook", &[("EDDA_PANE_ID", "9")], payload);
        assert_eq!(out.status.code(), Some(2));
    }

    let hook_start_in_edda = run_claude_bin(
        "hook",
        &[("EDDA_SOCKET", "/tmp/edda-hook.sock")],
        session_start,
    );
    assert!(hook_start_in_edda.status.success());
    let hook_json: serde_json::Value = serde_json::from_slice(&hook_start_in_edda.stdout).unwrap();
    assert!(
        hook_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|s| s.contains("EDDA_SOCKET=/tmp/edda-hook.sock"))
    );

    let hook_start_outside = run_claude_bin("hook", &[], session_start);
    assert!(hook_start_outside.status.success());
    let hook_outside_json: serde_json::Value =
        serde_json::from_slice(&hook_start_outside.stdout).unwrap();
    assert!(hook_outside_json.get("hookSpecificOutput").is_none());
    assert_eq!(hook_outside_json["continue"], true);
}
