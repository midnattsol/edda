//! Optional, advisory turn telemetry. No prompt, response or tool arguments cross this boundary.
use crate::{AdapterClient, ClientError, ExecutionSessionId};
use serde::{Deserialize, Serialize};

pub const METHOD_AGENT_TURN: &str = "agent/turn";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTurnState {
    Ready,
    Working,
    Waiting,
    Blocked,
    Completed,
    Closed,
}

impl AdapterClient {
    pub fn report_turn(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
        state: AgentTurnState,
    ) -> Result<bool, ClientError> {
        #[derive(Deserialize)]
        struct Reply {
            recorded: bool,
        }
        let reply: Reply = self.call_typed(
            METHOD_AGENT_TURN,
            &serde_json::json!({
                "adapter_id": adapter_id, "session_id": session_id, "state": state,
            }),
        )?;
        Ok(reply.recorded)
    }
}

fn hook_state(event: &str, notification: Option<&str>) -> Option<AgentTurnState> {
    use AgentTurnState::*;
    Some(match event {
        "SessionStart" => Ready,
        "UserPromptSubmit" | "BeforeAgent" | "PreInvocation" | "AfterTool" | "PostToolUse" => {
            Working
        }
        "PermissionRequest" => Blocked,
        "Notification" => match notification? {
            "permission_prompt" | "ToolPermission" => Blocked,
            "idle_prompt" => Waiting,
            _ => return None,
        },
        "Stop" | "AfterAgent" => Completed,
        "SessionEnd" => Closed,
        _ => return None,
    })
}

/// Edda session environment variables used by adapter hooks to inject
/// `SessionStart` context and report turn telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EddaSessionEnv {
    pub edda_socket: Option<String>,
    pub edda_pane_id: Option<String>,
    pub execution_session_id: Option<String>,
}

impl EddaSessionEnv {
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup<F: FnMut(&str) -> Option<String>>(mut get: F) -> Self {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        Self {
            edda_socket: clean(get("EDDA_SOCKET")),
            edda_pane_id: clean(get("EDDA_PANE_ID")),
            execution_session_id: clean(get("EDDA_EXECUTION_SESSION_ID")),
        }
    }

    pub fn is_edda_session(&self) -> bool {
        self.edda_socket.is_some() || self.edda_pane_id.is_some()
    }
}

const MAX_SESSION_ENV_VALUE_CHARS: usize = 512;

fn sanitize_env_value(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_SESSION_ENV_VALUE_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Builds compact `SessionStart` `additionalContext` when running inside an Edda
/// session (`EDDA_SOCKET` or `EDDA_PANE_ID` defined). Returns `None` outside Edda.
pub fn build_session_start_additional_context(env: &EddaSessionEnv) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(pane) = env.edda_pane_id.as_deref().and_then(sanitize_env_value) {
        parts.push(format!("EDDA_PANE_ID={pane}"));
    }
    if let Some(sock) = env.edda_socket.as_deref().and_then(sanitize_env_value) {
        parts.push(format!("EDDA_SOCKET={sock}"));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "Running inside Edda terminal ({}). Use the `edda` MCP tools (`tieline_read` / `tieline_write`) or `edda ctl` (`id`, `status`, `wait --until agent:completed --after-turn <N>`, `propose`) to inspect or coordinate with Edda panes.",
        parts.join(" ")
    ))
}

/// Builds the full `SessionStart` hook JSON payload with `hookSpecificOutput.additionalContext`
/// when `EDDA_SOCKET` or `EDDA_PANE_ID` is defined, or `None` outside Edda.
pub fn build_session_start_hook_output(env: &EddaSessionEnv) -> Option<serde_json::Value> {
    let ctx = build_session_start_additional_context(env)?;
    Some(serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": ctx,
        }
    }))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TurnHookOutput {
    pub hook_event_name: Option<String>,
    pub notification_type: Option<String>,
    pub reported_state: Option<AgentTurnState>,
    pub stdout_json: Option<serde_json::Value>,
}

/// Best effort only. Hook decisions and exit codes belong to the authorization path.
pub fn report_hook(adapter_id: &str, event: &str, notification: Option<&str>) {
    if let Some(state) = hook_state(event, notification)
        && let Ok(sid) = std::env::var("EDDA_EXECUTION_SESSION_ID")
        && !sid.is_empty()
        && let Ok(client) = AdapterClient::from_env()
    {
        let _ = client
            .with_timeout(std::time::Duration::from_millis(250))
            .report_turn(adapter_id, &ExecutionSessionId::new(sid), state);
    }
}

/// Pure, testable processor for `turn-hook` stdin JSON payloads.
///
/// - Ignores malformed JSON and subagent notifications (`agent_id` present or
///   mismatched `rootConversationId != conversationId`).
/// - Emits `hookSpecificOutput.additionalContext` ONLY on `SessionStart` when
///   `EDDA_SOCKET` or `EDDA_PANE_ID` is defined.
pub fn process_turn_hook_payload(
    _adapter_id: &str,
    raw_json: &str,
    env: &EddaSessionEnv,
) -> TurnHookOutput {
    #[derive(Deserialize)]
    struct Hook {
        #[serde(alias = "hookEventName")]
        hook_event_name: String,
        #[serde(rename = "conversationId")]
        conversation: Option<String>,
        #[serde(rename = "rootConversationId")]
        root: Option<String>,
        notification_type: Option<String>,
        agent_id: Option<String>,
    }
    let Ok(hook) = serde_json::from_str::<Hook>(raw_json) else {
        return TurnHookOutput::default();
    };
    let is_subagent = hook.agent_id.is_some()
        || hook
            .root
            .as_ref()
            .is_some_and(|root| Some(root) != hook.conversation.as_ref());
    if is_subagent {
        return TurnHookOutput::default();
    }
    let event_name = hook.hook_event_name.trim().to_owned();
    let reported_state = hook_state(&event_name, hook.notification_type.as_deref());
    let stdout_json = if event_name == "SessionStart" {
        build_session_start_hook_output(env)
    } else {
        None
    };
    TurnHookOutput {
        hook_event_name: Some(event_name),
        notification_type: hook.notification_type,
        reported_state,
        stdout_json,
    }
}

/// Entry point for passive managed hooks. Ignore unscoped shells and subagent notifications,
/// while injecting `SessionStart` `additionalContext` when `EDDA_SOCKET` or `EDDA_PANE_ID` is set.
pub fn run_turn_hook(adapter_id: &str) {
    use std::io::Read;
    let env = EddaSessionEnv::from_env();
    if env.execution_session_id.is_none() && !env.is_edda_session() {
        return;
    }
    let mut raw = String::new();
    if std::io::stdin()
        .take(4 * 1024 * 1024)
        .read_to_string(&mut raw)
        .is_err()
    {
        return;
    }
    let output = process_turn_hook_payload(adapter_id, &raw, &env);
    if env.execution_session_id.is_some()
        && let Some(event) = output.hook_event_name.as_deref()
    {
        report_hook(adapter_id, event, output.notification_type.as_deref());
    }
    if let Some(json) = output.stdout_json
        && let Ok(line) = serde_json::to_string(&json)
    {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_turn_boundaries_complete_a_turn() {
        use AgentTurnState::*;
        for (hook, state) in [
            ("SessionStart", Ready),
            ("UserPromptSubmit", Working),
            ("BeforeAgent", Working),
            ("PreInvocation", Working),
            ("PermissionRequest", Blocked),
            ("AfterTool", Working),
            ("PostToolUse", Working),
            ("AfterAgent", Completed),
            ("Stop", Completed),
            ("SessionEnd", Closed),
        ] {
            assert_eq!(hook_state(hook, None), Some(state));
        }
        assert_eq!(
            hook_state("Notification", Some("idle_prompt")),
            Some(Waiting)
        );
        assert_eq!(hook_state("Notification", Some("other")), None);
        assert_eq!(hook_state("SubagentStop", None), None);
    }

    #[test]
    fn session_start_additional_context_requires_edda_socket_or_pane_id() {
        let empty = EddaSessionEnv::default();
        assert_eq!(build_session_start_additional_context(&empty), None);
        assert_eq!(build_session_start_hook_output(&empty), None);

        let whitespace = EddaSessionEnv::from_lookup(|k| match k {
            "EDDA_SOCKET" | "EDDA_PANE_ID" => Some("   ".to_owned()),
            _ => None,
        });
        assert_eq!(build_session_start_additional_context(&whitespace), None);
        assert_eq!(build_session_start_hook_output(&whitespace), None);

        let pane_only = EddaSessionEnv {
            edda_pane_id: Some("7".to_owned()),
            ..Default::default()
        };
        let ctx_pane = build_session_start_additional_context(&pane_only).unwrap();
        assert!(ctx_pane.contains("EDDA_PANE_ID=7"));
        assert!(!ctx_pane.contains("EDDA_SOCKET="));

        let socket_only = EddaSessionEnv {
            edda_socket: Some("/tmp/edda.sock".to_owned()),
            ..Default::default()
        };
        let ctx_sock = build_session_start_additional_context(&socket_only).unwrap();
        assert!(ctx_sock.contains("EDDA_SOCKET=/tmp/edda.sock"));
        assert!(!ctx_sock.contains("EDDA_PANE_ID="));

        let both = EddaSessionEnv {
            edda_socket: Some("/tmp/edda.sock".to_owned()),
            edda_pane_id: Some("7".to_owned()),
            execution_session_id: Some("exec-1".to_owned()),
        };
        let out = build_session_start_hook_output(&both).unwrap();
        assert_eq!(out["hookSpecificOutput"]["hookEventName"], "SessionStart");
        let ctx_both = out["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(ctx_both.contains("EDDA_PANE_ID=7"));
        assert!(ctx_both.contains("EDDA_SOCKET=/tmp/edda.sock"));
    }

    #[test]
    fn turn_hook_emits_additional_context_only_for_non_subagent_session_start_in_edda() {
        let edda_env = EddaSessionEnv {
            edda_socket: Some("/run/edda.sock".to_owned()),
            edda_pane_id: Some("3".to_owned()),
            execution_session_id: None,
        };
        let outside_env = EddaSessionEnv {
            execution_session_id: Some("exec-1".to_owned()),
            ..Default::default()
        };

        // SessionStart inside Edda -> emits additionalContext
        let start = process_turn_hook_payload(
            "com.edda.adapter.claude-code",
            r#"{"hook_event_name":"SessionStart"}"#,
            &edda_env,
        );
        assert_eq!(start.reported_state, Some(AgentTurnState::Ready));
        let json = start.stdout_json.expect("SessionStart emits output");
        assert_eq!(json["hookSpecificOutput"]["hookEventName"], "SessionStart");
        assert!(
            json["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .is_some_and(
                    |s| s.contains("EDDA_PANE_ID=3") && s.contains("EDDA_SOCKET=/run/edda.sock")
                )
        );

        // Antigravity camelCase hookEventName works
        let agy_start = process_turn_hook_payload(
            "com.edda.adapter.antigravity",
            r#"{"hookEventName":"SessionStart","conversationId":"p1","rootConversationId":"p1"}"#,
            &edda_env,
        );
        assert!(agy_start.stdout_json.is_some());

        // SessionStart outside Edda -> never emits additionalContext
        let outside_start = process_turn_hook_payload(
            "com.edda.adapter.claude-code",
            r#"{"hook_event_name":"SessionStart"}"#,
            &outside_env,
        );
        assert_eq!(outside_start.reported_state, Some(AgentTurnState::Ready));
        assert_eq!(outside_start.stdout_json, None);

        // Non-SessionStart events inside Edda -> never emit additionalContext
        for payload in [
            r#"{"hook_event_name":"Stop"}"#,
            r#"{"hook_event_name":"PostToolUse"}"#,
            r#"{"hook_event_name":"UserPromptSubmit"}"#,
            r#"{"hook_event_name":"SessionEnd"}"#,
        ] {
            let out = process_turn_hook_payload("com.edda.adapter.claude-code", payload, &edda_env);
            assert_eq!(out.stdout_json, None, "payload {payload} should not emit");
        }

        // Subagents -> ignored completely
        let subagent_id = process_turn_hook_payload(
            "com.edda.adapter.claude-code",
            r#"{"hook_event_name":"SessionStart","agent_id":"sub-1"}"#,
            &edda_env,
        );
        assert_eq!(subagent_id, TurnHookOutput::default());

        let subagent_root = process_turn_hook_payload(
            "com.edda.adapter.antigravity",
            r#"{"hookEventName":"SessionStart","conversationId":"child","rootConversationId":"parent"}"#,
            &edda_env,
        );
        assert_eq!(subagent_root, TurnHookOutput::default());

        // Malformed JSON -> ignored
        let bad = process_turn_hook_payload("com.edda.adapter.codex", "{not-json", &edda_env);
        assert_eq!(bad, TurnHookOutput::default());
    }

    #[test]
    fn session_start_additional_context_strips_control_chars_and_bounds_length() {
        // Control-only values produce None cleanly
        let control_only = EddaSessionEnv {
            edda_socket: Some("\n\r\t\x1b[31m\x00".chars().take(4).collect()),
            edda_pane_id: Some("\x07\x1b\n\r\t".to_owned()),
            execution_session_id: None,
        };
        assert_eq!(build_session_start_additional_context(&control_only), None);
        assert_eq!(build_session_start_hook_output(&control_only), None);

        // Newlines, tabs, ANSI escapes, and NUL bytes are stripped; long values are bounded
        let long_tail = "a".repeat(800);
        let dirty = EddaSessionEnv {
            edda_pane_id: Some("7\n\r\t\x1b[0m_evil".to_owned()),
            edda_socket: Some(format!("/tmp/edda\n\r\t\x1b.sock/{long_tail}")),
            execution_session_id: None,
        };
        let ctx = build_session_start_additional_context(&dirty)
            .expect("sanitized context should be present");
        assert!(!ctx.chars().any(char::is_control));
        assert!(ctx.contains("EDDA_PANE_ID=7[0m_evil"));
        assert!(ctx.contains("EDDA_SOCKET=/tmp/edda.sock/"));
        let sock_segment = ctx
            .split("EDDA_SOCKET=")
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .expect("EDDA_SOCKET segment");
        assert_eq!(sock_segment.chars().count(), MAX_SESSION_ENV_VALUE_CHARS);
    }
}
