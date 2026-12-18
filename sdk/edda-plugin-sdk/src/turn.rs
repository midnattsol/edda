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

/// Entry point for passive managed hooks. Ignore unscoped shells and subagent notifications.
pub fn run_turn_hook(adapter_id: &str) {
    use std::io::Read;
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
    if std::env::var_os("EDDA_EXECUTION_SESSION_ID").is_none() {
        return;
    }
    if let Ok(hook) = serde_json::from_reader::<_, Hook>(std::io::stdin().take(4 * 1024 * 1024))
        && hook.agent_id.is_none()
        && hook
            .root
            .as_ref()
            .is_none_or(|root| Some(root) == hook.conversation.as_ref())
    {
        report_hook(
            adapter_id,
            &hook.hook_event_name,
            hook.notification_type.as_deref(),
        );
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
}
