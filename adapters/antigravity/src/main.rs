//! Passive native hooks only. Never return decisions to the CLI.
use edda_plugin_sdk::turn::{
    EddaSessionEnv, TurnHookOutput, process_turn_hook_payload, report_hook,
};
use std::io::Read;

const ADAPTER_ID: &str = "com.edda.adapter.antigravity";

fn format_antigravity_session_start(out: &mut TurnHookOutput) {
    let Some(mut root) = out.stdout_json.take() else {
        return;
    };
    let Some(mut inner_map) = root.get_mut("hookSpecificOutput").map(std::mem::take) else {
        return;
    };
    let Some(inner_obj) = inner_map.as_object_mut() else {
        return;
    };
    let Some(ctx) = inner_obj.remove("additionalContext") else {
        return;
    };
    if ctx.is_null() {
        return;
    }
    inner_obj.clear();
    inner_obj.insert("systemMessage".to_owned(), ctx);

    let mut step_map = root.clone();
    let Some(step_obj) = step_map.as_object_mut() else {
        return;
    };
    step_obj.clear();
    step_obj.insert("systemMessage".to_owned(), inner_map);

    let Some(root_obj) = root.as_object_mut() else {
        return;
    };
    root_obj.clear();
    root_obj.insert("injectSteps".to_owned(), vec![step_map].into());
    out.stdout_json = Some(root);
}

fn process_antigravity_turn_hook(raw_json: &str, env: &EddaSessionEnv) -> TurnHookOutput {
    let mut out = process_turn_hook_payload(ADAPTER_ID, raw_json, env);
    format_antigravity_session_start(&mut out);
    out
}

fn run_antigravity_turn_hook() {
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
    let output = process_antigravity_turn_hook(&raw, &env);
    if env.execution_session_id.is_some()
        && let Some(event) = output.hook_event_name.as_deref()
    {
        report_hook(ADAPTER_ID, event, output.notification_type.as_deref());
    }
    if let Some(json) = output.stdout_json {
        println!("{json}");
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("turn-hook") {
        run_antigravity_turn_hook();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda_plugin_sdk::turn::AgentTurnState;

    #[test]
    fn antigravity_turn_hook_emits_session_start_context_only_in_edda() {
        let edda_env = EddaSessionEnv {
            edda_socket: Some("/tmp/edda-agy.sock".to_owned()),
            edda_pane_id: Some("2".to_owned()),
            execution_session_id: None,
        };
        let out = process_antigravity_turn_hook(
            r#"{"hookEventName":"SessionStart","conversationId":"c1","rootConversationId":"c1"}"#,
            &edda_env,
        );
        assert_eq!(out.reported_state, Some(AgentTurnState::Ready));
        let json = out.stdout_json.expect("SessionStart should emit context");
        assert!(json.get("hookSpecificOutput").is_none());
        assert!(json.get("additionalContext").is_none());
        let steps = json["injectSteps"].as_array().expect("injectSteps array");
        assert_eq!(steps.len(), 1);
        assert!(
            steps[0]["systemMessage"]["systemMessage"]
                .as_str()
                .is_some_and(|s| s.contains("EDDA_PANE_ID=2")
                    && s.contains("EDDA_SOCKET=/tmp/edda-agy.sock"))
        );

        let outside = process_antigravity_turn_hook(
            r#"{"hookEventName":"SessionStart","conversationId":"c1","rootConversationId":"c1"}"#,
            &EddaSessionEnv::default(),
        );
        assert_eq!(outside.stdout_json, None);

        let subagent = process_antigravity_turn_hook(
            r#"{"hookEventName":"SessionStart","conversationId":"child","rootConversationId":"parent"}"#,
            &edda_env,
        );
        assert_eq!(subagent.stdout_json, None);
        assert_eq!(subagent.reported_state, None);

        let stop = process_antigravity_turn_hook(
            r#"{"hookEventName":"Stop","conversationId":"c1","rootConversationId":"c1"}"#,
            &edda_env,
        );
        assert_eq!(stop.reported_state, Some(AgentTurnState::Completed));
        assert_eq!(stop.stdout_json, None);
    }
}
