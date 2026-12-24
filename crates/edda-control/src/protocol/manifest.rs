use serde_json::json;

pub(crate) const PROJECTABLE: [&str; 3] = ["list", "read", "status"];
pub(crate) const KEYED: [&str; 4] = ["send", "propose_send", "spawn_tab", "spawn_split"];

/// Compact `tieline/1` manifest describing Edda's local control surface (~80 tokens in compact form,
/// plus optional `params_schema` for MCP/ACP bridges and `workspace` for multi-window matching).
pub fn edda_manifest(workspace: Option<String>) -> tieline::Manifest {
    let mut m = tieline::Manifest::new(
        "edda",
        edda_platform::AppBuild::current().version,
        vec![
            tieline::OpSpec {
                op: "describe".to_owned(),
                usage: "describe".to_owned(),
                summary: "Return compact tieline/1 capability manifest".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            tieline::OpSpec {
                op: "whoami".to_owned(),
                usage: "whoami".to_owned(),
                summary: "Identify Edda instance, socket, window, and caller pane_id".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            tieline::OpSpec {
                op: "list".to_owned(),
                usage: "list".to_owned(),
                summary: "List accessible tabs, panes, cwd, and activity".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({ "type": "object", "properties": {} })),
            },
            tieline::OpSpec {
                op: "read".to_owned(),
                usage: "read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--forward]".to_owned(),
                summary: "Read redacted pane output or incremental delta since cursor".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "lines": { "type": "integer" },
                        "cursor": { "type": "integer" },
                        "max_bytes": { "type": "integer" },
                        "direction": {"enum":["tail","forward"]}
                    }
                })),
            },
            tieline::OpSpec {
                op: "status".into(),
                usage: "status [pane_id]".into(),
                summary: "Read live pane status and redacted tail".into(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({"type":"object","properties":{"pane_id":{"type":"integer"}}})),
            },
            tieline::OpSpec {
                op: "batch".into(),
                usage: "batch requests".into(),
                summary: "Run 1 to 16 independently authorized list, read or status requests in order".into(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({"type":"object","required":["requests"],"properties":{
                    "requests":{"type":"array","minItems":1,"maxItems":16,"items":{
                        "type":"object","required":["op"],"additionalProperties":false,
                        "properties":{"op":{"enum":PROJECTABLE},"params":{"type":"object"},
                          "cursor":{"type":"integer"},"max_bytes":{"type":"integer"}}
                    }}
                }})),
            },
            tieline::OpSpec {
                op: "wait".to_owned(),
                usage: "wait [pane_id] [--until idle|needs_input|agent:<state>|match:<pat>|confirmed:<id>] [--after-turn N] [--timeout S]"
                    .to_owned(),
                summary: "Block with live progress events until pane becomes idle, needs input, matches, or confirmation resolves"
                    .to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "until": { "type": "string" },
                        "after_turn": {"type":"integer","minimum":0},
                        "timeout_secs": { "type": "integer" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "subscribe".to_owned(),
                usage: "subscribe [topics...]".to_owned(),
                summary: "Subscribe to push events (e.g. pane.*, pane.needs_input, pane.failed, pane.proposal)"
                    .to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "topics": { "type": "array", "items": { "type": "string" } }, "epoch":{"type":"string"}
                    }
                })),
            },
            tieline::OpSpec {
                op: "propose_send".to_owned(),
                usage: "propose_send <pane_id> <text> [--reason R]".to_owned(),
                summary: "Propose a command on a pane for 1-click user approval (safe in Plan/ReadOnly mode)"
                    .to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Propose,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["pane_id", "text"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "text": { "type": "string" },
                        "reason": { "type": "string" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "send".to_owned(),
                usage: "send <pane_id> <text>".to_owned(),
                summary: "Write text to a shared pane".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["pane_id", "text"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "text": { "type": "string" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "spawn_tab".to_owned(),
                usage: "spawn_tab [--group G] [--color 0..5] [--cwd D] [--cmd C] [--private]"
                    .to_owned(),
                summary: "Open a new terminal tab (auto-bound to caller PID)".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string" },
                        "color": { "type": "integer", "minimum": 0, "maximum": 5 },
                        "cwd": { "type": "string" },
                        "cmd": { "type": "string" },
                        "share": { "type": "boolean" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "spawn_split".to_owned(),
                usage: "spawn_split <right|down> [--pane ID] [--cwd D] [--cmd C] [--private]"
                    .to_owned(),
                summary: "Split an existing pane (auto-bound to caller PID)".to_owned(),
                requires_write: true,
                effect: tieline::OpEffect::Write,
                idempotent: false,
                params_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "axis": { "type": "string", "enum": ["right", "down"] },
                        "pane_id": { "type": "integer" },
                        "cwd": { "type": "string" },
                        "cmd": { "type": "string" },
                        "share": { "type": "boolean" }
                    }
                })),
            },
            tieline::OpSpec {
                op: "notify".to_owned(),
                usage: "notify [--pane ID] <message>".to_owned(),
                summary: "Show a toast notification in Edda".to_owned(),
                requires_write: false,
                effect: tieline::OpEffect::ReadOnly,
                idempotent: true,
                params_schema: Some(json!({
                    "type": "object",
                    "required": ["message"],
                    "properties": {
                        "pane_id": { "type": "integer" },
                        "message": { "type": "string" }
                    }
                })),
            },
        ],
    );
    for spec in &mut m.ops {
        if PROJECTABLE.contains(&spec.op.as_str())
            && let Some(schema) = &mut spec.params_schema
        {
            schema["properties"]["fields"] = json!({"type":"array","minItems":1,"maxItems":64,
                "items":{"type":"string","minLength":1}});
        }
    }
    if let Some(ws) = workspace {
        m = m.with_workspace(ws);
    }
    m
}
