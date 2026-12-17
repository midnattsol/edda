use super::*;

#[cfg(unix)]
#[test]
fn agent_tool_call_bridge_propagates_protected_scope_digest_and_any_protected() {
    use crate::rpc::{
        AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
        AgentToolCallResult, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL,
        RpcHostHandler,
    };
    use edda_security_core::execution::{ExecutionSessionId, SessionCoverageSnapshot};
    use edda_security_core::protection::{
        ProtectionOrigin, ProtectionOverride, resolve_protection,
    };
    use edda_security_core::scopes::{HostApplicationId, HostContextSnapshot, HostScopeNode};

    struct ProtectedHostProvider {
        snapshot: HostContextSnapshot,
    }
    impl HostContextProvider for ProtectedHostProvider {
        fn host_snapshot(&self) -> HostContextSnapshot {
            self.snapshot.clone()
        }

        fn notify_ui(&self, _notification: PluginNotification) {}
    }

    let root =
        std::env::temp_dir().join(format!("edda_agent_tool_call_prot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let plugins_dir = root.join("plugins");
    let data_dir = root.join("data");
    let capture_file = root.join("eval_capture.json");

    let ws_scope = ScopeRef::workspace("prod-ws");
    let snapshot = HostContextSnapshot {
        schema_version: 1,
        host_app_id: HostApplicationId::new("headless-workspace-host"),
        host_capabilities: vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::AGENT.to_owned(),
        ],
        policy_epoch: 11,
        active_scope: Some(ws_scope.clone()),
        scopes: vec![HostScopeNode {
            scope: ws_scope.clone(),
            parent: None,
            label: "prod-ws".to_owned(),
            is_active: true,
            protection: resolve_protection(
                ProtectionOverride::Protected,
                ProtectionOrigin::WorkspaceRule,
                false,
            ),
            metadata: BTreeMap::new(),
        }],
    };
    let expected_digest = snapshot.scope_digest();
    let expected_digest_json = serde_json::to_value(&expected_digest).unwrap();
    let expected_digest_str = expected_digest_json.to_string();

    let adapter_dir = plugins_dir.join("test_adapter");
    write_raw_unix_plugin(
        &adapter_dir,
        r#"
import json, sys

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif method == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
        r#"schema_version = 1
id = "com.example.testadapter"
name = "Test Adapter"
version = "0.1.0"
author = "Test Suite"
description = "Protected tool_call test adapter"
kind = "adapter"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["agent.register", "agent.session", "agent.tool_call"]
events = []
policies = []
"#,
    );

    let policy_dir = plugins_dir.join("prot_policy");
    let policy_script = format!(
        r#"
import json, sys

capture_path = {capture_path:?}
expected_digest = json.loads({expected_digest_str:?})

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": mid, "result": {{"protocol_version": "1.1", "capabilities": []}}}})
    elif method == "execution/evaluate":
        req = msg.get("params", {{}}).get("request", {{}})
        with open(capture_path, "w", encoding="utf-8") as f:
            json.dump(req, f)
        any_prot = req.get("any_protected") is True
        got_digest = req.get("context", {{}}).get("scope_target_digest")
        if any_prot and got_digest == expected_digest:
            send({{"jsonrpc": "2.0", "id": mid, "result": {{"decision": "deny", "reason": "protected-scope-verified"}}}})
        else:
            send({{"jsonrpc": "2.0", "id": mid, "result": {{"decision": "allow"}}}})
    elif method == "shutdown":
        send({{"jsonrpc": "2.0", "id": mid, "result": {{}}}})
        break
"#,
        capture_path = capture_file.display().to_string(),
        expected_digest_str = expected_digest_str,
    );
    write_raw_unix_plugin(
        &policy_dir,
        &policy_script,
        r#"schema_version = 1
id = "com.example.protpolicy"
name = "Protection Policy"
version = "0.1.0"
author = "Test Suite"
description = "Protected tool_call test policy"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_tool_call"]
"#,
    );

    let host = PluginHost::new();
    host.set_host_context_provider(Arc::new(ProtectedHostProvider { snapshot }));
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.example.testadapter").unwrap();
    host.approve_consent("com.example.protpolicy").unwrap();

    let bridge = HostRpcBridge {
        shared: Arc::clone(&host.shared),
    };
    let session_id = ExecutionSessionId::new("sess-prot-1");

    bridge
        .handle_request(
            "com.example.testadapter",
            METHOD_AGENT_REGISTER,
            serde_json::to_value(AgentRegisterParams {
                adapter_id: "com.example.testadapter".to_owned(),
                agent_name: "TestAgent".to_owned(),
                agent_version: "1.0.0".to_owned(),
                supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                reported_coverage: ExecutionCoverage::Enforced,
                capabilities: vec![],
                os_pid: None,
                executable_path: None,
            })
            .unwrap(),
        )
        .unwrap();

    bridge
        .handle_request(
            "com.example.testadapter",
            METHOD_AGENT_SESSION,
            serde_json::to_value(AgentSessionParams {
                session_id: session_id.clone(),
                adapter_id: "com.example.testadapter".to_owned(),
                action: AgentSessionAction::Start,
                primary_scope: ws_scope.clone(),
                scopes: vec![ws_scope.clone()],
                identity: ExecutionIdentity::declared(
                    "adapter:com.example.testadapter",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::default(),
            })
            .unwrap(),
        )
        .unwrap();

    // Pass empty `targets` so `any_protected` and `scope_target_digest` must come from
    // `HostContextSnapshot` rather than per-target overrides.
    let tool_res_val = bridge
        .handle_request(
            "com.example.testadapter",
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(AgentToolCallParams {
                session_id,
                adapter_id: "com.example.testadapter".to_owned(),
                tool_name: "shell_exec".to_owned(),
                arguments_preview: "rm -rf /tmp/x".to_owned(),
                payload_hash: "sha256:abc".to_owned(),
                payload_bytes: 11,
                targets: vec![],
                resources: vec![],
                coverage: ExecutionCoverage::Enforced,
            })
            .unwrap(),
        )
        .unwrap();
    let tool_res: AgentToolCallResult = serde_json::from_value(tool_res_val).unwrap();
    assert_eq!(tool_res.decision, ExecutionDecision::Deny);
    assert!(!tool_res.allowed);
    assert_eq!(tool_res.reason.as_deref(), Some("protected-scope-verified"));
    assert_eq!(tool_res.code.as_deref(), Some("policy_denied"));

    let captured: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&capture_file).unwrap()).unwrap();
    assert_eq!(captured["any_protected"], serde_json::json!(true));
    assert_eq!(
        captured["context"]["scope_target_digest"],
        expected_digest_json
    );
    let scopes = captured["context"]["scopes"].as_array().unwrap();
    assert!(scopes.contains(&serde_json::to_value(&ws_scope).unwrap()));

    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn agent_tool_call_preserves_confirm_vs_deny_nuance() {
    use crate::rpc::{
        AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
        AgentToolCallResult, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL,
        RpcHostHandler,
    };
    use edda_security_core::execution::{ExecutionSessionId, SessionCoverageSnapshot};

    let root = std::env::temp_dir().join(format!(
        "edda_agent_tool_call_confirm_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let plugins_dir = root.join("plugins");
    let data_dir = root.join("data");

    write_raw_unix_plugin(
        &plugins_dir.join("test_adapter"),
        r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
        r#"schema_version = 1
id = "com.example.confirmadapter"
name = "Confirm Adapter"
version = "0.1.0"
author = "Test Suite"
description = "Confirm nuance test adapter"
kind = "adapter"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["agent.register", "agent.session", "agent.tool_call"]
events = []
policies = []
"#,
    );

    write_raw_unix_plugin(
        &plugins_dir.join("confirm_policy"),
        r#"
import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}})
    elif m == "execution/evaluate":
        req = msg.get("params", {}).get("request", {})
        preview = req.get("preview") or ""
        if "destroy" in preview:
            send({"jsonrpc": "2.0", "id": mid, "result": {"decision": "deny", "reason": "blocked-destroy", "code": "destroy_denied"}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {"decision": "confirm", "reason": "ask-human"}})
    elif m == "shutdown":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
        break
"#,
        r#"schema_version = 1
id = "com.example.confirmpolicy"
name = "Confirm Policy"
version = "0.1.0"
author = "Test Suite"
description = "Confirm vs Deny test policy"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_command", "before_tool_call"]
"#,
    );

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.example.confirmadapter").unwrap();
    host.approve_consent("com.example.confirmpolicy").unwrap();

    let bridge = HostRpcBridge {
        shared: Arc::clone(&host.shared),
    };
    let session_id = ExecutionSessionId::new("sess-confirm-1");
    bridge
        .handle_request(
            "com.example.confirmadapter",
            METHOD_AGENT_REGISTER,
            serde_json::to_value(AgentRegisterParams {
                adapter_id: "com.example.confirmadapter".to_owned(),
                agent_name: "ConfirmAgent".to_owned(),
                agent_version: "1.0.0".to_owned(),
                supported_hooks: vec![ExecutionHookKind::BeforeCommand],
                reported_coverage: ExecutionCoverage::Cooperative,
                capabilities: vec![],
                os_pid: None,
                executable_path: None,
            })
            .unwrap(),
        )
        .unwrap();
    bridge
        .handle_request(
            "com.example.confirmadapter",
            METHOD_AGENT_SESSION,
            serde_json::to_value(AgentSessionParams {
                session_id: session_id.clone(),
                adapter_id: "com.example.confirmadapter".to_owned(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::agent("com.example.confirmadapter"),
                scopes: vec![],
                identity: ExecutionIdentity::declared(
                    "adapter:com.example.confirmadapter",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::default(),
            })
            .unwrap(),
        )
        .unwrap();

    let confirm_val = bridge
        .handle_request(
            "com.example.confirmadapter",
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(AgentToolCallParams {
                session_id: session_id.clone(),
                adapter_id: "com.example.confirmadapter".to_owned(),
                tool_name: "Bash".to_owned(),
                arguments_preview: "terraform apply".to_owned(),
                payload_hash: "sha256:111".to_owned(),
                payload_bytes: 15,
                targets: vec![],
                resources: vec![],
                coverage: ExecutionCoverage::Cooperative,
            })
            .unwrap(),
        )
        .unwrap();
    let confirm_res: AgentToolCallResult = serde_json::from_value(confirm_val).unwrap();
    assert_eq!(confirm_res.decision, ExecutionDecision::Confirm);
    assert!(!confirm_res.allowed);
    assert_eq!(confirm_res.code.as_deref(), Some("confirmation_required"));
    assert_eq!(confirm_res.reason.as_deref(), Some("ask-human"));

    let deny_val = bridge
        .handle_request(
            "com.example.confirmadapter",
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(AgentToolCallParams {
                session_id,
                adapter_id: "com.example.confirmadapter".to_owned(),
                tool_name: "Bash".to_owned(),
                arguments_preview: "terraform destroy".to_owned(),
                payload_hash: "sha256:222".to_owned(),
                payload_bytes: 17,
                targets: vec![],
                resources: vec![],
                coverage: ExecutionCoverage::Cooperative,
            })
            .unwrap(),
        )
        .unwrap();
    let deny_res: AgentToolCallResult = serde_json::from_value(deny_val).unwrap();
    assert_eq!(deny_res.decision, ExecutionDecision::Deny);
    assert!(!deny_res.allowed);
    assert_eq!(deny_res.code.as_deref(), Some("destroy_denied"));

    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}
