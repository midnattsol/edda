use super::*;

#[cfg(unix)]
#[test]
fn plugin_host_drop_cleans_up_without_mem_forget_after_rpc_lazy_events_and_restarts() {
    use std::sync::Weak;

    let root =
        std::env::temp_dir().join(format!("edda_plugin_drop_cleanup_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let plugins_dir = root.join("plugins");
    let data_dir = root.join("data");

    let policy_dir = plugins_dir.join("policy_eval");
    write_raw_unix_plugin(
        &policy_dir,
        r#"
import json, os, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}})
    elif method == "execution/evaluate":
        send({"jsonrpc": "2.0", "id": mid, "result": {"decision": "allow"}})
    elif method == "shutdown":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
        break
"#,
        r#"schema_version = 1
id = "com.example.droppolicy"
name = "Drop Policy"
version = "0.1.0"
author = "Test Suite"
description = "Drop cleanup test policy plugin"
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

    let lazy_dir = plugins_dir.join("lazy_ev");
    write_raw_unix_plugin(
        &lazy_dir,
        r#"
import json, os, sys

data_dir = os.environ["EDDA_PLUGIN_DATA_DIR"]
os.makedirs(data_dir, exist_ok=True)

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif method == "event.emit":
        with open(os.path.join(data_dir, "event.txt"), "w", encoding="utf-8") as f:
            f.write("seen")
    elif method == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
        r#"schema_version = 1
id = "com.example.lazyevdrop"
name = "Lazy Event Drop"
version = "0.1.0"
author = "Test Suite"
description = "Drop cleanup test lazy plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_event = ["tab.protection_changed"]

[capabilities]
requested = ["context.read"]
events = ["tab.protection_changed"]
policies = []
"#,
    );

    let restart_dir = plugins_dir.join("restart_target");
    write_raw_unix_plugin(
        &restart_dir,
        r#"
import json, os, sys

data_dir = os.environ["EDDA_PLUGIN_DATA_DIR"]
os.makedirs(data_dir, exist_ok=True)
with open(os.path.join(data_dir, "started.txt"), "w", encoding="utf-8") as f:
    f.write("ok")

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
id = "com.example.restartdrop"
name = "Restart Target"
version = "0.1.0"
author = "Test Suite"
description = "Drop cleanup test restart plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["context.read"]
events = []
policies = []
"#,
    );

    let host = PluginHost::new();
    let weak_shared: Weak<HostShared> = Arc::downgrade(&host.shared);
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.example.droppolicy").unwrap();
    host.approve_consent("com.example.lazyevdrop").unwrap();
    host.approve_consent("com.example.restartdrop").unwrap();

    // 1) Exercise HostRpcBridge::evaluate_execution_with_host (former std::mem::forget #1).
    let snap = host.app_config().app_id.clone();
    let exec_req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: edda_security_core::execution::ExecutionSessionId::new("drop-sess"),
        actor: ExecutionActor::new("tester", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("tester", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: snap,
            host_capabilities: vec![],
            origin: edda_security_core::execution::ExecutionOrigin::AgentHook,
            scopes: vec![],
            active_scope: None,
            scope_target_digest: ScopeTargetDigest::compute(1, &[]),
            policy_epoch: 0,
            snapshot: None,
        },
        targets: vec![],
        resources: vec![],
        required_capability: None,
        payload_hash: "sha256:00".to_owned(),
        payload_bytes: 0,
        preview: None,
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: String::new(),
        any_protected: false,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let bridge = HostRpcBridge {
        shared: Arc::clone(&host.shared),
    };
    let verdict = bridge.evaluate_execution_with_host(&exec_req);
    assert_eq!(verdict.decision, ExecutionDecision::Allow);
    drop(bridge);

    // 2) Exercise emit_event_or_activate (former std::mem::forget #2).
    let unprot = edda_security_core::protection::resolve_protection(
        edda_security_core::protection::ProtectionOverride::Inherit,
        edda_security_core::protection::ProtectionOrigin::None,
        false,
    );
    let prot = edda_security_core::protection::resolve_protection(
        edda_security_core::protection::ProtectionOverride::Protected,
        edda_security_core::protection::ProtectionOrigin::TabOverride,
        false,
    );
    host.emit_event_or_activate(PluginEventPayload::TabProtectionChanged {
        schema_version: 1,
        window_id: "win:1".to_owned(),
        tab_id: "win:1:tab:1".to_owned(),
        old: unprot,
        new: prot,
        origin: edda_security_core::protection::ProtectionOrigin::TabOverride,
    });

    let event_file = data_dir.join("com.example.lazyevdrop/event.txt");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !event_file.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        event_file.exists(),
        "lazy event plugin should have received tab.protection_changed"
    );

    // 3) Exercise process_due_restarts (former std::mem::forget #3).
    let mut pending = vec![PendingRestart {
        plugin_id: "com.example.restartdrop".to_owned(),
        at: Instant::now(),
    }];
    process_due_restarts(&host.shared, &mut pending, Instant::now());
    assert!(
        data_dir
            .join("com.example.restartdrop/started.txt")
            .exists(),
        "process_due_restarts should have activated restartdrop"
    );

    // Strong count accounts ONLY for `host` (1) + supervisor loop (1) + 3 active plugins'
    // HostRpcBridge instances (3) = 5; no extra Arc<HostShared> leaked by std::mem::forget.
    assert_eq!(
        Arc::strong_count(&host.shared),
        5,
        "unexpected Arc<HostShared> count after RPC evaluation, lazy activation, and restart"
    );

    // Dropping `PluginHost` without calling `shutdown_all()` explicitly must run Drop cleanup
    // (stopping all 3 child plugins + their HostRpcBridge threads and joining the supervisor)
    // so the final strong count hits 0.
    drop(host);
    let drop_deadline = Instant::now() + Duration::from_secs(3);
    while weak_shared.upgrade().is_some() && Instant::now() < drop_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        weak_shared.upgrade().is_none(),
        "HostShared was not freed after dropping PluginHost"
    );

    let _ = std::fs::remove_dir_all(&root);
}
