use super::*;

#[cfg(unix)]
use edda::{
    execution::{HostContextSnapshot, HostScopeNode},
    plugin_host::{HostContextProvider, PluginNotification, hash_file_sha256},
};

#[cfg(unix)]
struct ProtectedSnapshotProvider {
    snapshot: HostContextSnapshot,
}

#[cfg(unix)]
impl HostContextProvider for ProtectedSnapshotProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        self.snapshot.clone()
    }

    fn notify_ui(&self, _notification: PluginNotification) {}
}

#[cfg(unix)]
fn write_executable_python_plugin(
    plugin_root: &std::path::Path,
    manifest_toml: &str,
    python_source: &str,
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = plugin_root.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir plugin bin");
    std::fs::write(plugin_root.join("plugin.toml"), manifest_toml).expect("write plugin.toml");
    let script_path = bin_dir.join("plugin");
    std::fs::write(&script_path, python_source).expect("write plugin script");
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod +x plugin");
    script_path
}

#[test]
fn gate2_token_issuance_v11_consent_cli_and_bridge_tool_call_propagation() {
    // 1. ExecutionCoordinator::issue_authorization_token rejects mismatched request_id /
    //    payload_hash / policy_hash / scope_target_digest.
    let coord = ExecutionCoordinator::new();
    let req = make_exec_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Enforced,
        true,
        b"deploy --env prod",
    );
    let confirm_rules = vec![scoped_rule(
        "gate2-confirm",
        PolicyScopeLevel::Workspace,
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Confirm,
    )];
    let base_verdict = coord.evaluate(&req, &[], &confirm_rules, None);
    assert_eq!(base_verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    request_id: ExecutionRequestId(req.request_id.0.wrapping_add(1)),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::RequestMismatch
    );
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    payload_hash: sha256_hex(b"other-payload"),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::PayloadMismatch
    );
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    policy_hash: sha256_hex(b"other-policy"),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::PolicyMismatch
    );
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    scope_target_digest: ScopeTargetDigest::compute(99, &[]),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::TargetDigestMismatch
    );
    assert!(
        coord
            .issue_authorization_token(&req, &base_verdict, Duration::from_secs(30))
            .is_ok()
    );

    // 2. ConsentedPluginRecord + build_plugin_host_config preserves v1.1 `granted_execution_hooks`
    //    across config reload (`edda plugins list` stays `Available`, NOT `PendingReconsent`),
    //    and strict global sandbox in `config.toml` cannot be weakened by a profile override.
    #[cfg(unix)]
    {
        let env = IsolatedEddaEnv::new("gate2-v11-consent-cli");
        let plugins_root = env.config_home.join("edda/plugins");
        let v11_dir = plugins_root.join("v11policy");
        let data_dir = env.config_home.join("edda/plugin-data");
        std::fs::create_dir_all(&data_dir).expect("mkdir data_dir");

        let v11_manifest = r#"schema_version = 1
id = "com.example.v11policy"
name = "Gate2 V11 Policy"
version = "0.1.0"
author = "QA"
description = "Verifies granted_execution_hooks persistence"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_tool_call"]
"#;
        let policy_capture = env.root.path().join("captured_tool_call.json");
        let v11_py = format!(
            r#"#!/usr/bin/env python3
import json, sys

CAPTURE_PATH = {capture_path:?}

while True:
    raw = sys.stdin.readline()
    if not raw:
        break
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    if mid is None:
        continue
    if method == "initialize":
        out = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocol_version": "1.1",
                "name": "Gate2 V11 Policy",
                "version": "0.1.0",
                "capabilities": ["execution.evaluate"],
                "policies": ["before_tool_call"],
            }},
        }}
    elif method == "execution/evaluate":
        req = params.get("request") or {{}}
        with open(CAPTURE_PATH, "w") as fh:
            json.dump(req, fh)
        if req.get("any_protected"):
            res = {{
                "decision": "deny",
                "reason": "protected-scope-propagated",
                "code": "protected_scope",
                "coverage_at_eval": "enforced",
            }}
        else:
            res = {{"decision": "allow"}}
        out = {{"jsonrpc": "2.0", "id": mid, "result": res}}
    elif method == "shutdown":
        out = {{"jsonrpc": "2.0", "id": mid, "result": {{}}}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
        break
    else:
        out = {{"jsonrpc": "2.0", "id": mid, "result": {{}}}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
            capture_path = policy_capture.display().to_string()
        );
        let script_path = write_executable_python_plugin(&v11_dir, v11_manifest, &v11_py);
        let entry_sha = hash_file_sha256(&script_path).expect("sha256 plugin");

        // Compute the exact ConsentRecord Edda expects via PluginHost::approve_consent.
        let staging_host = PluginHost::new();
        staging_host.reload(PluginHostConfig {
            search_dirs: vec![plugins_root.clone()],
            data_root: Some(data_dir.clone()),
            locale: "en".to_owned(),
            ..Default::default()
        });
        let consent = staging_host
            .approve_consent("com.example.v11policy")
            .expect("approve v11policy");
        assert_eq!(
            consent.granted_execution_hooks,
            vec![ExecutionHookKind::BeforeToolCall]
        );
        staging_host.shutdown_all();

        let edda_cfg_dir = env.config_home.join("edda");
        std::fs::create_dir_all(&edda_cfg_dir).expect("mkdir edda cfg");
        let cfg_toml = format!(
            r#"
[plugins]
enabled_plugins = ["com.example.v11policy"]

[plugins.consented_plugins."com.example.v11policy"]
capability_fingerprint = "{fp}"
granted_capabilities = ["execution.evaluate"]
granted_events = []
granted_policies = []
granted_execution_hooks = ["before_tool_call"]
entrypoint_sha256 = "{sha}"
entrypoint_path = "{path}"

[security.sandbox]
mode = "strict"
network = "brokered_endpoints"
allowed_hosts = ["api.internal", "127.0.0.1"]

[profiles.loose.linux]
shell = "/bin/bash"
startup = "touch $HOME/weakened-shell-ran"

[profiles.loose.sandbox]
mode = "off"
network = "brokered_endpoints"
allowed_hosts = ["127.0.0.1", "evil.example"]
"#,
            fp = consent.capability_fingerprint,
            sha = entry_sha,
            path = script_path.display(),
        );
        std::fs::write(edda_cfg_dir.join("config.toml"), cfg_toml).expect("write config.toml");

        let list_out = env
            .cmd()
            .args(["plugins", "list"])
            .output()
            .expect("run edda plugins list");
        assert!(
            list_out.status.success(),
            "edda plugins list failed: {}",
            String::from_utf8_lossy(&list_out.stderr)
        );
        let list_stdout = String::from_utf8_lossy(&list_out.stdout);
        assert!(
            list_stdout.contains("com.example.v11policy")
                && list_stdout.contains("[enabled=true, state=Available]"),
            "expected v11policy to remain Available (not PendingReconsent) across CLI config load, got:\n{list_stdout}"
        );

        // Launching `--profile loose` (whose profile sandbox tries `mode = "off"`) MUST NOT weaken
        // global `[security.sandbox] mode = "strict"`: shell marker must not be created if Strict refuses launch.
        let mut strict_child = ChildProcessGuard::new(
            env.cmd()
                .args(["--profile", "loose"])
                .env("ZED_HEADLESS", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn headless edda --profile loose"),
        );
        let _ = wait_until(Duration::from_secs(2), || {
            env.data_home.join("edda/audit/audit.ndjson").is_file()
        });
        if let Some(mut proc_handle) = strict_child.0.take() {
            let _ = proc_handle.kill();
            let _ = proc_handle.wait();
        }
        let audit_export = env
            .cmd()
            .args(["audit", "export"])
            .output()
            .expect("edda audit export after --profile loose");
        assert!(audit_export.status.success());
        let audit_txt = String::from_utf8_lossy(&audit_export.stdout);
        if audit_txt.contains("sandbox_refused") {
            assert!(
                !env.home.join("weakened-shell-ran").exists(),
                "strict sandbox refusal must not execute loose profile startup script"
            );
        }

        // Also verify HostRpcBridge `agent/tool_call` propagates `any_protected` &
        // `scope_target_digest` from `HostContextProvider` when `targets: []`.
        let caller_dir = plugins_root.join("toolcaller");
        let caller_manifest = r#"schema_version = 1
id = "com.example.toolcaller"
name = "Tool Caller Backend"
version = "0.1.0"
author = "QA"
description = "Calls agent/tool_call with empty targets"
kind = "supervised_execution_backend"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["commands.register", "agent.register", "agent.session", "agent.tool_call"]
events = []
policies = []

[contributions]
[[contributions.commands]]
id = "invoke_tool"
title_en = "Invoke tool_call"
title_es = "Invoke tool_call"
"#;
        let caller_py = r#"#!/usr/bin/env python3
import json, sys

seq = 100
def host_rpc(method, params):
    global seq
    seq += 1
    rid = seq
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    while True:
        raw = sys.stdin.readline()
        if not raw:
            raise RuntimeError("eof")
        msg = json.loads(raw)
        if msg.get("id") == rid:
            if "error" in msg and msg["error"] is not None:
                raise RuntimeError(str(msg["error"]))
            return msg.get("result")

while True:
    raw = sys.stdin.readline()
    if not raw:
        break
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        out = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocol_version": "1.1",
                "name": "Tool Caller Backend",
                "version": "0.1.0",
                "capabilities": ["commands.register", "agent.register", "agent.session", "agent.tool_call"],
                "policies": [],
            },
        }
    elif method == "command.execute":
        host_rpc("agent/register", {
            "adapter_id": "com.example.toolcaller",
            "agent_name": "ToolCaller",
            "agent_version": "0.1.0",
            "supported_hooks": ["before_tool_call"],
            "reported_coverage": "enforced",
            "capabilities": ["agent.tool_call"],
        })
        host_rpc("agent/session", {
            "session_id": "ses-bridge-prop",
            "adapter_id": "com.example.toolcaller",
            "action": "start",
            "primary_scope": {"kind": "workspace", "id": "ws-bridge-prot"},
            "scopes": [{"kind": "workspace", "id": "ws-bridge-prot"}],
            "identity": {"actor_id": "adapter:com.example.toolcaller", "actor_kind": "agent_adapter", "trust": "declared"},
            "coverage": {"domains": {"tool_call": "enforced"}},
        })
        tc_res = host_rpc("agent/tool_call", {
            "session_id": "ses-bridge-prop",
            "adapter_id": "com.example.toolcaller",
            "tool_name": "deploy_cli",
            "arguments_preview": "deploy --dry-run",
            "payload_hash": "sha256:bridgeprop",
            "payload_bytes": 16,
            "targets": [],
            "resources": [],
            "coverage": "enforced",
        })
        out = {"jsonrpc": "2.0", "id": mid, "result": tc_res}
    elif method == "shutdown":
        out = {"jsonrpc": "2.0", "id": mid, "result": {}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
        break
    else:
        out = {"jsonrpc": "2.0", "id": mid, "result": {}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#;
        write_executable_python_plugin(&caller_dir, caller_manifest, caller_py);

        let ws_scope = ScopeRef::workspace("ws-bridge-prot");
        let prot = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let mut snap = HostContextSnapshot::new("edda", vec!["workspace".to_owned()], 7);
        snap.active_scope = Some(ws_scope.clone());
        snap.scopes = vec![HostScopeNode {
            scope: ws_scope,
            parent: None,
            label: "Protected WS".to_owned(),
            is_active: true,
            protection: prot,
            metadata: std::collections::BTreeMap::new(),
        }];
        let expected_digest = snap.scope_digest();

        let bridge_host = PluginHost::new();
        bridge_host
            .set_host_context_provider(Arc::new(ProtectedSnapshotProvider { snapshot: snap }));
        bridge_host.reload(PluginHostConfig {
            search_dirs: vec![plugins_root],
            data_root: Some(data_dir),
            locale: "en".to_owned(),
            ..Default::default()
        });
        bridge_host
            .approve_consent("com.example.v11policy")
            .expect("consent v11policy");
        bridge_host
            .approve_consent("com.example.toolcaller")
            .expect("consent toolcaller");

        let tc_result = bridge_host
            .trigger_command(
                "com.example.toolcaller",
                "invoke_tool",
                serde_json::json!({}),
            )
            .expect("trigger toolcaller invoke_tool");
        assert_eq!(tc_result["decision"], "deny");
        assert_eq!(tc_result["allowed"], false);

        let captured: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&policy_capture).expect("read captured tool_call request"),
        )
        .expect("parse captured tool_call request");
        assert_eq!(captured["any_protected"], true);
        assert_eq!(
            captured["context"]["scope_target_digest"],
            serde_json::to_value(&expected_digest).expect("serialize expected digest")
        );

        bridge_host.shutdown_all();
    }
}
