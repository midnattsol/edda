use super::*;

#[cfg(unix)]
#[test]
fn v11_policy_plugin_negotiates_host_caps_enforces_deadlines_and_syncs_bitmask() {
    let python = ["python3", "python"].into_iter().find(|bin| {
        Command::new(bin)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    let Some(python_bin) = python else {
        return;
    };

    let root = fresh_temp_dir("v11-exec");
    let plugins_dir = root.join("plugins");
    std::fs::create_dir_all(plugins_dir.join("v11-policy/bin")).unwrap();

    let script = format!(
        r#"#!/usr/bin/env {python_bin}
import json, sys, time

init_seen = {{}}
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        init_seen = msg["params"]
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocol_version":"1.1","name":"V11Policy","version":"1.1.0"}}}}) + "\n")
        sys.stdout.flush()
    elif m == "command.execute":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"init":init_seen}}}}) + "\n")
        sys.stdout.flush()
    elif m == "execution/evaluate":
        req = msg["params"]["request"]
        preview = req.get("preview") or ""
        if "SLEEP_TIMEOUT" in preview:
            time.sleep(2.2)
            continue
        if "DENY_IT" in preview:
            verdict = {{"decision":"deny","reason":"Blocked by v1.1 policy","code":"v11_deny"}}
        else:
            verdict = {{"decision":"allow"}}
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":verdict}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}}) + "\n")
        sys.stdout.flush()
        break
"#
    );

    let bin_path = plugins_dir.join("v11-policy/bin/plugin");
    std::fs::write(&bin_path, script).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        plugins_dir.join("v11-policy/plugin.toml"),
        r#"
schema_version = 1
id = "com.example.v11policy"
name = "V11 Policy"
version = "1.1.0"
author = "Edda"
description = "RPC v1.1 policy evaluator"
kind = "policy_plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["execution.evaluate", "commands.register"]
policies = ["before_tool_call"]

[contributions]
[[contributions.commands]]
id = "probe_init"
title_en = "Probe Init"
title_es = "Sondar Init"
"#,
    )
    .unwrap();

    let host_cfg = HostAppConfig::isolated_in(
        &root,
        "headless-workspace-host",
        "Headless Host",
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::AGENT.to_owned(),
        ],
    );
    let coord = Arc::new(ExecutionCoordinator::new());
    let host = PluginHost::with_app_config(host_cfg.clone());
    host.set_execution_coordinator(Arc::clone(&coord));
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: None,
        locale: "en".to_owned(),
        ..Default::default()
    });

    // Unconsented: coordinator bitmask is 0.
    assert!(!coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));
    let v11_consent = host.approve_consent("com.example.v11policy").unwrap();
    assert!(coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));
    assert!(!coord.is_hook_interested(ExecutionHookKind::BeforeFileRead));

    // Second isolated host ("other-host") still has zero consent for the same plugin!
    let other_cfg = HostAppConfig::isolated_in(
        &root,
        "other-host",
        "Other Host",
        vec![HostCapability::WORKSPACE.to_owned()],
    );
    let other_host = PluginHost::with_app_config(other_cfg);
    other_host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: None,
        locale: "en".to_owned(),
        ..Default::default()
    });
    assert!(matches!(
        other_host
            .plugin_snapshot("com.example.v11policy")
            .unwrap()
            .state,
        PluginState::PendingConsent
    ));
    other_host.shutdown_all();

    let init_probe = host
        .trigger_command("com.example.v11policy", "probe_init", serde_json::json!({}))
        .unwrap();
    assert_eq!(init_probe["init"]["protocol_version"], "1.1");
    assert_eq!(init_probe["init"]["host_app_id"], "headless-workspace-host");
    assert_eq!(
        init_probe["init"]["host_capabilities"],
        serde_json::json!(["workspace", "agent"])
    );

    let make_req = |preview: &str| ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: "ses-1".into(),
        actor: ExecutionActor::new("adapter:codex", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("adapter:codex", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: host_cfg.app_id.clone(),
            host_capabilities: host_cfg.host_capabilities.clone(),
            origin: edda_security_core::execution::ExecutionOrigin::HeadlessHost,
            scopes: vec![ScopeRef::workspace("ws-1")],
            active_scope: Some(ScopeRef::workspace("ws-1")),
            scope_target_digest: ScopeTargetDigest::compute(1, &[]),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(preview.as_bytes()),
        payload_bytes: preview.len(),
        preview: Some(preview.to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Cooperative,
        policy_hash: "p1".to_owned(),
        any_protected: false,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };

    let deny_verdict = coord.evaluate(&make_req("DENY_IT"), &[], &[], Some(&host));
    assert_eq!(deny_verdict.decision, ExecutionDecision::Deny);

    // Mandatory timeout fails closed (Confirm, never Allow).
    let timeout_verdict = coord.evaluate(&make_req("SLEEP_TIMEOUT"), &[], &[], Some(&host));
    assert_eq!(timeout_verdict.decision, ExecutionDecision::Confirm);
    assert!(
        timeout_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("policy_timeout"))
    );

    // Backpressure saturation fails closed.
    let mut held_permits = Vec::new();
    for _ in 0..MAX_CONCURRENT_EXECUTION_EVALUATIONS {
        held_permits.push(try_acquire_eval_slot(&host.shared.inflight_evaluations).unwrap());
    }
    let bp_verdict = coord.evaluate(
        &make_req("ok"),
        &[ExecutionPolicy::new(
            "p1",
            edda_security_core::execution::ExecutionScope::Global,
            edda_security_core::execution::EnforcementLevel::Mandatory,
            None,
        )],
        &[],
        Some(&host),
    );
    assert_eq!(bp_verdict.decision, ExecutionDecision::Confirm);
    assert!(
        bp_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("policy_backpressure_saturated"))
    );
    drop(held_permits);

    // Advisory mode caps Deny -> Confirm and does not block on policy_backpressure / rules.
    let adv_rules = [edda_security_core::policy::ScopedPolicyRule {
        rule_id: "adv".to_owned(),
        scope_level: PolicyScopeLevel::Plugin,
        scope_id: None,
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Deny,
        reason: "advisory".to_owned(),
        reason_es: None,
        code: None,
    }];
    let adv_verdict = coord.evaluate(&make_req("ok"), &[], &adv_rules, None);
    assert_eq!(adv_verdict.decision, ExecutionDecision::Confirm);

    // Reloading with only an unrelated plugin's settings changed keeps this plugin Active.
    let mut unrelated_cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: None,
        locale: "en".to_owned(),
        enabled_plugins: ["com.example.v11policy".to_owned()].into_iter().collect(),
        consented_plugins: [("com.example.v11policy".to_owned(), v11_consent.clone())]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    unrelated_cfg.plugin_settings.insert(
        "com.example.unrelated".to_owned(),
        [("foo".to_owned(), serde_json::json!("bar"))]
            .into_iter()
            .collect(),
    );
    host.reload(unrelated_cfg);
    assert!(
        host.plugin_snapshot("com.example.v11policy")
            .unwrap()
            .state
            .is_active(),
        "unrelated plugin settings change must not restart active plugin"
    );

    // Reloading with updated plugin_settings restarts the active plugin so initialize
    // delivers the new settings cleanly.
    let mut updated_cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: None,
        locale: "en".to_owned(),
        enabled_plugins: ["com.example.v11policy".to_owned()].into_iter().collect(),
        consented_plugins: [("com.example.v11policy".to_owned(), v11_consent)]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    updated_cfg.plugin_settings.insert(
        "com.example.v11policy".to_owned(),
        [("sandbox_strict".to_owned(), serde_json::json!(true))]
            .into_iter()
            .collect(),
    );
    host.reload(updated_cfg);
    assert!(matches!(
        host.plugin_snapshot("com.example.v11policy").unwrap().state,
        PluginState::Available
    ));
    let post_reload = host
        .trigger_command("com.example.v11policy", "probe_init", serde_json::json!({}))
        .unwrap();
    assert_eq!(
        post_reload["init"]["settings"]["sandbox_strict"],
        serde_json::json!(true)
    );

    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}
