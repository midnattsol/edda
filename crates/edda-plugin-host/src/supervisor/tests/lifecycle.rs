use super::*;

#[cfg(unix)]
#[test]
fn real_child_rpc_handshake_secret_redaction_env_isolation_stderr_and_policy_hook() {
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

    let root = fresh_temp_dir("ipc");
    let plugins_dir = root.join("plugins");
    let data_dir = root.join("data");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let script = format!(
        r#"#!/usr/bin/env {python_bin}
import json, os, sys

sys.stderr.write("plugin booting cleanly\n")
sys.stderr.flush()

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

next_host_req = 100
def read_msg():
    line = sys.stdin.readline()
    if not line:
        return None
    return json.loads(line)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    if method == "initialize":
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocol_version":"1.0","name":"PyMock","version":"0.1.0"}}}})
    elif method == "initialized":
        continue
    elif method == "command.execute":
        cmd_id = msg.get("params", {{}}).get("command_id")
        if cmd_id == "oversize":
            sys.stdout.write('{{"jsonrpc":"2.0","method":"huge","params":"' + ('x' * 1100000) + '"}}\n')
            sys.stdout.flush()
            send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}})
            continue
        send({{"jsonrpc":"2.0","id":next_host_req,"method":"terminal.read_buffer","params":{{"pane_id":"win:1:pane:3","max_lines":50}}}})
        next_host_req += 1
        resp = read_msg()
        has_aws = "AWS_SECRET_ACCESS_KEY" in os.environ
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"redacted":resp["result"],"has_aws_env":has_aws,"proto":os.environ.get("EDDA_PLUGIN_PROTOCOL"),"env_keys":sorted(list(os.environ.keys()))}}}})
    elif method == "policy.evaluate":
        assert "test-sensitive-value" not in json.dumps(msg)
        assert "[REDACTED]" in msg["params"]["paste_scan"]["preview"]
        assert "[REDACTED]" in msg["params"]["command_preview"]
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"decision":"confirm","reason":"Mock policy check","code":"mock_confirm"}}}})
    elif method == "shutdown":
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}})
        break
"#
    );

    write_unix_plugin(
        &plugins_dir,
        "py-mock",
        "com.example.pymock",
        r#""context.read", "terminal.read_buffer", "commands.register", "policy.evaluate""#,
        r#""before_paste""#,
        false,
        &script,
    );

    let host = PluginHost::new();
    host.set_context_provider(Arc::new(MockContextProvider {
        buffer: "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nhello\n"
            .to_owned(),
    }));

    let cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    };
    host.reload(cfg.clone());

    let snap = host.plugin_snapshot("com.example.pymock").unwrap();
    assert!(matches!(snap.state, PluginState::PendingConsent));
    assert!(
        host.trigger_command("com.example.pymock", "inspect", serde_json::json!({}))
            .is_err()
    );

    let consent = host.approve_consent("com.example.pymock").unwrap();
    let snap = host.plugin_snapshot("com.example.pymock").unwrap();
    assert!(matches!(snap.state, PluginState::Available));

    std::thread::scope(|scope| {
        let callers: Vec<_> = (0..6)
            .map(|_| scope.spawn(|| host.activate_plugin("com.example.pymock").unwrap()))
            .collect();
        let connections: Vec<_> = callers.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(connections.iter().all(|c| Arc::ptr_eq(c, &connections[0])));
    });

    let cmd_res = host
        .trigger_command("com.example.pymock", "inspect", serde_json::json!({}))
        .expect("command.execute should succeed");
    assert_eq!(cmd_res["has_aws_env"], serde_json::json!(false));
    assert_eq!(cmd_res["proto"], serde_json::json!("1.0"));
    let buf_text = cmd_res["redacted"]["text"].as_str().unwrap();
    assert!(!buf_text.contains("wJalrXUtnFEMI"));
    assert!(buf_text.contains("[REDACTED]"));

    let snap = host.plugin_snapshot("com.example.pymock").unwrap();
    assert!(snap.state.is_active());
    assert!(
        snap.stderr_lines
            .iter()
            .any(|l| l.contains("plugin booting cleanly"))
    );

    let oversize_res = host
        .trigger_command("com.example.pymock", "oversize", serde_json::json!({}))
        .expect("post-oversize command should succeed");
    assert_eq!(oversize_res["ok"], serde_json::json!(true));
    let snap_after_ftl = host.plugin_snapshot("com.example.pymock").unwrap();
    assert_eq!(snap_after_ftl.frame_too_large_count, 1);

    let prot = edda_security_core::protection::resolve_protection(
        edda_security_core::protection::ProtectionOverride::Protected,
        edda_security_core::protection::ProtectionOrigin::TabOverride,
        false,
    );
    let target = edda_security_core::protection::ProtectionTarget {
        window_id: 1,
        tab_id: 1,
        pane_id: 1,
        protection: prot,
    };
    let req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforePaste,
        source: WriteSource::Paste,
        target_digest: ProtectionTargetDigest::compute(1, &[target]),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"line1\nline2"),
        payload_bytes: 11,
        paste_scan: Some(edda_security_core::policy::scan_and_format_paste_preview(
            "API_TOKEN=test-sensitive-value",
        )),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: Some("PASSWORD=test-sensitive-value".into()),
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert!(host.has_policy(req.hook));
    assert!(!host.has_policy(PolicyHookKind::BeforeClose));
    let verdicts = host.evaluate_hook(&req);
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].decision, PolicyDecisionKind::Confirm);
    assert_eq!(verdicts[0].code.as_deref(), Some("mock_confirm"));

    let mut cfg_consented = cfg;
    cfg_consented
        .enabled_plugins
        .insert("com.example.pymock".to_owned());
    cfg_consented
        .consented_plugins
        .insert("com.example.pymock".to_owned(), consent);
    std::fs::write(
        plugins_dir.join("py-mock/bin/plugin"),
        format!("#!{python_bin}\n# modified binary\n"),
    )
    .unwrap();
    host.reload(cfg_consented);
    let snap_reconsent = host.plugin_snapshot("com.example.pymock").unwrap();
    assert!(matches!(
        snap_reconsent.state,
        PluginState::PendingReconsent { .. }
    ));

    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn crash_loop_protection_triggers_after_three_unexpected_exits() {
    let root = fresh_temp_dir("crashloop");
    let plugins_dir = root.join("plugins");
    let data_dir = root.join("data");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    write_unix_plugin(
        &plugins_dir,
        "crasher",
        "com.example.crasher",
        r#""context.read""#,
        "",
        false,
        "#!/bin/sh\necho 'fatal crash' >&2\nexit 1\n",
    );

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.example.crasher").unwrap();

    assert!(host.activate_plugin("com.example.crasher").is_err());
    assert!(host.activate_plugin("com.example.crasher").is_err());
    assert!(host.activate_plugin("com.example.crasher").is_err());
    let snap = host.plugin_snapshot("com.example.crasher").unwrap();
    assert!(snap.state.is_crash_loop());
    assert!(snap.stderr_lines.iter().any(|l| l.contains("fatal crash")));
    assert!(matches!(
        host.activate_plugin("com.example.crasher"),
        Err(PluginHostError::NotPermitted(_))
    ));

    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn needs_event_dispatch_and_emit_event_or_activate_lazily_spawns() {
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

    let root = fresh_temp_dir("lazy-ev");
    let plugins_dir = root.join("plugins");
    let data_dir = root.join("data");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let pdir = plugins_dir.join("lazy-ev");
    std::fs::create_dir_all(pdir.join("bin")).unwrap();
    let bin_path = pdir.join("bin/plugin");
    let script = format!(
        r#"#!/usr/bin/env {python_bin}
import json, os, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocol_version":"1.0"}}}}) + "\n")
        sys.stdout.flush()
    elif m == "event.emit":
        with open(os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "event.txt"), "a") as f:
            f.write(msg["params"]["topic"] + "\n")
    elif m == "shutdown":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}}) + "\n")
        sys.stdout.flush()
        break
"#
    );
    std::fs::write(&bin_path, script).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        pdir.join("plugin.toml"),
        r#"
schema_version = 1
id = "com.example.lazyev"
name = "Lazy Event Plugin"
version = "0.1.0"
author = "Test"
description = "Tests on_event lazy activation"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "bin/plugin"

[activation]
on_startup = false
on_command = false
on_event = ["tab.protection_changed"]

[capabilities]
requested = ["context.read"]
events = ["tab.protection_changed"]
policies = []
"#,
    )
    .unwrap();

    let host = PluginHost::new();
    assert!(!host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    });
    assert!(!host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));

    host.approve_consent("com.example.lazyev").unwrap();
    assert!(host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));
    assert!(!host.needs_event_dispatch(PluginEventKind::TabClosed));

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

    let event_file = data_dir.join("com.example.lazyev/event.txt");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !event_file.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(event_file.exists());
    assert!(
        host.plugin_snapshot("com.example.lazyev")
            .unwrap()
            .state
            .is_active()
    );

    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}
