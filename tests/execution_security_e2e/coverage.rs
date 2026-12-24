use super::*;

#[test]
fn coverage_dynamic_transitions_events_and_minimum_coverage_fail_closed() {
    let coord = ExecutionCoordinator::new();
    let ses = ExecutionSessionId::new("ses-cov-e2e");
    let reg = coord.coverage_registry();

    // Fast path is zero-alloc AllowNoAlloc until a hook bit is set.
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileWrite, true),
        FastPathOutcome::AllowNoAlloc
    );
    coord.set_interested_hooks_mask(ExecutionHookKind::BeforeFileWrite.bit());
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileWrite, true),
        FastPathOutcome::EvaluateFull
    );
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforePaste, true),
        FastPathOutcome::AllowNoAlloc
    );

    reg.set_session_snapshot(
        ses.clone(),
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
    );
    let ev1 = reg
        .update_domain(
            &ses,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Cooperative,
            "Landlock relaxed to cooperative adapter hook",
        )
        .expect("transition 1 emits event");
    assert!(ev1.transition.is_downgrade);

    let ev2 = reg
        .update_domain(
            &ses,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Degraded,
            "adapter disconnected mid-session",
        )
        .expect("transition 2 emits event");
    assert!(ev2.transition.is_downgrade);
    assert_eq!(ev2.transition.previous, ExecutionCoverage::Cooperative);
    assert_eq!(ev2.transition.current, ExecutionCoverage::Degraded);

    let drained = reg.drain_events();
    assert_eq!(drained.len(), 2);

    // PolicyHost PluginEventBus delivers ExecutionCoverageChanged to subscribed plugins.
    let tmp = temp_dir("cov-bus");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    let plug_dir = pdir.join("cov-watcher");
    std::fs::create_dir_all(plug_dir.join("bin")).expect("mkdir bin");
    std::fs::create_dir_all(&ddir).expect("mkdir data");
    let watcher_script = r#"#!/usr/bin/env python3
import json, os, sys
out_file = os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "events.jsonl")
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocol_version":"1.1","capabilities":["context.read","execution.coverage"],"policies":[]}}) + "\n")
        sys.stdout.flush()
    elif m == "event.emit":
        with open(out_file, "a") as f:
            f.write(json.dumps(msg["params"]) + "\n")
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
        break
"#;
    let watcher_bin = plug_dir.join("bin/watcher.py");
    std::fs::write(&watcher_bin, watcher_script).expect("write watcher");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&watcher_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod watcher");
    }
    let watcher_manifest = r#"
schema_version = 1
id = "com.test.cov-watcher"
name = "Coverage Watcher"
version = "1.0.0"
author = "Tester"
description = "Records execution.coverage_changed events"
kind = "utility_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/watcher.py"

[activation]
on_startup = false
on_command = false
on_event = ["execution.coverage_changed"]

[capabilities]
requested = ["context.read", "execution.coverage"]
events = ["execution.coverage_changed"]
policies = []
"#;
    std::fs::write(plug_dir.join("plugin.toml"), watcher_manifest).expect("write watcher toml");

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![pdir],
        data_root: Some(ddir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.test.cov-watcher")
        .expect("approve watcher");
    assert!(host.needs_event_dispatch(PluginEventKind::ExecutionCoverageChanged));

    host.emit_event_or_activate(PluginEventPayload::ExecutionCoverageChanged {
        schema_version: 1,
        host_app_id: "edda".to_owned(),
        session_id: ses.as_str().to_owned(),
        domain: ev2.transition.domain,
        previous: ev2.transition.previous,
        current: ev2.transition.current,
        is_downgrade: ev2.transition.is_downgrade,
        reason: ev2.transition.reason.clone(),
    });

    let ev_file = ddir.join("com.test.cov-watcher/events.jsonl");
    let delivered = wait_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&ev_file).is_ok_and(|s| s.contains("degraded"))
    });
    assert!(
        delivered,
        "PluginEventBus did not deliver execution.coverage_changed to subscriber"
    );
    host.shutdown_all();

    // Policy minimum_coverage fail-closed matrix:
    // - Observed < HostMandatory(Cooperative) -> Deny
    // - Observed < Mandatory(Cooperative) -> Confirm
    // - Enforced >= HostMandatory(Cooperative) -> Allow
    let obs_req = make_exec_request(
        ExecutionHookKind::BeforeFileWrite,
        ExecutionAction::FileWrite,
        ExecutionCoverage::Observed,
        true,
        b"write file",
    );
    let hm_pol = vec![ExecutionPolicy::new(
        "hm-cov",
        ExecutionScope::Workspace("ws-prod".to_owned()),
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Cooperative),
    )];
    let v_hm = coord.evaluate(&obs_req, &hm_pol, &[], None);
    assert_eq!(v_hm.decision, ExecutionDecision::Deny);
    assert!(v_hm.coverage_deficit);
    assert!(v_hm.blocked_by_host_mandatory);

    let mand_pol = vec![ExecutionPolicy::new(
        "mand-cov",
        ExecutionScope::Workspace("ws-prod".to_owned()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Cooperative),
    )];
    let v_mand = coord.evaluate(&obs_req, &mand_pol, &[], None);
    assert_eq!(v_mand.decision, ExecutionDecision::Confirm);
    assert!(v_mand.coverage_deficit);

    let enf_req = make_exec_request(
        ExecutionHookKind::BeforeFileWrite,
        ExecutionAction::FileWrite,
        ExecutionCoverage::Enforced,
        true,
        b"write file",
    );
    let v_ok = coord.evaluate(&enf_req, &hm_pol, &[], None);
    assert_eq!(v_ok.decision, ExecutionDecision::Allow);
    assert!(!v_ok.coverage_deficit);
}

#[test]
fn config_migration_hot_reload_without_killing_shell_and_plaintext_secret_refusal() {
    let env = IsolatedEddaEnv::new("cfg-sec");
    let edda_cfg_dir = env.config_home.join("edda");
    std::fs::create_dir_all(&edda_cfg_dir).expect("create edda config dir");
    let cfg_path = edda_cfg_dir.join("config.toml");

    // 1. Legacy config.toml with production=true profile (zero plaintext secrets).
    let legacy_cfg = r#"
theme = "catppuccin-mocha"

[window]
persist_sessions = false
confirm_close_running = false

[control]
enabled = true
allow_read = "all"

[profiles.prod_legacy]
name = "LegacyProd"
production = true
[profiles.prod_legacy.linux]
shell = "/bin/bash"
startup = 'echo "SHELL_ALIVE_PID=$$" > "$HOME/shell-alive"'
"#;
    std::fs::write(&cfg_path, legacy_cfg).expect("write legacy config.toml");

    let child_raw = env
        .cmd()
        .args(["--profile", "prod_legacy"])
        .env("ZED_HEADLESS", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn headless edda with legacy config");
    let mut child = ChildProcessGuard::new(child_raw);

    let alive_marker = env.home.join("shell-alive");
    let sock_path = env.runtime_dir.join("edda.sock");
    let booted = wait_until(Duration::from_secs(5), || {
        alive_marker.is_file() && sock_path.exists()
    });
    assert!(booted, "headless edda failed to start legacy profile shell");
    let pid_before = std::fs::read_to_string(&alive_marker).expect("read shell-alive");

    // Verify migration marked profile protected without "PROD · " prefix.
    let list_out = env
        .cmd()
        .args(["ctl", "list"])
        .output()
        .expect("run edda ctl list");
    assert!(list_out.status.success());
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_txt.contains("\"protected\": true"));
    assert!(list_txt.contains("\"migrated_profile\""));
    assert!(!list_txt.contains("PROD · "));

    // Update config.toml safely on disk (hot-reload path) and verify shell process remains alive!
    let updated_cfg = legacy_cfg.replace("catppuccin-mocha", "ghostty");
    std::fs::write(&cfg_path, updated_cfg).expect("update config.toml");
    thread::sleep(Duration::from_millis(200));
    assert!(
        child
            .as_mut()
            .expect("child")
            .try_wait()
            .expect("try_wait")
            .is_none(),
        "edda exited unexpectedly after config update"
    );
    let list_after = env
        .cmd()
        .args(["ctl", "list"])
        .output()
        .expect("run edda ctl list after config update");
    assert!(list_after.status.success());
    let pid_after = std::fs::read_to_string(&alive_marker).expect("re-read shell-alive");
    assert_eq!(
        pid_before, pid_after,
        "shell should not be killed by config update"
    );

    drop(child);

    // 2. Plaintext secret in config.toml is detected, warned/redacted in memory, and never leaked in ctl/audit.
    let env_bad = IsolatedEddaEnv::new("cfg-plaintext-secret");
    let bad_cfg_dir = env_bad.config_home.join("edda");
    std::fs::create_dir_all(&bad_cfg_dir).expect("mkdir bad cfg dir");
    let bad_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let bad_cfg = format!(
        r#"
[window]
persist_sessions = false

[control]
enabled = true
allow_read = "all"

[profiles.bad.env]
AWS_SECRET_ACCESS_KEY = "{bad_secret}"
"#
    );
    std::fs::write(bad_cfg_dir.join("config.toml"), &bad_cfg).expect("write bad config");

    let mut bad_child = ChildProcessGuard::new(
        env_bad
            .cmd()
            .env("ZED_HEADLESS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn headless edda with plaintext secret config"),
    );
    let bad_sock = env_bad.runtime_dir.join("edda.sock");
    assert!(wait_until(Duration::from_secs(5), || bad_sock.exists()));
    let ctl_desc = env_bad
        .cmd()
        .args(["ctl", "describe"])
        .output()
        .expect("ctl describe");
    assert!(ctl_desc.status.success());
    assert!(!String::from_utf8_lossy(&ctl_desc.stdout).contains(bad_secret));

    let audit_out = env_bad
        .cmd()
        .args(["audit", "export"])
        .output()
        .expect("edda audit export");
    assert!(audit_out.status.success());
    assert!(!String::from_utf8_lossy(&audit_out.stdout).contains(bad_secret));

    if let Some(mut proc_handle) = bad_child.0.take() {
        let _ = proc_handle.kill();
        let output = proc_handle.wait_with_output().expect("collect stderr");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("plaintext secret") || stderr.contains("redacting in memory"),
            "expected plaintext secret warning on stderr, got: {stderr}"
        );
    }
}
