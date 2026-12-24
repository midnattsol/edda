use super::*;

#[test]
fn spawn_with_sandbox_enforces_strict_landlock_resize_scrub_and_coverage() {
    use edda_exec_runtime::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};
    use edda_security_core::execution::{
        CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
    };

    let tmp = std::env::temp_dir().join(format!("edda-pty-sb-test-{}", std::process::id()));
    let ws = tmp.join("ws");
    let outside = tmp.join("outside");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    let policy = if caps.landlock.is_supported() {
        SandboxPolicy::strict_offline_workspace(ws.clone())
    } else {
        SandboxPolicy {
            level: SandboxLevel::Restricted,
            writable_paths: vec![ws.clone()],
            ..SandboxPolicy::default()
        }
    };
    let sid = ExecutionSessionId::new("ses-pty-local-sb");
    let launch_plan = sb
        .prepare_launch_plan(sid.clone(), LaunchTarget::UserShell, policy)
        .expect("prepare local pty launch plan");

    let blocked = outside.join("blocked.txt");
    let allowed = ws.join("allowed.txt");
    let script = format!(
        "[ -z \"${{EDDA_ADAPTER_TOKEN:-}}\" ] && echo TOKEN_SCRUBBED || echo TOKEN_LEAKED; \
         (printf 'bad' > '{}' 2>/dev/null && echo WROTE_OUT || echo BLOCKED_OUT); \
         (printf 'ok' > '{}' && echo WROTE_IN); \
         stty size; read line; stty size; printf 'REPLY:%s\\n' \"$line\"",
        blocked.display(),
        allowed.display()
    );

    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let cmd_args = ["-c".to_owned(), script];
    let mut session = PtySession::spawn_with_sandbox(
        &ws,
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        200,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &cmd_args)),
            extra_env: &[("EDDA_ADAPTER_TOKEN", "do-not-leak")],
            shell_integration: false,
            wsl_cwd: None,
        },
        &launch_plan,
        wake_tx,
    )
    .expect("spawn_with_sandbox");

    let report = session
        .sandbox_applied_report()
        .expect("SandboxAppliedReport attached");
    assert_eq!(report.session_id, sid);
    assert_eq!(session.execution_session_id().as_ref(), Some(&sid));
    assert!(session.daemon_process_registration().is_none());

    let reg = Arc::new(CoverageRegistry::new());
    reg.set_session_snapshot(sid.clone(), report.coverage.clone());
    session.attach_coverage_registry(Arc::clone(&reg), sid.clone());
    let live_cov = session.execution_coverage_snapshot();
    if caps.landlock.is_supported() {
        assert_eq!(
            live_cov.get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if session.recent_plain_text(20).contains("24 80") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    session.resize(100, 35, 8, 16);
    session.write_input(b"hello\n");

    while Instant::now() < deadline {
        if session.recent_plain_text(20).contains("REPLY:hello") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let text = session.recent_plain_text(40);
    assert!(text.contains("TOKEN_SCRUBBED"), "pty={text:?}");
    assert!(text.contains("WROTE_IN"), "pty={text:?}");
    assert!(text.contains("35 100"), "resize failed: pty={text:?}");
    assert!(text.contains("REPLY:hello"), "pty={text:?}");
    if caps.landlock.is_supported() {
        assert!(text.contains("BLOCKED_OUT"), "pty={text:?}");
        assert!(!blocked.exists());
    }
    assert!(allowed.exists());

    // Live CoverageRegistry updates surface via execution_coverage_snapshot().
    reg.update_domain(
        &sid,
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "live test update",
    );
    assert_eq!(
        session
            .execution_coverage_snapshot()
            .get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );

    drop(session);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn spawn_with_sandbox_brokered_net_and_strict_refusal() {
    use edda_exec_runtime::sandbox::net::{AllowedEndpoint, NetworkMode};
    use edda_exec_runtime::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};
    use edda_security_core::execution::ExecutionSessionId;

    let tmp = std::env::temp_dir().join(format!("edda-pty-net-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    if !caps.network_namespace.is_supported() {
        let mut strict_netns = SandboxPolicy::strict_offline_workspace(tmp.clone());
        strict_netns.require_network_namespace = true;
        let err = sb.prepare_launch_plan(
            ExecutionSessionId::new("ses-pty-strict-refuse"),
            LaunchTarget::UserShell,
            strict_netns,
        );
        assert!(err.is_err());
    }

    let broker_policy = SandboxPolicy {
        level: SandboxLevel::Restricted,
        writable_paths: vec![tmp.clone()],
        network_mode: NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: vec![AllowedEndpoint::host_port("127.0.0.1", 443)],
        },
        require_net_enforcement: false,
        ..SandboxPolicy::default()
    };
    let launch_plan = sb
        .prepare_launch_plan(
            ExecutionSessionId::new("ses-pty-broker"),
            LaunchTarget::UserShell,
            broker_policy,
        )
        .expect("restricted brokered plan");

    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let broker_args = [
        "-c".to_owned(),
        "printf 'BROKER=%s\\n' \"$EDDA_NET_BROKER\"".to_owned(),
    ];
    let session = PtySession::spawn_with_sandbox(
        &tmp,
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &broker_args)),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        &launch_plan,
        wake_tx,
    )
    .expect("spawn_with_sandbox brokered");

    let report = session.sandbox_applied_report().expect("report");
    let addr = report.broker_addr.expect("broker_addr should be assigned");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if session
            .recent_plain_text(20)
            .contains(&format!("BROKER=tcp://{addr}"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        session
            .recent_plain_text(20)
            .contains(&format!("BROKER=tcp://{addr}"))
    );

    drop(session);
    let _ = std::fs::remove_dir_all(&tmp);
}
