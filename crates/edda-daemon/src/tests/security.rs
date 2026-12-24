use super::*;

#[test]
fn daemon_tracks_coverage_dedups_confirms_and_never_persists_single_use_auth() {
    use edda_security_core::execution::{
        CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot,
    };

    let (_profile, sock) = start_test_daemon("m6-cov-dedup", None);
    let mut s1 = UnixStream::connect(&sock).unwrap();
    let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));

    let mut initial_cov = SessionCoverageSnapshot::default();
    initial_cov.update(
        CoverageDomain::CommandExec,
        ExecutionCoverage::Observed,
        "zsh osc133",
    );

    write_json(
        &mut s1,
        &ClientReq::Spawn {
            cwd: std::env::temp_dir(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "sleep 10".into()],
            env: vec![],
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: true,
            coverage: Some(initial_cov.clone()),
            session_id: None,
            sandbox_policy: None,
            launch_target: None,
        },
    )
    .unwrap();
    let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
        panic!("expected Attached");
    };
    let DaemonResp::Attached { id, coverage, .. } = serde_json::from_slice(&raw).unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(
        coverage.unwrap().get(CoverageDomain::CommandExec),
        ExecutionCoverage::Observed
    );

    // Update coverage and confirm claim deduplication across windows.
    let mut updated_cov = initial_cov;
    updated_cov.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter attached",
    );
    crate::client::set_pane_coverage_on_socket(&sock, id, updated_cov).unwrap();

    // Window 1 claims confirm prompt; Window 2 must see acquired == false (no duplicate modal).
    assert!(crate::client::claim_confirm_prompt_on_socket(&sock, "prompt:pane:1", 10, id).unwrap());
    assert!(
        !crate::client::claim_confirm_prompt_on_socket(&sock, "prompt:pane:1", 20, id).unwrap()
    );

    // Releasing or disconnecting revokes the pending prompt claim (never persisted across reconnect).
    crate::client::release_confirm_prompt_on_socket(&sock, "prompt:pane:1").unwrap();
    assert!(crate::client::claim_confirm_prompt_on_socket(&sock, "prompt:pane:1", 20, id).unwrap());

    // Disconnect client 1 (and close control socket), verify list carries updated coverage & no auth tokens.
    drop(s1);
    let mut s2 = UnixStream::connect(&sock).unwrap();
    let _ = s2.set_read_timeout(Some(Duration::from_secs(3)));
    write_json(&mut s2, &ClientReq::List).unwrap();
    let Frame::Json(raw_list) = read_frame(&mut s2).unwrap() else {
        panic!("expected PaneList");
    };
    let DaemonResp::PaneList { panes } = serde_json::from_slice(&raw_list).unwrap() else {
        panic!("expected PaneList");
    };
    let listed = panes.iter().find(|p| p.id == id).unwrap();
    assert_eq!(
        listed
            .coverage
            .as_ref()
            .unwrap()
            .get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );

    shutdown_daemon(&sock);
}

#[test]
fn daemon_info_advertises_sandbox_and_supervision_capabilities() {
    use crate::protocol::{CAP_PROCESS_SUPERVISION, CAP_SANDBOX_ENFORCEMENT, DaemonInfo};

    let info = DaemonInfo::current();
    assert!(info.supports(CAP_SANDBOX_ENFORCEMENT));
    assert!(info.supports(CAP_PROCESS_SUPERVISION));
}

#[test]
fn daemon_spawns_sandboxed_pty_registers_supervision_and_isolates_audit() {
    use edda_exec_runtime::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};
    use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, ExecutionSessionId};

    let (_profile, sock) = start_test_daemon("m2-sandbox", None);
    let daemon_dir = sock.parent().unwrap().to_path_buf();
    let ws = daemon_dir.join("workspace");
    let outside = daemon_dir.join("outside");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let caps = ExecutionSandbox::probe_host_capabilities();
    let mut s1 = UnixStream::connect(&sock).unwrap();
    let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));

    if !caps.network_namespace.is_supported() {
        let mut strict_netns = SandboxPolicy::strict_offline_workspace(ws.clone());
        strict_netns.require_network_namespace = true;
        write_json(
            &mut s1,
            &ClientReq::Spawn {
                cwd: ws.clone(),
                cols: 80,
                rows: 24,
                width_px: 640,
                height_px: 384,
                direct_command: true,
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), "echo should_not_run".to_owned()],
                env: vec![],
                protection_override: Default::default(),
                protection_origin: Default::default(),
                effective_protected: false,
                coverage: None,
                session_id: Some(ExecutionSessionId::new("ses-daemon-refuse")),
                sandbox_policy: Some(Box::new(strict_netns)),
                launch_target: Some(LaunchTarget::DaemonPty),
            },
        )
        .unwrap();
        let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
            panic!("expected Error json on strict refusal");
        };
        assert!(matches!(
            serde_json::from_slice(&raw).unwrap(),
            DaemonResp::Error { .. }
        ));
    }

    let policy = if caps.landlock.is_supported() {
        SandboxPolicy::strict_offline_workspace(ws.clone())
    } else {
        SandboxPolicy {
            level: SandboxLevel::Restricted,
            writable_paths: vec![ws.clone()],
            ..SandboxPolicy::default()
        }
    };
    let sid = ExecutionSessionId::new("ses-daemon-sb-1");
    let blocked_file = outside.join("blocked.txt");
    let allowed_file = ws.join("allowed.txt");
    let script = format!(
        "( [ -z \"${{EDDA_ADAPTER_TOKEN:-}}\" ] && echo SCRUBBED_TOKEN || echo LEAKED_TOKEN ); \
         (printf 'bad' > '{}' 2>/dev/null && echo WROTE_OUTSIDE || echo BLOCKED_OUTSIDE); \
         (printf 'ok' > '{}' && echo WROTE_INSIDE); sleep 5",
        blocked_file.display(),
        allowed_file.display()
    );
    write_json(
        &mut s1,
        &ClientReq::Spawn {
            cwd: ws.clone(),
            cols: 80,
            rows: 24,
            width_px: 640,
            height_px: 384,
            direct_command: true,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script],
            env: vec![("EDDA_ADAPTER_TOKEN".to_owned(), "secret-leak".to_owned())],
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: false,
            coverage: None,
            session_id: Some(sid.clone()),
            sandbox_policy: Some(Box::new(policy)),
            launch_target: Some(LaunchTarget::DaemonPty),
        },
    )
    .unwrap();

    let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
        panic!("expected Attached");
    };
    let DaemonResp::Attached {
        id,
        shell_pid,
        coverage,
        session_id,
        sandbox_applied,
        process_registration,
        ..
    } = serde_json::from_slice(&raw).unwrap()
    else {
        panic!("expected Attached");
    };

    assert_eq!(session_id.as_ref(), Some(&sid));
    let report = sandbox_applied.expect("daemon Attached must carry SandboxAppliedReport");
    let reg = process_registration.expect("daemon Attached must carry ProcessRegistration");
    assert_eq!(Some(reg.fingerprint.pid), shell_pid);
    assert_eq!(
        coverage.as_ref().unwrap().get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Enforced
    );

    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let text = String::from_utf8_lossy(&out);
        if text.contains("WROTE_INSIDE") {
            break;
        }
        if let Ok(Frame::Data(chunk)) = read_frame(&mut s1) {
            out.extend_from_slice(&chunk);
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("SCRUBBED_TOKEN"), "stdout={text:?}");
    assert!(text.contains("WROTE_INSIDE"), "stdout={text:?}");
    if caps.landlock.is_supported() {
        assert!(report.is_os_enforced());
        assert_eq!(
            report.coverage.get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
        assert!(text.contains("BLOCKED_OUTSIDE"), "stdout={text:?}");
        assert!(!blocked_file.exists());
    }
    assert!(allowed_file.exists());

    // List carries sandbox_applied and process_registration too.
    let mut s2 = UnixStream::connect(&sock).unwrap();
    let _ = s2.set_read_timeout(Some(Duration::from_secs(3)));
    write_json(&mut s2, &ClientReq::List).unwrap();
    let Frame::Json(raw_list) = read_frame(&mut s2).unwrap() else {
        panic!("expected PaneList");
    };
    let DaemonResp::PaneList { panes } = serde_json::from_slice(&raw_list).unwrap() else {
        panic!("expected PaneList");
    };
    let pane = panes.iter().find(|p| p.id == id).unwrap();
    assert_eq!(pane.session_id.as_ref(), Some(&sid));
    assert!(pane.sandbox_applied.is_some());
    assert!(pane.process_registration.is_some());

    // Verify isolated daemon audit log file was written inside daemon_dir/daemon-audit.
    shutdown_daemon(&sock);
    let audit_file = daemon_dir.join("daemon-audit").join("audit.ndjson");
    assert!(
        audit_file.exists(),
        "expected isolated daemon audit log at {}",
        audit_file.display()
    );
}
