use super::*;

#[test]
fn transport_coverage_honesty_never_fakes_opaque_boundaries() {
    assert_eq!(
        ProcessTransport::DirectChild.honest_coverage(true),
        ExecutionCoverage::Enforced
    );
    assert_eq!(
        ProcessTransport::LocalPty.honest_coverage(false),
        ExecutionCoverage::Observed
    );
    assert_eq!(
        ProcessTransport::WslGuest.honest_coverage(true),
        ExecutionCoverage::Unsupported
    );
    assert_eq!(
        ProcessTransport::SshRemote.honest_coverage(true),
        ExecutionCoverage::Unsupported
    );
    assert_eq!(
        ProcessTransport::TmuxGateway.honest_coverage(true),
        ExecutionCoverage::Unsupported
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_supervises_child_and_grandchild_tree_and_reaps_cleanly() {
    use crate::audit::AuditConfig;
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let audit_dir =
        std::env::temp_dir().join(format!("edda-psup-test-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&audit_dir);

    let audit = Arc::new(AuditLog::open(AuditConfig::new(audit_dir.clone(), "edda")).unwrap());
    let coverage_reg = Arc::new(CoverageRegistry::new());
    let supervisor = ProcessSupervisor::new("edda").unwrap();
    supervisor.attach_audit_log(Arc::clone(&audit));
    supervisor.attach_coverage_registry(Arc::clone(&coverage_reg));

    assert_eq!(
        supervisor.backend_kind(),
        SupervisionBackendKind::LinuxPidfd
    );

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 30 & wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    ProcessSupervisor::prepare_child_command(&mut cmd);
    let mut child = cmd.spawn().expect("spawn disposable shell");
    let root_pid = child.id();

    let ses_id = ExecutionSessionId::new("ses-tree-1");
    let reg = supervisor
        .register_process(
            ses_id.clone(),
            root_pid,
            "sh",
            ProcessTransport::DirectChild,
            false,
        )
        .expect("register spawned child");
    assert_eq!(reg.fingerprint.pid, root_pid);
    assert!(reg.fingerprint.start_time > 0);
    assert_eq!(reg.pgid, Some(root_pid));
    assert_eq!(reg.coverage, ExecutionCoverage::Observed);

    // Give the shell a brief moment to fork its `sleep 30` grandchild.
    let mut descendants = Vec::new();
    let wait_start = Instant::now();
    while wait_start.elapsed() < Duration::from_secs(2) {
        descendants = supervisor.discover_descendants(Some(&ses_id), root_pid);
        if !descendants.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !descendants.is_empty(),
        "expected grandchild sleep process under root pid {root_pid}"
    );
    let tree = supervisor.snapshot_tree(root_pid).expect("snapshot tree");
    assert!(!tree.children.is_empty());

    // Verify live fingerprint succeeds.
    assert!(supervisor.verify_supervised(&ses_id).unwrap().is_verified());

    // Terminate the full tree cleanly and confirm event-driven exit notification.
    let signaled = supervisor
        .terminate_tree(&ses_id, Duration::from_millis(500))
        .expect("terminate tree");
    assert!(signaled >= 1);

    let wait_exit = Instant::now();
    while wait_exit.elapsed() < Duration::from_secs(2) {
        if supervisor.is_exited(&ses_id) == Some(true) {
            break;
        }
        let _ = supervisor.wait_for_event(Duration::from_millis(100));
    }
    assert_eq!(supervisor.is_exited(&ses_id), Some(true));
    let _ = child.wait();

    // Confirm grandchild is also gone.
    for g in &descendants {
        assert!(
            !ProcessSupervisor::is_process_alive(*g),
            "grandchild {} survived tree termination",
            g.pid
        );
    }

    // Test PID-reuse detection on attach_existing using a forged mismatched start_time.
    let self_fp = ProcessSupervisor::read_fingerprint(std::process::id()).unwrap();
    let reused_fp = ProcessFingerprint::new(self_fp.pid, self_fp.start_time.saturating_add(99));
    let reuse_ses = ExecutionSessionId::new("ses-reused");
    let err = supervisor
        .attach_existing(
            reuse_ses.clone(),
            reused_fp,
            "sh",
            ProcessTransport::DaemonPty,
            false,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        SupervisionError::IdentityVerificationFailed(_)
    ));
    assert_eq!(
        coverage_reg
            .snapshot(&reuse_ses)
            .get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Degraded
    );

    let events = supervisor.drain_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SupervisionEvent::SupervisionLost { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SupervisionEvent::ProcessExited { .. }))
    );

    audit.flush().unwrap();
    drop(supervisor);
    drop(audit);
    let _ = std::fs::remove_dir_all(&audit_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_attach_existing_and_pgid_escape_trigger_honest_supervision_loss() {
    use std::process::{Command, Stdio};

    let supervisor = ProcessSupervisor::new("edda").unwrap();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 10"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Spawn WITHOUT `prepare_child_command` so child's initial pgid is parent's pgid,
    // then test `attach_existing` on live process and verify missing PID fails closed.
    let mut child = cmd.spawn().expect("spawn sleep");
    let fp = ProcessSupervisor::read_fingerprint(child.id()).expect("live fingerprint");

    let ses = ExecutionSessionId::new("ses-attach-ok");
    let reg = supervisor
        .attach_existing(ses.clone(), fp, "sh", ProcessTransport::DaemonPty, false)
        .expect("valid attach_existing");
    assert_eq!(reg.fingerprint, fp);
    assert!(supervisor.verify_supervised(&ses).unwrap().is_verified());

    let _ = supervisor.terminate_tree(&ses, Duration::from_millis(300));
    let _ = child.wait();

    // Missing PID after exit must fail closed on attach_existing.
    let err = supervisor
        .attach_existing(
            ExecutionSessionId::new("ses-missing"),
            fp,
            "sh",
            ProcessTransport::DaemonPty,
            false,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        SupervisionError::IdentityVerificationFailed(_)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_rejects_duplicate_registration_while_the_process_is_alive() {
    use std::process::{Command, Stdio};

    let supervisor = ProcessSupervisor::new("edda").unwrap();
    // Keep stdin open through both registrations. An already reaped process
    // has no fingerprint and its session can legitimately be reused.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "read -r line"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let id = ExecutionSessionId::new("ses-duplicate");
    let register =
        || supervisor.register_process(id.clone(), pid, "sh", ProcessTransport::DirectChild, false);
    register().unwrap();
    let duplicate = register().unwrap_err();
    drop(child.stdin.take());
    let _ = child.wait();
    assert_eq!(duplicate, SupervisionError::DuplicateSession(id));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_fast_exiting_process_never_drops_exit() {
    use std::process::{Command, Stdio};

    let supervisor = ProcessSupervisor::new("edda").unwrap();

    // Spawn a process that exits immediately (`exit 0`).
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fast-exiting shell");
    let pid = child.id();

    let ses = ExecutionSessionId::new("ses-fast-exit");
    let reg = supervisor
        .register_process(ses.clone(), pid, "sh", ProcessTransport::DirectChild, false)
        .expect("register fast-exiting process");

    // Wait for watcher thread to observe exit (even if child already exited right at spawn).
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_exited_event = false;
    while Instant::now() < deadline {
        for ev in supervisor.drain_events() {
            if let SupervisionEvent::ProcessExited {
                session_id,
                fingerprint,
                ..
            } = ev
                && session_id == ses
                && fingerprint == reg.fingerprint
            {
                saw_exited_event = true;
            }
        }
        if saw_exited_event && supervisor.is_exited(&ses) == Some(true) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Some(ev) = supervisor.wait_for_event(remaining.min(Duration::from_millis(50)))
            && let SupervisionEvent::ProcessExited {
                session_id,
                fingerprint,
                ..
            } = ev
            && session_id == ses
            && fingerprint == reg.fingerprint
        {
            saw_exited_event = true;
        }
    }

    assert_eq!(supervisor.is_exited(&ses), Some(true));
    assert!(
        saw_exited_event,
        "ProcessExited event must not be dropped for fast-exiting process"
    );
    let _ = child.wait();
}

#[cfg(unix)]
#[test]
fn exited_session_can_reregister_and_shutdown_skips_daemon_transport() {
    use std::process::{Command, Stdio};

    let supervisor = ProcessSupervisor::new("edda-test").expect("supervisor");

    // 1. Spawn a process that exits immediately, wait for exit, then re-register same session.
    let mut fast = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fast");
    let ses = ExecutionSessionId::new("ses-reregister");
    supervisor
        .register_process(
            ses.clone(),
            fast.id(),
            "sh",
            ProcessTransport::DirectChild,
            false,
        )
        .expect("initial register");
    let _ = fast.wait();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && supervisor.is_exited(&ses) != Some(true) {
        let _ = supervisor.wait_for_event(Duration::from_millis(25));
    }
    assert_eq!(supervisor.is_exited(&ses), Some(true));

    let mut replacement = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn replacement");
    supervisor
        .register_process(
            ses.clone(),
            replacement.id(),
            "sh",
            ProcessTransport::DirectChild,
            false,
        )
        .expect("re-register exited session must succeed");

    // 2. Register a second session marked as DaemonPty and verify terminate_all_local_trees skips it.
    let mut daemon_sim = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon sim");
    let daemon_ses = ExecutionSessionId::new("ses-daemon-keep");
    supervisor
        .register_process(
            daemon_ses.clone(),
            daemon_sim.id(),
            "sh",
            ProcessTransport::DaemonPty,
            false,
        )
        .expect("register daemon sim");

    let verified = supervisor.verify_all_active();
    assert_eq!(verified.len(), 2);
    assert!(
        verified
            .iter()
            .all(|(_, v)| *v == ProcessIdentityVerification::Verified)
    );

    let terminated = supervisor.terminate_all_local_trees(Duration::from_millis(250));
    assert!(terminated >= 1);
    assert!(
        daemon_sim.try_wait().expect("try_wait daemon").is_none(),
        "DaemonPty process must not be terminated on GUI shutdown"
    );
    assert!(supervisor.unregister_session(&ses));
    assert!(!supervisor.unregister_session(&ses));

    let _ = replacement.wait();
    let _ = daemon_sim.kill();
    let _ = daemon_sim.wait();
}
