use super::*;
#[cfg(target_os = "linux")]
use edda::process_supervision::{
    ProcessSupervisor, ProcessTransport, SupervisionError, SupervisionEvent,
};
use std::io::Write;

#[test]
fn async_audit_log_torn_write_recovery_dropped_counter_redacted_export_and_cli() {
    let env = IsolatedEddaEnv::new("audit-e2e");
    let cfg_profile = HostAppConfig::from_base_dirs(
        "edda",
        "Edda",
        vec!["workspace".to_owned()],
        &env.config_home,
        &env.data_home,
        &env.runtime_dir,
    );
    let audit_dir = cfg_profile.audit_dir();

    let raw_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let raw_gh = "ghp_1234567890abcdefghijklmnopqrstuvwx";

    // 1. Write records containing accidental secret patterns, verify ingest redaction + flush.
    {
        let mut cfg = AuditConfig::new(audit_dir.clone(), "edda");
        cfg.max_file_bytes = 256 * 1024;
        let log = AuditLog::open(cfg).expect("open audit log");

        let mut rec = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
        rec.session_id = Some(ExecutionSessionId::new("ses-audit-1"));
        rec.hook = Some(ExecutionHookKind::BeforeToolCall);
        rec.action = Some(ExecutionAction::ToolCall);
        rec.decision = Some(ExecutionDecision::Deny);
        rec.coverage = Some(ExecutionCoverage::Enforced);
        rec.target_summary = Some(format!("AWS_SECRET_ACCESS_KEY={raw_aws}"));
        rec.reason = Some(format!("blocked token {raw_gh}"));
        rec.metadata
            .insert("api_token".to_owned(), "super-raw-token".to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), "sec:prod:deploy_key".to_owned());
        assert!(log.record(rec));
        log.flush().expect("flush audit log");
        log.shutdown();
    }

    // 2. Append torn trailing bytes + invalid UTF-8 to audit.ndjson, then reopen and verify recovery.
    let active_path = audit_dir.join("audit.ndjson");
    let disk_before = std::fs::read_to_string(&active_path).expect("read audit.ndjson");
    assert!(!disk_before.contains(raw_aws));
    assert!(!disk_before.contains(raw_gh));
    assert!(!disk_before.contains("super-raw-token"));
    assert!(disk_before.contains("sec:prod:deploy_key"));

    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&active_path)
            .expect("open audit.ndjson for torn append");
        f.write_all(b"{\"seq\":999,\"crc32\":0,\"record\":{\"truncated\":true")
            .expect("append torn tail");
        f.flush().expect("flush torn tail");
    }

    let mut cfg_recover = AuditConfig::new(audit_dir.clone(), "edda");
    cfg_recover.channel_capacity = 2; // small bounded capacity to verify dropped-event counter
    let log2 = AuditLog::open(cfg_recover).expect("reopen audit log with recovery");
    let stats = log2.stats();
    assert!(
        stats.recovered_torn_bytes > 0,
        "expected torn trailing bytes to be truncated on startup"
    );

    let q_rec = log2
        .query(&AuditFilter {
            event_kind: Some(AuditEventKind::RecoveryTruncated),
            ..Default::default()
        })
        .expect("query recovery record");
    assert_eq!(q_rec.records.len(), 1);

    // Overflow bounded sync_channel(2) without blocking caller.
    let mut saw_drop = false;
    for i in 0..500 {
        let mut r = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
        r.reason = Some(format!("burst-{i}"));
        if !log2.record(r) {
            saw_drop = true;
        }
    }
    assert!(saw_drop || log2.dropped_events_count() > 0);
    if saw_drop {
        assert!(log2.dropped_events_count() > 0);
    }

    let exported = log2
        .export_redacted_ndjson(&AuditFilter::default())
        .expect("export redacted");
    assert!(!exported.contains(raw_aws));
    assert!(!exported.contains(raw_gh));
    assert!(!exported.contains("super-raw-token"));

    let export_file = env.root.path().join("exported-audit.ndjson");
    let exported_count = log2
        .export_redacted_to_path(&AuditFilter::default(), &export_file)
        .expect("export to file");
    assert!(exported_count >= 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_file)
            .expect("stat export")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    log2.shutdown();

    // 3. Verify `edda audit` CLI subcommands (`stats`, `list --json`, `clear --yes`) in isolated env.
    let cli_stats = env
        .cmd()
        .args(["audit", "stats"])
        .output()
        .expect("edda audit stats");
    assert!(cli_stats.status.success());
    let stats_json: serde_json::Value =
        serde_json::from_slice(&cli_stats.stdout).expect("parse stats json");
    assert!(stats_json["active_file_bytes"].as_u64().unwrap_or(0) > 0);

    let cli_list = env
        .cmd()
        .args(["audit", "list", "--session", "ses-audit-1", "--json"])
        .output()
        .expect("edda audit list");
    assert!(cli_list.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&cli_list.stdout).expect("parse list json");
    assert_eq!(list_json["total_matched"].as_u64(), Some(1));
    assert!(!String::from_utf8_lossy(&cli_list.stdout).contains(raw_aws));

    let cli_clear = env
        .cmd()
        .args(["audit", "clear", "--yes"])
        .output()
        .expect("edda audit clear");
    assert!(cli_clear.status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_process_supervisor_tree_pid_reuse_degraded_and_cleanup() {
    let tmp = temp_dir("proc-sup");
    let audit_log = Arc::new(
        AuditLog::open(AuditConfig::new(tmp.path().join("audit"), "edda")).expect("open audit"),
    );
    let cov_reg = Arc::new(edda::execution::CoverageRegistry::new());
    let supervisor = ProcessSupervisor::new("edda").expect("start ProcessSupervisor");
    supervisor.attach_audit_log(Arc::clone(&audit_log));
    supervisor.attach_coverage_registry(Arc::clone(&cov_reg));

    let grandchild_pid_file = tmp.path().join("grandchild.pid");
    let script = format!(
        "sleep 60 & echo $! > '{}'; wait",
        grandchild_pid_file.display()
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    ProcessSupervisor::prepare_child_command(&mut cmd);

    let mut child = ChildProcessGuard::new(cmd.spawn().expect("spawn disposable tree"));
    let root_pid = child.as_mut().expect("child").id();

    assert!(
        wait_until(Duration::from_secs(3), || {
            std::fs::read_to_string(&grandchild_pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .is_some()
        }),
        "grandchild PID file was not written"
    );
    let gc_pid: u32 = std::fs::read_to_string(&grandchild_pid_file)
        .expect("read gc pid")
        .trim()
        .parse()
        .expect("parse gc pid");

    let ses_id = ExecutionSessionId::new("ses-sup-linux");
    let reg = supervisor
        .register_process(
            ses_id.clone(),
            root_pid,
            "/bin/sh",
            ProcessTransport::LocalPty,
            true,
        )
        .expect("register root process");
    assert_eq!(reg.coverage, ExecutionCoverage::Enforced);
    assert_eq!(reg.pgid, Some(root_pid));

    // Verify tree inspection & descendant discovery track grandchild with valid ProcessFingerprint.
    let tree = supervisor
        .snapshot_tree(root_pid)
        .expect("snapshot process tree");
    assert_eq!(tree.fingerprint.pid, root_pid);
    let descendants = supervisor.discover_descendants(Some(&ses_id), root_pid);
    let gc_fp = *descendants
        .iter()
        .find(|fp| fp.pid == gc_pid && fp.start_time > 0)
        .unwrap_or_else(|| panic!("expected grandchild {gc_pid} in descendants: {descendants:?}"));

    // Verify PID-reuse defense: mismatched start_time triggers IdentityVerificationFailed + Degraded.
    let mut forged_fp = reg.fingerprint;
    forged_fp.start_time = forged_fp.start_time.saturating_add(999_999);
    let attach_ses = ExecutionSessionId::new("ses-sup-reattach-mismatch");
    let reuse_err = supervisor
        .attach_existing(
            attach_ses.clone(),
            forged_fp,
            "/bin/sh",
            ProcessTransport::DaemonPty,
            false,
        )
        .unwrap_err();
    assert!(matches!(
        reuse_err,
        SupervisionError::IdentityVerificationFailed(_)
    ));
    assert_eq!(
        cov_reg
            .snapshot(&attach_ses)
            .get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Degraded
    );

    // Terminate entire tree cleanly and verify both parent and grandchild are reaped.
    let terminated = supervisor
        .terminate_tree(&ses_id, Duration::from_millis(300))
        .expect("terminate tree");
    assert!(terminated >= 1);
    if let Some(mut c) = child.0.take() {
        let _ = c.wait();
    }

    assert!(
        wait_until(Duration::from_secs(2), || {
            !ProcessSupervisor::is_process_alive(gc_fp)
        }),
        "grandchild PID {gc_pid} remained alive after terminate_tree"
    );
    assert!(
        !ProcessSupervisor::is_process_alive(reg.fingerprint),
        "root fingerprint still reported alive"
    );

    let events = supervisor.drain_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SupervisionEvent::ProcessTreeTerminated { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SupervisionEvent::SupervisionLost { .. }))
    );

    supervisor.shutdown();
    audit_log.shutdown();
}
