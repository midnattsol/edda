use super::*;

fn fresh_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-audit-test-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn disabled_audit_never_opens_a_file_and_reload_updates_shared_producers() {
    let dir = fresh_temp_dir("disabled");
    let mut cfg = AuditConfig::new(dir.join("audit"), "edda");
    cfg.enabled = false;
    let log = Arc::new(AuditLog::open(cfg.clone()).unwrap());
    let producer = Arc::clone(&log);
    let write = || producer.record(AuditRecord::new("edda", AuditEventKind::ProcessRegistered));
    assert!(!write());
    assert!(!cfg.audit_dir.exists());
    cfg.enabled = true;
    log.reconfigure(cfg.clone()).unwrap();
    assert!(write());
    cfg.enabled = false;
    log.reconfigure(cfg).unwrap();
    assert!(!write());
    assert_eq!(
        std::fs::read_to_string(log.active_file_path())
            .unwrap()
            .lines()
            .count(),
        1
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn async_audit_redacts_secrets_and_queries_by_filter() {
    let dir = fresh_temp_dir("redact-query");
    let cfg = AuditConfig::new(dir.clone(), "edda");
    let log = AuditLog::open(cfg).unwrap();

    let mut rec1 = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
    rec1.session_id = Some(ExecutionSessionId::new("ses-1"));
    rec1.scope = Some(ScopeRef::workspace("prod"));
    rec1.actor_id = Some(ActorId::new("agent:codex"));
    rec1.actor_kind = Some(ExecutionActorKind::AgentAdapter);
    rec1.hook = Some(ExecutionHookKind::BeforeToolCall);
    rec1.action = Some(ExecutionAction::ToolCall);
    rec1.decision = Some(ExecutionDecision::Confirm);
    rec1.coverage = Some(ExecutionCoverage::Cooperative);
    rec1.target_summary = Some("OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop".to_owned());
    rec1.reason = Some("Token ghp_abcdefghijklmnopqrstuvwxyz123456 detected".to_owned());
    rec1.metadata
        .insert("raw_password".to_owned(), "hunter2".to_owned());
    rec1.metadata
        .insert("secret_ref".to_owned(), "sec:prod-db".to_owned());
    assert!(log.record(rec1));

    let mut rec2 = AuditRecord::new("edda", AuditEventKind::CoverageDegraded);
    rec2.session_id = Some(ExecutionSessionId::new("ses-2"));
    rec2.decision = Some(ExecutionDecision::Deny);
    rec2.coverage = Some(ExecutionCoverage::Degraded);
    rec2.reason = Some("Process escaped group".to_owned());
    assert!(log.record(rec2));

    log.flush().unwrap();

    // Raw file on disk must never contain secrets.
    let disk = std::fs::read_to_string(log.active_file_path()).unwrap();
    assert!(!disk.contains("sk-proj-1234567890"));
    assert!(!disk.contains("ghp_abcdef"));
    assert!(!disk.contains("hunter2"));
    assert!(disk.contains("sec:prod-db"));

    let res = log
        .query(&AuditFilter {
            decision: Some(ExecutionDecision::Confirm),
            text_query: Some("codex".to_owned()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res.total_matched, 1);
    assert_eq!(res.records[0].seq, 1);
    assert_eq!(
        res.records[0]
            .metadata
            .get("raw_password")
            .map(String::as_str),
        Some("[REDACTED]")
    );

    let exported = log.export_redacted_ndjson(&AuditFilter::default()).unwrap();
    assert!(!exported.contains("sk-proj-1234567890"));
    assert!(!exported.contains("hunter2"));
    assert_eq!(exported.lines().count(), 2);

    let export_path = dir.join("export.ndjson");
    let count = log
        .export_redacted_to_path(&AuditFilter::default(), &export_path)
        .unwrap();
    assert_eq!(count, 2);
    assert!(export_path.is_file());

    drop(log);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn startup_torn_write_recovery_truncates_partial_tail_and_preserves_prior_records() {
    let dir = fresh_temp_dir("torn-tail");
    let cfg = AuditConfig::new(dir.clone(), "headless-workspace-host");
    {
        let log = AuditLog::open(cfg.clone()).unwrap();
        for i in 0..3 {
            let mut rec = AuditRecord::new(
                "headless-workspace-host",
                AuditEventKind::ExecutionEvaluated,
            );
            rec.reason = Some(format!("valid record {i}"));
            assert!(log.record(rec));
        }
        log.flush().unwrap();
    }

    // Simulate abrupt crash mid-write leaving a torn partial JSON line + CRC mismatch.
    let active_path = dir.join(ACTIVE_AUDIT_FILENAME);
    let mut f = OpenOptions::new().append(true).open(&active_path).unwrap();
    f.write_all(br#"{"seq":4,"crc32":12345,"record":{"host_app_id":"head"#)
        .unwrap();
    f.sync_all().unwrap();
    drop(f);

    let reopened = AuditLog::open(cfg).unwrap();
    let stats = reopened.stats();
    assert!(stats.recovered_torn_bytes > 0);

    let res = reopened.query(&AuditFilter::default()).unwrap();
    assert_eq!(res.records.len(), 4);
    assert_eq!(res.records[0].seq, 1);
    assert_eq!(res.records[2].seq, 3);
    assert_eq!(res.records[3].seq, 4);
    assert_eq!(res.records[3].event_kind, AuditEventKind::RecoveryTruncated);
    assert_eq!(res.corrupted_lines_skipped, 0);

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rotation_retention_clear_and_prune_work_cleanly() {
    let dir = fresh_temp_dir("rotate-retain");
    let mut cfg = AuditConfig::new(dir.clone(), "edda");
    cfg.max_file_bytes = 350;
    cfg.max_rotated_files = 2;
    let log = AuditLog::open(cfg).unwrap();

    for i in 0..15u64 {
        let mut rec = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
        rec.timestamp_ms = 1_000 + i * 100;
        rec.reason = Some(format!("event number {i} with padding payload"));
        assert!(log.record(rec));
    }
    log.flush().unwrap();

    let stats = log.stats();
    assert!(
        stats.rotated_files_count <= 2,
        "rotated files exceeded retention: {}",
        stats.rotated_files_count
    );
    assert!(stats.rotated_files_count >= 1);

    let all_before_prune = log.query(&AuditFilter::default()).unwrap();
    let min_ts = all_before_prune
        .records
        .iter()
        .map(|r| r.timestamp_ms)
        .min()
        .unwrap();
    let max_ts = all_before_prune
        .records
        .iter()
        .map(|r| r.timestamp_ms)
        .max()
        .unwrap();
    assert!(max_ts > min_ts);

    let cutoff = min_ts + 100;
    let pruned = log.prune_before(cutoff).unwrap();
    assert!(pruned > 0);
    let remaining = log.query(&AuditFilter::default()).unwrap();
    assert!(remaining.records.iter().all(|r| r.timestamp_ms >= cutoff));

    let cleared_bytes = log.clear().unwrap();
    assert!(cleared_bytes > 0);
    let after_clear = log.query(&AuditFilter::default()).unwrap();
    assert!(after_clear.records.is_empty());
    assert_eq!(log.stats().rotated_files_count, 0);

    drop(log);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bounded_channel_drops_non_blockingly_and_surfaces_dropped_count() {
    let dir = fresh_temp_dir("saturation");
    let mut cfg = AuditConfig::new(dir.clone(), "edda");
    cfg.channel_capacity = 2;

    // Test non-blocking drop semantics directly via full sync_channel.
    let (tx, _rx) = std::sync::mpsc::sync_channel::<WriterCmd>(2);
    let log = AuditWriter {
        config: cfg,
        counters: Arc::new(SharedCounters {
            dropped_events_count: AtomicU64::new(0),
            total_records_written: AtomicU64::new(0),
            active_file_bytes: AtomicU64::new(0),
            recovered_torn_bytes: AtomicU64::new(0),
            next_seq: AtomicU64::new(1),
        }),
        sender: Mutex::new(Some(tx)),
        writer_thread: Mutex::new(None),
    };

    assert!(log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
    assert!(log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
    // Third record must NOT block and must increment dropped_events_count.
    assert!(!log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
    assert!(!log.record(AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated)));
    assert_eq!(log.dropped_events_count(), 2);
    assert_eq!(log.stats().dropped_events_count, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn host_isolation_keeps_different_host_audit_dirs_separate() {
    let dir = fresh_temp_dir("host-isolation");
    let edda_log = AuditLog::open(AuditConfig::new(dir.join("edda"), "edda")).unwrap();
    let cynamon_log = AuditLog::open(AuditConfig::new(dir.join("cynamon"), "cynamon")).unwrap();

    edda_log.record(AuditRecord::new("edda", AuditEventKind::PolicyChanged));
    cynamon_log.record(AuditRecord::new("cynamon", AuditEventKind::SandboxApplied));
    edda_log.flush().unwrap();
    cynamon_log.flush().unwrap();

    let edda_res = edda_log.query(&AuditFilter::default()).unwrap();
    let cynamon_res = cynamon_log.query(&AuditFilter::default()).unwrap();
    assert_eq!(edda_res.records.len(), 1);
    assert_eq!(edda_res.records[0].host_app_id.as_str(), "edda");
    assert_eq!(cynamon_res.records.len(), 1);
    assert_eq!(cynamon_res.records[0].host_app_id.as_str(), "cynamon");

    drop(edda_log);
    drop(cynamon_log);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn skips_corrupted_middle_line_and_redacts_on_export_even_when_ingest_redaction_disabled() {
    let dir = fresh_temp_dir("corrupt-mid-export");
    let mut cfg = AuditConfig::new(dir.clone(), "edda");
    cfg.redact_on_ingest = false;
    let log = AuditLog::open(cfg.clone()).unwrap();

    let mut r1 = AuditRecord::new("edda", AuditEventKind::SecretLeaseIssued);
    r1.scope = Some(ScopeRef::workspace("alpha"));
    r1.actor_kind = Some(ExecutionActorKind::Plugin);
    r1.action = Some(ExecutionAction::SecretAccess);
    r1.coverage = Some(ExecutionCoverage::Enforced);
    r1.reason = Some("Authorization: Bearer super_secret_token_1234567890".to_owned());
    assert!(log.record(r1));
    assert!(log.record(AuditRecord::new("edda", AuditEventKind::ConfigReloaded)));
    let mut r3 = AuditRecord::new("edda", AuditEventKind::PolicyChanged);
    r3.scope = Some(ScopeRef::workspace("beta"));
    assert!(log.record(r3));
    log.flush().unwrap();
    let active_path = log.active_file_path();
    drop(log);

    // Corrupt line 2 (the middle line) while leaving line 1 and line 3 intact.
    let content = std::fs::read_to_string(&active_path).unwrap();
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), 3);
    lines[1] = lines[1].replace("\"config_reloaded\"", "\"tampered_event\"");
    std::fs::write(&active_path, format!("{}\n", lines.join("\n"))).unwrap();

    let reopened = AuditLog::open(cfg).unwrap();
    let res = reopened
        .query(&AuditFilter {
            newest_first: true,
            limit: Some(2),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res.records.len(), 2);
    assert_eq!(res.corrupted_lines_skipped, 1);

    let exported = reopened
        .export_redacted_ndjson(&AuditFilter {
            scope: Some(ScopeRef::workspace("alpha")),
            actor_kind: Some(ExecutionActorKind::Plugin),
            action: Some(ExecutionAction::SecretAccess),
            coverage: Some(ExecutionCoverage::Enforced),
            ..Default::default()
        })
        .unwrap();
    assert!(exported.contains("[REDACTED_TOKEN]"));
    assert!(!exported.contains("super_secret_token_1234567890"));

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}
