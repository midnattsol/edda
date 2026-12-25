use super::*;

pub(super) fn run(opts: BenchCliOptions) -> Result<(), String> {
    // Shared immutable fixtures prepared outside measured loops
    let chunk = build_vt_chunk();
    let theme = THEMES[0];
    let base_font = font(SharedString::from("monospace"));
    let flags = KittyKeyboardFlags(
        KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES | KittyKeyboardFlags::REPORT_EVENT_TYPES,
    );
    let key_ev = KeyDownEvent {
        keystroke: Keystroke {
            modifiers: Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
            key: "i".to_owned(),
            key_char: Some("I".to_owned()),
        },
        is_held: false,
        prefer_character_input: false,
    };
    let prot_cases = [
        (ProtectionOverride::Inherit, ProtectionOrigin::None, false),
        (ProtectionOverride::Inherit, ProtectionOrigin::None, true),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        ),
        (
            ProtectionOverride::Unprotected,
            ProtectionOrigin::WorkspaceRule,
            true,
        ),
    ];

    let prot_eff = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let targets = vec![ProtectionTarget {
        window_id: 1,
        tab_id: 1,
        pane_id: 1,
        protection: prot_eff,
    }];
    let digest = ProtectionTargetDigest::compute(1, &targets);
    let settings = PolicyHostSettings::default();
    let single_line_paste = "echo hello";
    let paste_hash = PolicyEvaluationRequest::hash_payload(single_line_paste.as_bytes());
    let control_hash = PolicyEvaluationRequest::hash_payload(b"ls\n");
    let policy_requests = [
        PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforeExternalWrite,
            source: WriteSource::InteractiveKeyboard,
            target_digest: digest.clone(),
            targets: targets.clone(),
            payload_hash: String::new(),
            payload_bytes: 1,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        },
        PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforePaste,
            source: WriteSource::Paste,
            target_digest: digest.clone(),
            targets: targets.clone(),
            payload_hash: paste_hash,
            payload_bytes: single_line_paste.len(),
            paste_scan: Some(scan_and_format_paste_preview(single_line_paste)),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        },
        PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforeExternalWrite,
            source: WriteSource::ControlApi,
            target_digest: digest,
            targets,
            payload_hash: control_hash,
            payload_bytes: 3,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        },
    ];

    let bus = PluginEventBus::new();
    let host = edda::plugin_host::global_plugin_host();
    let coord = ExecutionCoordinator::new();
    let (exec_req, exec_policies, scoped_rules, host_snapshot) = build_execution_fixture();
    let eval_1 = SyntheticPluginEvaluator::new(1);
    let eval_10 = SyntheticPluginEvaluator::new(10);
    let eval_50 = SyntheticPluginEvaluator::new(50);

    let audit_dir = tempfile::tempdir().map_err(|err| format!("edda bench failed: {err}"))?;
    let mut audit_cfg = AuditConfig::new(audit_dir.path().to_owned(), "edda");
    audit_cfg.channel_capacity = 2048;
    audit_cfg.max_file_bytes = 32 * 1024 * 1024;
    let audit_log = AuditLog::open(audit_cfg)
        .map_err(|err| format!("edda bench failed to open audit log: {err}"))?;
    let mut sample_audit_record = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
    sample_audit_record.session_id = Some(ExecutionSessionId::new("ses-bench-0"));
    sample_audit_record.scope = Some(ScopeRef::agent("agent-0"));
    sample_audit_record.hook = Some(ExecutionHookKind::BeforeToolCall);
    sample_audit_record.action = Some(ExecutionAction::ToolCall);
    sample_audit_record.coverage = Some(ExecutionCoverage::Cooperative);
    sample_audit_record.target_summary = Some("git status --short".to_owned());

    let runtime = runtime::RuntimeBench::new()?;

    // Keep the full extraction workload alongside incremental frame costs.
    let mut m_vt_mib = MetricSeries::new("1. VT ANSI parse (throughput)", "MiB/s", true, opts.runs);
    let mut m_vt_ms = MetricSeries::new("1b. VT ANSI parse (duration)", "ms", false, opts.runs);
    let mut m_snap = MetricSeries::new(
        "2. Snapshot extract (50x160 grid)",
        "µs/frame",
        false,
        opts.runs,
    );
    let mut m_edit = MetricSeries::new(
        "2b. Single-row edit + snapshot (50x160 grid)",
        "µs/frame",
        false,
        opts.runs,
    );
    let mut m_scroll = MetricSeries::new(
        "2c. Scroll one line + snapshot (50x160 grid)",
        "µs/frame",
        false,
        opts.runs,
    );
    let mut m_runs = MetricSeries::new(
        "3. Canvas TextRuns (50x160 frame)",
        "µs/frame",
        false,
        opts.runs,
    );
    let mut m_kitty = MetricSeries::new("4. Kitty CSI u key encode", "ns/key", false, opts.runs);
    let mut m_prot = MetricSeries::new("5. Protection resolve", "ns/call", false, opts.runs);
    let mut m_policy = MetricSeries::new(
        "6. Policy evaluate (0 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_bus = MetricSeries::new(
        "7. EventBus 0-sub dispatch check",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_lookup =
        MetricSeries::new("8. Policy lookup (0 plugins)", "ns/call", false, opts.runs);

    // Execution-security scaling & audit throughput metrics
    let mut m_fast = MetricSeries::new(
        "9. ExecutionCoordinator fast-path (0 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_0 = MetricSeries::new(
        "10a. ExecutionCoordinator::evaluate (0 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_1 = MetricSeries::new(
        "10b. ExecutionCoordinator::evaluate (1 plugin)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_10 = MetricSeries::new(
        "10c. ExecutionCoordinator::evaluate (10 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_50 = MetricSeries::new(
        "10d. ExecutionCoordinator::evaluate (50 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_scope_digest = MetricSeries::new(
        "11a. Multi-agent/tab scope_digest (24 nodes)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_precedence = MetricSeries::new(
        "11b. Multi-scope PolicyPrecedenceResolver (11 levels)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_audit_ns = MetricSeries::new(
        "12a. AuditLog::record non-blocking enqueue",
        "ns/enqueue",
        false,
        opts.runs,
    );
    let mut m_audit_rate = MetricSeries::new(
        "12b. AuditLog::record enqueue throughput",
        "k rec/s",
        true,
        opts.runs,
    );
    let mut m_bridge_rpc = MetricSeries::new(
        "13a. AdapterBridge authenticated UDS round-trip",
        "µs/call",
        false,
        opts.runs,
    );
    let mut m_sandbox_eval = MetricSeries::new(
        "13b. ExecutionSandbox OS probe + plan eval",
        "µs/eval",
        false,
        opts.runs,
    );
    let mut m_cred_lease = MetricSeries::new(
        "14a. CredentialBroker::request_secret_lease",
        "µs/lease",
        false,
        opts.runs,
    );
    let mut m_proc_sup = MetricSeries::new(
        "14b. ProcessSupervisor register/verify/reap",
        "µs/cycle",
        false,
        opts.runs,
    );

    let total_iters = opts.warmup + opts.runs;
    for step in 0..total_iters {
        let is_measured = step >= opts.warmup;

        // 1. VT ANSI parse (64 iters)
        let size = CrosswordsSize::new_with_dimensions(160, 50, 160 * 8, 50 * 16, 8, 16);
        let mut term = Crosswords::new(
            size,
            CursorShape::Block,
            NoopListener,
            WindowId::from(0),
            0,
            5000,
        );
        let mut parser: Processor = Processor::default();
        let vt_iters = 64usize;
        let total_bytes = chunk.len() * vt_iters;
        let t0 = Instant::now();
        for _ in 0..vt_iters {
            parser.advance(&mut term, &chunk);
        }
        let vt_dur = t0.elapsed();
        let vt_ms = vt_dur.as_secs_f64() * 1000.0;
        let mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / vt_dur.as_secs_f64();

        // 2. Snapshot extract (500 iters)
        let snap_iters = 500usize;
        let mut last_frame: Vec<TermLine> = Vec::with_capacity(50);
        let t1 = Instant::now();
        for _ in 0..snap_iters {
            last_frame.clear();
            for r in 0..50i32 {
                last_frame.push(extract_line_for_bench(&term, Line(r), 160));
            }
            black_box(&last_frame);
        }
        let snap_us = t1.elapsed().as_secs_f64() * 1_000_000.0 / snap_iters as f64;

        // Keep the full extraction baseline. This second case measures a
        // small interactive edit while every other row remains populated.
        let mut viewport = crate::pty::BenchViewport::default();
        black_box(viewport.snapshot(&mut term));
        let edit_start = Instant::now();
        for n in 0..snap_iters {
            let edit = if n % 2 == 0 {
                b"\x1b[20;10Ha"
            } else {
                b"\x1b[20;10Hb"
            };
            parser.advance(&mut term, edit);
            black_box(viewport.snapshot(&mut term));
        }
        let edit_us = edit_start.elapsed().as_secs_f64() * 1_000_000.0 / snap_iters as f64;

        parser.advance(&mut term, b"\x1b[50;1H");
        let scroll_start = Instant::now();
        for i in 0..snap_iters {
            let line = if i % 2 == 0 {
                b"\r\n\x1b[32mINFO\x1b[0m one"
            } else {
                b"\r\n\x1b[32mINFO\x1b[0m two"
            };
            parser.advance(&mut term, line);
            black_box(viewport.snapshot(&mut term));
        }
        let scroll_us = scroll_start.elapsed().as_secs_f64() * 1_000_000.0 / snap_iters as f64;

        // 3. Canvas TextRuns (1000 iters)
        let run_iters = 1000usize;
        let t2 = Instant::now();
        for _ in 0..run_iters {
            for (idx, line) in last_frame.iter().enumerate() {
                let cursor = (idx == 49).then_some(12);
                let res =
                    build_line_text_and_runs(line, cursor, None, &[], None, &base_font, theme);
                black_box(res);
            }
        }
        let run_us = t2.elapsed().as_secs_f64() * 1_000_000.0 / run_iters as f64;

        // 4. Kitty CSI u key encode (200,000 iters)
        let key_iters = 200_000usize;
        let t3 = Instant::now();
        for _ in 0..key_iters {
            black_box(key_event_to_bytes_with_kitty(&key_ev, flags));
        }
        let key_ns = t3.elapsed().as_secs_f64() * 1_000_000_000.0 / key_iters as f64;

        // 5. Protection resolve (500,000 iters)
        let prot_iters = 500_000usize;
        let t4 = Instant::now();
        for i in 0..prot_iters {
            let (ov, orig, group_def) = prot_cases[i & 3];
            black_box(resolve_protection(
                black_box(ov),
                black_box(orig),
                black_box(group_def),
            ));
        }
        let prot_ns = t4.elapsed().as_secs_f64() * 1_000_000_000.0 / prot_iters as f64;

        // 6. Policy evaluate (0 plugins, 200,000 iters)
        let policy_iters = 200_000usize;
        let t5 = Instant::now();
        for i in 0..policy_iters {
            let req = &policy_requests[i % policy_requests.len()];
            black_box(PolicyEngine::evaluate_sync(
                black_box(req),
                black_box(&settings),
            ));
        }
        let policy_ns = t5.elapsed().as_secs_f64() * 1_000_000_000.0 / policy_iters as f64;

        // 7. EventBus 0-sub dispatch check (1,000,000 iters)
        let bus_iters = 1_000_000usize;
        let t6 = Instant::now();
        for i in 0..bus_iters {
            let kind = PluginEventKind::ALL[i % PluginEventKind::ALL.len()];
            black_box(black_box(&bus).has_subscribers(black_box(kind)));
        }
        let bus_ns = t6.elapsed().as_secs_f64() * 1_000_000_000.0 / bus_iters as f64;

        // 8. Policy lookup (0 plugins, 1,000,000 iters)
        let t7 = Instant::now();
        for _ in 0..bus_iters {
            black_box(host.has_policy(black_box(PolicyHookKind::BeforePaste)));
        }
        let lookup_ns = t7.elapsed().as_secs_f64() * 1_000_000_000.0 / bus_iters as f64;

        // 9. ExecutionCoordinator::evaluate_fast_or_skip (0 plugins, 1,000,000 iters)
        let t8 = Instant::now();
        for i in 0..bus_iters {
            let hook = ExecutionHookKind::ALL[i % ExecutionHookKind::ALL.len()];
            black_box(coord.evaluate_fast_or_skip(black_box(hook), black_box(true)));
        }
        let fast_ns = t8.elapsed().as_secs_f64() * 1_000_000_000.0 / bus_iters as f64;

        // 10a. ExecutionCoordinator::evaluate (0 plugins)
        let exec0_iters = 50_000usize;
        let t9a = Instant::now();
        for _ in 0..exec0_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                None,
            ));
        }
        let exec0_ns = t9a.elapsed().as_secs_f64() * 1_000_000_000.0 / exec0_iters as f64;

        // 10b. ExecutionCoordinator::evaluate (1 plugin)
        let exec1_iters = 20_000usize;
        let t9b = Instant::now();
        for _ in 0..exec1_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                Some(&eval_1),
            ));
        }
        let exec1_ns = t9b.elapsed().as_secs_f64() * 1_000_000_000.0 / exec1_iters as f64;

        // 10c. ExecutionCoordinator::evaluate (10 plugins)
        let exec10_iters = 5_000usize;
        let t9c = Instant::now();
        for _ in 0..exec10_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                Some(&eval_10),
            ));
        }
        let exec10_ns = t9c.elapsed().as_secs_f64() * 1_000_000_000.0 / exec10_iters as f64;

        // 10d. ExecutionCoordinator::evaluate (50 plugins)
        let exec50_iters = 2_000usize;
        let t9d = Instant::now();
        for _ in 0..exec50_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                Some(&eval_50),
            ));
        }
        let exec50_ns = t9d.elapsed().as_secs_f64() * 1_000_000_000.0 / exec50_iters as f64;

        // 11a. Multi-agent/tab scope_digest (24 nodes)
        let scope_iters = 10_000usize;
        let t10a = Instant::now();
        for _ in 0..scope_iters {
            black_box(black_box(&host_snapshot).scope_digest());
        }
        let scope_ns = t10a.elapsed().as_secs_f64() * 1_000_000_000.0 / scope_iters as f64;

        // 11b. PolicyPrecedenceResolver (11 levels)
        let prec_iters = 50_000usize;
        let t10b = Instant::now();
        for _ in 0..prec_iters {
            black_box(PolicyPrecedenceResolver::resolve(black_box(&scoped_rules)));
        }
        let prec_ns = t10b.elapsed().as_secs_f64() * 1_000_000_000.0 / prec_iters as f64;

        // 12. AuditLog non-blocking enqueue (batch of 512 < 2048 channel capacity, flushed outside timer)
        let _ = audit_log.flush_timeout(Duration::from_secs(5));
        let audit_iters = 512usize;
        let t11 = Instant::now();
        for _ in 0..audit_iters {
            black_box(audit_log.record(sample_audit_record.clone()));
        }
        let audit_dur = t11.elapsed();
        let audit_ns = audit_dur.as_secs_f64() * 1_000_000_000.0 / audit_iters as f64;
        let audit_k_per_sec = (audit_iters as f64 / audit_dur.as_secs_f64()) / 1_000.0;
        let _ = audit_log.flush_timeout(Duration::from_secs(5));

        let runtime::Sample {
            bridge_us,
            sandbox_us,
            cred_us,
            sup_us,
        } = runtime.measure(step)?;

        if is_measured {
            m_vt_mib.record(mib_per_sec);
            m_vt_ms.record(vt_ms);
            m_snap.record(snap_us);
            m_edit.record(edit_us);
            m_scroll.record(scroll_us);
            m_runs.record(run_us);
            m_kitty.record(key_ns);
            m_prot.record(prot_ns);
            m_policy.record(policy_ns);
            m_bus.record(bus_ns);
            m_lookup.record(lookup_ns);

            m_fast.record(fast_ns);
            m_exec_0.record(exec0_ns);
            m_exec_1.record(exec1_ns);
            m_exec_10.record(exec10_ns);
            m_exec_50.record(exec50_ns);
            m_scope_digest.record(scope_ns);
            m_precedence.record(prec_ns);
            m_audit_ns.record(audit_ns);
            m_audit_rate.record(audit_k_per_sec);
            m_bridge_rpc.record(bridge_us);
            m_sandbox_eval.record(sandbox_us);
            m_cred_lease.record(cred_us);
            m_proc_sup.record(sup_us);
        }
    }
    drop(runtime);
    let dropped_audit = audit_log.dropped_events_count();
    audit_log.shutdown();
    drop(audit_dir);

    let baseline_series = [
        m_vt_mib, m_vt_ms, m_snap, m_edit, m_scroll, m_runs, m_kitty, m_prot, m_policy, m_bus,
        m_lookup,
    ];
    let security_series = [
        m_fast,
        m_exec_0,
        m_exec_1,
        m_exec_10,
        m_exec_50,
        m_scope_digest,
        m_precedence,
        m_audit_ns,
        m_audit_rate,
        m_bridge_rpc,
        m_sandbox_eval,
        m_cred_lease,
        m_proc_sup,
    ];

    if opts.json {
        let map_metrics = |list: &[MetricSeries]| -> Vec<serde_json::Value> {
            list.iter()
                .map(|m| {
                    let s = m.summary();
                    serde_json::json!({
                        "name": m.name,
                        "unit": m.unit,
                        "higher_is_better": m.higher_is_better,
                        "min": s.min,
                        "median": s.median,
                        "p95": s.p95,
                        "p99": s.p99,
                        "max": s.max,
                    })
                })
                .collect()
        };
        let doc = serde_json::json!({
            "version": edda_platform::AppBuild::current().version,
            "warmup": opts.warmup,
            "runs": opts.runs,
            "audit_dropped_events": dropped_audit,
            "baseline_benchmarks": map_metrics(&baseline_series),
            "execution_security_benchmarks": map_metrics(&security_series),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned())
        );
        return Ok(());
    }

    println!(
        "Edda {} — Terminal & Execution-Security Benchmarks ({} warmup + {} runs)\n",
        edda_platform::AppBuild::current().version,
        opts.warmup,
        opts.runs
    );
    print_summary_table("Terminal and workspace benchmarks", &baseline_series);
    print_summary_table("Execution-Security & Audit Scaling:", &security_series);
    println!("  AuditLog dropped events during bench: {dropped_audit}");
    Ok(())
}
