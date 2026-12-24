use super::*;

pub(super) fn run_audit_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("stats");
    let rest = args.get(1..).unwrap_or(&[]);
    if matches!(sub, "help" | "-h" | "--help") {
        println!(
            "edda audit — inspect, query, and export redacted Edda execution audit logs\n\
             \n\
             Usage:\n\
             \x20 edda audit [stats|status]\n\
             \x20 edda audit list [--limit N] [--session ID] [--query Q] [--json]\n\
             \x20 edda audit export [--out <path>] [--limit N] [--query Q]\n\
             \x20 edda audit clear --yes"
        );
        return 0;
    }

    let host_cfg = plugin_host::HostAppConfig::edda_default();
    let audit_cfg = audit::AuditConfig::new(
        host_cfg.audit_dir(),
        execution::HostApplicationId::new("edda"),
    );
    let log = match audit::AuditLog::open(audit_cfg) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("edda audit error: {err}");
            return 1;
        }
    };

    match sub {
        "stats" | "status" => {
            let stats = log.stats();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "audit_dir": host_cfg.audit_dir(),
                    "active_file_bytes": stats.active_file_bytes,
                    "rotated_files_count": stats.rotated_files_count,
                    "total_records_written": stats.total_records_written,
                    "dropped_events_count": stats.dropped_events_count,
                }))
                .unwrap_or_default()
            );
            0
        }
        "list" | "query" => {
            let mut filter = audit::AuditFilter {
                newest_first: true,
                limit: Some(50),
                ..Default::default()
            };
            let mut json_out = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--limit" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda audit list: --limit requires a number");
                            return 2;
                        };
                        let Ok(n) = val.parse::<usize>() else {
                            eprintln!("edda audit list: invalid --limit '{val}'");
                            return 2;
                        };
                        filter.limit = Some(n);
                        i += 2;
                    }
                    "--session" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda audit list: --session requires an ID");
                            return 2;
                        };
                        filter.session_id = Some(execution::ExecutionSessionId::new(val));
                        i += 2;
                    }
                    "--query" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda audit list: --query requires text");
                            return 2;
                        };
                        filter.text_query = Some(val.clone());
                        i += 2;
                    }
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("edda audit list: unknown flag '{other}'");
                        return 2;
                    }
                }
            }
            match log.query(&filter) {
                Ok(res) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "records": res.records,
                                "total_matched": res.total_matched,
                                "dropped_events_count": res.dropped_events_count,
                            }))
                            .unwrap_or_default()
                        );
                    } else if res.records.is_empty() {
                        println!(
                            "No audit records matched (dropped: {}).",
                            res.dropped_events_count
                        );
                    } else {
                        for rec in &res.records {
                            println!(
                                "{}  {:?}  action={:?}  decision={:?}  coverage={:?}  {}",
                                rec.timestamp_ms,
                                rec.event_kind,
                                rec.action,
                                rec.decision,
                                rec.coverage,
                                rec.reason
                                    .as_deref()
                                    .or(rec.target_summary.as_deref())
                                    .unwrap_or("")
                            );
                        }
                    }
                    0
                }
                Err(err) => {
                    eprintln!("edda audit list failed: {err}");
                    1
                }
            }
        }
        "export" => {
            let mut filter = audit::AuditFilter {
                newest_first: true,
                ..Default::default()
            };
            let mut out_path: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--out" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda audit export: --out requires a file path");
                            return 2;
                        };
                        out_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--limit" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda audit export: --limit requires a number");
                            return 2;
                        };
                        let Ok(n) = val.parse::<usize>() else {
                            eprintln!("edda audit export: invalid --limit '{val}'");
                            return 2;
                        };
                        filter.limit = Some(n);
                        i += 2;
                    }
                    "--query" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda audit export: --query requires text");
                            return 2;
                        };
                        filter.text_query = Some(val.clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("edda audit export: unknown flag '{other}'");
                        return 2;
                    }
                }
            }
            if let Some(path) = out_path {
                match log.export_redacted_to_path(&filter, &path) {
                    Ok(count) => {
                        println!(
                            "Exported {count} redacted audit records to {}",
                            path.display()
                        );
                        0
                    }
                    Err(err) => {
                        eprintln!("edda audit export failed: {err}");
                        1
                    }
                }
            } else {
                match log.export_redacted_ndjson(&filter) {
                    Ok(ndjson) => {
                        print!("{ndjson}");
                        0
                    }
                    Err(err) => {
                        eprintln!("edda audit export failed: {err}");
                        1
                    }
                }
            }
        }
        "clear" => {
            if !rest.iter().any(|a| a == "--yes") {
                eprintln!("edda audit clear: pass --yes to confirm deleting audit segments");
                return 2;
            }
            match log.clear() {
                Ok(removed) => {
                    println!("Cleared {removed} audit segments.");
                    0
                }
                Err(err) => {
                    eprintln!("edda audit clear failed: {err}");
                    1
                }
            }
        }
        other => {
            eprintln!("edda audit: unknown subcommand '{other}' (try 'edda audit --help')");
            2
        }
    }
}

pub(super) fn run_sandbox_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("probe");
    let rest = args.get(1..).unwrap_or(&[]);
    if matches!(sub, "help" | "-h" | "--help") {
        println!(
            "edda sandbox — probe unprivileged OS sandbox capabilities and evaluate policies\n\
             \n\
             Usage:\n\
             \x20 edda sandbox [probe|status|caps] [--json]\n\
             \x20 edda sandbox eval [--level off|observe|restricted|strict] [--json]"
        );
        return 0;
    }

    let sb = sandbox::ExecutionSandbox::new("edda");
    match sub {
        "probe" | "status" | "caps" => {
            let caps = sb.probe_capabilities();
            if rest.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&caps).unwrap_or_default()
                );
            } else {
                println!("{caps:#?}");
            }
            0
        }
        "eval" => {
            let mut level = sandbox::SandboxLevel::Restricted;
            let mut json_out = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--level" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!(
                                "edda sandbox eval: --level requires off|observe|restricted|strict"
                            );
                            return 2;
                        };
                        level = match val.as_str() {
                            "off" => sandbox::SandboxLevel::Off,
                            "observe" => sandbox::SandboxLevel::Observe,
                            "restricted" => sandbox::SandboxLevel::Restricted,
                            "strict" => sandbox::SandboxLevel::Strict,
                            _ => {
                                eprintln!("edda sandbox eval: invalid --level '{val}'");
                                return 2;
                            }
                        };
                        i += 2;
                    }
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("edda sandbox eval: unknown flag '{other}'");
                        return 2;
                    }
                }
            }
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let mut policy = sandbox::SandboxPolicy::strict_offline_workspace(cwd);
            policy.level = level;
            let plan = sb.evaluate_policy(&policy);
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&plan).unwrap_or_default()
                );
            } else {
                println!("{plan:#?}");
            }
            0
        }
        other => {
            eprintln!("edda sandbox: unknown subcommand '{other}' (try 'edda sandbox --help')");
            2
        }
    }
}
