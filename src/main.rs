//! Edda — fast, native-feeling Rust terminal manager built on `rio-vt` and GPUI.

use edda::{audit, execution, llm, plugin_host, policy, protection, sandbox};

mod app;
mod bench;
mod config;
mod control;
mod credential_broker;
mod daemon;
mod gpu;
mod history;
mod i18n;
mod keys;
mod pane;
mod platform;
mod plugins;
mod profiles;
mod pty;
mod selection;
mod session;
mod ssh_transfer;
mod theme;
mod tmux;
mod ui;
mod update;
mod workspaces;
mod wsl;

#[cfg(any(target_os = "linux", test))]
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use gpui::{
    App, AppContext, Bounds, TitlebarOptions, WindowBackgroundAppearance, WindowBounds,
    WindowDecorations, WindowOptions, px, size,
};

use crate::app::{EddaApp, LaunchArgs};
use crate::config::EddaConfig;

fn run_audit_cli(args: &[String]) -> i32 {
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

fn adapter_hook_command(target: &str) -> String {
    let bin = match target {
        "claude" | "claude-code" => "edda-adapter-claude-code",
        "gemini" | "gemini-cli" => "edda-adapter-gemini-cli",
        "codex" => "edda-adapter-codex",
        _ => "edda-adapter-claude-code",
    };
    let resolved = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.parent()
                .map(|dir| dir.join(format!("{bin}{}", std::env::consts::EXE_SUFFIX)))
        })
        .filter(|path| path.is_file())
        .map_or_else(
            || bin.to_owned(),
            |path| path.to_string_lossy().into_owned(),
        );
    format!("{resolved} hook")
}

fn adapter_default_target(kind: &str) -> Option<(PathBuf, &'static str, &'static str)> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))?;
    match kind {
        "claude" | "claude-code" => Some((
            home.join(".claude").join("settings.json"),
            "edda-adapter-claude",
            "PreToolUse",
        )),
        "gemini" | "gemini-cli" => Some((
            home.join(".gemini").join("settings.json"),
            "edda-adapter-gemini",
            "BeforeTool",
        )),
        "codex" => Some((
            home.join(".codex").join("hooks.json"),
            "edda-adapter-codex",
            "PreToolUse",
        )),
        _ => None,
    }
}

fn run_adapters_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let rest = args.get(1..).unwrap_or(&[]);
    if matches!(sub, "help" | "-h" | "--help") {
        println!(
            "edda adapters — inspect and manage external agent adapter integrations\n\
             \n\
             Usage:\n\
             \x20 edda adapters list [--json]\n\
             \x20 edda adapters install <claude|gemini|codex> [--path <file>] --yes\n\
             \x20 edda adapters uninstall <claude|gemini|codex> [--path <file>] --yes"
        );
        return 0;
    }

    match sub {
        "list" => {
            let json_out = rest.iter().any(|a| a == "--json");
            let mut entries = Vec::new();
            for name in ["claude", "gemini", "codex"] {
                if let Some((path, adapter_id, hook_event)) = adapter_default_target(name) {
                    entries.push(serde_json::json!({
                        "agent": name,
                        "adapter_id": adapter_id,
                        "hook_event": hook_event,
                        "config_path": path,
                        "config_exists": path.exists(),
                    }));
                }
            }
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "adapters": entries }))
                        .unwrap_or_default()
                );
            } else {
                for item in &entries {
                    println!(
                        "{:<8} id={:<22} event={:<12} exists={} path={}",
                        item["agent"].as_str().unwrap_or(""),
                        item["adapter_id"].as_str().unwrap_or(""),
                        item["hook_event"].as_str().unwrap_or(""),
                        item["config_exists"].as_bool().unwrap_or(false),
                        item["config_path"].as_str().unwrap_or(""),
                    );
                }
            }
            0
        }
        "install" => {
            let Some(target) = rest.first().map(String::as_str) else {
                eprintln!("edda adapters install: specify <claude|gemini|codex>");
                return 2;
            };
            let Some((default_path, adapter_id, hook_event)) = adapter_default_target(target)
            else {
                eprintln!("edda adapters install: unknown adapter '{target}'");
                return 2;
            };
            let mut path = default_path;
            let mut yes = false;
            let mut i = 1usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--path" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda adapters install: --path requires a file path");
                            return 2;
                        };
                        path = PathBuf::from(val);
                        i += 2;
                    }
                    "--yes" => {
                        yes = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("edda adapters install: unknown flag '{other}'");
                        return 2;
                    }
                }
            }
            let consent = if yes {
                plugin_host::InstallConsent::allow_update()
            } else {
                plugin_host::InstallConsent::denied()
            };
            let hook_command = adapter_hook_command(target);
            let hook_entry = serde_json::json!({
                "matcher": "*",
                "hooks": [{
                    "type": "command",
                    "command": hook_command
                }]
            });
            match plugin_host::install_json_hook_entry(
                &path, adapter_id, hook_event, hook_entry, &consent,
            ) {
                Ok(res) => {
                    println!(
                        "Installed {adapter_id} ({hook_event}) at {} (modified={})",
                        res.target_path.display(),
                        res.modified
                    );
                    0
                }
                Err(err) => {
                    eprintln!("edda adapters install failed: {err}");
                    if matches!(err, plugin_host::InstallError::ConsentRequired) {
                        2
                    } else {
                        1
                    }
                }
            }
        }
        "uninstall" => {
            let Some(target) = rest.first().map(String::as_str) else {
                eprintln!("edda adapters uninstall: specify <claude|gemini|codex>");
                return 2;
            };
            let Some((default_path, adapter_id, hook_event)) = adapter_default_target(target)
            else {
                eprintln!("edda adapters uninstall: unknown adapter '{target}'");
                return 2;
            };
            let mut path = default_path;
            let mut yes = false;
            let mut i = 1usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--path" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda adapters uninstall: --path requires a file path");
                            return 2;
                        };
                        path = PathBuf::from(val);
                        i += 2;
                    }
                    "--yes" => {
                        yes = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("edda adapters uninstall: unknown flag '{other}'");
                        return 2;
                    }
                }
            }
            let consent = if yes {
                plugin_host::InstallConsent::allow_update()
            } else {
                plugin_host::InstallConsent::denied()
            };
            match plugin_host::uninstall_json_hook_entry(&path, adapter_id, hook_event, &consent) {
                Ok(res) => {
                    println!(
                        "Uninstalled {adapter_id} from {} (modified={})",
                        res.target_path.display(),
                        res.modified
                    );
                    0
                }
                Err(err) => {
                    eprintln!("edda adapters uninstall failed: {err}");
                    1
                }
            }
        }
        other => {
            eprintln!("edda adapters: unknown subcommand '{other}' (try 'edda adapters --help')");
            2
        }
    }
}

fn run_sandbox_cli(args: &[String]) -> i32 {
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

fn app_icon() -> Option<Arc<image::RgbaImage>> {
    static ICON: OnceLock<Option<Arc<image::RgbaImage>>> = OnceLock::new();
    ICON.get_or_init(|| {
        const PNG: &[u8] = include_bytes!("../assets/edda.png");
        image::load_from_memory_with_format(PNG, image::ImageFormat::Png)
            .ok()
            .map(|img| Arc::new(img.into_rgba8()))
    })
    .clone()
}

fn validate_workspace_arg(
    config: &EddaConfig,
    name: &str,
    fallback_dir: &std::path::Path,
) -> Result<(), String> {
    workspaces::resolve_workspace_plan(config, name, fallback_dir).map(|_| ())
}

#[cfg(any(target_os = "linux", test))]
fn check_linux_display_env(
    wayland_display: Option<&OsStr>,
    wayland_socket: Option<&OsStr>,
    x11_display: Option<&OsStr>,
    zed_headless: Option<&OsStr>,
) -> Result<(), String> {
    let non_empty = |v: Option<&OsStr>| v.is_some_and(|s| !s.is_empty());
    if non_empty(zed_headless) || non_empty(wayland_display) || non_empty(wayland_socket) {
        return Ok(());
    }
    if non_empty(x11_display) {
        return Err(
            "edda: Wayland display required (WAYLAND_DISPLAY is unset; DISPLAY is set, \
             but the X11 backend is not enabled in this build). \
             Run inside a Wayland session or set ZED_HEADLESS=1 for headless mode."
                .to_owned(),
        );
    }
    Err(
        "edda: Wayland display required (WAYLAND_DISPLAY and WAYLAND_SOCKET are unset). \
         Run inside a Wayland session or set ZED_HEADLESS=1 for headless mode."
            .to_owned(),
    )
}

fn parse_cli_args_from(
    raw_args: Vec<String>,
    load_config: impl FnOnce() -> EddaConfig,
) -> Result<LaunchArgs, i32> {
    if let Some(first) = raw_args.first().map(String::as_str) {
        if first == "ctl" {
            return Err(control::run_ctl_cli(&raw_args[1..]));
        }
        if first == "mcp" {
            return Err(control::run_mcp_stdio(&raw_args[1..]));
        }
        if first == "bench" {
            return Err(bench::run_bench_cli());
        }
        if first == "daemon" {
            return Err(daemon::run_daemon_cli(&raw_args[1..]));
        }
        if first == "plugins" {
            return Err(plugins::run_plugins_cli(&raw_args[1..]));
        }
        if first == "audit" {
            return Err(run_audit_cli(&raw_args[1..]));
        }
        if first == "adapters" {
            return Err(run_adapters_cli(&raw_args[1..]));
        }
        if first == "sandbox" {
            return Err(run_sandbox_cli(&raw_args[1..]));
        }
        if first == "ssh" {
            let mut auto_tmux = true;
            let mut target_parts = Vec::new();
            for arg in &raw_args[1..] {
                if arg == "--plain" || arg == "--no-tmux" {
                    auto_tmux = false;
                } else {
                    target_parts.push(arg.as_str());
                }
            }
            if target_parts.is_empty() {
                eprintln!("edda ssh: specify a destination (e.g. edda ssh user@host)");
                return Err(2);
            }
            let target = target_parts.join(" ");
            let cmd = ui::ssh::build_ssh_command(&target, auto_tmux);
            return Ok(LaunchArgs {
                working_dir: None,
                command: Some(cmd),
                workspace: None,
                profile: None,
            });
        }
        if !first.starts_with('-')
            && let Some(plugin_path) = plugins::find_plugin(first)
        {
            return Ok(LaunchArgs {
                working_dir: None,
                command: Some((
                    plugin_path.to_string_lossy().into_owned(),
                    raw_args[1..].to_vec(),
                )),
                workspace: None,
                profile: None,
            });
        }
    }

    let mut args = raw_args.into_iter();
    let mut out = LaunchArgs::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Edda {} — fast Rust terminal manager (rio-vt + GPUI)\n\n\
                     USAGE:\n  \
                       edda [OPTIONS]\n  \
                       edda ssh [--no-tmux] <TARGET>  Connect via SSH (ControlMaster + optional tmux -CC)\n  \
                       edda ctl <COMMAND>             Control a running Edda window over local Unix socket\n  \
                       edda mcp                       Run stdio MCP server for AI agents\n  \
                       edda bench                     Run terminal throughput & latency micro-benchmarks\n  \
                       edda daemon [status|ls|stop]   Run or manage persistent PTY session daemon\n  \
                       edda plugins [list|validate]   List or validate external plugins\n  \
                       edda audit [stats|list|export] Inspect or export redacted execution audit logs\n  \
                       edda adapters [list|install]   Manage external AI agent adapter hooks\n  \
                       edda sandbox [probe|eval]      Inspect OS sandbox capabilities and policy\n  \
                       edda <plugin> [ARGS...]        Run an external plugin from ~/.config/edda/plugins/\n\n\
                     OPTIONS:\n  \
                       -w, --working-dir <DIR>   Start in the given working directory\n      \
                       --profile <ID>        Open a terminal profile from config.toml\n  \
                       --workspace <NAME>    Open a named workspace from config.toml\n  \
                       -e, --command <CMD...>    Run command instead of default shell (must be last)\n  \
                       -V, --version             Print version\n  \
                       -h, --help                Print help",
                    env!("CARGO_PKG_VERSION")
                );
                return Err(0);
            }
            "-V" | "--version" => {
                println!("edda {}", env!("CARGO_PKG_VERSION"));
                return Err(0);
            }
            "-w" | "--working-dir" => {
                let Some(dir) = args.next() else {
                    eprintln!("edda: {arg} requires a directory path");
                    return Err(2);
                };
                if dir.trim().is_empty() {
                    eprintln!("edda: {arg} requires a non-empty directory path");
                    return Err(2);
                }
                out.working_dir = Some(PathBuf::from(dir));
            }
            s if s.starts_with("--working-dir=") => {
                let dir = &s["--working-dir=".len()..];
                if dir.trim().is_empty() {
                    eprintln!("edda: --working-dir= requires a non-empty directory path");
                    return Err(2);
                }
                out.working_dir = Some(PathBuf::from(dir));
            }
            arg if arg == "--profile" || arg.starts_with("--profile=") => {
                let name = arg
                    .strip_prefix("--profile=")
                    .map(str::to_owned)
                    .or_else(|| args.next());
                let Some(name) = name.filter(|id| profiles::valid_id(id)) else {
                    eprintln!("edda: --profile requires a profile ID");
                    return Err(2);
                };
                out.profile = Some(name);
            }
            "--workspace" => {
                let Some(name) = args.next() else {
                    eprintln!("edda: --workspace requires a workspace name");
                    return Err(2);
                };
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    eprintln!("edda: --workspace requires a non-empty workspace name");
                    return Err(2);
                }
                out.workspace = Some(trimmed.to_owned());
            }
            s if s.starts_with("--workspace=") => {
                let name = s["--workspace=".len()..].trim();
                if name.is_empty() {
                    eprintln!("edda: --workspace= requires a non-empty workspace name");
                    return Err(2);
                }
                out.workspace = Some(name.to_owned());
            }
            "-e" | "--command" => {
                let Some(prog) = args.next() else {
                    eprintln!("edda: {arg} requires a command");
                    return Err(2);
                };
                let rest: Vec<String> = args.collect();
                out.command = Some((prog, rest));
                break;
            }
            other => {
                eprintln!("edda: unknown option '{other}' (try --help)");
                return Err(2);
            }
        }
    }

    if let Some(id) = &out.profile {
        if out.workspace.is_some()
            || out.command.is_some()
            || !load_config().profiles.contains_key(id)
        {
            eprintln!("edda: unknown profile '{id}' or incompatible launch options");
            return Err(2);
        }
    } else if let Some(ws_name) = out.workspace.as_deref() {
        let cfg = load_config();
        let fallback_dir = out
            .working_dir
            .clone()
            .filter(|p| p.is_dir())
            .or_else(|| std::env::current_dir().ok())
            .or_else(platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        if let Err(err) = validate_workspace_arg(&cfg, ws_name, &fallback_dir) {
            eprintln!("edda: {err}");
            return Err(2);
        }
    }

    Ok(out)
}

fn parse_cli_args() -> Result<LaunchArgs, i32> {
    parse_cli_args_from(
        std::env::args().skip(1).collect(),
        EddaConfig::load_existing,
    )
}

enum WindowLaunch {
    Startup(LaunchArgs),
    NewWindow,
}

impl WindowLaunch {
    fn should_restore(&self, config: &EddaConfig) -> bool {
        config.window.restore_session
            && matches!(
                self,
                Self::Startup(LaunchArgs {
                    working_dir: None,
                    command: None,
                    workspace: None,
                    profile: None
                })
            )
    }
}

pub fn open_window(cx: &mut App) {
    open_window_with_args(cx, WindowLaunch::NewWindow, EddaConfig::load_or_create());
}

fn open_window_with_args(cx: &mut App, origin: WindowLaunch, config: EddaConfig) {
    let _ = init_edda_security_runtime(&config);
    #[cfg(any(target_os = "macos", test))]
    if matches!(origin, WindowLaunch::Startup(..)) {
        app::mac_menu::install(config.language, cx);
    }
    let restore_on_open = origin.should_restore(&config);
    let launch = match origin {
        WindowLaunch::Startup(args) => args,
        WindowLaunch::NewWindow => LaunchArgs::default(),
    };
    if restore_on_open && let Some(saved) = session::load_session() {
        let windows = saved.effective_windows();
        if !windows.is_empty() {
            for win in windows {
                open_workspace_window(cx, config.clone(), LaunchArgs::default(), Some(win));
            }
            return;
        }
    }
    open_workspace_window(cx, config, launch, None);
}

fn open_workspace_window(
    cx: &mut App,
    config: EddaConfig,
    launch: LaunchArgs,
    restore: Option<session::SavedWindow>,
) {
    let (win_w, win_h) = config.load_window_size();
    let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);
    let window_background = if config.window.opacity < 1.0 {
        if config.window.blur {
            WindowBackgroundAppearance::Blurred
        } else {
            WindowBackgroundAppearance::Transparent
        }
    } else {
        WindowBackgroundAppearance::Opaque
    };

    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(
                px(config::MIN_WINDOW_WIDTH),
                px(config::MIN_WINDOW_HEIGHT),
            )),
            // Only our empty spacer starts a window drag. AppKit must leave tabs alone.
            app_owns_titlebar_drag: cfg!(target_os = "macos"),
            window_decorations: Some(WindowDecorations::Client),
            titlebar: Some(TitlebarOptions {
                title: Some("Edda".into()),
                appears_transparent: true,
                #[cfg(target_os = "macos")]
                traffic_light_position: Some(gpui::point(px(12.0), px(15.0))),
                #[cfg(not(target_os = "macos"))]
                traffic_light_position: None,
            }),
            window_background,
            icon: app_icon(),
            app_id: Some("edda".to_owned()),
            ..Default::default()
        },
        move |window, cx| {
            let app = cx.new(|cx| {
                let app = EddaApp::new(config, launch, restore, window, cx);
                app.watch_keyboard_focus(window, cx);
                app
            });
            let app_for_close = app.clone();
            window.on_window_should_close(cx, move |window, cx| {
                app_for_close.update(cx, |this, cx| this.prepare_window_close(window, cx))
            });
            let focus = app.read(cx).focus_handle();
            window.focus(&focus, cx);
            app
        },
    )
    .expect("failed to open Edda window");

    // Respect a switch to another application while the window was opening.
    cx.activate(false);
}

pub(crate) fn build_fs_policy_for_config(
    config: &EddaConfig,
    host_cfg: &plugin_host::HostAppConfig,
) -> edda::fs_mediation::FsPolicyConfig {
    let mut allowed_roots = Vec::new();
    for ws in config.workspaces.values() {
        if let Some(root) = ws.root.as_deref().filter(|s| !s.trim().is_empty()) {
            allowed_roots.push(PathBuf::from(root));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        allowed_roots.push(cwd);
    }
    edda::fs_mediation::FsPolicyConfig {
        allowed_roots,
        host_config_dirs: vec![host_cfg.config_dir.clone()],
        host_data_dirs: vec![host_cfg.data_root.clone(), host_cfg.runtime_dir.clone()],
        ..edda::fs_mediation::FsPolicyConfig::default()
    }
}

pub(crate) fn init_edda_security_runtime(
    config: &EddaConfig,
) -> Option<Arc<edda::security_runtime::ProductionSecurityRuntime>> {
    let host_cfg = plugin_host::HostAppConfig::edda_default();
    let audit_cfg = EddaApp::build_audit_config(&config.security.audit, &host_cfg);
    let fs_policy = build_fs_policy_for_config(config, &host_cfg);
    let secret_store: Arc<dyn edda::credential_broker::SecretStoreBackend> =
        Arc::new(crate::credential_broker::KeyringSecretStore::new());
    edda::security_runtime::init_or_get_security_runtime(
        host_cfg,
        audit_cfg,
        fs_policy,
        secret_store,
    )
    .ok()
}

pub(crate) fn shutdown_edda_security_runtime() {
    crate::app::stop_supervision_drainer();
    if let Some(rt) = edda::security_runtime::global_security_runtime() {
        let _ = rt
            .process_supervisor
            .terminate_all_local_trees(std::time::Duration::from_millis(500));
        plugin_host::stop_adapter_bridge_for_runtime(&rt);
        rt.shutdown();
    }
}

fn main() {
    let launch = match parse_cli_args() {
        Ok(args) => args,
        Err(code) => std::process::exit(code),
    };

    #[cfg(target_os = "linux")]
    if let Err(err) = check_linux_display_env(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        std::env::var_os("WAYLAND_SOCKET").as_deref(),
        std::env::var_os("DISPLAY").as_deref(),
        std::env::var_os("ZED_HEADLESS").as_deref(),
    ) {
        eprintln!("{err}");
        std::process::exit(1);
    }

    // Discover consented policy hooks before any window can launch a PTY.
    // Plugin activation itself stays lazy and off the UI thread.
    let startup_config = EddaConfig::load_or_create();
    plugin_host::global_plugin_host().reload(plugins::build_plugin_host_config(&startup_config));
    gpu::prefer_integrated_vulkan_icd();
    gpui_platform::application().run(move |cx| {
        cx.on_app_quit(|_cx| {
            shutdown_edda_security_runtime();
            plugin_host::shutdown_global_host();
            async {}
        })
        .detach();
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        open_window_with_args(
            cx,
            WindowLaunch::Startup(launch.clone()),
            startup_config.clone(),
        );
    });
    shutdown_edda_security_runtime();
    plugin_host::shutdown_global_host();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_launches_only_known_profiles() {
        let config = || toml::from_str::<EddaConfig>("[profiles.demo]").unwrap();
        for args in [vec!["--profile", "demo"], vec!["--profile=demo"]] {
            let launch =
                parse_cli_args_from(args.into_iter().map(String::from).collect(), config).unwrap();
            assert_eq!(launch.profile.as_deref(), Some("demo"));
        }
        for args in [
            vec!["--profile"],
            vec!["--profile=x"],
            vec!["--profile=demo", "--workspace", "w"],
            vec!["--profile=demo", "-e", "bash"],
        ] {
            assert!(
                parse_cli_args_from(args.into_iter().map(String::from).collect(), config).is_err()
            );
        }
    }

    fn test_config_with_workspace() -> EddaConfig {
        toml::from_str(
            r#"
[workspaces.api]
[[workspaces.api.tabs]]
title = "Server"
"#,
        )
        .expect("valid test config")
    }

    #[test]
    fn only_plain_startup_can_restore_saved_tabs() {
        let mut config = test_config_with_workspace();
        let startup = WindowLaunch::Startup(LaunchArgs::default());
        assert!(!startup.should_restore(&config));
        config.window.restore_session = true;
        assert!(startup.should_restore(&config));
        assert!(!WindowLaunch::NewWindow.should_restore(&config));
        for args in [
            LaunchArgs {
                working_dir: Some("/".into()),
                ..Default::default()
            },
            LaunchArgs {
                command: Some(("sh".into(), vec![])),
                ..Default::default()
            },
            LaunchArgs {
                workspace: Some("api".into()),
                ..Default::default()
            },
        ] {
            assert!(!WindowLaunch::Startup(args).should_restore(&config));
        }
    }

    #[test]
    fn parses_and_validates_workspace_cli_flags() {
        let ok1 = parse_cli_args_from(
            vec!["--workspace".to_owned(), "api".to_owned()],
            test_config_with_workspace,
        )
        .expect("--workspace api should pass");
        assert_eq!(ok1.workspace.as_deref(), Some("api"));

        let ok2 = parse_cli_args_from(
            vec!["--workspace=api".to_owned()],
            test_config_with_workspace,
        )
        .expect("--workspace=api should pass");
        assert_eq!(ok2.workspace.as_deref(), Some("api"));

        assert_eq!(
            parse_cli_args_from(vec!["--workspace".to_owned()], test_config_with_workspace)
                .unwrap_err(),
            2
        );
        assert_eq!(
            parse_cli_args_from(vec!["--workspace=".to_owned()], test_config_with_workspace)
                .unwrap_err(),
            2
        );
        assert_eq!(
            parse_cli_args_from(
                vec!["--workspace".to_owned(), "missing".to_owned()],
                test_config_with_workspace,
            )
            .unwrap_err(),
            2
        );
    }

    #[test]
    fn embedded_app_icon_decodes_cleanly() {
        let icon = app_icon().expect("assets/edda.png should decode");
        assert!(icon.width() > 0 && icon.height() > 0);
    }

    #[test]
    fn linux_display_env_gate_requires_wayland_or_headless() {
        fn os(v: &str) -> Option<&OsStr> {
            Some(OsStr::new(v))
        }
        assert!(check_linux_display_env(os("wayland-0"), None, None, None).is_ok());
        assert!(check_linux_display_env(None, os("3"), None, None).is_ok());
        assert!(check_linux_display_env(None, None, None, os("1")).is_ok());
        assert!(check_linux_display_env(None, None, os(":0"), os("1")).is_ok());

        let x11_only = check_linux_display_env(None, None, os(":0"), None).unwrap_err();
        assert!(x11_only.contains("WAYLAND_DISPLAY") && x11_only.contains("DISPLAY"));

        let none = check_linux_display_env(Some(OsStr::new("")), None, None, Some(OsStr::new("")))
            .unwrap_err();
        assert!(none.contains("ZED_HEADLESS=1"));
    }

    #[test]
    fn empty_working_dir_and_missing_profile_do_not_create_config() {
        let root = std::env::temp_dir().join(format!("edda-main-cli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cfg_path = root.join("config.toml");

        assert_eq!(
            parse_cli_args_from(vec!["--working-dir=".to_owned()], || {
                EddaConfig::load_existing_at(&cfg_path)
            })
            .unwrap_err(),
            2
        );
        assert_eq!(
            parse_cli_args_from(vec!["-w".to_owned(), "  ".to_owned()], || {
                EddaConfig::load_existing_at(&cfg_path)
            })
            .unwrap_err(),
            2
        );
        assert_eq!(
            parse_cli_args_from(vec!["--profile=missing".to_owned()], || {
                EddaConfig::load_existing_at(&cfg_path)
            })
            .unwrap_err(),
            2
        );
        assert!(!cfg_path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_dispatches_plugins_subcommand() {
        assert_eq!(
            parse_cli_args_from(
                vec!["plugins".to_owned(), "--help".to_owned()],
                EddaConfig::default
            )
            .unwrap_err(),
            0
        );
        assert_eq!(
            parse_cli_args_from(
                vec!["plugins".to_owned(), "badcmd".to_owned()],
                EddaConfig::default
            )
            .unwrap_err(),
            2
        );
    }

    #[test]
    fn cli_dispatches_audit_adapters_sandbox_subcommands() {
        for sub in ["audit", "adapters", "sandbox"] {
            assert_eq!(
                parse_cli_args_from(
                    vec![sub.to_owned(), "--help".to_owned()],
                    EddaConfig::default
                )
                .unwrap_err(),
                0,
                "{sub} --help should exit 0"
            );
            assert_eq!(
                parse_cli_args_from(
                    vec![sub.to_owned(), "unknown-subcmd".to_owned()],
                    EddaConfig::default
                )
                .unwrap_err(),
                2,
                "{sub} unknown-subcmd should exit 2"
            );
        }
        assert_eq!(
            parse_cli_args_from(
                vec![
                    "sandbox".to_owned(),
                    "probe".to_owned(),
                    "--json".to_owned()
                ],
                EddaConfig::default
            )
            .unwrap_err(),
            0
        );
        assert_eq!(
            parse_cli_args_from(
                vec![
                    "sandbox".to_owned(),
                    "eval".to_owned(),
                    "--level".to_owned(),
                    "strict".to_owned(),
                    "--json".to_owned()
                ],
                EddaConfig::default
            )
            .unwrap_err(),
            0
        );

        let dir = std::env::temp_dir().join(format!("edda-m6-adapters-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("claude-settings.json");
        let cfg_str = cfg.to_string_lossy().into_owned();
        // Without --yes, adapters install must fail closed (consent required, exit 2).
        assert_eq!(
            parse_cli_args_from(
                vec![
                    "adapters".to_owned(),
                    "install".to_owned(),
                    "claude".to_owned(),
                    "--path".to_owned(),
                    cfg_str.clone(),
                ],
                EddaConfig::default
            )
            .unwrap_err(),
            2
        );
        // With --yes, installs atomically and --yes uninstall cleans it up.
        assert_eq!(
            parse_cli_args_from(
                vec![
                    "adapters".to_owned(),
                    "install".to_owned(),
                    "claude".to_owned(),
                    "--path".to_owned(),
                    cfg_str.clone(),
                    "--yes".to_owned(),
                ],
                EddaConfig::default
            )
            .unwrap_err(),
            0
        );
        assert!(cfg.exists());
        let raw_installed = std::fs::read_to_string(&cfg).unwrap();
        assert!(
            raw_installed.contains("edda-adapter-claude-code") && raw_installed.contains(" hook"),
            "installed adapter hook must point to edda-adapter-claude-code hook, got: {raw_installed}"
        );
        assert!(
            !raw_installed.contains("edda ctl describe"),
            "installed adapter hook must NOT invoke edda ctl describe"
        );
        assert!(adapter_hook_command("gemini").contains("edda-adapter-gemini-cli hook"));
        assert!(adapter_hook_command("codex").contains("edda-adapter-codex hook"));
        assert_eq!(
            parse_cli_args_from(
                vec![
                    "adapters".to_owned(),
                    "uninstall".to_owned(),
                    "claude".to_owned(),
                    "--path".to_owned(),
                    cfg_str,
                    "--yes".to_owned(),
                ],
                EddaConfig::default
            )
            .unwrap_err(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
