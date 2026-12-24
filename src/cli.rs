use edda::{audit, execution, plugin_host, sandbox};
use edda_ui::{EddaConfig, LaunchArgs, validate_workspace_arg};
use std::path::PathBuf;
mod diagnostics;
use diagnostics::{run_audit_cli, run_sandbox_cli};
#[cfg(any(target_os = "linux", test))]
use std::ffi::OsStr;

#[cfg(any(target_os = "linux", test))]
pub(super) fn check_linux_display_env(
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

fn run_subcommand(name: &str, args: &[String]) -> Option<i32> {
    Some(match name {
        "coord" => edda_control::run_coord_cli(args),
        "ctl" => edda_control::run_ctl_cli(args),
        "mcp" => edda_control::run_mcp_stdio(args),
        "bench" => edda_ui::run_bench_cli(),
        "daemon" => edda_daemon::run_daemon_cli(args, || {
            EddaConfig::load_existing().security.audit.enabled.then(|| {
                plugin_host::HostAppConfig::edda_default()
                    .audit_dir()
                    .join("daemon")
            })
        }),
        "plugins" => edda_ui::run_plugins_cli(args),
        "audit" => run_audit_cli(args),
        "agents" => edda_agents::run_agents_cli(args),
        "adapters" => edda_agents::run_cli(args),
        "sandbox" => run_sandbox_cli(args),
        _ => return None,
    })
}

fn parse_cli_args_from(
    raw_args: Vec<String>,
    load_config: impl FnOnce() -> EddaConfig,
) -> Result<LaunchArgs, i32> {
    if let Some(first) = raw_args.first().map(String::as_str) {
        if let Some(code) = run_subcommand(first, &raw_args[1..]) {
            return Err(code);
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
            let cmd = edda_ui::build_ssh_command(&target, auto_tmux);
            return Ok(LaunchArgs {
                working_dir: None,
                command: Some(cmd),
                workspace: None,
                profile: None,
            });
        }
        if !first.starts_with('-')
            && let Some(plugin_path) = edda_ui::find_plugin(first)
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
                       edda coord                     Coordinate authenticated agents (see edda coord help)\n  \
                       edda mcp                       Run stdio MCP server for AI agents\n  \
                       edda bench                     Run terminal throughput & latency micro-benchmarks\n  \
                       edda daemon [status|ls|stop]   Run or manage persistent PTY session daemon\n  \
                       edda plugins [list|validate]   List or validate external plugins\n  \
                       edda audit [stats|list|export] Inspect or export redacted execution audit logs\n  \
                       edda agents [status|setup]     Install Edda MCP + edda-tieline skill for AI harnesses\n  \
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
                let Some(name) = name.filter(|id| edda_ui::valid_profile_id(id)) else {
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
            .or_else(edda_platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        if let Err(err) = validate_workspace_arg(&cfg, ws_name, &fallback_dir) {
            eprintln!("edda: {err}");
            return Err(2);
        }
    }

    Ok(out)
}

pub(super) fn parse_cli_args() -> Result<LaunchArgs, i32> {
    parse_cli_args_from(
        std::env::args().skip(1).collect(),
        EddaConfig::load_existing,
    )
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
        assert!(!cfg.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
