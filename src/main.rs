//! Edda — fast, native-feeling Rust terminal manager built on `rio-vt` and GPUI.

mod app;
mod bench;
mod config;
mod control;
mod daemon;
mod gpu;
mod history;
mod i18n;
mod keys;
mod llm;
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
    open_window_with_args(cx, WindowLaunch::NewWindow);
}

fn open_window_with_args(cx: &mut App, origin: WindowLaunch) {
    let config = EddaConfig::load_or_create();
    #[cfg(any(target_os = "macos", test))]
    if matches!(origin, WindowLaunch::Startup(_)) {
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

    gpu::prefer_integrated_vulkan_icd();
    gpui_platform::application().run(move |cx| {
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        open_window_with_args(cx, WindowLaunch::Startup(launch.clone()));
    });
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
}
