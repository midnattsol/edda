//! Edda — fast, native-feeling Rust terminal manager built on `rio-vt` and GPUI.

mod app;
mod bench;
mod config;
mod control;
mod gpu;
mod history;
mod keys;
mod llm;
mod pane;
mod platform;
mod pty;
mod selection;
mod session;
mod theme;
mod tmux;
mod ui;

use std::path::PathBuf;

use gpui::{
    App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions, px,
    size,
};

use crate::app::{EddaApp, LaunchArgs};
use crate::config::EddaConfig;

fn parse_cli_args() -> Result<LaunchArgs, i32> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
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
                eprintln!("edda ssh: indica un destino (ej: edda ssh usuario@servidor)");
                return Err(2);
            }
            let target = target_parts.join(" ");
            let cmd = ui::ssh::build_ssh_command(&target, auto_tmux);
            return Ok(LaunchArgs {
                working_dir: None,
                command: Some(cmd),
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
                       edda bench                     Run terminal throughput & latency micro-benchmarks\n\n\
                     OPTIONS:\n  \
                       -w, --working-dir <DIR>   Start in the given working directory\n  \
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
                out.working_dir = Some(PathBuf::from(dir));
            }
            s if s.starts_with("--working-dir=") => {
                let dir = &s["--working-dir=".len()..];
                if !dir.is_empty() {
                    out.working_dir = Some(PathBuf::from(dir));
                }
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

    Ok(out)
}

/// Opens a new Edda terminal window using default launch args.
pub fn open_window(cx: &mut App) {
    open_window_with_args(cx, LaunchArgs::default());
}

/// Opens a new Edda terminal window with optional CLI `--working-dir` / `--command`.
pub fn open_window_with_args(cx: &mut App, launch: LaunchArgs) {
    let config = EddaConfig::load_or_create();
    let (win_w, win_h) = config.load_window_size();
    let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);

    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_decorations: Some(WindowDecorations::Client),
            titlebar: Some(TitlebarOptions {
                title: Some("Edda".into()),
                appears_transparent: true,
                #[cfg(target_os = "macos")]
                traffic_light_position: Some(gpui::point(px(12.0), px(12.0))),
                #[cfg(not(target_os = "macos"))]
                traffic_light_position: None,
            }),
            app_id: Some("edda".to_owned()),
            ..Default::default()
        },
        move |window, cx| {
            let app = cx.new(|cx| EddaApp::new(config, launch, cx));
            let app_for_close = app.clone();
            window.on_window_should_close(cx, move |window, cx| {
                let sz = window.viewport_size();
                EddaConfig::save_window_size(f32::from(sz.width), f32::from(sz.height));
                app_for_close.read(cx).save_workspace_session();
                true
            });
            let focus = app.read(cx).focus_handle();
            window.focus(&focus, cx);
            app
        },
    )
    .expect("failed to open Edda window");

    cx.activate(true);
}

fn main() {
    let launch = match parse_cli_args() {
        Ok(args) => args,
        Err(code) => std::process::exit(code),
    };

    gpu::prefer_integrated_vulkan_icd();
    gpui_platform::application().run(move |cx| {
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        open_window_with_args(cx, launch.clone());
    });
}
