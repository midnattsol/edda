//! GPUI window lifecycle, desktop application state and rendering for Edda.

use edda::{llm, plugin_host, policy, protection};

use edda_agents as adapter_config;
use edda_control as control;
use edda_daemon as daemon;
use edda_platform::{self as platform, gpu, wsl};
use edda_terminal_core::{pane, pty, selection, tmux};

mod app;
mod bench;
mod config;
mod credential_broker;
mod history;
mod i18n;
mod keys;
mod plugins;
mod profiles;
mod session;
mod ssh_transfer;
mod theme;
mod ui;
mod update;
mod workspaces;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use gpui::{
    App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions, px,
    size,
};

use crate::app::EddaApp;
pub use crate::app::LaunchArgs;
pub use crate::config::EddaConfig;
pub use bench::run_bench_cli;
pub use plugins::{find_plugin, run_plugins_cli};
pub use profiles::valid_id as valid_profile_id;
pub use ui::ssh::build_ssh_command;

pub fn validate_workspace_arg(
    config: &EddaConfig,
    name: &str,
    fallback_dir: &std::path::Path,
) -> Result<(), String> {
    workspaces::resolve_workspace_plan(config, name, fallback_dir).map(|_| ())
}

static ICON: OnceLock<Option<Arc<image::RgbaImage>>> = OnceLock::new();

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
    let window_background = config.window.background_appearance();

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
            icon: ICON.get().cloned().flatten(),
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
        protected_files: edda_agents::protected_config_files(),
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

/// Start GPUI after the executable has handled non-graphical commands.
pub fn run(launch: LaunchArgs, icon: Option<image::RgbaImage>) {
    ICON.get_or_init(|| icon.map(Arc::new));

    // Discover consented policy hooks before any window can launch a PTY.
    // Plugin activation itself stays lazy and off the UI thread.
    let startup_config = EddaConfig::load_or_create();
    plugin_host::global_plugin_host().reload(plugins::build_plugin_host_config(&startup_config));
    gpu::prefer_integrated_vulkan_icd();
    #[cfg(target_os = "linux")]
    let application = gpui::Application::with_platform(gpui_linux::current_platform(false));
    #[cfg(not(target_os = "linux"))]
    let application = gpui_platform::application();
    application.run(move |cx| {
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
    fn only_plain_startup_can_restore_saved_tabs() {
        let mut config = EddaConfig::default();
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
}
