//! Spawning real PTY-backed sessions and virtual tmux-backed sessions.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use edda_daemon::pty::spawn_sandboxed_pty_pair;
#[cfg(test)]
use portable_pty::CommandBuilder;
use portable_pty::PtySize;
use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::event::WindowId;
use rio_vt::performer::handler::Processor;

use super::reader::{TmuxFilter, feed_osc};

use super::extract::{make_crosswords_size, normalize_size};
use super::listener::EddaEventListener;
use super::osc133::{Osc133State, OscStreamScanner};
use super::radar::SyncTiming;
use super::session::PtySession;
use super::shell_integration::{
    ShellTransport, prepare_shell_launch, resolve_shell_capability_matrix,
    shell_capability_matrix_for_program,
};

pub(super) fn resolve_shell_spec(shell_override: Option<&str>) -> String {
    shell_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(edda_platform::default_shell)
}

#[cfg(test)]
pub(super) fn configure_spawn_env_with_vk_guard(
    cmd: &mut CommandBuilder,
    cwd: &Path,
    si_env: &[(String, String)],
    extra_env: &[(&str, &str)],
    remove_vk_driver_files: bool,
) {
    cmd.cwd(cwd);
    cmd.env_remove("EDDA_PROFILE");
    cmd.env_remove("EDDA_PROFILE_INIT");
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("TERM_PROGRAM", "edda");
    if remove_vk_driver_files {
        cmd.env_remove("VK_DRIVER_FILES");
    }
    for (k, v) in si_env {
        cmd.env(k, v);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
}

pub fn build_pty_env_and_scrubs(
    si_env: &[(String, String)],
    extra_env: &[(&str, &str)],
    launch_plan: &edda_exec_runtime::sandbox::SandboxLaunchPlan,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut envs = vec![
        ("TERM".to_owned(), "xterm-256color".to_owned()),
        ("COLORTERM".to_owned(), "truecolor".to_owned()),
        ("TERM_PROGRAM".to_owned(), "edda".to_owned()),
    ];
    for (k, v) in si_env {
        envs.push((k.clone(), v.clone()));
    }
    for &(k, v) in extra_env {
        envs.push((k.to_owned(), v.to_owned()));
    }
    for (k, v) in &launch_plan.extra_env {
        envs.push((k.clone(), v.clone()));
    }

    let has_explicit_key = |target: &str| {
        si_env.iter().any(|(k, _)| k == target)
            || extra_env.iter().any(|&(k, _)| k == target)
            || launch_plan.extra_env.contains_key(target)
    };

    let mut scrubs = Vec::with_capacity(
        3 + edda_exec_runtime::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS.len()
            + launch_plan.scrub_env_keys.len(),
    );
    if !has_explicit_key("EDDA_PROFILE") {
        scrubs.push("EDDA_PROFILE".to_owned());
    }
    if !has_explicit_key("EDDA_PROFILE_INIT") {
        scrubs.push("EDDA_PROFILE_INIT".to_owned());
    }
    if edda_platform::gpu::edda_set_vk_driver_files() && !has_explicit_key("VK_DRIVER_FILES") {
        scrubs.push("VK_DRIVER_FILES".to_owned());
    }
    if !launch_plan.target.allows_adapter_bridge_env() {
        for key in edda_exec_runtime::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS {
            if !scrubs.iter().any(|existing| existing == key) {
                scrubs.push((*key).to_owned());
            }
        }
    }
    for key in &launch_plan.scrub_env_keys {
        if !scrubs.iter().any(|existing| existing == key) {
            scrubs.push(key.clone());
        }
    }
    envs.retain(|(k, _)| {
        let blocked_adapter = !launch_plan.target.allows_adapter_bridge_env()
            && edda_exec_runtime::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .iter()
                .any(|scrub| k.eq_ignore_ascii_case(scrub));
        let blocked_plan = launch_plan
            .scrub_env_keys
            .iter()
            .any(|scrub| k.eq_ignore_ascii_case(scrub));
        !blocked_adapter && !blocked_plan
    });
    (envs, scrubs)
}

struct ChildCleanupGuard {
    child: Option<Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>>,
}

impl ChildCleanupGuard {
    fn new(child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>) -> Self {
        Self { child: Some(child) }
    }

    fn disarm(&mut self) {
        self.child = None;
    }
}

impl Drop for ChildCleanupGuard {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            super::session::terminate_and_reap(&child);
        }
    }
}

fn post_spawn_with_guard<T>(
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    setup: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = ChildCleanupGuard::new(child);
    let result = setup()?;
    guard.disarm();
    Ok(result)
}

fn apply_late_wsl_reevaluation(
    launch_plan: &mut edda_exec_runtime::sandbox::SandboxLaunchPlan,
    is_wsl: bool,
) -> Result<(), String> {
    if is_wsl && !launch_plan.policy.target_is_wsl_guest {
        launch_plan.policy.target_is_wsl_guest = true;
        let sandbox = edda_exec_runtime::sandbox::ExecutionSandbox::new("edda");
        let re_eval = sandbox.evaluate_policy(&launch_plan.policy);
        if launch_plan.policy.level == edda_exec_runtime::sandbox::SandboxLevel::Strict
            && !re_eval.can_launch
        {
            let reasons = if re_eval.missing_requirements.is_empty() {
                "wsl_guest_isolation_unsupported".to_owned()
            } else {
                re_eval.missing_requirements.join(", ")
            };
            return Err(format!(
                "strict sandbox launch refused for WSL guest {:?}: {reasons}",
                launch_plan.target
            ));
        }
        launch_plan.plan = re_eval;
    }
    Ok(())
}

#[cfg(test)]
static LOCAL_PTY_SEQ: AtomicU64 = AtomicU64::new(1);

impl PtySession {
    #[cfg(test)]
    pub fn spawn_with_shell_integration(
        cwd: &Path,
        size: crate::pty::TerminalSize,
        scrollback_lines: usize,
        options: crate::pty::ShellOptions<'_>,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let target = edda_exec_runtime::sandbox::LaunchTarget::UserShell;
        let policy = edda_exec_runtime::sandbox::SandboxPolicy {
            level: edda_exec_runtime::sandbox::SandboxLevel::Off,
            ..edda_exec_runtime::sandbox::SandboxPolicy::default()
        };
        let seq = LOCAL_PTY_SEQ.fetch_add(1, Ordering::Relaxed);
        let sid = edda_security_core::execution::ExecutionSessionId::new(format!(
            "pty-{}-{seq}",
            std::process::id()
        ));
        let launch_plan = edda_exec_runtime::sandbox::ExecutionSandbox::new("edda")
            .prepare_launch_plan(sid, target, policy)
            .map_err(|e| format!("prepare default PTY sandbox plan failed: {e}"))?;
        Self::spawn_with_sandbox(cwd, size, scrollback_lines, options, &launch_plan, wake_tx)
    }

    pub fn spawn_with_sandbox(
        cwd: &Path,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        crate::pty::ShellOptions {
            shell_override,
            command,
            extra_env,
            shell_integration,
            wsl_cwd,
        }: crate::pty::ShellOptions<'_>,
        launch_plan: &edda_exec_runtime::sandbox::SandboxLaunchPlan,
        events: impl Into<crate::pty::PtyEvents>,
    ) -> Result<Self, String> {
        let crate::pty::PtyEvents { wake_tx, palette } = events.into();
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let (program, mut cmd_args, si_env): (String, Vec<String>, Vec<(String, String)>) =
            match command {
                Some((prog, args)) => (prog.to_owned(), args.to_vec(), Vec::new()),
                None => {
                    let shell = resolve_shell_spec(shell_override);
                    let (shell_prog, shell_args) = edda_platform::wsl::parse_shell_spec(&shell);
                    if shell_args.is_empty() {
                        let plan = prepare_shell_launch(
                            &shell_prog,
                            shell_integration,
                            edda_platform::cache_dir().as_deref(),
                        );
                        (plan.program, plan.args, plan.extra_env)
                    } else {
                        (shell_prog, shell_args, Vec::new())
                    }
                }
            };

        edda_platform::wsl::append_wsl_cd_arg(&program, &mut cmd_args, wsl_cwd);
        let wsl_distro = if edda_platform::wsl::is_wsl_executable(&program) {
            edda_platform::wsl::extract_wsl_distro(&program, &cmd_args)
                .or_else(|| edda_platform::wsl::wsl_distros().first().cloned())
        } else {
            None
        };

        let title = wsl_distro.clone().unwrap_or_else(|| {
            Path::new(&program)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("shell")
                .to_owned()
        });

        let mut effective_launch_plan = launch_plan.clone();
        apply_late_wsl_reevaluation(
            &mut effective_launch_plan,
            wsl_distro.is_some() || edda_platform::wsl::is_wsl_executable(&program),
        )?;
        if !si_env.is_empty()
            && effective_launch_plan.policy.include_system_read_paths
            && effective_launch_plan.policy.level
                >= edda_exec_runtime::sandbox::SandboxLevel::Restricted
            && let Some(cache_dir) = edda_platform::cache_dir()
        {
            let si_dir = cache_dir.join("edda").join("shell-integration");
            if si_dir.exists()
                && !effective_launch_plan
                    .policy
                    .readable_paths
                    .contains(&si_dir)
            {
                effective_launch_plan.policy.readable_paths.push(si_dir);
            }
        }

        let (env_pairs, scrub_keys) =
            build_pty_env_and_scrubs(&si_env, extra_env, &effective_launch_plan);
        let (master_pty, child, applied_report) = spawn_sandboxed_pty_pair(
            &program,
            &cmd_args,
            Some(cwd),
            &env_pairs,
            &scrub_keys,
            PtySize {
                rows,
                cols,
                pixel_width: width_px,
                pixel_height: height_px,
            },
            &effective_launch_plan,
        )?;
        let shell_pid = child.process_id();
        let child = Arc::new(Mutex::new(child));
        let reader_child = Arc::clone(&child);
        let setup_child = Arc::clone(&child);
        let direct_command = command.is_some()
            && !extra_env.iter().any(|(k, _)| {
                *k == "EDDA_PROFILE_INIT"
                    || (*k == "EDDA_PROFILE" && edda_platform::wsl::is_wsl_executable(&program))
            });
        let is_ssh_cmd = Path::new(&program)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("ssh") || n.eq_ignore_ascii_case("ssh.exe"));
        let shell_capability = shell_capability_matrix_for_program(
            &program,
            shell_integration,
            is_ssh_cmd,
            false,
            wsl_distro.as_deref(),
        );
        let sandbox_meta = Arc::new(Mutex::new(super::session::PtySandboxMetadata {
            session_id: Some(effective_launch_plan.session_id.clone()),
            sandbox_report: Some(applied_report),
            process_registration: None,
            coverage_registry: None,
        }));

        post_spawn_with_guard(setup_child, move || {
            let mut reader = master_pty
                .try_clone_reader()
                .map_err(|e| format!("clone pty reader failed: {e}"))?;
            let sink = master_pty
                .take_writer()
                .map_err(|e| format!("take pty writer failed: {e}"))?;
            let master = Arc::new(Mutex::new(master_pty));
            let writer =
                super::writer::PtyWriter::for_master(sink, Some(wake_tx.clone()), &master)?;

            let dirty = Arc::new(AtomicBool::new(true));
            let bell = Arc::new(AtomicBool::new(false));
            let osc52_clipboard = Arc::new(Mutex::new(None));
            let exited = Arc::new(AtomicBool::new(false));
            let timing = Arc::new(Mutex::new(SyncTiming::default()));
            let osc133 = Arc::new(Mutex::new(Osc133State::with_capability(shell_capability)));
            let progress = Arc::new(Mutex::new(None));
            let osc7 = Arc::new(Mutex::new(None));
            let local_host = edda_platform::local_hostname();
            let tmux_events = Arc::new(Mutex::new(Vec::new()));
            let has_tmux_events = Arc::new(AtomicBool::new(false));
            let textures = Arc::new(Mutex::new(HashMap::new()));
            let retired_textures = Arc::new(Mutex::new(Vec::new()));
            let has_retired_textures = Arc::new(AtomicBool::new(false));
            let history_epoch = Arc::new(AtomicU64::new(0));

            let listener = EddaEventListener {
                device: crate::pty::device::Device::new(palette, cols, rows, width_px, height_px),
                writer: writer.clone(),
                textures: Arc::clone(&textures),
                retired_textures: Arc::clone(&retired_textures),
                has_retired_textures: Arc::clone(&has_retired_textures),
                dirty: Arc::clone(&dirty),
                bell: Arc::clone(&bell),
                replaying: Arc::new(AtomicBool::new(false)),
                osc52_clipboard: Arc::clone(&osc52_clipboard),
                wake_tx: wake_tx.clone(),
                pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
                pending_graphics: Arc::new(Mutex::new(Vec::new())),
            };
            let listener_bg = listener.clone();
            let listener_session = listener.clone();

            let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
            let cw = Crosswords::new(
                cw_size,
                CursorShape::Block,
                listener,
                WindowId::from(0),
                0,
                scrollback_lines,
            );
            let cached_mode = Arc::new(AtomicU32::new(cw.mode().bits()));
            let term = Arc::new(Mutex::new(cw));

            let term_bg = Arc::clone(&term);
            let cached_mode_bg = Arc::clone(&cached_mode);
            let history_epoch_bg = Arc::clone(&history_epoch);
            let dirty_bg = Arc::clone(&dirty);
            let exited_bg = Arc::clone(&exited);
            let timing_bg = Arc::clone(&timing);
            let osc133_bg = Arc::clone(&osc133);
            let progress_bg = Arc::clone(&progress);
            let osc7_bg = Arc::clone(&osc7);
            let local_host_bg = local_host.clone();
            let tmux_bg = Arc::clone(&tmux_events);
            let has_tmux_bg = Arc::clone(&has_tmux_events);
            let wake_bg = wake_tx.clone();

            thread::Builder::new()
                .name("edda-pty-reader".to_owned())
                .spawn(move || {
                    let mut parser = Processor::default();
                    let mut osc_scanner = OscStreamScanner::default();
                    let mut tmux_filter = TmuxFilter::default();
                    let mut buf = [0u8; 32 * 1024];
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let bytes_slice =
                                    tmux_filter.filter(&buf[..n], &tmux_bg, &has_tmux_bg, &wake_bg);
                                if !bytes_slice.is_empty() {
                                    let osc_fed = feed_osc(
                                        &mut osc_scanner,
                                        bytes_slice,
                                        &osc133_bg,
                                        &progress_bg,
                                        &osc7_bg,
                                        local_host_bg.as_deref(),
                                    );
                                    let new_burst = super::reader::advance_terminal(
                                        &term_bg,
                                        &mut parser,
                                        bytes_slice,
                                        &history_epoch_bg,
                                        &cached_mode_bg,
                                        &timing_bg,
                                    );
                                    listener_bg.flush_deferred();
                                    if !dirty_bg.swap(true, Ordering::AcqRel)
                                        || new_burst
                                        || osc_fed
                                    {
                                        let _ = wake_bg.try_send(());
                                    }
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                    exited_bg.store(true, Ordering::Release);
                    dirty_bg.store(true, Ordering::Release);
                    let _ = wake_bg.try_send(());
                    // EOF can precede exit. Release the lock between probes so closing
                    // a pane can still terminate a child that closed its terminal.
                    while reader_child
                        .lock()
                        .is_ok_and(|mut c| matches!(c.try_wait(), Ok(None)))
                    {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                })
                .map_err(|e| format!("spawn reader thread failed: {e}"))?;

            Ok(Self {
                title,
                term,
                listener: listener_session,
                cached_mode,
                history_epoch,
                textures,
                retired_textures,
                has_retired_textures,
                dirty,
                bell,
                osc52_clipboard,
                exited,
                timing,
                osc133,
                progress,
                osc7,
                local_host,
                tmux_events,
                has_tmux_events,
                tmux_cmd_queue: crate::tmux::TmuxCmdQueue::new(),
                tmux_gateway_sink: OnceLock::new(),
                virtual_parser: None,
                wake_tx,
                writer,
                master: Some(master),
                child: Some(child),
                #[cfg(unix)]
                daemon_handle: None,
                last_size: (cols, rows, cell_w, cell_h),
                shell_pid,
                turn_monitor: None,
                profile: None,
                direct_command,
                wsl_distro,
                sandbox_meta,
            })
        })
    }
}

#[cfg(test)]
mod tests;
mod virtual_session;
