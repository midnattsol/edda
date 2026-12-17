//! Spawning real PTY-backed sessions and virtual tmux-backed sessions.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Instant;

#[cfg(any(
    test,
    not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
))]
use portable_pty::CommandBuilder;
use portable_pty::PtySize;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
use portable_pty::native_pty_system;
use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::event::WindowId;
use rio_vt::performer::handler::Processor;

use crate::tmux::TmuxControlParser;

use super::extract::{make_crosswords_size, normalize_size};
use super::osc133::{Osc133State, OscCommitCtx, OscStreamScanner};
use super::radar::{EddaEventListener, SyncTiming};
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
        .unwrap_or_else(crate::platform::default_shell)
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

pub(crate) fn build_pty_env_and_scrubs(
    si_env: &[(String, String)],
    extra_env: &[(&str, &str)],
    launch_plan: &edda::sandbox::SandboxLaunchPlan,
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
        3 + edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS.len() + launch_plan.scrub_env_keys.len(),
    );
    if !has_explicit_key("EDDA_PROFILE") {
        scrubs.push("EDDA_PROFILE".to_owned());
    }
    if !has_explicit_key("EDDA_PROFILE_INIT") {
        scrubs.push("EDDA_PROFILE_INIT".to_owned());
    }
    if crate::gpu::edda_set_vk_driver_files() && !has_explicit_key("VK_DRIVER_FILES") {
        scrubs.push("VK_DRIVER_FILES".to_owned());
    }
    if !launch_plan.target.allows_adapter_bridge_env() {
        for key in edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS {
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
            && edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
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

pub(crate) type SandboxedPtyPair = (
    Box<dyn portable_pty::MasterPty + Send>,
    Box<dyn portable_pty::Child + Send + Sync>,
    edda::sandbox::SandboxAppliedReport,
);

pub(crate) fn spawn_sandboxed_pty_pair(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(String, String)],
    scrub_env_keys: &[String],
    size: PtySize,
    launch_plan: &edda::sandbox::SandboxLaunchPlan,
) -> Result<SandboxedPtyPair, String> {
    if launch_plan.policy.level == edda::sandbox::SandboxLevel::Strict && !launch_plan.can_launch()
    {
        let reasons = if launch_plan.plan.missing_requirements.is_empty() {
            "strict requirements unavailable".to_owned()
        } else {
            launch_plan.plan.missing_requirements.join(", ")
        };
        return Err(format!(
            "strict sandbox launch refused for {:?}: {reasons}",
            launch_plan.target
        ));
    }

    let mut effective_scrubs = scrub_env_keys.to_vec();
    if !launch_plan.target.allows_adapter_bridge_env() {
        for key in edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS {
            if !effective_scrubs.iter().any(|existing| existing == key) {
                effective_scrubs.push((*key).to_owned());
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        sandbox_pty::spawn_native_sandboxed_pty_pair(
            program,
            args,
            cwd,
            envs,
            &effective_scrubs,
            size,
            launch_plan,
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(size)
            .map_err(|e| format!("openpty failed: {e}"))?;
        let mut cmd = CommandBuilder::new(program);
        for arg in args {
            cmd.arg(arg);
        }
        if let Some(dir) = cwd {
            cmd.cwd(dir);
        }
        for key in scrub_env_keys {
            cmd.env_remove(key);
        }
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn {program} failed: {e}"))?;
        drop(pair.slave);
        let report = edda::sandbox::SandboxAppliedReport {
            session_id: launch_plan.session_id.clone(),
            target: launch_plan.target.clone(),
            requested_level: launch_plan.policy.level,
            applied_level: edda::sandbox::SandboxLevel::Off,
            applied_primitives: Vec::new(),
            degraded_reasons: launch_plan.plan.missing_requirements.clone(),
            coverage: launch_plan.plan.projected_coverage.clone(),
            broker_addr: launch_plan.broker_endpoint.as_ref().map(|b| b.addr),
        };
        Ok((pair.master, child, report))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod sandbox_pty {
    use super::*;
    use std::fmt;
    use std::io;
    use std::path::PathBuf;

    #[cfg(target_os = "linux")]
    use edda::sandbox::linux::{
        LinuxPtyMaster as BackendMaster, PtyInitialSize, spawn_pty_command,
    };
    #[cfg(target_os = "macos")]
    use edda::sandbox::macos::{
        MacosPtyMaster as BackendMaster, PtyInitialSize, spawn_pty_command,
    };
    #[cfg(target_os = "windows")]
    use edda::sandbox::windows::{
        PtyInitialSize, Win32ConPtyMaster as BackendMaster, Win32ProcessKiller,
        Win32SandboxedChild, spawn_pty_command,
    };

    struct BackendPtyMaster(BackendMaster);

    impl portable_pty::MasterPty for BackendPtyMaster {
        fn resize(&self, size: PtySize) -> gpui::Result<()> {
            self.0
                .resize(PtyInitialSize {
                    cols: size.cols,
                    rows: size.rows,
                    pixel_width: size.pixel_width,
                    pixel_height: size.pixel_height,
                })
                .map_err(Into::into)
        }

        fn get_size(&self) -> gpui::Result<PtySize> {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let s = self.0.get_size()?;
            #[cfg(target_os = "windows")]
            let s = self.0.get_size();
            Ok(PtySize {
                rows: s.rows,
                cols: s.cols,
                pixel_width: s.pixel_width,
                pixel_height: s.pixel_height,
            })
        }

        fn try_clone_reader(&self) -> gpui::Result<Box<dyn Read + Send>> {
            let reader = self.0.try_clone_reader()?;
            Ok(Box::new(reader))
        }

        fn take_writer(&self) -> gpui::Result<Box<dyn Write + Send>> {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let writer = self.0.try_clone_writer()?;
            #[cfg(target_os = "windows")]
            let writer = self.0.take_writer()?;
            Ok(Box::new(writer))
        }

        #[cfg(unix)]
        fn process_group_leader(&self) -> Option<libc::pid_t> {
            self.0.process_group_leader()
        }

        #[cfg(unix)]
        fn as_raw_fd(&self) -> Option<std::os::fd::RawFd> {
            Some(self.0.as_raw_fd())
        }

        #[cfg(unix)]
        fn tty_name(&self) -> Option<PathBuf> {
            self.0.tty_name().map(Path::to_path_buf)
        }
    }

    #[cfg(unix)]
    struct SandboxedPtyChild {
        child: std::process::Child,
        broker_proxy: Option<edda::sandbox::net::LocalBrokerProxy>,
    }

    #[cfg(unix)]
    impl fmt::Debug for SandboxedPtyChild {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SandboxedPtyChild")
                .field("pid", &self.child.id())
                .field("has_broker_proxy", &self.broker_proxy.is_some())
                .finish()
        }
    }

    #[cfg(unix)]
    impl portable_pty::ChildKiller for SandboxedPtyChild {
        fn kill(&mut self) -> io::Result<()> {
            portable_pty::ChildKiller::kill(&mut self.child)
        }

        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            portable_pty::ChildKiller::clone_killer(&self.child)
        }
    }

    #[cfg(unix)]
    impl portable_pty::Child for SandboxedPtyChild {
        fn try_wait(&mut self) -> io::Result<Option<portable_pty::ExitStatus>> {
            let res = portable_pty::Child::try_wait(&mut self.child);
            if matches!(res, Ok(Some(_))) {
                self.broker_proxy = None;
            }
            res
        }

        fn wait(&mut self) -> io::Result<portable_pty::ExitStatus> {
            let res = portable_pty::Child::wait(&mut self.child);
            if res.is_ok() {
                self.broker_proxy = None;
            }
            res
        }

        fn process_id(&self) -> Option<u32> {
            portable_pty::Child::process_id(&self.child)
        }
    }

    #[cfg(target_os = "windows")]
    #[derive(Debug)]
    struct Win32KillerAdapter(Win32ProcessKiller);

    #[cfg(target_os = "windows")]
    impl portable_pty::ChildKiller for Win32KillerAdapter {
        fn kill(&mut self) -> io::Result<()> {
            self.0.kill()
        }

        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(Self(self.0.try_clone()))
        }
    }

    #[cfg(target_os = "windows")]
    struct SandboxedPtyChild {
        child: Win32SandboxedChild,
        broker_proxy: Option<edda::sandbox::net::LocalBrokerProxy>,
        _backend_guard: Option<Box<dyn std::any::Any + Send + Sync>>,
    }

    #[cfg(target_os = "windows")]
    impl fmt::Debug for SandboxedPtyChild {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SandboxedPtyChild")
                .field("child", &self.child)
                .field("has_broker_proxy", &self.broker_proxy.is_some())
                .finish()
        }
    }

    #[cfg(target_os = "windows")]
    impl portable_pty::ChildKiller for SandboxedPtyChild {
        fn kill(&mut self) -> io::Result<()> {
            self.child.kill()
        }

        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(Win32KillerAdapter(self.child.clone_killer()))
        }
    }

    #[cfg(target_os = "windows")]
    impl portable_pty::Child for SandboxedPtyChild {
        fn try_wait(&mut self) -> io::Result<Option<portable_pty::ExitStatus>> {
            let res = self.child.try_wait().map(|opt| opt.map(Into::into));
            if matches!(res, Ok(Some(_))) {
                self.broker_proxy = None;
            }
            res
        }

        fn wait(&mut self) -> io::Result<portable_pty::ExitStatus> {
            let res = self.child.wait().map(Into::into);
            if res.is_ok() {
                self.broker_proxy = None;
            }
            res
        }

        fn process_id(&self) -> Option<u32> {
            Some(self.child.id())
        }

        fn as_raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
            Some(self.child.raw_process_handle())
        }
    }

    pub(super) fn spawn_native_sandboxed_pty_pair(
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
        envs: &[(String, String)],
        scrub_env_keys: &[String],
        size: PtySize,
        launch_plan: &edda::sandbox::SandboxLaunchPlan,
    ) -> Result<SandboxedPtyPair, String> {
        let arg_os: Vec<OsString> = args.iter().map(OsString::from).collect();
        let env_os: Vec<(OsString, OsString)> = envs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect();
        let cmd = edda::sandbox::SandboxCommand {
            program: OsStr::new(program),
            args: &arg_os,
            cwd,
            env_clear: false,
            envs: &env_os,
        };
        let initial_size = PtyInitialSize {
            cols: size.cols,
            rows: size.rows,
            pixel_width: size.pixel_width,
            pixel_height: size.pixel_height,
        };
        let spawned = spawn_pty_command(
            &launch_plan.policy,
            &launch_plan.plan,
            &cmd,
            initial_size,
            scrub_env_keys,
            launch_plan.broker_endpoint.as_ref(),
        )
        .map_err(|e| format!("spawn {program} failed: {e}"))?;

        let report = edda::sandbox::SandboxAppliedReport {
            session_id: launch_plan.session_id.clone(),
            target: launch_plan.target.clone(),
            requested_level: launch_plan.policy.level,
            applied_level: spawned.applied_level,
            applied_primitives: spawned.applied_primitives,
            degraded_reasons: spawned.degraded_reasons,
            coverage: spawned.coverage,
            broker_addr: spawned.broker_addr,
        };

        let master: Box<dyn portable_pty::MasterPty + Send> =
            Box::new(BackendPtyMaster(spawned.master));

        #[cfg(unix)]
        let child: Box<dyn portable_pty::Child + Send + Sync> = Box::new(SandboxedPtyChild {
            child: spawned.child,
            broker_proxy: spawned.broker_proxy,
        });

        #[cfg(target_os = "windows")]
        let child: Box<dyn portable_pty::Child + Send + Sync> = Box::new(SandboxedPtyChild {
            child: spawned.child,
            broker_proxy: spawned.broker_proxy,
            _backend_guard: spawned._backend_guard,
        });

        Ok((master, child, report))
    }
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
    launch_plan: &mut edda::sandbox::SandboxLaunchPlan,
    is_wsl: bool,
) -> Result<(), String> {
    if is_wsl && !launch_plan.policy.target_is_wsl_guest {
        launch_plan.policy.target_is_wsl_guest = true;
        let sandbox = edda::sandbox::ExecutionSandbox::new("edda");
        let re_eval = sandbox.evaluate_policy(&launch_plan.policy);
        if launch_plan.policy.level == edda::sandbox::SandboxLevel::Strict && !re_eval.can_launch {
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
    pub(crate) fn spawn_sandboxed_pty_pair(
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
        envs: &[(String, String)],
        scrub_env_keys: &[String],
        size: PtySize,
        launch_plan: &edda::sandbox::SandboxLaunchPlan,
    ) -> Result<SandboxedPtyPair, String> {
        spawn_sandboxed_pty_pair(program, args, cwd, envs, scrub_env_keys, size, launch_plan)
    }

    #[cfg(test)]
    pub fn spawn_with_shell_integration(
        cwd: &Path,
        size: crate::pty::TerminalSize,
        scrollback_lines: usize,
        options: crate::pty::ShellOptions<'_>,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let target = edda::sandbox::LaunchTarget::UserShell;
        let policy = edda::sandbox::SandboxPolicy {
            level: edda::sandbox::SandboxLevel::Off,
            ..edda::sandbox::SandboxPolicy::default()
        };
        let seq = LOCAL_PTY_SEQ.fetch_add(1, Ordering::Relaxed);
        let sid =
            edda::execution::ExecutionSessionId::new(format!("pty-{}-{seq}", std::process::id()));
        let launch_plan = edda::sandbox::ExecutionSandbox::new("edda")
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
        launch_plan: &edda::sandbox::SandboxLaunchPlan,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let (program, mut cmd_args, si_env): (String, Vec<String>, Vec<(String, String)>) =
            match command {
                Some((prog, args)) => (prog.to_owned(), args.to_vec(), Vec::new()),
                None => {
                    let shell = resolve_shell_spec(shell_override);
                    let (shell_prog, shell_args) = crate::wsl::parse_shell_spec(&shell);
                    if shell_args.is_empty() {
                        let plan = prepare_shell_launch(
                            &shell_prog,
                            shell_integration,
                            crate::platform::cache_dir().as_deref(),
                        );
                        (plan.program, plan.args, plan.extra_env)
                    } else {
                        (shell_prog, shell_args, Vec::new())
                    }
                }
            };

        crate::wsl::append_wsl_cd_arg(&program, &mut cmd_args, wsl_cwd);
        let wsl_distro = if crate::wsl::is_wsl_executable(&program) {
            crate::wsl::extract_wsl_distro(&program, &cmd_args)
                .or_else(|| crate::wsl::wsl_distros().first().cloned())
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
            wsl_distro.is_some() || crate::wsl::is_wsl_executable(&program),
        )?;
        if !si_env.is_empty()
            && effective_launch_plan.policy.include_system_read_paths
            && effective_launch_plan.policy.level >= edda::sandbox::SandboxLevel::Restricted
            && let Some(cache_dir) = crate::platform::cache_dir()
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
                    || (*k == "EDDA_PROFILE" && crate::wsl::is_wsl_executable(&program))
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
            let local_host = crate::platform::local_hostname();
            let tmux_events = Arc::new(Mutex::new(Vec::new()));
            let has_tmux_events = Arc::new(AtomicBool::new(false));
            let textures = Arc::new(Mutex::new(HashMap::new()));
            let retired_textures = Arc::new(Mutex::new(Vec::new()));
            let has_retired_textures = Arc::new(AtomicBool::new(false));
            let history_epoch = Arc::new(AtomicU64::new(0));

            let listener = EddaEventListener {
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
                    let mut tmux_parser = TmuxControlParser::default();
                    let mut passthrough = Vec::with_capacity(4096);
                    let mut parsed_tmux = Vec::new();
                    let mut buf = [0u8; 32 * 1024];
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let bytes_slice: &[u8] = if tmux_parser
                                    .is_passthrough_fast(&buf[..n])
                                {
                                    &buf[..n]
                                } else {
                                    passthrough.clear();
                                    parsed_tmux.clear();
                                    tmux_parser.feed(&buf[..n], &mut passthrough, &mut parsed_tmux);

                                    if !parsed_tmux.is_empty() {
                                        if let Ok(mut q) = tmux_bg.lock() {
                                            q.append(&mut parsed_tmux);
                                        }
                                        has_tmux_bg.store(true, Ordering::Release);
                                        let _ = wake_bg.try_send(());
                                    }
                                    &passthrough
                                };

                                if !bytes_slice.is_empty() {
                                    let now = Instant::now();
                                    let osc_fed = if osc_scanner.needs_feed(bytes_slice)
                                        && let (Ok(mut st), Ok(mut prog), Ok(mut o7)) =
                                            (osc133_bg.lock(), progress_bg.lock(), osc7_bg.lock())
                                    {
                                        let bus = edda::plugin_host::global_plugin_host().event_bus();
                                        let want_telemetry = bus.has_subscribers(
                                            edda::plugin_host::PluginEventKind::TerminalCommandLifecycle,
                                        ) || bus.has_subscribers(
                                            edda::plugin_host::PluginEventKind::TerminalCwdChanged,
                                        );
                                        if want_telemetry {
                                            let mut telem = std::mem::take(&mut st.telemetry_events);
                                            osc_scanner.feed_ctx(
                                                bytes_slice,
                                                OscCommitCtx {
                                                    osc133: &mut st,
                                                    progress: &mut prog,
                                                    osc7: &mut o7,
                                                    local_host: local_host_bg.as_deref(),
                                                    now,
                                                    telemetry_out: Some(&mut telem),
                                                    bus: Some(bus),
                                                },
                                            );
                                            st.telemetry_events = telem;
                                        } else {
                                            osc_scanner.feed(
                                                bytes_slice,
                                                &mut st,
                                                &mut prog,
                                                &mut o7,
                                                local_host_bg.as_deref(),
                                                now,
                                            );
                                        }
                                        true
                                    } else {
                                        false
                                    };
                                    let new_burst = {
                                        let mut guard = term_bg
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        let prev_history = guard.history_size();
                                        parser.advance(&mut *guard, bytes_slice);
                                        if prev_history > 0 && guard.history_size() == 0 {
                                            history_epoch_bg.fetch_add(1, Ordering::AcqRel);
                                            super::input::compact_cleared_scrollback(
                                                &mut guard,
                                                prev_history,
                                            );
                                        }
                                        cached_mode_bg
                                            .store(guard.mode().bits(), Ordering::Release);
                                        guard.send_graphics_updates();
                                        timing_bg
                                            .lock()
                                            .is_ok_and(|mut t| t.record_frame_chunk(bytes_slice))
                                    };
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
                profile: None,
                direct_command,
                wsl_distro,
                sandbox_meta,
            })
        })
    }

    /// Creates a virtual `PtySession` backed by an external byte stream (e.g. `tmux -CC` pane)
    /// instead of a local OS PTY, giving remote panes 100% native Edda rendering, scrollback,
    /// Search, Live Filter, Diff, Secret Shield, and Mission Control support.
    pub fn spawn_virtual(
        title: String,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        writer: Box<dyn Write + Send>,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let writer = super::writer::PtyWriter::start(writer, wake_tx.clone())?;
        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(false));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let osc133 = Arc::new(Mutex::new(Osc133State::with_capability(
            resolve_shell_capability_matrix(ShellTransport::Tmux, false, None),
        )));
        let progress = Arc::new(Mutex::new(None));
        let osc7 = Arc::new(Mutex::new(None));
        let local_host = crate::platform::local_hostname();
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let has_tmux_events = Arc::new(AtomicBool::new(false));
        let textures = Arc::new(Mutex::new(HashMap::new()));
        let retired_textures = Arc::new(Mutex::new(Vec::new()));
        let has_retired_textures = Arc::new(AtomicBool::new(false));

        let listener = EddaEventListener {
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
        let history_epoch = Arc::new(AtomicU64::new(0));
        let term = Arc::new(Mutex::new(cw));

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
            virtual_parser: Some(Mutex::new((
                Processor::default(),
                OscStreamScanner::default(),
            ))),
            wake_tx,
            writer,
            master: None,
            child: None,
            #[cfg(unix)]
            daemon_handle: None,
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid: None,
            profile: None,
            direct_command: false,
            wsl_distro: None,
            sandbox_meta: Default::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portable_pty::{Child, ChildKiller, ExitStatus};
    use std::io;

    #[derive(Debug)]
    struct MockChild {
        killed: Arc<AtomicBool>,
        waited: Arc<AtomicBool>,
    }

    impl ChildKiller for MockChild {
        fn kill(&mut self) -> io::Result<()> {
            self.killed.store(true, Ordering::Release);
            Ok(())
        }

        fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
            Box::new(Self {
                killed: Arc::clone(&self.killed),
                waited: Arc::clone(&self.waited),
            })
        }
    }

    impl Child for MockChild {
        #[cfg(windows)]
        fn as_raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
            None
        }
        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            if self.waited.load(Ordering::Acquire) {
                Ok(Some(ExitStatus::with_exit_code(1)))
            } else {
                Ok(None)
            }
        }

        fn wait(&mut self) -> io::Result<ExitStatus> {
            self.waited.store(true, Ordering::Release);
            Ok(ExitStatus::with_exit_code(1))
        }

        fn process_id(&self) -> Option<u32> {
            None
        }
    }

    #[test]
    fn post_spawn_failure_kills_and_reaps_child_via_raii_guard() {
        let killed = Arc::new(AtomicBool::new(false));
        let waited = Arc::new(AtomicBool::new(false));
        let child: Arc<Mutex<Box<dyn Child + Send + Sync>>> =
            Arc::new(Mutex::new(Box::new(MockChild {
                killed: Arc::clone(&killed),
                waited: Arc::clone(&waited),
            })));

        let err = post_spawn_with_guard(Arc::clone(&child), || -> Result<(), String> {
            Err("simulated reader spawn failure".to_owned())
        })
        .unwrap_err();
        assert_eq!(err, "simulated reader spawn failure");
        assert!(killed.load(Ordering::Acquire));
        assert!(waited.load(Ordering::Acquire));

        let killed2 = Arc::new(AtomicBool::new(false));
        let waited2 = Arc::new(AtomicBool::new(false));
        let child2: Arc<Mutex<Box<dyn Child + Send + Sync>>> =
            Arc::new(Mutex::new(Box::new(MockChild {
                killed: Arc::clone(&killed2),
                waited: Arc::clone(&waited2),
            })));
        let ok = post_spawn_with_guard(child2, || Ok(42)).unwrap();
        assert_eq!(ok, 42);
        assert!(!killed2.load(Ordering::Acquire));
        assert!(!waited2.load(Ordering::Acquire));
    }

    #[test]
    fn late_wsl_reevaluation_refuses_strict_and_degrades_restricted_honestly() {
        use edda::execution::{CoverageDomain, ExecutionCoverage, ExecutionSessionId};
        use edda::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};

        let sb = ExecutionSandbox::new("edda");
        let caps = sb.probe_capabilities();
        let sid = ExecutionSessionId::new("ses-wsl-late");

        if caps.landlock.is_supported() && caps.seccomp_bpf.is_supported() {
            let strict_policy = SandboxPolicy::strict_offline_workspace(std::env::temp_dir());
            let mut strict_plan = sb
                .prepare_launch_plan(sid.clone(), LaunchTarget::UserShell, strict_policy)
                .expect("host strict offline plan");
            assert!(strict_plan.can_launch());
            let err = apply_late_wsl_reevaluation(&mut strict_plan, true).unwrap_err();
            assert!(err.contains("strict sandbox launch refused"), "err={err}");
        }

        let restricted_policy = SandboxPolicy {
            level: SandboxLevel::Restricted,
            writable_paths: vec![std::env::temp_dir()],
            ..SandboxPolicy::default()
        };
        let mut restricted_plan = sb
            .prepare_launch_plan(sid, LaunchTarget::UserShell, restricted_policy)
            .expect("restricted plan");
        apply_late_wsl_reevaluation(&mut restricted_plan, true).unwrap();
        assert!(restricted_plan.policy.target_is_wsl_guest);
        assert_eq!(
            restricted_plan
                .plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Unsupported
        );
    }
}
