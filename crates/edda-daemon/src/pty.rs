//! Sandboxed PTY process creation shared by direct and persistent sessions.
use portable_pty::PtySize;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
use portable_pty::{CommandBuilder, native_pty_system};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::ffi::{OsStr, OsString};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::io::{Read, Write};
use std::path::Path;

pub type SandboxedPtyPair = (
    Box<dyn portable_pty::MasterPty + Send>,
    Box<dyn portable_pty::Child + Send + Sync>,
    edda_exec_runtime::sandbox::SandboxAppliedReport,
);

pub fn spawn_sandboxed_pty_pair(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(String, String)],
    scrub_env_keys: &[String],
    size: PtySize,
    launch_plan: &edda_exec_runtime::sandbox::SandboxLaunchPlan,
) -> Result<SandboxedPtyPair, String> {
    if launch_plan.policy.level == edda_exec_runtime::sandbox::SandboxLevel::Strict
        && !launch_plan.can_launch()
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
        for key in edda_exec_runtime::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS {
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
        for key in &effective_scrubs {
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
        let report = edda_exec_runtime::sandbox::SandboxAppliedReport {
            session_id: launch_plan.session_id.clone(),
            target: launch_plan.target.clone(),
            requested_level: launch_plan.policy.level,
            applied_level: edda_exec_runtime::sandbox::SandboxLevel::Off,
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
    #[cfg(unix)]
    use std::path::PathBuf;

    #[cfg(target_os = "linux")]
    use edda_exec_runtime::sandbox::linux::{
        LinuxPtyMaster as BackendMaster, PtyInitialSize, spawn_pty_command,
    };
    #[cfg(target_os = "macos")]
    use edda_exec_runtime::sandbox::macos::{
        MacosPtyMaster as BackendMaster, PtyInitialSize, spawn_pty_command,
    };
    #[cfg(target_os = "windows")]
    use edda_exec_runtime::sandbox::windows::{
        PtyInitialSize, Win32ConPtyMaster as BackendMaster, Win32ProcessKiller,
        Win32SandboxedChild, spawn_pty_command,
    };

    struct BackendPtyMaster(BackendMaster);

    impl portable_pty::MasterPty for BackendPtyMaster {
        fn resize(&self, size: PtySize) -> anyhow::Result<()> {
            self.0
                .resize(PtyInitialSize {
                    cols: size.cols,
                    rows: size.rows,
                    pixel_width: size.pixel_width,
                    pixel_height: size.pixel_height,
                })
                .map_err(Into::into)
        }

        fn get_size(&self) -> anyhow::Result<PtySize> {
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

        fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
            let reader = self.0.try_clone_reader()?;
            Ok(Box::new(reader))
        }

        fn take_writer(&self) -> anyhow::Result<Box<dyn Write + Send>> {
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
        broker_proxy: Option<edda_exec_runtime::sandbox::net::LocalBrokerProxy>,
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
        broker_proxy: Option<edda_exec_runtime::sandbox::net::LocalBrokerProxy>,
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
        launch_plan: &edda_exec_runtime::sandbox::SandboxLaunchPlan,
    ) -> Result<SandboxedPtyPair, String> {
        let arg_os: Vec<OsString> = args.iter().map(OsString::from).collect();
        let env_os: Vec<(OsString, OsString)> = envs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect();
        let cmd = edda_exec_runtime::sandbox::SandboxCommand {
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

        let report = edda_exec_runtime::sandbox::SandboxAppliedReport {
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
