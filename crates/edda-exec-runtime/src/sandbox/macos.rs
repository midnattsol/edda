//! macOS `ExecutionSandbox` backend with honest runtime capability reporting.
//!
//! Architectural & Apple platform reality:
//! - **`sandbox-exec` / `sandbox_init` (Seatbelt)**: Officially deprecated by Apple for
//!   third-party use; profile syntax is private/unsupported across macOS releases. Edda
//!   explicitly models Seatbelt as [`CapabilitySupport::Deprecated`] and NEVER claims
//!   [`ExecutionCoverage::Enforced`] from `sandbox-exec`.
//! - **App Sandbox (`com.apple.security.app-sandbox`)**: Requires build-time Xcode code-signing
//!   entitlements and does not permit arbitrary dynamic per-workspace filesystem policy rules
//!   on child shell/agent processes spawned by a non-sandboxed terminal host.
//! - **Endpoint Security (`com.apple.developer.endpoint-security.client`)**: Requires an
//!   Apple-granted entitlement and user-approved System Extension (`sysextd`) running with
//!   elevated privileges; unavailable in standard unprivileged builds.
//! - **Process-group lifecycle (`setpgid` + `kqueue EVFILT_PROC`)**: Provides honest
//!   [`ExecutionCoverage::Observed`] process-tree lifecycle tracking, not kernel FS/net confinement.

use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

use super::{CapabilitySupport, SandboxCapabilities, SandboxLevel, SandboxPlan, SandboxPolicy};

/// Probes macOS sandbox capabilities honestly without claiming unverified `Enforced` coverage.
pub fn probe_capabilities() -> SandboxCapabilities {
    probe_capabilities_with_signals(
        std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some(),
        has_active_endpoint_security_extension(),
    )
}

pub(crate) fn probe_capabilities_with_signals(
    in_app_sandbox_container: bool,
    endpoint_security_active: bool,
) -> SandboxCapabilities {
    let mut caps = SandboxCapabilities::base_for_os("macos");
    caps.macos_seatbelt_deprecated = CapabilitySupport::Deprecated(
        "Apple deprecated sandbox-exec/sandbox_init for third-party apps; refused for Enforced guarantees"
            .to_owned(),
    );

    caps.macos_app_sandbox_entitled = if in_app_sandbox_container {
        CapabilitySupport::Partial(
            "Host runs inside an App Sandbox container, but dynamic per-session workspace/network rules for arbitrary child shells remain restricted"
                .to_owned(),
        )
    } else {
        CapabilitySupport::Unavailable(
            "Requires Xcode-signed com.apple.security.app-sandbox distribution entitlement"
                .to_owned(),
        )
    };

    caps.macos_endpoint_security = if endpoint_security_active {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(
            "Requires Apple-approved com.apple.developer.endpoint-security.client entitlement and approved System Extension"
                .to_owned(),
        )
    };

    caps.process_group_pidfd = CapabilitySupport::Partial(
        "POSIX setpgid + kqueue EVFILT_PROC process lifecycle observation (not kernel FS/net isolation)"
            .to_owned(),
    );

    caps.notes.push(
        "macOS sandbox-exec/Seatbelt is deprecated; true Enforced FS/net containment requires an approved Endpoint Security System Extension or App Sandbox."
            .to_owned(),
    );
    caps
}

fn has_active_endpoint_security_extension() -> bool {
    // Only return true if a verified host-registered Endpoint Security daemon/extension
    // socket or entitlement marker is explicitly active. Unprivileged builds cannot assume ES.
    false
}

pub fn evaluate_policy(policy: &SandboxPolicy, caps: &SandboxCapabilities) -> SandboxPlan {
    if policy.target_is_wsl_guest {
        let mut missing = Vec::new();
        if policy.level == SandboxLevel::Strict {
            missing.push("wsl_guest_not_applicable_on_macos".to_owned());
        }
        return SandboxPlan {
            level: policy.level,
            capabilities: caps.clone(),
            can_launch: missing.is_empty(),
            missing_requirements: missing,
            projected_coverage: SessionCoverageSnapshot::with_uniform(
                ExecutionCoverage::Unsupported,
            ),
            notes: vec!["WSL guest target is unsupported on macOS".to_owned()],
        };
    }

    let es_enforced = caps.macos_endpoint_security.is_supported();
    let mut missing = Vec::new();
    let mut notes = caps.notes.clone();

    if matches!(
        policy.level,
        SandboxLevel::Strict | SandboxLevel::Restricted
    ) {
        if policy.require_fs_enforcement && !es_enforced {
            missing.push("macos_endpoint_security_or_app_sandbox_fs".to_owned());
        }
        if policy.require_net_enforcement && !es_enforced {
            missing.push("macos_endpoint_security_network".to_owned());
        }
        if policy.require_process_containment && !es_enforced {
            notes.push(
                "Process containment on macOS uses setpgid/kqueue lifecycle observation without MAC kernel isolation"
                    .to_owned(),
            );
        }
    }

    let mut cov = SessionCoverageSnapshot::default();
    match policy.level {
        SandboxLevel::Off | SandboxLevel::Observe => {
            let _ = cov.update(
                CoverageDomain::CommandExec,
                ExecutionCoverage::Observed,
                "macOS shell/command observation",
            );
            let _ = cov.update(
                CoverageDomain::ToolCall,
                ExecutionCoverage::Cooperative,
                "Adapter/plugin hooks",
            );
            let _ = cov.update(
                CoverageDomain::FileSystem,
                ExecutionCoverage::Unavailable,
                "No OS-level FS sandbox in Off/Observe mode",
            );
            let _ = cov.update(
                CoverageDomain::Network,
                ExecutionCoverage::Unavailable,
                "No OS-level network sandbox in Off/Observe mode",
            );
            let _ = cov.update(
                CoverageDomain::ProcessTree,
                ExecutionCoverage::Observed,
                "macOS setpgid + kqueue EVFILT_PROC",
            );
            let _ = cov.update(
                CoverageDomain::CredentialAccess,
                ExecutionCoverage::Enforced,
                "CredentialBroker gated",
            );
        }
        SandboxLevel::Restricted | SandboxLevel::Strict => {
            let fs_cov = if es_enforced {
                ExecutionCoverage::Enforced
            } else if caps.macos_app_sandbox_entitled.is_usable() {
                ExecutionCoverage::Degraded
            } else {
                ExecutionCoverage::Unavailable
            };
            let net_cov = if es_enforced {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Unavailable
            };
            let _ = cov.update(
                CoverageDomain::CommandExec,
                if es_enforced {
                    ExecutionCoverage::Enforced
                } else {
                    ExecutionCoverage::Observed
                },
                "macOS command execution coverage",
            );
            let _ = cov.update(
                CoverageDomain::ToolCall,
                ExecutionCoverage::Cooperative,
                "Adapter/plugin hooks",
            );
            let _ = cov.update(CoverageDomain::FileSystem, fs_cov, "macOS FS mediation");
            let _ = cov.update(CoverageDomain::Network, net_cov, "macOS network mediation");
            let _ = cov.update(
                CoverageDomain::ProcessTree,
                ExecutionCoverage::Observed,
                "macOS setpgid + kqueue EVFILT_PROC",
            );
            let _ = cov.update(
                CoverageDomain::CredentialAccess,
                ExecutionCoverage::Enforced,
                "CredentialBroker gated",
            );
        }
    }

    let can_launch = match policy.level {
        SandboxLevel::Strict => missing.is_empty(),
        SandboxLevel::Off | SandboxLevel::Observe | SandboxLevel::Restricted => true,
    };

    SandboxPlan {
        level: policy.level,
        capabilities: caps.clone(),
        can_launch,
        missing_requirements: missing,
        projected_coverage: cov,
        notes,
    }
}

#[cfg(target_os = "macos")]
pub use darwin_pty::{
    MacosPtyMaster, MacosPtyReader, MacosPtyWriter, PtyInitialSize, SandboxedPtySpawn,
    spawn_pty_command,
};

#[cfg(target_os = "macos")]
mod darwin_pty {
    use std::ffi::{CStr, OsStr};
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};

    use edda_security_core::execution::SessionCoverageSnapshot;

    use super::super::net::{LocalBrokerProxy, NetMediator, NetworkMode};
    use super::super::{
        EDDA_NET_BROKER_ENV, LocalBrokerProxyEndpoint, SandboxCapabilities, SandboxCommand,
        SandboxError, SandboxLevel, SandboxPlan, SandboxPolicy,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PtyInitialSize {
        pub cols: u16,
        pub rows: u16,
        pub pixel_width: u16,
        pub pixel_height: u16,
    }

    pub struct MacosPtyMaster {
        fd: OwnedFd,
        tty_name: Option<PathBuf>,
    }

    impl MacosPtyMaster {
        pub fn as_raw_fd(&self) -> libc::c_int {
            self.fd.as_raw_fd()
        }

        pub fn try_clone_fd(&self) -> io::Result<OwnedFd> {
            self.fd.try_clone()
        }

        pub fn tty_name(&self) -> Option<&Path> {
            self.tty_name.as_deref()
        }

        pub fn resize(&self, size: PtyInitialSize) -> io::Result<()> {
            let ws = libc::winsize {
                ws_row: size.rows,
                ws_col: size.cols,
                ws_xpixel: size.pixel_width,
                ws_ypixel: size.pixel_height,
            };
            // SAFETY: `self.fd` is a valid PTY master fd and `&ws` is a valid `winsize`.
            if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCSWINSZ as _, &raw const ws) }
                != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn get_size(&self) -> io::Result<PtyInitialSize> {
            // SAFETY: `ws` is zero-initialized stack storage for `TIOCGWINSZ`.
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            // SAFETY: `self.fd` is a valid PTY master fd and `&mut ws` is writable.
            if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCGWINSZ as _, &raw mut ws) } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(PtyInitialSize {
                cols: ws.ws_col,
                rows: ws.ws_row,
                pixel_width: ws.ws_xpixel,
                pixel_height: ws.ws_ypixel,
            })
        }

        pub fn process_group_leader(&self) -> Option<i32> {
            // SAFETY: `self.fd` is a valid PTY master fd.
            let pid = unsafe { libc::tcgetpgrp(self.fd.as_raw_fd()) };
            (pid > 0).then_some(pid)
        }

        pub fn try_clone_reader(&self) -> io::Result<MacosPtyReader> {
            Ok(MacosPtyReader(std::fs::File::from(self.fd.try_clone()?)))
        }

        pub fn try_clone_writer(&self) -> io::Result<MacosPtyWriter> {
            Ok(MacosPtyWriter(std::fs::File::from(self.fd.try_clone()?)))
        }
    }

    pub struct MacosPtyReader(std::fs::File);

    impl io::Read for MacosPtyReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.read(buf) {
                Err(e) if e.raw_os_error() == Some(libc::EIO) => Ok(0),
                other => other,
            }
        }
    }

    pub struct MacosPtyWriter(std::fs::File);

    impl io::Write for MacosPtyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl Drop for MacosPtyWriter {
        fn drop(&mut self) {
            use io::Write as _;
            // SAFETY: `termios` is zero-initialized stack storage passed to `tcgetattr`.
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: `self.0` is an open PTY master fd.
            if unsafe { libc::tcgetattr(self.0.as_raw_fd(), &raw mut t) } == 0 {
                let eot = t.c_cc[libc::VEOF];
                if eot != 0 {
                    let _ = self.0.write_all(&[b'\n', eot]);
                }
            }
        }
    }

    pub struct SandboxedPtySpawn {
        pub master: MacosPtyMaster,
        pub child: Child,
        pub applied_level: SandboxLevel,
        pub applied_primitives: Vec<String>,
        pub degraded_reasons: Vec<String>,
        pub coverage: SessionCoverageSnapshot,
        pub capabilities: SandboxCapabilities,
        pub broker_proxy: Option<LocalBrokerProxy>,
        pub broker_addr: Option<SocketAddr>,
    }

    fn apply_rlimit(resource: libc::c_int, limit: u64) -> io::Result<()> {
        let rlim = libc::rlimit {
            rlim_cur: limit as libc::rlim_t,
            rlim_max: limit as libc::rlim_t,
        };
        // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
        if unsafe { libc::setrlimit(resource, &raw const rlim) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_macos_pty(
        size: PtyInitialSize,
    ) -> Result<(OwnedFd, OwnedFd, Option<PathBuf>), SandboxError> {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let mut ws = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: size.pixel_width,
            ws_ypixel: size.pixel_height,
        };

        // SAFETY: `master`, `slave`, and `ws` are valid stack allocations for `openpty`.
        let rc = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut ws,
            )
        };
        if rc != 0 || master < 0 || slave < 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "openpty failed: {}",
                io::Error::last_os_error()
            )));
        }

        // SAFETY: `master` and `slave` are newly opened unique descriptors from `openpty`.
        let master_fd = unsafe { OwnedFd::from_raw_fd(master) };
        let slave_fd = unsafe { OwnedFd::from_raw_fd(slave) };

        for fd in [master_fd.as_raw_fd(), slave_fd.as_raw_fd()] {
            // SAFETY: `fd` is an open descriptor just returned by `openpty`.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags == -1
                || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
            {
                return Err(SandboxError::SpawnFailed(format!(
                    "fcntl FD_CLOEXEC failed: {}",
                    io::Error::last_os_error()
                )));
            }
        }

        // SAFETY: `master_fd` is a valid PTY master fd and `&ws` is a valid `winsize`.
        if unsafe { libc::ioctl(master_fd.as_raw_fd(), libc::TIOCSWINSZ as _, &raw const ws) } != 0
        {
            return Err(SandboxError::SpawnFailed(format!(
                "ioctl TIOCSWINSZ failed: {}",
                io::Error::last_os_error()
            )));
        }

        let tty_name = query_tty_name(slave_fd.as_raw_fd());
        Ok((master_fd, slave_fd, tty_name))
    }

    fn query_tty_name(fd: libc::c_int) -> Option<PathBuf> {
        let mut buf = vec![0 as libc::c_char; 128];
        loop {
            // SAFETY: `buf` has writable capacity `buf.len()` for `ttyname_r`.
            let rc = unsafe { libc::ttyname_r(fd, buf.as_mut_ptr(), buf.len()) };
            if rc == libc::ERANGE {
                if buf.len() > 64 * 1024 {
                    return None;
                }
                buf.resize(buf.len() * 2, 0 as libc::c_char);
                continue;
            }
            if rc != 0 {
                return None;
            }
            // SAFETY: `ttyname_r` returned 0, guaranteeing a NUL-terminated path in `buf`.
            let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
            return Some(PathBuf::from(OsStr::from_bytes(cstr.to_bytes())));
        }
    }

    /// Spawns a macOS PTY child using strictly supported POSIX/Darwin primitives (`openpty`,
    /// `setsid`, `TIOCSCTTY`, `setrlimit`) and `LocalBrokerProxy` when brokered — never `sandbox-exec`.
    pub fn spawn_pty_command(
        policy: &SandboxPolicy,
        plan: &SandboxPlan,
        command: &SandboxCommand<'_>,
        size: PtyInitialSize,
        scrub_env_keys: &[String],
        existing_broker: Option<&LocalBrokerProxyEndpoint>,
    ) -> Result<SandboxedPtySpawn, SandboxError> {
        if policy.level == SandboxLevel::Strict && !plan.can_launch {
            return Err(SandboxError::StrictRequirementsUnavailable {
                missing: plan.missing_requirements.clone(),
                capabilities: Box::new(plan.capabilities.clone()),
            });
        }

        let apply_confinement = matches!(
            policy.level,
            SandboxLevel::Restricted | SandboxLevel::Strict
        );
        let (broker_proxy, broker_addr) = if let Some(ep) = existing_broker {
            (None, Some(ep.addr))
        } else if apply_confinement
            && matches!(policy.network_mode, NetworkMode::BrokeredEndpoints { .. })
        {
            let proxy = LocalBrokerProxy::start(NetMediator::new(policy.network_mode.clone()))
                .map_err(|e| SandboxError::BackendError(format!("start LocalBrokerProxy: {e}")))?;
            let addr = proxy.addr();
            (Some(proxy), Some(addr))
        } else {
            (None, None)
        };

        let (master_fd, slave_fd, tty_name) = open_macos_pty(size)?;
        let master_raw = master_fd.as_raw_fd();
        let slave_raw = slave_fd.as_raw_fd();

        let mut cmd = Command::new(command.program);
        cmd.args(command.args);
        if let Some(dir) = command.cwd {
            cmd.current_dir(dir);
        }
        if command.env_clear {
            cmd.env_clear();
        }
        let mut has_broker_env = false;
        for (k, v) in command.envs {
            let is_scrubbed = scrub_env_keys.iter().any(|scrub| {
                let k_str = k.to_string_lossy();
                k_str == scrub.as_str()
                    || (k_str.starts_with("EDDA_ADAPTER_") && k_str.eq_ignore_ascii_case(scrub))
            });
            if is_scrubbed {
                continue;
            }
            if k == OsStr::new(EDDA_NET_BROKER_ENV) {
                has_broker_env = true;
            }
            cmd.env(k, v);
        }
        for key in scrub_env_keys {
            cmd.env_remove(key);
        }
        if !has_broker_env && let Some(addr) = broker_addr {
            cmd.env(EDDA_NET_BROKER_ENV, format!("tcp://{addr}"));
        }

        let stdin_fd = slave_fd
            .try_clone()
            .map_err(|e| SandboxError::SpawnFailed(format!("dup pty slave stdin: {e}")))?;
        let stdout_fd = slave_fd
            .try_clone()
            .map_err(|e| SandboxError::SpawnFailed(format!("dup pty slave stdout: {e}")))?;
        let stderr_fd = slave_fd
            .try_clone()
            .map_err(|e| SandboxError::SpawnFailed(format!("dup pty slave stderr: {e}")))?;
        cmd.stdin(Stdio::from(stdin_fd))
            .stdout(Stdio::from(stdout_fd))
            .stderr(Stdio::from(stderr_fd));

        let apply_rlimits = policy.level != SandboxLevel::Off;
        let max_nofile = apply_rlimits.then_some(policy.max_open_files).flatten();
        let max_as = apply_rlimits.then_some(policy.max_memory_bytes).flatten();

        let mut applied_primitives = vec!["setsid_tiocsctty".to_owned()];
        if max_nofile.is_some() {
            applied_primitives.push("rlimit_nofile".to_owned());
        }
        if max_as.is_some() {
            applied_primitives.push("rlimit_as".to_owned());
        }
        if broker_proxy.is_some() {
            applied_primitives.push("local_broker_proxy".to_owned());
        }

        // SAFETY: `pre_exec` uses strictly async-signal-safe POSIX/Darwin calls (`signal`,
        // `sigprocmask`, `setsid`, `ioctl(TIOCSCTTY)`, `close`, `setrlimit`) with zero allocations.
        unsafe {
            cmd.pre_exec(move || {
                for signo in [
                    libc::SIGCHLD,
                    libc::SIGHUP,
                    libc::SIGINT,
                    libc::SIGQUIT,
                    libc::SIGTERM,
                    libc::SIGALRM,
                    libc::SIGTSTP,
                    libc::SIGTTIN,
                    libc::SIGTTOU,
                ] {
                    libc::signal(signo, libc::SIG_DFL);
                }
                let empty_set: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(
                    libc::SIG_SETMASK,
                    &raw const empty_set,
                    std::ptr::null_mut(),
                );

                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if master_raw > 2 {
                    libc::close(master_raw);
                }
                if slave_raw > 2 {
                    libc::close(slave_raw);
                }
                if let Some(limit) = max_nofile {
                    apply_rlimit(libc::RLIMIT_NOFILE, limit)?;
                }
                if let Some(limit) = max_as {
                    apply_rlimit(libc::RLIMIT_AS, limit)?;
                }
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(format!("macOS PTY spawn failed: {e}")))?;
        drop(slave_fd);
        child.stdin.take();
        child.stdout.take();
        child.stderr.take();

        Ok(SandboxedPtySpawn {
            master: MacosPtyMaster {
                fd: master_fd,
                tty_name,
            },
            child,
            applied_level: policy.level,
            applied_primitives,
            degraded_reasons: plan.missing_requirements.clone(),
            coverage: plan.projected_coverage.clone(),
            capabilities: plan.capabilities.clone(),
            broker_proxy,
            broker_addr,
        })
    }
}

#[cfg(target_os = "macos")]
pub(super) fn spawn_command(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    command: &super::SandboxCommand<'_>,
) -> Result<super::SandboxedSpawn, super::SandboxError> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(command.program);
    cmd.args(command.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = command.cwd {
        cmd.current_dir(dir);
    }
    if command.env_clear {
        cmd.env_clear();
    }
    for (k, v) in command.envs {
        cmd.env(k, v);
    }

    let apply_rlimits = policy.level != SandboxLevel::Off;
    let max_nofile = apply_rlimits.then_some(policy.max_open_files).flatten();
    let max_as = apply_rlimits.then_some(policy.max_memory_bytes).flatten();

    let mut applied_primitives = vec!["setpgid".to_owned()];
    if max_nofile.is_some() {
        applied_primitives.push("rlimit_nofile".to_owned());
    }
    if max_as.is_some() {
        applied_primitives.push("rlimit_as".to_owned());
    }

    // SAFETY: `setpgid(0, 0)` and `setrlimit` are async-signal-safe in `pre_exec`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(limit) = max_nofile {
                let rlim = libc::rlimit {
                    rlim_cur: limit as libc::rlim_t,
                    rlim_max: limit as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const rlim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let Some(limit) = max_as {
                let rlim = libc::rlimit {
                    rlim_cur: limit as libc::rlim_t,
                    rlim_max: limit as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &raw const rlim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .map_err(|e| super::SandboxError::SpawnFailed(format!("macOS spawn failed: {e}")))?;

    Ok(super::SandboxedSpawn {
        child: super::SandboxedChild::Std(child),
        applied_level: policy.level,
        applied_primitives,
        degraded_reasons: plan.missing_requirements.clone(),
        coverage: plan.projected_coverage.clone(),
        capabilities: plan.capabilities.clone(),
        _backend_guard: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn macos_never_claims_enforced_from_deprecated_seatbelt_and_refuses_strict_without_es() {
        let caps = probe_capabilities_with_signals(false, false);
        assert_eq!(caps.os, "macos");
        assert!(!caps.retroactive_isolation_possible);
        assert!(matches!(
            caps.macos_seatbelt_deprecated,
            CapabilitySupport::Deprecated(_)
        ));
        assert!(matches!(
            caps.macos_app_sandbox_entitled,
            CapabilitySupport::Unavailable(_)
        ));
        assert!(matches!(
            caps.macos_endpoint_security,
            CapabilitySupport::Unavailable(_)
        ));

        let strict_policy = SandboxPolicy::strict_offline_workspace(PathBuf::from("/tmp/ws"));
        let strict_plan = evaluate_policy(&strict_policy, &caps);
        assert!(!strict_plan.can_launch);
        assert!(!strict_plan.missing_requirements.is_empty());
        assert_eq!(
            strict_plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Unavailable
        );
        assert_eq!(
            strict_plan
                .projected_coverage
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Observed
        );

        // Even inside App Sandbox container without ES, dynamic per-session FS enforcement is Degraded,
        // never falsely claimed Enforced.
        let container_caps = probe_capabilities_with_signals(true, false);
        let container_plan = evaluate_policy(&strict_policy, &container_caps);
        assert!(!container_plan.can_launch);
        assert_eq!(
            container_plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Degraded
        );
    }

    #[test]
    fn macos_restricted_degrades_honestly_and_allows_launch_when_non_strict() {
        let caps = probe_capabilities_with_signals(false, false);
        let restricted = SandboxPolicy {
            level: SandboxLevel::Restricted,
            ..SandboxPolicy::default()
        };
        let plan = evaluate_policy(&restricted, &caps);
        assert!(plan.can_launch);
        assert_eq!(
            plan.projected_coverage.get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Observed
        );
        assert_eq!(
            plan.projected_coverage.get(CoverageDomain::Network),
            ExecutionCoverage::Unavailable
        );
    }
}
