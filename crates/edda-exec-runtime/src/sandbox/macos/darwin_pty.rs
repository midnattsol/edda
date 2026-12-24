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
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCSWINSZ as _, &raw const ws) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn get_size(&self) -> io::Result<PtyInitialSize> {
        // SAFETY: `ws` is zero-initialized stack storage for `TIOCGWINSZ`.
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: `self.fd` is a valid PTY master fd and `&mut ws` is writable.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::TIOCGWINSZ as _, &raw mut ws) } != 0 {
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
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
        {
            return Err(SandboxError::SpawnFailed(format!(
                "fcntl FD_CLOEXEC failed: {}",
                io::Error::last_os_error()
            )));
        }
    }

    // SAFETY: `master_fd` is a valid PTY master fd and `&ws` is a valid `winsize`.
    if unsafe { libc::ioctl(master_fd.as_raw_fd(), libc::TIOCSWINSZ as _, &raw const ws) } != 0 {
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
