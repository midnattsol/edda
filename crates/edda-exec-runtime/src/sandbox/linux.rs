//! Linux unprivileged `ExecutionSandbox` backend (zero root/admin privileges).
//!
//! Runtime-probes and applies:
//! - Landlock LSM ABI v1–v6 (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`)
//! - Unprivileged user/mount/network/pid namespaces (`unshare` empirical non-mutating fork probe)
//! - `seccomp-bpf` (`PR_SET_NO_NEW_PRIVS` + `SECCOMP_SET_MODE_FILTER` / `PR_SET_SECCOMP`)
//! - User-delegated cgroup v2 (`/sys/fs/cgroup` user slice writability probe)
//! - Process group isolation (`setpgid(0, 0)`) and `pidfd_open` probe

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

use super::net::{LocalBrokerProxy, NetMediator, NetworkMode};
use super::{
    CapabilitySupport, EDDA_NET_BROKER_ENV, LocalBrokerProxyEndpoint, SandboxCapabilities,
    SandboxCommand, SandboxError, SandboxLevel, SandboxPlan, SandboxPolicy, SandboxedChild,
    SandboxedSpawn,
};

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const LANDLOCK_FS_READ_ALL: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const LANDLOCK_FS_WRITE_ALL: u64 = LANDLOCK_FS_READ_ALL
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

const LANDLOCK_FS_FILE_READ: u64 = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;
const LANDLOCK_FS_FILE_WRITE: u64 =
    LANDLOCK_FS_FILE_READ | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

// Classic BPF opcodes for seccomp-bpf filters.
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7;
#[cfg(target_arch = "riscv64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_00F3;
#[cfg(target_arch = "x86")]
const AUDIT_ARCH_CURRENT: u32 = 0x4000_0003;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_DATA_ARG0_OFFSET: u32 = 16;

const SYSTEM_READ_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/ssl/certs",
    "/etc/terminfo",
    "/etc/passwd",
    "/etc/group",
    "/etc/shells",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/zsh",
    "/etc/inputrc",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/dev/urandom",
    "/dev/random",
];

const SYSTEM_DEV_RW_PATHS: &[&str] = &["/dev/null", "/dev/zero", "/dev/tty"];

#[derive(Clone)]
struct PreparedLandlockRule {
    c_path: CString,
    access: u64,
}

struct PreparedSeccomp {
    filters: Vec<SockFilter>,
}

/// Probes all Linux unprivileged sandbox primitives without mutating global OS state.
pub fn probe_capabilities() -> SandboxCapabilities {
    let mut caps = SandboxCapabilities::base_for_os("linux");

    // 1. Landlock ABI probe.
    match probe_landlock_abi() {
        Ok(abi) => {
            caps.landlock = CapabilitySupport::Supported;
            caps.landlock_abi = Some(abi);
        }
        Err(reason) => {
            caps.landlock = CapabilitySupport::Unavailable(reason);
        }
    }

    // 2. Unprivileged user / mount / network / pid namespaces.
    let (user_ns, mnt_ns, net_ns, pid_ns, ns_notes) = probe_namespaces();
    caps.user_namespaces = user_ns;
    caps.mount_namespace = mnt_ns;
    caps.network_namespace = net_ns;
    caps.pid_namespace = pid_ns;
    caps.notes.extend(ns_notes);

    // 3. seccomp-bpf + PR_SET_NO_NEW_PRIVS.
    caps.no_new_privs = probe_no_new_privs();
    caps.seccomp_bpf = probe_seccomp_bpf();

    // 4. User-delegated cgroup v2.
    caps.cgroup_v2_user_slice = probe_cgroup_v2();

    // 5. setpgid + pidfd_open.
    caps.process_group_pidfd = probe_pidfd();

    caps
}

pub(super) fn evaluate_policy(policy: &SandboxPolicy, caps: &SandboxCapabilities) -> SandboxPlan {
    if policy.target_is_wsl_guest {
        let mut missing = Vec::new();
        if policy.level == SandboxLevel::Strict {
            missing.push("wsl_guest_isolation_unsupported".to_owned());
        }
        let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Unsupported);
        let _ = cov.update(
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Observed,
            "Outer host process tracked only; WSL guest internals unsupported",
        );
        return SandboxPlan {
            level: policy.level,
            capabilities: caps.clone(),
            can_launch: missing.is_empty(),
            missing_requirements: missing,
            projected_coverage: cov,
            notes: vec!["WSL guest internals cannot be confined by host Linux sandbox".to_owned()],
        };
    }

    match policy.level {
        SandboxLevel::Off => SandboxPlan {
            level: SandboxLevel::Off,
            capabilities: caps.clone(),
            can_launch: true,
            missing_requirements: Vec::new(),
            projected_coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
            notes: Vec::new(),
        },
        SandboxLevel::Observe => {
            let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
            let _ = cov.update(
                CoverageDomain::Network,
                ExecutionCoverage::Unavailable,
                "Observe mode does not confine OS network sockets",
            );
            SandboxPlan {
                level: SandboxLevel::Observe,
                capabilities: caps.clone(),
                can_launch: true,
                missing_requirements: Vec::new(),
                projected_coverage: cov,
                notes: Vec::new(),
            }
        }
        SandboxLevel::Restricted | SandboxLevel::Strict => {
            let mut missing = Vec::new();
            let mut notes = Vec::new();

            let fs_enforced = caps.landlock.is_supported() && caps.no_new_privs.is_usable();
            if policy.require_fs_enforcement && !fs_enforced {
                missing.push("landlock_fs_enforcement".to_owned());
            }

            let netns_available = caps.network_namespace.is_supported();
            let landlock_net_available = caps.landlock_abi.is_some_and(|v| v >= 4);
            let seccomp_available =
                caps.seccomp_bpf.is_supported() && caps.no_new_privs.is_usable();

            let net_cov = match &policy.network_mode {
                NetworkMode::Disabled => {
                    if policy.require_network_namespace && !netns_available {
                        missing.push("network_namespace_clone_newnet".to_owned());
                        ExecutionCoverage::Unavailable
                    } else if netns_available || (seccomp_available && landlock_net_available) {
                        if !netns_available {
                            notes.push(
                                "CLONE_NEWNET unavailable; NetworkMode::Disabled enforced via seccomp-bpf socket filter + Landlock net ABI >= 4"
                                    .to_owned(),
                            );
                        }
                        ExecutionCoverage::Enforced
                    } else {
                        if policy.require_net_enforcement {
                            missing.push("network_disablement_primitive".to_owned());
                        }
                        ExecutionCoverage::Unavailable
                    }
                }
                NetworkMode::LoopbackOnly => {
                    if netns_available {
                        ExecutionCoverage::Enforced
                    } else {
                        if policy.require_net_enforcement {
                            missing.push("network_namespace_for_loopback_only".to_owned());
                        }
                        notes.push(
                            "CLONE_NEWNET unavailable; LoopbackOnly cannot be kernel-enforced without network namespace"
                                .to_owned(),
                        );
                        ExecutionCoverage::Degraded
                    }
                }
                NetworkMode::BrokeredEndpoints { .. } => {
                    if policy.require_network_namespace {
                        missing.push(
                            "network_namespace_incompatible_with_host_loopback_broker".to_owned(),
                        );
                    }
                    if policy.require_net_enforcement {
                        missing.push(
                            "os_network_enforcement_unavailable_for_brokered_endpoints".to_owned(),
                        );
                    }
                    notes.push(
                        "BrokeredEndpoints mediates cooperative EDDA_NET_BROKER clients via LocalBrokerProxy; kernel AF_INET sockets remain unblocked on host netns"
                            .to_owned(),
                    );
                    // BrokeredEndpoints uses cooperative NetMediator / LocalBrokerProxy.
                    ExecutionCoverage::Cooperative
                }
            };

            let proc_enforced = caps.process_group_pidfd.is_usable();
            if policy.require_process_containment && !proc_enforced {
                missing.push("process_group_containment".to_owned());
            }

            let mut cov = SessionCoverageSnapshot::default();
            let fs_cov = if fs_enforced {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Unavailable
            };
            let proc_cov = if proc_enforced {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Observed
            };
            let _ = cov.update(CoverageDomain::FileSystem, fs_cov, "Linux Landlock probe");
            let _ = cov.update(
                CoverageDomain::Network,
                net_cov,
                "Linux network isolation probe",
            );
            let _ = cov.update(
                CoverageDomain::ProcessTree,
                proc_cov,
                "Linux setpgid + pidfd probe",
            );
            let _ = cov.update(
                CoverageDomain::CommandExec,
                if fs_enforced && seccomp_available {
                    ExecutionCoverage::Enforced
                } else {
                    ExecutionCoverage::Observed
                },
                "Linux pre-exec sandbox",
            );
            let _ = cov.update(
                CoverageDomain::ToolCall,
                ExecutionCoverage::Cooperative,
                "Host/adapter mediation",
            );
            let _ = cov.update(
                CoverageDomain::CredentialAccess,
                ExecutionCoverage::Enforced,
                "CredentialBroker gated",
            );

            let can_launch = match policy.level {
                SandboxLevel::Strict => missing.is_empty(),
                SandboxLevel::Restricted => true,
                SandboxLevel::Off | SandboxLevel::Observe => true,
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
    }
}

/// Initial PTY grid and pixel dimensions passed to `openpty` / `TIOCSWINSZ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyInitialSize {
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

/// Owned Linux PTY master descriptor opened via `libc::openpty` with `FD_CLOEXEC`.
pub struct LinuxPtyMaster {
    fd: OwnedFd,
    tty_name: Option<PathBuf>,
}

impl LinuxPtyMaster {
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
        // SAFETY: `self.fd` is a valid PTY master fd and `&ws` is a valid `libc::winsize`.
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

    pub fn try_clone_reader(&self) -> io::Result<LinuxPtyReader> {
        Ok(LinuxPtyReader(std::fs::File::from(self.fd.try_clone()?)))
    }

    pub fn try_clone_writer(&self) -> io::Result<LinuxPtyWriter> {
        Ok(LinuxPtyWriter(std::fs::File::from(self.fd.try_clone()?)))
    }
}

/// Reader over a Linux PTY master fd that translates slave-hangup `EIO` to clean EOF (`Ok(0)`).
pub struct LinuxPtyReader(std::fs::File);

impl io::Read for LinuxPtyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.raw_os_error() == Some(libc::EIO) => Ok(0),
            other => other,
        }
    }
}

/// Writer over a Linux PTY master fd that emits `VEOF` on drop when canonical mode has `VEOF` set.
pub struct LinuxPtyWriter(std::fs::File);

impl io::Write for LinuxPtyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Drop for LinuxPtyWriter {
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

/// Sandboxed PTY-backed child process spawned with zero pre-exec confinement window.
pub struct SandboxedPtySpawn {
    pub master: LinuxPtyMaster,
    pub child: Child,
    pub applied_level: SandboxLevel,
    pub applied_primitives: Vec<String>,
    pub degraded_reasons: Vec<String>,
    pub coverage: SessionCoverageSnapshot,
    pub capabilities: SandboxCapabilities,
    pub broker_proxy: Option<LocalBrokerProxy>,
    pub broker_addr: Option<SocketAddr>,
}

struct PreparedSandboxState {
    landlock_abi: Option<u32>,
    prepared_rules: Vec<PreparedLandlockRule>,
    handled_fs: u64,
    handled_net: u64,
    use_unshare_net: bool,
    bring_up_loopback: bool,
    prepared_seccomp: Option<PreparedSeccomp>,
    max_nofile: Option<u64>,
    max_as: Option<u64>,
    max_nproc: Option<u64>,
    applied_primitives: Vec<String>,
    degraded_reasons: Vec<String>,
}

fn prepare_sandbox_state(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    program: &OsStr,
    cwd: Option<&Path>,
    initial_primitive: &str,
) -> Result<PreparedSandboxState, SandboxError> {
    let mut applied_primitives = vec![initial_primitive.to_owned()];
    let mut degraded_reasons = plan.missing_requirements.clone();

    let apply_confinement = matches!(
        policy.level,
        SandboxLevel::Restricted | SandboxLevel::Strict
    );

    let landlock_abi = if apply_confinement {
        plan.capabilities.landlock_abi
    } else {
        None
    };

    let prepared_rules = if let Some(abi) = landlock_abi {
        build_landlock_rules(policy, program, cwd, abi)?
    } else {
        Vec::new()
    };

    let handled_fs = if let Some(abi) = landlock_abi {
        handled_fs_for_abi(abi)
    } else {
        0
    };
    let handled_net = if let Some(abi) = landlock_abi
        && abi >= 4
        && matches!(policy.network_mode, NetworkMode::Disabled)
    {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };

    if landlock_abi.is_some() && handled_fs != 0 {
        applied_primitives.push("landlock_fs".to_owned());
    }
    if handled_net != 0 {
        applied_primitives.push("landlock_net".to_owned());
    }

    let use_unshare_net = apply_confinement
        && plan.capabilities.network_namespace.is_supported()
        && matches!(
            policy.network_mode,
            NetworkMode::Disabled | NetworkMode::LoopbackOnly
        );
    let bring_up_loopback =
        use_unshare_net && matches!(policy.network_mode, NetworkMode::LoopbackOnly);
    if use_unshare_net {
        applied_primitives.push("unshare_netns".to_owned());
    }

    let prepared_seccomp = if apply_confinement && plan.capabilities.seccomp_bpf.is_supported() {
        let block_ip_sockets = matches!(policy.network_mode, NetworkMode::Disabled);
        if policy.seccomp_block_dangerous || block_ip_sockets {
            if let Some(filter) =
                build_seccomp_filter(policy.seccomp_block_dangerous, block_ip_sockets)
            {
                applied_primitives.push("seccomp_bpf".to_owned());
                if block_ip_sockets {
                    applied_primitives.push("seccomp_net_disable".to_owned());
                }
                Some(filter)
            } else {
                degraded_reasons.push("seccomp_bpf_unsupported_arch".to_owned());
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let apply_rlimits = policy.level != SandboxLevel::Off;
    let max_nofile = apply_rlimits.then_some(policy.max_open_files).flatten();
    let max_as = apply_rlimits.then_some(policy.max_memory_bytes).flatten();
    let max_nproc = apply_rlimits.then_some(policy.max_processes).flatten();
    if max_nofile.is_some() {
        applied_primitives.push("rlimit_nofile".to_owned());
    }
    if max_as.is_some() {
        applied_primitives.push("rlimit_as".to_owned());
    }
    if max_nproc.is_some() {
        applied_primitives.push("rlimit_nproc".to_owned());
    }

    Ok(PreparedSandboxState {
        landlock_abi,
        prepared_rules,
        handled_fs,
        handled_net,
        use_unshare_net,
        bring_up_loopback,
        prepared_seccomp,
        max_nofile,
        max_as,
        max_nproc,
        applied_primitives,
        degraded_reasons,
    })
}

/// Applies pre-built Linux rlimits, network namespace, `PR_SET_NO_NEW_PRIVS`, Landlock, and
/// seccomp-bpf inside the forked child prior to `exec`. Must remain async-signal-safe.
fn apply_prepared_sandbox_in_child(state: &PreparedSandboxState) -> io::Result<()> {
    if let Some(limit) = state.max_nofile {
        apply_rlimit(libc::RLIMIT_NOFILE, limit)?;
    }
    if let Some(limit) = state.max_as {
        apply_rlimit(libc::RLIMIT_AS, limit)?;
    }
    if let Some(limit) = state.max_nproc {
        apply_rlimit(libc::RLIMIT_NPROC, limit)?;
    }

    if state.use_unshare_net {
        // SAFETY: `unshare(CLONE_NEWUSER | CLONE_NEWNET)` is an async-signal-safe syscall in
        // the newly forked single-threaded child before `exec`.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if state.bring_up_loopback {
            bring_up_lo_interface()?;
        }
    }

    if (state.landlock_abi.is_some() || state.prepared_seccomp.is_some())
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` is async-signal-safe.
        && unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
    {
        return Err(io::Error::last_os_error());
    }

    if let Some(abi) = state.landlock_abi {
        apply_landlock_ruleset(
            abi,
            state.handled_fs,
            state.handled_net,
            &state.prepared_rules,
        )?;
    }

    if let Some(seccomp) = &state.prepared_seccomp {
        apply_seccomp_filter(seccomp)?;
    }

    Ok(())
}

/// Spawns an interactive PTY-backed child process with zero temporal confinement window:
/// PTY master/slave are opened via `libc::openpty` (`FD_CLOEXEC`, `TIOCSWINSZ`), and
/// `setsid` + `TIOCSCTTY` + `setrlimit` + user/netns + Landlock + seccomp-bpf run inside
/// `CommandExt::pre_exec` before `exec`.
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

    let (master_fd, slave_fd, tty_name) = open_linux_pty(size)?;
    let master_raw = master_fd.as_raw_fd();
    let slave_raw = slave_fd.as_raw_fd();

    let mut prepared = prepare_sandbox_state(
        policy,
        plan,
        command.program,
        command.cwd,
        "setsid_tiocsctty",
    )?;
    if broker_proxy.is_some() {
        prepared
            .applied_primitives
            .push("local_broker_proxy".to_owned());
    }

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

    let applied_primitives = prepared.applied_primitives.clone();
    let degraded_reasons = prepared.degraded_reasons.clone();

    // SAFETY: `pre_exec` executes in the forked child prior to `exec` using exclusively
    // async-signal-safe POSIX/Linux syscalls (`signal`, `sigprocmask`, `setsid`, `ioctl(TIOCSCTTY)`,
    // `close`, `setrlimit`, `unshare`, `prctl`, `syscall(SYS_landlock_*)`) over pre-allocated data.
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

            apply_prepared_sandbox_in_child(&prepared)
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SandboxError::SpawnFailed(format!("spawn PTY child failed: {e}")))?;
    drop(slave_fd);
    child.stdin.take();
    child.stdout.take();
    child.stderr.take();

    Ok(SandboxedPtySpawn {
        master: LinuxPtyMaster {
            fd: master_fd,
            tty_name,
        },
        child,
        applied_level: policy.level,
        applied_primitives,
        degraded_reasons,
        coverage: plan.projected_coverage.clone(),
        capabilities: plan.capabilities.clone(),
        broker_proxy,
        broker_addr,
    })
}

fn open_linux_pty(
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

    // SAFETY: `master` and `slave` are newly opened unique file descriptors from `openpty`.
    let master_fd = unsafe { OwnedFd::from_raw_fd(master) };
    // SAFETY: `slave` is a newly opened unique file descriptor from `openpty`.
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave) };

    for fd in [master_fd.as_raw_fd(), slave_fd.as_raw_fd()] {
        // SAFETY: `fd` is an open descriptor just returned by `openpty`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags == -1
            // SAFETY: `fd` is open and `flags` is valid.
            || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
        {
            return Err(SandboxError::SpawnFailed(format!(
                "fcntl FD_CLOEXEC failed: {}",
                io::Error::last_os_error()
            )));
        }
    }

    // SAFETY: `master_fd` is a valid PTY master descriptor and `&ws` is a valid `winsize`.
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
        // SAFETY: `buf` has writable length `buf.len()` for `ttyname_r`.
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
        let cstr = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
        return Some(PathBuf::from(OsStr::from_bytes(cstr.to_bytes())));
    }
}

pub(super) fn spawn_command(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    command: &SandboxCommand<'_>,
) -> Result<SandboxedSpawn, SandboxError> {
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

    let prepared = prepare_sandbox_state(policy, plan, command.program, command.cwd, "setpgid")?;
    let applied_primitives = prepared.applied_primitives.clone();
    let degraded_reasons = prepared.degraded_reasons.clone();

    // SAFETY: `pre_exec` runs in the forked child prior to `exec` using strictly async-signal-safe
    // POSIX/Linux syscalls (`setpgid`, `setrlimit`, `unshare`, `prctl`, `open`, `fstat`,
    // `syscall(SYS_landlock_*)`, `close`) over pre-allocated `CString` and `SockFilter` slices
    // with zero Rust heap allocation inside the hook.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            apply_prepared_sandbox_in_child(&prepared)
        });
    }

    let child = cmd
        .spawn()
        .map_err(|e| SandboxError::SpawnFailed(format!("spawn failed: {e}")))?;

    Ok(SandboxedSpawn {
        child: SandboxedChild::Std(child),
        applied_level: policy.level,
        applied_primitives,
        degraded_reasons,
        coverage: plan.projected_coverage.clone(),
        capabilities: plan.capabilities.clone(),
        _backend_guard: None,
    })
}

fn handled_fs_for_abi(abi: u32) -> u64 {
    let v1 = (1u64 << 13) - 1;
    let v2 = v1 | LANDLOCK_ACCESS_FS_REFER;
    let v3 = v2 | LANDLOCK_ACCESS_FS_TRUNCATE;
    match abi {
        0 => 0,
        1 => v1,
        2 => v2,
        _ => v3,
    }
}

fn build_landlock_rules(
    policy: &SandboxPolicy,
    program: &OsStr,
    cwd: Option<&Path>,
    abi: u32,
) -> Result<Vec<PreparedLandlockRule>, SandboxError> {
    let handled = handled_fs_for_abi(abi);
    let read_mask = LANDLOCK_FS_READ_ALL & handled;
    let write_mask = LANDLOCK_FS_WRITE_ALL & handled;

    let mut merged: BTreeMap<PathBuf, u64> = BTreeMap::new();
    let mut add_path = |p: &Path, mask: u64| {
        if std::fs::symlink_metadata(p).is_ok() {
            merged
                .entry(p.to_path_buf())
                .and_modify(|m| *m |= mask)
                .or_insert(mask);
            if let Ok(canon) = std::fs::canonicalize(p)
                && canon != p
            {
                merged
                    .entry(canon)
                    .and_modify(|m| *m |= mask)
                    .or_insert(mask);
            }
        }
    };

    if policy.include_system_read_paths {
        for sys_path in SYSTEM_READ_PATHS {
            add_path(Path::new(sys_path), read_mask);
        }
        for dev_path in SYSTEM_DEV_RW_PATHS {
            add_path(Path::new(dev_path), write_mask);
        }
        // Allow executing the target binary itself when invoked by explicit path outside `/usr`.
        let prog_path = Path::new(program);
        if prog_path.components().count() > 1 {
            let full = if prog_path.is_absolute() {
                prog_path.to_path_buf()
            } else if let Some(dir) = cwd {
                dir.join(prog_path)
            } else {
                prog_path.to_path_buf()
            };
            add_path(&full, read_mask);
        }
    }

    for p in &policy.readable_paths {
        add_path(p, read_mask);
    }
    for p in &policy.writable_paths {
        add_path(p, write_mask);
    }

    let mut rules = Vec::with_capacity(merged.len());
    for (path, access) in merged {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::InvalidPolicy(format!("path contains NUL byte: {}", path.display()))
        })?;
        rules.push(PreparedLandlockRule { c_path, access });
    }
    Ok(rules)
}

fn apply_rlimit(resource: libc::__rlimit_resource_t, limit: u64) -> std::io::Result<()> {
    let rlim = libc::rlimit {
        rlim_cur: limit as libc::rlim_t,
        rlim_max: limit as libc::rlim_t,
    };
    // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
    if unsafe { libc::setrlimit(resource, &raw const rlim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn apply_landlock_ruleset(
    abi: u32,
    handled_fs: u64,
    handled_net: u64,
    rules: &[PreparedLandlockRule],
) -> std::io::Result<()> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };
    let attr_size = if abi >= 4 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };
    // SAFETY: `attr` is valid for `attr_size` bytes matching Landlock kernel UAPI.
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            (&raw const attr).cast::<libc::c_void>(),
            attr_size,
            0 as libc::c_uint,
        )
    };
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as i32;

    for rule in rules {
        // SAFETY: `rule.c_path` is a pre-allocated NUL-terminated path.
        let path_fd = unsafe { libc::open(rule.c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if path_fd < 0 {
            continue;
        }

        // SAFETY: `stat_buf` is zero-initialized stack storage for `fstat`.
        let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path_fd` is an open `O_PATH` file descriptor.
        if unsafe { libc::fstat(path_fd, &raw mut stat_buf) } != 0 {
            // SAFETY: `path_fd` is open.
            unsafe { libc::close(path_fd) };
            // SAFETY: `ruleset_fd` is open.
            unsafe { libc::close(ruleset_fd) };
            return Err(std::io::Error::last_os_error());
        }

        let is_dir = (stat_buf.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed_access = if is_dir {
            rule.access & handled_fs
        } else {
            let file_mask = if (rule.access & LANDLOCK_ACCESS_FS_WRITE_FILE) != 0 {
                LANDLOCK_FS_FILE_WRITE
            } else {
                LANDLOCK_FS_FILE_READ
            };
            rule.access & file_mask & handled_fs
        };

        if allowed_access != 0 {
            let path_attr = LandlockPathBeneathAttr {
                allowed_access,
                parent_fd: path_fd,
            };
            // SAFETY: `ruleset_fd` and `path_attr` are valid per Linux Landlock UAPI.
            let add_rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    (&raw const path_attr).cast::<libc::c_void>(),
                    0 as libc::c_uint,
                )
            };
            if add_rc != 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: `path_fd` and `ruleset_fd` are open.
                unsafe {
                    libc::close(path_fd);
                    libc::close(ruleset_fd);
                }
                return Err(err);
            }
        }

        // SAFETY: `path_fd` is open.
        unsafe { libc::close(path_fd) };
    }

    // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor and `PR_SET_NO_NEW_PRIVS` is set.
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0 as libc::c_uint) };
    let saved_err = std::io::Error::last_os_error();
    // SAFETY: `ruleset_fd` is open.
    unsafe { libc::close(ruleset_fd) };
    if rc != 0 {
        return Err(saved_err);
    }
    Ok(())
}

fn bring_up_lo_interface() -> std::io::Result<()> {
    // SAFETY: Opening an AF_INET SOCK_DGRAM socket inside the newly unshared netns.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `ifreq` is zero-initialized and populated with `"lo\0"`.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;
    // SAFETY: `ifr_ifru.ifru_flags` is valid for `SIOCGIFFLAGS` / `SIOCSIFFLAGS`.
    let rc = unsafe {
        if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &raw mut ifr) != 0 {
            -1
        } else {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &raw mut ifr)
        }
    };
    let err = std::io::Error::last_os_error();
    // SAFETY: `sock` is an open socket FD.
    unsafe { libc::close(sock) };
    if rc != 0 {
        return Err(err);
    }
    Ok(())
}

fn build_seccomp_filter(block_dangerous: bool, block_ip_sockets: bool) -> Option<PreparedSeccomp> {
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    )))]
    {
        let _ = (block_dangerous, block_ip_sockets);
        return None;
    }

    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    ))]
    {
        let ret_allow = SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        };
        let ret_eperm = SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        };
        let ret_kill = SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_KILL_PROCESS,
        };

        let mut filters = Vec::new();
        // 1. Verify syscall ABI architecture matches host arch.
        filters.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH_OFFSET,
        });
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_CURRENT,
        });
        filters.push(ret_kill);

        // 2. If IP sockets are disabled, inspect `SYS_socket` arg0 (`domain`).
        if block_ip_sockets {
            filters.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            });
            // If nr == SYS_socket, check domain; else skip the 9 domain-check instructions.
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 9,
                k: libc::SYS_socket as u32,
            });
            filters.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_ARG0_OFFSET,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 4,
                jf: 0,
                k: libc::AF_INET as u32,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 3,
                jf: 0,
                k: libc::AF_INET6 as u32,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: libc::AF_NETLINK as u32,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: libc::AF_PACKET as u32,
            });
            filters.push(ret_allow);
            filters.push(ret_eperm);
            // Make sure if nr != SYS_socket we land AFTER `ret_eperm`!
            // Let's verify count from the `nr == SYS_socket` instruction:
            // +0: ld arg0
            // +1: jeq AF_INET (jt=4 -> +6 ret_eperm)
            // +2: jeq AF_INET6 (jt=3 -> +6 ret_eperm)
            // +3: jeq AF_NETLINK (jt=2 -> +6 ret_eperm)
            // +4: jeq AF_PACKET (jt=1 -> +6 ret_eperm)
            // +5: ret_allow
            // +6: ret_eperm
            // So `jf` on `nr == SYS_socket` should skip 7 instructions! Let's fix `jf: 7`.
            let len = filters.len();
            filters[len - 8].jf = 7;
        }

        // 3. Block dangerous privilege/kernel/tracing syscalls.
        if block_dangerous {
            filters.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            });
            let denied: &[libc::c_long] = &[
                libc::SYS_ptrace,
                libc::SYS_mount,
                libc::SYS_umount2,
                libc::SYS_pivot_root,
                libc::SYS_kexec_load,
                libc::SYS_init_module,
                libc::SYS_finit_module,
                libc::SYS_delete_module,
                libc::SYS_bpf,
                libc::SYS_keyctl,
                libc::SYS_add_key,
                libc::SYS_request_key,
                libc::SYS_perf_event_open,
                libc::SYS_unshare,
                libc::SYS_setns,
            ];
            let total = denied.len();
            for (idx, &nr) in denied.iter().enumerate() {
                let jump_to_eperm = (total - idx) as u8;
                filters.push(SockFilter {
                    code: BPF_JMP_JEQ_K,
                    jt: jump_to_eperm,
                    jf: 0,
                    k: nr as u32,
                });
            }
            filters.push(ret_allow);
            filters.push(ret_eperm);
        } else {
            filters.push(ret_allow);
        }

        Some(PreparedSeccomp { filters })
    }
}

fn apply_seccomp_filter(seccomp: &PreparedSeccomp) -> std::io::Result<()> {
    let prog = SockFprog {
        len: u16::try_from(seccomp.filters.len()).unwrap_or(u16::MAX),
        filter: seccomp.filters.as_ptr(),
    };
    // SAFETY: `prog` points to a pre-allocated static-layout BPF filter program and
    // `PR_SET_NO_NEW_PRIVS` was already enabled above.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
            0,
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn probe_landlock_abi() -> Result<u32, String> {
    // SAFETY: Passing NULL attr + 0 size + `LANDLOCK_CREATE_RULESET_VERSION` performs a
    // read-only ABI query without allocating or mutating process state.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc > 0 {
        Ok(rc as u32)
    } else {
        let err = std::io::Error::last_os_error();
        Err(format!("Landlock unavailable: {err}"))
    }
}

fn probe_namespaces() -> (
    CapabilitySupport,
    CapabilitySupport,
    CapabilitySupport,
    CapabilitySupport,
    Vec<String>,
) {
    let mut notes = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        && raw.trim() == "0"
    {
        let reason =
            "sysctl kernel.unprivileged_userns_clone=0 disables unprivileged namespaces".to_owned();
        return (
            CapabilitySupport::Unavailable(reason.clone()),
            CapabilitySupport::Unavailable(reason.clone()),
            CapabilitySupport::Unavailable(reason.clone()),
            CapabilitySupport::Unavailable(reason),
            notes,
        );
    }

    if let Ok(raw) =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        && raw.trim() == "1"
    {
        notes.push("kernel.apparmor_restrict_unprivileged_userns=1 detected on host".to_owned());
    }

    let user_res = empirical_unshare_probe(libc::CLONE_NEWUSER);
    let mnt_res = empirical_unshare_probe(libc::CLONE_NEWUSER | libc::CLONE_NEWNS);
    let net_res = empirical_unshare_probe(libc::CLONE_NEWUSER | libc::CLONE_NEWNET);
    let pid_res = empirical_unshare_probe(libc::CLONE_NEWUSER | libc::CLONE_NEWPID);

    (user_res, mnt_res, net_res, pid_res, notes)
}

fn empirical_unshare_probe(flags: libc::c_int) -> CapabilitySupport {
    // SAFETY: `fork()` followed immediately in the child by ONLY async-signal-safe
    // `libc::unshare` + `libc::_exit` does not touch Rust heap locks or global OS state.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return CapabilitySupport::Unavailable(format!(
            "fork probe failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // SAFETY: Async-signal-safe syscalls inside forked probe child before immediate `_exit`.
        unsafe {
            let rc = libc::unshare(flags);
            if rc == 0 {
                libc::_exit(0);
            }
            let code = (*libc::__errno_location()).clamp(1, 250);
            libc::_exit(code);
        }
    }

    let mut status = 0i32;
    loop {
        // SAFETY: `pid` is a valid child PID owned by this probe.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if waited < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return CapabilitySupport::Unavailable(format!("waitpid failed: {err}"));
        }
        break;
    }

    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        if code == 0 {
            CapabilitySupport::Supported
        } else {
            let err = std::io::Error::from_raw_os_error(code);
            CapabilitySupport::Unavailable(format!("unshare failed: {err}"))
        }
    } else {
        CapabilitySupport::Unavailable("unshare probe child terminated by signal".to_owned())
    }
}

fn probe_no_new_privs() -> CapabilitySupport {
    // SAFETY: `PR_GET_NO_NEW_PRIVS` (39) is a read-only prctl query.
    let rc = unsafe { libc::prctl(39, 0, 0, 0, 0) };
    if rc >= 0 {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(format!(
            "PR_GET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

fn probe_seccomp_bpf() -> CapabilitySupport {
    let mut action: u32 = libc::SECCOMP_RET_ERRNO;
    // SAFETY: `SECCOMP_GET_ACTION_AVAIL` is a read-only capability query over a valid `u32`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL,
            0usize,
            (&raw mut action).cast::<libc::c_void>(),
        )
    };
    if rc == 0 {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(format!(
            "seccomp-bpf unavailable: {}",
            std::io::Error::last_os_error()
        ))
    }
}

fn probe_cgroup_v2() -> CapabilitySupport {
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return CapabilitySupport::Unavailable(
            "cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup".to_owned(),
        );
    }

    // SAFETY: `geteuid()` is always safe to call.
    let uid = unsafe { libc::geteuid() };
    let user_service_dir = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
    ));

    let current_rel = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(|rel| rel.trim_start_matches('/').to_owned())
        });

    let candidates = [
        current_rel.map(|rel| PathBuf::from("/sys/fs/cgroup").join(rel)),
        Some(user_service_dir),
    ];

    for cand in candidates.into_iter().flatten() {
        if cand.is_dir()
            && let Ok(c_path) = CString::new(cand.as_os_str().as_bytes())
        {
            // SAFETY: `c_path` is a valid NUL-terminated path checking write permission only.
            if unsafe { libc::access(c_path.as_ptr(), libc::W_OK) } == 0 {
                return CapabilitySupport::Supported;
            }
        }
    }

    CapabilitySupport::Unavailable(
        "user-delegated cgroup v2 slice is not writable without privilege".to_owned(),
    )
}

fn probe_pidfd() -> CapabilitySupport {
    let self_pid = std::process::id();
    // SAFETY: `SYS_pidfd_open` opens a temporary pidfd for the current process, closed immediately.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            self_pid as libc::pid_t,
            0 as libc::c_uint,
        )
    };
    if fd >= 0 {
        // SAFETY: `fd` was just returned by `SYS_pidfd_open`.
        unsafe { libc::close(fd as i32) };
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Partial(format!(
            "setpgid available; pidfd_open unavailable: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::ExecutionSandbox;
    use std::ffi::OsString;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-linux-sandbox-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn find_python_or_sh() -> Option<(&'static str, bool)> {
        if Path::new("/usr/bin/python3").exists() {
            Some(("/usr/bin/python3", true))
        } else if Path::new("/bin/sh").exists() {
            Some(("/bin/sh", false))
        } else {
            None
        }
    }

    #[test]
    fn probes_linux_capabilities_honestly() {
        let sb = ExecutionSandbox::new("edda");
        let caps = sb.probe_capabilities();
        eprintln!(
            "probed_host_sandbox_capabilities={}",
            crate::sandbox::sandbox_capabilities_summary(&caps)
        );
        assert_eq!(caps.os, "linux");
        assert!(!caps.retroactive_isolation_possible);
        assert!(caps.no_new_privs.is_supported());
        assert!(caps.process_group_pidfd.is_usable());
        assert!(caps.wsl_guest_isolation.detail().is_some());
    }

    #[test]
    fn strict_refuses_launch_when_required_primitive_unavailable() {
        let root = fresh_temp_dir("strict-refuse");
        let sb = ExecutionSandbox::new("edda");
        let caps = sb.probe_capabilities();

        let true_cmd = SandboxCommand {
            program: OsStr::new("/bin/true"),
            args: &[],
            cwd: Some(&root),
            env_clear: true,
            envs: &[],
        };

        // 1. WSL guest target must always refuse in Strict mode.
        let wsl_policy = SandboxPolicy {
            target_is_wsl_guest: true,
            ..SandboxPolicy::strict_offline_workspace(root.clone())
        };
        let err = sb.spawn_command(None, &wsl_policy, &true_cmd).unwrap_err();
        assert!(matches!(
            err,
            SandboxError::StrictRequirementsUnavailable { .. }
        ));

        // 2. When unprivileged CLONE_NEWNET is blocked on this kernel/container, requiring
        //    network namespace in Strict mode MUST refuse launch cleanly.
        if !caps.network_namespace.is_supported() {
            let mut netns_policy = SandboxPolicy::strict_offline_workspace(root.clone());
            netns_policy.require_network_namespace = true;
            let err2 = sb
                .spawn_command(None, &netns_policy, &true_cmd)
                .unwrap_err();
            assert!(matches!(
                err2,
                SandboxError::StrictRequirementsUnavailable { .. }
            ));

            let loop_policy = SandboxPolicy {
                level: SandboxLevel::Strict,
                network_mode: NetworkMode::LoopbackOnly,
                readable_paths: vec![root.clone()],
                writable_paths: vec![root.clone()],
                ..SandboxPolicy::default()
            };
            let err3 = sb.spawn_command(None, &loop_policy, &true_cmd).unwrap_err();
            assert!(matches!(
                err3,
                SandboxError::StrictRequirementsUnavailable { .. }
            ));
        }

        // 3. Strict with require_net_enforcement=true and BrokeredEndpoints (Cooperative only)
        //    MUST refuse launch, whereas Restricted allows launch with Cooperative coverage.
        let brokered_strict = SandboxPolicy {
            level: SandboxLevel::Strict,
            network_mode: NetworkMode::BrokeredEndpoints {
                allow_loopback: true,
                allowed_endpoints: Vec::new(),
            },
            readable_paths: vec![root.clone()],
            writable_paths: vec![root.clone()],
            require_net_enforcement: true,
            ..SandboxPolicy::default()
        };
        let err_brokered = sb
            .spawn_command(None, &brokered_strict, &true_cmd)
            .unwrap_err();
        assert!(matches!(
            err_brokered,
            SandboxError::StrictRequirementsUnavailable { .. }
        ));

        let mut brokered_netns = brokered_strict.clone();
        brokered_netns.require_net_enforcement = false;
        brokered_netns.require_network_namespace = true;
        let plan_brokered_netns = sb.evaluate_policy(&brokered_netns);
        assert!(!plan_brokered_netns.can_launch);

        let mut brokered_restricted = brokered_strict;
        brokered_restricted.level = SandboxLevel::Restricted;
        let plan_restricted = sb.evaluate_policy(&brokered_restricted);
        assert!(plan_restricted.can_launch);
        assert_eq!(
            plan_restricted
                .projected_coverage
                .get(CoverageDomain::Network),
            ExecutionCoverage::Cooperative
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disposable_child_enforces_positive_and_negative_fs_and_offline_network_restrictions() {
        let sb = ExecutionSandbox::new("edda");
        let caps = sb.probe_capabilities();
        if !caps.landlock.is_supported() || !caps.seccomp_bpf.is_supported() {
            return;
        }
        let Some((prog, has_python)) = find_python_or_sh() else {
            return;
        };

        let root = fresh_temp_dir("enforce");
        let allowed_dir = root.join("allowed");
        let readonly_dir = root.join("readonly");
        let forbidden_dir = root.join("forbidden");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&readonly_dir).unwrap();
        std::fs::create_dir_all(&forbidden_dir).unwrap();
        std::fs::write(readonly_dir.join("ro.txt"), b"readonly-ok").unwrap();
        std::fs::write(forbidden_dir.join("secret.txt"), b"top-secret").unwrap();

        // Offline local listener on 127.0.0.1 to prove Disabled sandbox blocks even loopback
        // TCP sockets at the kernel level!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
        policy.readable_paths.push(readonly_dir.clone());

        let allowed_file = allowed_dir.join("written.txt");
        let ro_file = readonly_dir.join("ro.txt");
        let forbidden_file = forbidden_dir.join("secret.txt");

        if has_python {
            let script = format!(
                concat!(
                    "import socket, sys\n",
                    "# 1. Positive write in allowed workspace\n",
                    "with open({allowed:?}, 'w') as f: f.write('ok')\n",
                    "# 2. Positive read in read-only path\n",
                    "assert open({ro:?}).read() == 'readonly-ok'\n",
                    "# 3. Negative write in read-only path\n",
                    "try:\n",
                    "    open({ro:?}, 'a').write('x')\n",
                    "    sys.exit(10)\n",
                    "except PermissionError: pass\n",
                    "# 4. Negative read in forbidden sibling path\n",
                    "try:\n",
                    "    open({forbidden:?}).read()\n",
                    "    sys.exit(11)\n",
                    "except PermissionError: pass\n",
                    "# 5. Negative network connect in Disabled mode\n",
                    "try:\n",
                    "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
                    "    s.connect(('127.0.0.1', {port}))\n",
                    "    sys.exit(12)\n",
                    "except PermissionError: pass\n",
                    "except OSError: pass\n",
                    "print('ALL_SANDBOX_CHECKS_PASSED')\n",
                ),
                allowed = allowed_file.to_string_lossy(),
                ro = ro_file.to_string_lossy(),
                forbidden = forbidden_file.to_string_lossy(),
                port = port,
            );
            let args = vec![OsString::from("-c"), OsString::from(script)];
            let cmd = SandboxCommand {
                program: OsStr::new(prog),
                args: &args,
                cwd: Some(&allowed_dir),
                env_clear: true,
                envs: &[],
            };
            let spawned = sb.spawn_command(None, &policy, &cmd).unwrap();
            let child_pid = spawned.child.id();
            // Verify child has its own process group (`pgid == pid`).
            // SAFETY: `getpgid` with valid child PID.
            let pgid = unsafe { libc::getpgid(child_pid as libc::pid_t) };
            assert_eq!(pgid, child_pid as libc::pid_t);

            let output = spawned.child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "sandboxed child failed (status={}): stdout={}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("ALL_SANDBOX_CHECKS_PASSED"));
            assert_eq!(std::fs::read_to_string(&allowed_file).unwrap(), "ok");
        } else {
            let script = format!(
                "echo ok > '{}' && cat '{}' >/dev/null && ! cat '{}' 2>/dev/null",
                allowed_file.display(),
                ro_file.display(),
                forbidden_file.display()
            );
            let args = vec![OsString::from("-c"), OsString::from(script)];
            let cmd = SandboxCommand {
                program: OsStr::new(prog),
                args: &args,
                cwd: Some(&allowed_dir),
                env_clear: true,
                envs: &[],
            };
            let spawned = sb.spawn_command(None, &policy, &cmd).unwrap();
            let output = spawned.child.wait_with_output().unwrap();
            assert!(output.status.success());
            assert_eq!(std::fs::read_to_string(&allowed_file).unwrap().trim(), "ok");
        }

        drop(listener);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pty_spawn_enforces_strict_landlock_resize_signals_and_brokered_net() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};

        let sb = ExecutionSandbox::new("edda");
        let caps = sb.probe_capabilities();
        let root = fresh_temp_dir("pty-enforce");
        let allowed_dir = root.join("allowed");
        let forbidden_dir = root.join("forbidden");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&forbidden_dir).unwrap();
        std::fs::write(forbidden_dir.join("secret.txt"), b"top-secret").unwrap();

        // 1. Observe mode spawns interactive PTY without Landlock/seccomp, scrubs adapter env.
        let obs_policy = SandboxPolicy {
            level: SandboxLevel::Observe,
            ..SandboxPolicy::default()
        };
        let obs_plan = sb.evaluate_policy(&obs_policy);
        assert!(obs_plan.can_launch);
        let obs_args = vec![
            OsString::from("-c"),
            OsString::from("stty size && echo TOKEN=$EDDA_ADAPTER_TOKEN"),
        ];
        let obs_envs = vec![(
            OsString::from("EDDA_ADAPTER_TOKEN"),
            OsString::from("leaked-token"),
        )];
        let obs_cmd = SandboxCommand {
            program: OsStr::new("/bin/sh"),
            args: &obs_args,
            cwd: Some(&allowed_dir),
            env_clear: false,
            envs: &obs_envs,
        };
        let mut obs_spawned = spawn_pty_command(
            &obs_policy,
            &obs_plan,
            &obs_cmd,
            PtyInitialSize {
                cols: 92,
                rows: 31,
                pixel_width: 736,
                pixel_height: 496,
            },
            &["EDDA_ADAPTER_TOKEN".to_owned()],
            None,
        )
        .unwrap();
        assert!(
            !obs_spawned
                .applied_primitives
                .iter()
                .any(|p| p == "landlock_fs")
        );
        // Verify scrub_env_keys overrides both parent env and command.envs.
        let mut obs_reader = obs_spawned.master.try_clone_reader().unwrap();
        let mut obs_out = String::new();
        let _ = obs_reader.read_to_string(&mut obs_out);
        let _ = obs_spawned.child.wait();
        assert!(obs_out.contains("31 92"), "stty size output: {obs_out:?}");
        assert!(
            !obs_out.contains("leaked-token") && obs_out.contains("TOKEN="),
            "scrub_env_keys must strip EDDA_ADAPTER_TOKEN even when supplied in command.envs: {obs_out:?}"
        );

        // 2. Restricted + BrokeredEndpoints starts LocalBrokerProxy and injects EDDA_NET_BROKER.
        let broker_policy = SandboxPolicy {
            level: SandboxLevel::Restricted,
            network_mode: NetworkMode::BrokeredEndpoints {
                allow_loopback: true,
                allowed_endpoints: Vec::new(),
            },
            readable_paths: vec![allowed_dir.clone()],
            writable_paths: vec![allowed_dir.clone()],
            ..SandboxPolicy::default()
        };
        let broker_plan = sb.evaluate_policy(&broker_policy);
        assert!(broker_plan.can_launch);
        let br_args = vec![
            OsString::from("-c"),
            OsString::from("echo BROKER=$EDDA_NET_BROKER"),
        ];
        let br_cmd = SandboxCommand {
            program: OsStr::new("/bin/sh"),
            args: &br_args,
            cwd: Some(&allowed_dir),
            env_clear: true,
            envs: &[],
        };
        let mut br_spawned = spawn_pty_command(
            &broker_policy,
            &broker_plan,
            &br_cmd,
            PtyInitialSize {
                cols: 80,
                rows: 24,
                pixel_width: 640,
                pixel_height: 384,
            },
            &[],
            None,
        )
        .unwrap();
        let broker_addr = br_spawned.broker_addr.expect("broker proxy should start");
        assert!(br_spawned.broker_proxy.is_some());
        let mut br_reader = br_spawned.master.try_clone_reader().unwrap();
        let mut br_out = String::new();
        let _ = br_reader.read_to_string(&mut br_out);
        let _ = br_spawned.child.wait();
        assert!(
            br_out.contains(&format!("BROKER=tcp://{broker_addr}")),
            "broker output: {br_out:?}"
        );
        // Dropping `br_spawned` shuts down the LocalBrokerProxy listener cleanly.
        drop(br_spawned);
        assert!(
            std::net::TcpStream::connect_timeout(&broker_addr, Duration::from_millis(200)).is_err()
        );

        // 3. Strict PTY with Landlock + seccomp enforces FS boundaries, resize, and SIGINT.
        if caps.landlock.is_supported() && caps.seccomp_bpf.is_supported() {
            let strict_policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
            let strict_plan = sb.evaluate_policy(&strict_policy);
            assert!(strict_plan.can_launch);

            let args = vec![OsString::from("-i")];
            let path_env = vec![(
                OsString::from("PATH"),
                OsString::from("/usr/local/bin:/usr/bin:/bin"),
            )];
            let cmd = SandboxCommand {
                program: OsStr::new("/bin/sh"),
                args: &args,
                cwd: Some(&allowed_dir),
                env_clear: true,
                envs: &path_env,
            };
            let mut spawned = spawn_pty_command(
                &strict_policy,
                &strict_plan,
                &cmd,
                PtyInitialSize {
                    cols: 80,
                    rows: 24,
                    pixel_width: 640,
                    pixel_height: 384,
                },
                &[],
                None,
            )
            .unwrap();
            assert!(
                spawned
                    .applied_primitives
                    .iter()
                    .any(|p| p == "landlock_fs")
            );
            assert!(
                spawned
                    .applied_primitives
                    .iter()
                    .any(|p| p == "seccomp_bpf")
            );

            let mut reader = spawned.master.try_clone_reader().unwrap();
            let mut writer = spawned.master.try_clone_writer().unwrap();

            // Resize master and verify TIOCGWINSZ + interactive execution.
            spawned
                .master
                .resize(PtyInitialSize {
                    cols: 111,
                    rows: 37,
                    pixel_width: 888,
                    pixel_height: 592,
                })
                .unwrap();
            assert_eq!(spawned.master.get_size().unwrap().cols, 111);

            let out_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            let out_bg = std::sync::Arc::clone(&out_buf);
            let reader_thread = std::thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                while let Ok(n) = reader.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    out_bg.lock().unwrap().extend_from_slice(&tmp[..n]);
                }
            });

            let allowed_file = allowed_dir.join("pty_ok.txt");
            let forbidden_file = forbidden_dir.join("secret.txt");
            let script_cmd = format!(
                "echo ok > '{}' 2>/dev/null; cat '{}' >/dev/null 2>&1 || echo FORBIDDEN_BLOCKED; stty size; exit\n",
                allowed_file.display(),
                forbidden_file.display()
            );
            writer.write_all(script_cmd.as_bytes()).unwrap();
            writer.flush().unwrap();

            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if spawned.child.try_wait().unwrap().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            drop(writer);
            let status = spawned.child.wait().unwrap();
            let _ = reader_thread.join();
            let captured = String::from_utf8_lossy(&out_buf.lock().unwrap()).into_owned();
            assert!(status.success(), "strict PTY shell failed: {captured:?}");
            assert_eq!(std::fs::read_to_string(&allowed_file).unwrap().trim(), "ok");
            assert!(
                captured.contains("FORBIDDEN_BLOCKED"),
                "forbidden read should fail under Landlock: {captured:?}"
            );
            assert!(
                captured.contains("37 111"),
                "resize should propagate to PTY child: {captured:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
