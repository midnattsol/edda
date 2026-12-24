//! Linux unprivileged `ExecutionSandbox` backend (zero root/admin privileges).
//!
//! Runtime-probes and applies:
//! - Landlock LSM ABI v1–v6 (`landlock_create_ruleset` / `landlock_add_rule` / `landlock_restrict_self`)
//! - Unprivileged user/mount/network/pid namespaces (`unshare` empirical non-mutating fork probe)
//! - `seccomp-bpf` (`PR_SET_NO_NEW_PRIVS` + `SECCOMP_SET_MODE_FILTER` / `PR_SET_SECCOMP`)
//! - User-delegated cgroup v2 (`/sys/fs/cgroup` user slice writability probe)
//! - Process group isolation (`setpgid(0, 0)`) and `pidfd_open` probe

mod policy;
mod probe;
mod pty;

use policy::{apply_prepared_sandbox_in_child, prepare_sandbox_state};
pub use probe::*;
pub use pty::*;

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

#[cfg(test)]
mod tests;
