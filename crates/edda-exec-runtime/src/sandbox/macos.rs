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
mod darwin_pty;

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
