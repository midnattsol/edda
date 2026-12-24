//! Windows `ExecutionSandbox` backend (`Job Objects` + `CreateRestrictedToken` +
//! `AppContainer` + ConPTY-compatible ACLs).
//!
//! Security honesty:
//! - Explicitly separates **lifecycle & UI containment** (Win32 Job Objects with
//!   `KILL_ON_JOB_CLOSE` and UI restrictions) from **OS security isolation** (Restricted
//!   Tokens + AppContainer `SECURITY_CAPABILITIES` + explicit workspace/ConPTY ACLs).
//! - Explicitly marks **WSL guest internals** (`target_is_wsl_guest = true`) as
//!   [`ExecutionCoverage::Unsupported`] / [`CapabilitySupport::Unsupported`]: Windows Job
//!   Objects, Restricted Tokens, and AppContainer ACLs do NOT confine Linux syscalls
//!   inside a WSL2 Linux VM.

use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

use super::net::NetworkMode;
use super::{CapabilitySupport, SandboxCapabilities, SandboxLevel, SandboxPlan, SandboxPolicy};

/// Probes Windows sandbox capabilities honestly.
pub fn probe_capabilities() -> SandboxCapabilities {
    #[cfg(target_os = "windows")]
    {
        win32::probe_capabilities_native()
    }
    #[cfg(not(target_os = "windows"))]
    {
        probe_capabilities_model(true, true, true)
    }
}

pub(crate) fn probe_capabilities_model(
    job_object_ok: bool,
    restricted_token_ok: bool,
    app_container_ok: bool,
) -> SandboxCapabilities {
    let mut caps = SandboxCapabilities::base_for_os("windows");
    caps.windows_job_object = if job_object_ok {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable("CreateJobObjectW unavailable".to_owned())
    };
    caps.windows_restricted_token = if restricted_token_ok {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable("CreateRestrictedToken unavailable".to_owned())
    };
    caps.windows_app_container = if app_container_ok {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(
            "AppContainer profile creation unavailable (check userenv/OS version)".to_owned(),
        )
    };
    caps.notes.push(
        "Windows Job Objects provide lifecycle/UI containment; Restricted Tokens + AppContainer provide OS isolation; WSL2 guest internals remain Unsupported across VM boundary."
            .to_owned(),
    );
    caps
}

pub fn evaluate_policy(policy: &SandboxPolicy, caps: &SandboxCapabilities) -> SandboxPlan {
    if policy.target_is_wsl_guest {
        let mut missing = Vec::new();
        if policy.level == SandboxLevel::Strict {
            missing.push("wsl_guest_vm_boundary_isolation_unsupported".to_owned());
        }
        let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Unsupported);
        let _ = cov.update(
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Observed,
            "Outer Windows wsl.exe process only; WSL guest process tree is Unsupported",
        );
        let _ = cov.update(
            CoverageDomain::CredentialAccess,
            ExecutionCoverage::Enforced,
            "Host CredentialBroker gated",
        );
        return SandboxPlan {
            level: policy.level,
            capabilities: caps.clone(),
            can_launch: missing.is_empty(),
            missing_requirements: missing,
            projected_coverage: cov,
            notes: vec![
                "WSL2 guest internals cross a VM boundary and cannot be confined by Windows Job Objects, Restricted Tokens, or AppContainer ACLs."
                    .to_owned(),
            ],
        };
    }

    match policy.level {
        SandboxLevel::Off => SandboxPlan {
            level: SandboxLevel::Off,
            capabilities: caps.clone(),
            can_launch: true,
            missing_requirements: Vec::new(),
            projected_coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
            notes: caps.notes.clone(),
        },
        SandboxLevel::Observe => {
            let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
            let _ = cov.update(
                CoverageDomain::Network,
                ExecutionCoverage::Unavailable,
                "Observe mode does not block outbound sockets",
            );
            SandboxPlan {
                level: SandboxLevel::Observe,
                capabilities: caps.clone(),
                can_launch: true,
                missing_requirements: Vec::new(),
                projected_coverage: cov,
                notes: caps.notes.clone(),
            }
        }
        SandboxLevel::Restricted | SandboxLevel::Strict => {
            let mut missing = Vec::new();
            let mut notes = caps.notes.clone();

            let job_ok = caps.windows_job_object.is_supported();
            let token_ok = caps.windows_restricted_token.is_supported();
            let appcontainer_ok = caps.windows_app_container.is_supported();

            if policy.require_process_containment && !job_ok {
                missing.push("windows_job_object".to_owned());
            }
            if policy.require_fs_enforcement && !(appcontainer_ok && token_ok) {
                missing.push("windows_app_container_and_restricted_token".to_owned());
            }

            let net_cov = match &policy.network_mode {
                NetworkMode::Disabled => {
                    // AppContainer without internetClient/privateNetworkClientServer capabilities
                    // denies network socket access for the container SID.
                    if appcontainer_ok {
                        ExecutionCoverage::Enforced
                    } else {
                        if policy.require_net_enforcement {
                            missing.push("windows_app_container_network_isolation".to_owned());
                        }
                        ExecutionCoverage::Unavailable
                    }
                }
                NetworkMode::LoopbackOnly => {
                    // AppContainer blocks outbound non-loopback without internetClient, while
                    // Win32 loopback exemption is external; report Cooperative honestly and
                    // fail Strict when OS network enforcement is required.
                    if policy.require_net_enforcement {
                        missing.push("windows_os_loopback_enforcement".to_owned());
                    }
                    notes.push(
                        "Windows AppContainer blocks external network without internetClient capability; loopback requires CheckNetIsolation/broker."
                            .to_owned(),
                    );
                    ExecutionCoverage::Cooperative
                }
                NetworkMode::BrokeredEndpoints { .. } => {
                    if policy.require_net_enforcement {
                        missing.push(
                            "windows_os_network_enforcement_for_brokered_endpoints".to_owned(),
                        );
                    }
                    ExecutionCoverage::Cooperative
                }
            };

            let fs_cov = if appcontainer_ok && token_ok {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Unavailable
            };
            let proc_cov = if job_ok {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Observed
            };

            let mut cov = SessionCoverageSnapshot::default();
            let _ = cov.update(
                CoverageDomain::CommandExec,
                if appcontainer_ok && job_ok {
                    ExecutionCoverage::Enforced
                } else {
                    ExecutionCoverage::Observed
                },
                "Windows AppContainer + Job Object",
            );
            let _ = cov.update(
                CoverageDomain::ToolCall,
                ExecutionCoverage::Cooperative,
                "Host/adapter mediation",
            );
            let _ = cov.update(
                CoverageDomain::FileSystem,
                fs_cov,
                "Windows AppContainer + Restricted Token ACLs",
            );
            let _ = cov.update(
                CoverageDomain::Network,
                net_cov,
                "Windows network mediation",
            );
            let _ = cov.update(
                CoverageDomain::ProcessTree,
                proc_cov,
                "Windows Job Object lifecycle containment",
            );
            let _ = cov.update(
                CoverageDomain::CredentialAccess,
                ExecutionCoverage::Enforced,
                "CredentialBroker gated",
            );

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
    }
}

#[cfg(target_os = "windows")]
pub(super) fn spawn_command(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    command: &super::SandboxCommand<'_>,
) -> Result<super::SandboxedSpawn, super::SandboxError> {
    win32::spawn_command_native(policy, plan, command)
}

#[cfg(target_os = "windows")]
pub use win32::{
    PtyInitialSize, SandboxedPtySpawn, Win32ConPtyMaster, Win32ProcessKiller, Win32SandboxedChild,
    spawn_pty_command,
};

#[cfg(target_os = "windows")]
mod win32;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn windows_model_distinguishes_job_lifecycle_from_isolation_and_excludes_wsl() {
        let caps = probe_capabilities_model(true, true, true);
        assert_eq!(caps.os, "windows");
        assert!(!caps.retroactive_isolation_possible);
        assert!(caps.windows_job_object.is_supported());
        assert!(caps.windows_restricted_token.is_supported());
        assert!(caps.windows_app_container.is_supported());
        assert!(matches!(
            caps.wsl_guest_isolation,
            CapabilitySupport::Unsupported(_)
        ));

        // 1. Native Windows Strict with AppContainer + Restricted Token + Job Object can launch.
        let native_policy = SandboxPolicy::strict_offline_workspace(PathBuf::from(r"C:\work"));
        let native_plan = evaluate_policy(&native_policy, &caps);
        assert!(native_plan.can_launch);
        assert_eq!(
            native_plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            native_plan
                .projected_coverage
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Enforced
        );

        // 2. Job Object ONLY (without AppContainer/Restricted Token) MUST refuse Strict FS isolation!
        let job_only_caps = probe_capabilities_model(true, false, false);
        let job_only_plan = evaluate_policy(&native_policy, &job_only_caps);
        assert!(!job_only_plan.can_launch);
        assert_eq!(
            job_only_plan
                .projected_coverage
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            job_only_plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Unavailable
        );

        // 3. WSL guest internals are NEVER claimed enforced and refuse Strict.
        let wsl_policy = SandboxPolicy {
            target_is_wsl_guest: true,
            ..native_policy.clone()
        };
        let wsl_plan = evaluate_policy(&wsl_policy, &caps);
        assert!(!wsl_plan.can_launch);
        assert_eq!(
            wsl_plan.projected_coverage.get(CoverageDomain::FileSystem),
            ExecutionCoverage::Unsupported
        );
        assert_eq!(
            wsl_plan.projected_coverage.get(CoverageDomain::Network),
            ExecutionCoverage::Unsupported
        );

        // 4. Strict + require_net_enforcement refuses Cooperative-only LoopbackOnly & BrokeredEndpoints,
        //    whereas Restricted allows launch with Cooperative coverage.
        let mut loopback_strict = native_policy.clone();
        loopback_strict.network_mode = NetworkMode::LoopbackOnly;
        let loopback_plan = evaluate_policy(&loopback_strict, &caps);
        assert!(!loopback_plan.can_launch);
        assert_eq!(
            loopback_plan
                .projected_coverage
                .get(CoverageDomain::Network),
            ExecutionCoverage::Cooperative
        );

        let mut brokered_strict = native_policy;
        brokered_strict.network_mode = NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        };
        let brokered_plan = evaluate_policy(&brokered_strict, &caps);
        assert!(!brokered_plan.can_launch);
        assert_eq!(
            brokered_plan
                .projected_coverage
                .get(CoverageDomain::Network),
            ExecutionCoverage::Cooperative
        );

        brokered_strict.level = SandboxLevel::Restricted;
        let restricted_plan = evaluate_policy(&brokered_strict, &caps);
        assert!(restricted_plan.can_launch);
    }
}
