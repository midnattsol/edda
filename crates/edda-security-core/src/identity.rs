//! Execution actor identity, trust classification, and PID-reuse-safe process fingerprinting.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Stable actor identifier (e.g. `"user"`, `"adapter:claude-code"`, `"mcp:client-1"`, `"plugin:aws-shield"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ActorId(pub String);

impl ActorId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ActorId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ActorId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ActorId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Classification of the actor requesting or executing an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionActorKind {
    HumanUser,
    TerminalShell,
    AgentAdapter,
    McpClient,
    ControlClient,
    Plugin,
    ChildProcess,
    System,
}

/// Descriptor for an execution actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionActor {
    pub id: ActorId,
    pub kind: ExecutionActorKind,
    #[serde(default)]
    pub display_name: Option<String>,
}

impl ExecutionActor {
    pub fn new(id: impl Into<ActorId>, kind: ExecutionActorKind) -> Self {
        Self {
            id: id.into(),
            kind,
            display_name: None,
        }
    }

    pub fn with_display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = Some(name.into());
        self
    }
}

/// Strength of verification backing an `ExecutionIdentity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityTrust {
    /// Kernel-verified identity (`SO_PEERCRED` / `LOCAL_PEERCRED` / Win32 PID + start_time).
    VerifiedOs,
    /// Verified via authenticated local channel (256-bit CSPRNG bearer token / private UDS/pipe).
    VerifiedChannel,
    /// Self-reported metadata without kernel/channel verification.
    Declared,
    /// Unauthenticated or unverified identity.
    Unknown,
}

impl IdentityTrust {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::VerifiedOs | Self::VerifiedChannel)
    }
}

/// Process identity tuple binding OS PID and process start time to prevent PID-reuse spoofing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessFingerprint {
    pub pid: u32,
    pub start_time: u64,
}

/// Outcome of verifying a live observed process against a recorded `ProcessFingerprint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessIdentityVerification {
    Verified,
    PidMismatch {
        expected: u32,
        observed: u32,
    },
    PidReused {
        pid: u32,
        expected_start_time: u64,
        observed_start_time: u64,
    },
    MissingStartTime,
    ProcessNotFound,
}

impl ProcessIdentityVerification {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }
}

impl ProcessFingerprint {
    pub const fn new(pid: u32, start_time: u64) -> Self {
        Self { pid, start_time }
    }

    /// Verifies that `observed` refers to the exact same process instance (same PID and same non-zero `start_time`).
    /// Fails closed when `start_time == 0` or the PID was recycled (`expected_start_time != observed_start_time`).
    pub const fn verify_against(
        self,
        observed: Option<ProcessFingerprint>,
    ) -> ProcessIdentityVerification {
        let Some(obs) = observed else {
            return ProcessIdentityVerification::ProcessNotFound;
        };
        if obs.pid != self.pid {
            return ProcessIdentityVerification::PidMismatch {
                expected: self.pid,
                observed: obs.pid,
            };
        }
        if self.start_time == 0 || obs.start_time == 0 {
            return ProcessIdentityVerification::MissingStartTime;
        }
        if obs.start_time != self.start_time {
            return ProcessIdentityVerification::PidReused {
                pid: self.pid,
                expected_start_time: self.start_time,
                observed_start_time: obs.start_time,
            };
        }
        ProcessIdentityVerification::Verified
    }

    pub const fn matches(self, observed: ProcessFingerprint) -> bool {
        self.verify_against(Some(observed)).is_verified()
    }
}

/// Full identity metadata attached to an `ExecutionSession` or `ExecutionRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionIdentity {
    pub actor_id: ActorId,
    pub actor_kind: ExecutionActorKind,
    pub trust: IdentityTrust,
    #[serde(default)]
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub process_start_time: Option<u64>,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub adapter_id: Option<String>,
}

impl ExecutionIdentity {
    pub fn declared(actor_id: impl Into<ActorId>, actor_kind: ExecutionActorKind) -> Self {
        Self {
            actor_id: actor_id.into(),
            actor_kind,
            trust: IdentityTrust::Declared,
            os_pid: None,
            process_start_time: None,
            parent_pid: None,
            executable_path: None,
            channel_id: None,
            adapter_id: None,
        }
    }

    pub fn human_user() -> Self {
        Self {
            actor_id: ActorId::new("human:local"),
            actor_kind: ExecutionActorKind::HumanUser,
            trust: IdentityTrust::VerifiedOs,
            os_pid: None,
            process_start_time: None,
            parent_pid: None,
            executable_path: None,
            channel_id: Some("interactive_ui".to_owned()),
            adapter_id: None,
        }
    }

    /// Returns a `ProcessFingerprint` if both `os_pid` and non-zero `process_start_time` are recorded.
    pub fn process_fingerprint(&self) -> Option<ProcessFingerprint> {
        let pid = self.os_pid?;
        let start_time = self.process_start_time?;
        if pid == 0 || start_time == 0 {
            return None;
        }
        Some(ProcessFingerprint::new(pid, start_time))
    }

    /// Verifies that an observed OS process matches this identity's `(pid, start_time)` tuple.
    pub fn verify_process_fingerprint(
        &self,
        observed: Option<ProcessFingerprint>,
    ) -> ProcessIdentityVerification {
        match (self.os_pid, self.process_start_time) {
            (Some(pid), Some(start_time)) if pid != 0 && start_time != 0 => {
                ProcessFingerprint::new(pid, start_time).verify_against(observed)
            }
            (Some(_), _) => ProcessIdentityVerification::MissingStartTime,
            (None, _) => ProcessIdentityVerification::ProcessNotFound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_fingerprint_detects_pid_reuse_and_missing_start_time() {
        let recorded = ProcessFingerprint::new(4210, 1_700_000_123);

        assert_eq!(
            recorded.verify_against(Some(ProcessFingerprint::new(4210, 1_700_000_123))),
            ProcessIdentityVerification::Verified
        );
        assert!(recorded.matches(ProcessFingerprint::new(4210, 1_700_000_123)));

        // Same PID recycled with a new start_time MUST fail verification.
        assert_eq!(
            recorded.verify_against(Some(ProcessFingerprint::new(4210, 1_700_009_999))),
            ProcessIdentityVerification::PidReused {
                pid: 4210,
                expected_start_time: 1_700_000_123,
                observed_start_time: 1_700_009_999,
            }
        );
        assert!(!recorded.matches(ProcessFingerprint::new(4210, 1_700_009_999)));

        // Different PID fails.
        assert_eq!(
            recorded.verify_against(Some(ProcessFingerprint::new(9999, 1_700_000_123))),
            ProcessIdentityVerification::PidMismatch {
                expected: 4210,
                observed: 9999,
            }
        );

        // Zero start_time fails closed.
        assert_eq!(
            ProcessFingerprint::new(4210, 0).verify_against(Some(ProcessFingerprint::new(4210, 5))),
            ProcessIdentityVerification::MissingStartTime
        );
        assert_eq!(
            recorded.verify_against(Some(ProcessFingerprint::new(4210, 0))),
            ProcessIdentityVerification::MissingStartTime
        );

        // Missing process fails.
        assert_eq!(
            recorded.verify_against(None),
            ProcessIdentityVerification::ProcessNotFound
        );
    }

    #[test]
    fn execution_identity_verifies_process_and_trust() {
        let mut id = ExecutionIdentity::declared("adapter:codex", ExecutionActorKind::AgentAdapter);
        id.trust = IdentityTrust::VerifiedOs;
        id.os_pid = Some(8812);
        id.process_start_time = Some(42_000);
        id.adapter_id = Some("codex".to_owned());

        assert!(id.trust.is_verified());
        assert_eq!(
            id.process_fingerprint(),
            Some(ProcessFingerprint::new(8812, 42_000))
        );
        assert!(
            id.verify_process_fingerprint(Some(ProcessFingerprint::new(8812, 42_000)))
                .is_verified()
        );
        assert!(
            !id.verify_process_fingerprint(Some(ProcessFingerprint::new(8812, 42_001)))
                .is_verified()
        );
    }
}
