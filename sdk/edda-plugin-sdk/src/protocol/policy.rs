use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHookKind {
    BeforePaste,
    BeforeBroadcast,
    BeforeAgentWrite,
    BeforeExternalWrite,
    BeforeClose,
    BeforeProtectionChange,
    BeforeCommand,
}

impl PolicyHookKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforePaste => "before_paste",
            Self::BeforeBroadcast => "before_broadcast",
            Self::BeforeAgentWrite => "before_agent_write",
            Self::BeforeExternalWrite => "before_external_write",
            Self::BeforeClose => "before_close",
            Self::BeforeProtectionChange => "before_protection_change",
            Self::BeforeCommand => "before_command",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecisionKind {
    Allow,
    Confirm,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteSource {
    InteractiveKeyboard,
    Paste,
    Drop,
    Snippet,
    History,
    Broadcast,
    MissionControlQuick,
    ControlApi,
    Mcp,
    AgentGrant,
    AgentProposal,
    SpawnCommand,
    Plugin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtectionTarget {
    pub window_id: u64,
    pub tab_id: u64,
    pub pane_id: u64,
    pub protection: EffectiveProtection,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtectionTargetDigest {
    pub epoch: u64,
    pub target_count: usize,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteScanResult {
    pub total_bytes: usize,
    pub scanned_bytes: usize,
    pub line_count: usize,
    pub is_multiline: bool,
    pub has_dangerous_control: bool,
    pub truncated_scan: bool,
    pub truncated_preview: bool,
    pub preview: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionChangeContext {
    pub from_protected: bool,
    pub to_protected: bool,
    pub is_downgrade: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationRequest {
    pub hook: PolicyHookKind,
    pub source: WriteSource,
    pub target_digest: ProtectionTargetDigest,
    pub targets: Vec<ProtectionTarget>,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub paste_scan: Option<PasteScanResult>,
    #[serde(default)]
    pub has_running_process: bool,
    #[serde(default)]
    pub explicit_broadcast_opt_in: bool,
    #[serde(default)]
    pub has_protected_grant: bool,
    #[serde(default)]
    pub protection_change: Option<ProtectionChangeContext>,
    #[serde(default)]
    pub command_preview: Option<String>,
    #[serde(default)]
    pub shell_capable_preexec: bool,
    #[serde(default)]
    pub plugin_id_actor: Option<String>,
}

impl PolicyEvaluationRequest {
    pub fn any_target_protected(&self) -> bool {
        self.targets.iter().any(|t| t.protection.protected)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdictResult {
    pub decision: PolicyDecisionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl PolicyVerdictResult {
    pub fn allow() -> Self {
        Self {
            decision: PolicyDecisionKind::Allow,
            reason: None,
            code: None,
        }
    }

    pub fn confirm(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecisionKind::Confirm,
            reason: Some(reason.into()),
            code: Some(code.into()),
        }
    }

    pub fn deny(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: PolicyDecisionKind::Deny,
            reason: Some(reason.into()),
            code: Some(code.into()),
        }
    }
}
