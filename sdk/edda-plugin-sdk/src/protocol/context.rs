use super::*;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOverride {
    #[default]
    Inherit,
    Protected,
    Unprotected,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOrigin {
    #[default]
    None,
    TabOverride,
    GroupDefault,
    WorkspaceRule,
    MigratedProfile,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub struct EffectiveProtection {
    pub protected: bool,
    pub origin: ProtectionOrigin,
    pub override_mode: ProtectionOverride,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupProtectionSummary {
    None,
    Partial {
        protected_tabs: usize,
        total_tabs: usize,
    },
    Full {
        total_tabs: usize,
    },
}

/// Stable host application identifier (e.g., `"edda"`, `"cynamon"`, `"headless-workspace-host"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HostApplicationId(pub String);

impl HostApplicationId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostApplicationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for HostApplicationId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for HostApplicationId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for HostApplicationId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Structural capability advertised by a host application during initialization.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HostCapability(pub String);

impl HostCapability {
    pub const WORKSPACE: &'static str = "workspace";
    pub const SESSION: &'static str = "session";
    pub const AGENT: &'static str = "agent";
    pub const TERMINAL: &'static str = "terminal";
    pub const TAB: &'static str = "tab";
    pub const GROUP: &'static str = "group";
    pub const PROCESS: &'static str = "process";
    pub const PTY: &'static str = "pty";

    pub fn new(cap: impl Into<String>) -> Self {
        Self(cap.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for HostCapability {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Host-agnostic structural scope classification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Application,
    Workspace,
    Session,
    Agent,
    Terminal,
    Tab,
    Group,
    Process,
    Custom(String),
}

impl ScopeKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Application => "application",
            Self::Workspace => "workspace",
            Self::Session => "session",
            Self::Agent => "agent",
            Self::Terminal => "terminal",
            Self::Tab => "tab",
            Self::Group => "group",
            Self::Process => "process",
            Self::Custom(name) => name.as_str(),
        }
    }
}

impl fmt::Display for ScopeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical, UI-index-independent reference to a host scope node.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopeRef {
    pub kind: ScopeKind,
    pub id: String,
}

impl ScopeRef {
    pub fn new(kind: ScopeKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
        }
    }

    pub fn application(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Application, id)
    }

    pub fn workspace(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Workspace, id)
    }

    pub fn session(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Session, id)
    }

    pub fn agent(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Agent, id)
    }

    pub fn terminal(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Terminal, id)
    }

    pub fn tab(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Tab, id)
    }

    pub fn group(id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Group, id)
    }

    pub fn process(pid: u32) -> Self {
        Self::new(ScopeKind::Process, pid.to_string())
    }

    pub fn custom(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self::new(ScopeKind::Custom(kind.into()), id)
    }
}

impl fmt::Display for ScopeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.id)
    }
}

/// Node in a host's scope hierarchy carrying effective protection and optional metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostScopeNode {
    pub scope: ScopeRef,
    #[serde(default)]
    pub parent: Option<ScopeRef>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub is_active: bool,
    pub protection: EffectiveProtection,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Host-agnostic canonical SHA-256 digest over `(policy_epoch, sorted Vec<(ScopeRef, EffectiveProtection)>)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopeTargetDigest {
    pub epoch: u64,
    pub scope_count: usize,
    pub sha256_hex: String,
}

fn encode_protection_fields(buf: &mut Vec<u8>, prot: EffectiveProtection) {
    buf.push(u8::from(prot.protected));
    buf.push(match prot.origin {
        ProtectionOrigin::None => 0,
        ProtectionOrigin::TabOverride => 1,
        ProtectionOrigin::GroupDefault => 2,
        ProtectionOrigin::WorkspaceRule => 3,
        ProtectionOrigin::MigratedProfile => 4,
    });
    buf.push(match prot.override_mode {
        ProtectionOverride::Inherit => 0,
        ProtectionOverride::Protected => 1,
        ProtectionOverride::Unprotected => 2,
    });
}

impl ScopeTargetDigest {
    pub fn compute(epoch: u64, scopes: &[(ScopeRef, EffectiveProtection)]) -> Self {
        let mut sorted = scopes.to_vec();
        sorted.sort();
        sorted.dedup();

        let mut buf = Vec::with_capacity(16 + sorted.len() * 40);
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        for (scope_ref, prot) in &sorted {
            let kind_bytes = scope_ref.kind.as_str().as_bytes();
            buf.extend_from_slice(&(kind_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(kind_bytes);
            let id_bytes = scope_ref.id.as_bytes();
            buf.extend_from_slice(&(id_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(id_bytes);
            encode_protection_fields(&mut buf, *prot);
        }

        Self {
            epoch,
            scope_count: sorted.len(),
            sha256_hex: sha256_hex(&buf),
        }
    }
}

/// Versioned, host-agnostic context snapshot shared across hosts, policies, and plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostContextSnapshot {
    pub schema_version: u32,
    pub host_app_id: HostApplicationId,
    #[serde(default)]
    pub host_capabilities: Vec<String>,
    pub policy_epoch: u64,
    #[serde(default)]
    pub active_scope: Option<ScopeRef>,
    #[serde(default)]
    pub scopes: Vec<HostScopeNode>,
}

impl HostContextSnapshot {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    pub fn new(
        host_app_id: impl Into<HostApplicationId>,
        host_capabilities: Vec<String>,
        policy_epoch: u64,
    ) -> Self {
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            host_app_id: host_app_id.into(),
            host_capabilities,
            policy_epoch,
            active_scope: None,
            scopes: Vec::new(),
        }
    }

    pub fn has_capability(&self, capability: &str) -> bool {
        self.host_capabilities.iter().any(|c| c == capability)
    }

    pub fn find_scope(&self, target: &ScopeRef) -> Option<&HostScopeNode> {
        self.scopes.iter().find(|n| &n.scope == target)
    }

    pub fn any_protected(&self) -> bool {
        self.scopes.iter().any(|n| n.protection.protected)
    }

    pub fn scope_digest(&self) -> ScopeTargetDigest {
        let pairs: Vec<(ScopeRef, EffectiveProtection)> = self
            .scopes
            .iter()
            .map(|node| (node.scope.clone(), node.protection))
            .collect();
        ScopeTargetDigest::compute(self.policy_epoch, &pairs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellTelemetryCapability {
    #[default]
    None,
    OpaqueRemote,
    GatewayMultiplexed,
    TelemetryLimited,
    ObserveCommand,
    TelemetryAndHook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPaneSnapshotV1 {
    pub external_id: String,
    pub window_id: u64,
    pub tab_id: u64,
    pub pane_id: u64,
    pub title: String,
    pub cwd: Option<String>,
    pub is_active: bool,
    pub is_remote: bool,
    pub shell_capability: ShellTelemetryCapability,
    pub has_running_process: bool,
    pub protection: EffectiveProtection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextTabSnapshotV1 {
    pub external_id: String,
    pub window_id: u64,
    pub tab_id: u64,
    pub group_id: Option<String>,
    pub title: String,
    pub is_active: bool,
    pub protection: EffectiveProtection,
    pub active_pane_id: Option<String>,
    pub panes: Vec<ContextPaneSnapshotV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextGroupSnapshotV1 {
    #[serde(default)]
    pub profile_id: Option<String>,
    pub external_id: String,
    pub window_id: u64,
    pub group_id: u64,
    pub name: String,
    pub default_protected: bool,
    pub protection_summary: GroupProtectionSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextWindowSnapshotV1 {
    pub external_id: String,
    pub window_id: u64,
    pub is_focused: bool,
    pub active_tab_id: Option<String>,
    pub tabs: Vec<ContextTabSnapshotV1>,
    pub groups: Vec<ContextGroupSnapshotV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSnapshotV1 {
    pub schema_version: u32,
    pub protection_epoch: u64,
    pub active_window_id: Option<String>,
    pub active_tab_id: Option<String>,
    pub active_pane_id: Option<String>,
    pub windows: Vec<ContextWindowSnapshotV1>,
}

impl Default for ContextSnapshotV1 {
    fn default() -> Self {
        Self {
            schema_version: 1,
            protection_epoch: 0,
            active_window_id: None,
            active_tab_id: None,
            active_pane_id: None,
            windows: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationLevel {
    Info,
    Warn,
    Danger,
}

impl NotificationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Danger => "danger",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalWriteOutcome {
    Sent,
    ProposalQueued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBufferResult {
    pub pane_id: String,
    pub text: String,
    pub redaction_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalWriteResult {
    pub pane_id: String,
    pub outcome: TerminalWriteOutcome,
}
