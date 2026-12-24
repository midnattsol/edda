use super::*;

/// Unique identifier for an execution evaluation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionRequestId(pub u64);

impl ExecutionRequestId {
    pub fn next() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for ExecutionRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "req:{}", self.0)
    }
}

/// Stable identifier for an execution session across hosts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionSessionId(pub String);

impl ExecutionSessionId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ExecutionSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ExecutionSessionId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ExecutionSessionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Unique identifier for a host-controlled `HumanAuthorizationToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorizationId(pub u64);

impl AuthorizationId {
    pub fn next() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for AuthorizationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "auth:{}", self.0)
    }
}

/// Stable identifier for a policy rule or policy set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyId(pub String);

impl PolicyId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for PolicyId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// High-level action classification evaluated by the security core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionAction {
    Paste,
    Broadcast,
    AgentWrite,
    ExternalWrite,
    CloseSession,
    ProtectionChange,
    ShellCommand,
    ProcessSpawn,
    ToolCall,
    AgentAction,
    NetworkRequest,
    FileRead,
    FileWrite,
    FileDelete,
    SecretAccess,
    PrivilegeChange,
    PolicyChange,
    AdapterActivation,
}

/// All 19 execution hooks (7 preserved + 11 new pre-hooks + 1 post-hoc `AfterAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionHookKind {
    BeforePaste,
    BeforeBroadcast,
    BeforeAgentWrite,
    BeforeExternalWrite,
    BeforeClose,
    BeforeProtectionChange,
    BeforeCommand,
    BeforeProcessSpawn,
    BeforeToolCall,
    BeforeAgentAction,
    BeforeNetworkRequest,
    BeforeFileRead,
    BeforeFileWrite,
    BeforeFileDelete,
    BeforeSecretAccess,
    BeforePrivilegeChange,
    BeforePolicyChange,
    BeforeAdapterActivation,
    AfterAction,
}

impl ExecutionHookKind {
    pub const ALL: [Self; 19] = [
        Self::BeforePaste,
        Self::BeforeBroadcast,
        Self::BeforeAgentWrite,
        Self::BeforeExternalWrite,
        Self::BeforeClose,
        Self::BeforeProtectionChange,
        Self::BeforeCommand,
        Self::BeforeProcessSpawn,
        Self::BeforeToolCall,
        Self::BeforeAgentAction,
        Self::BeforeNetworkRequest,
        Self::BeforeFileRead,
        Self::BeforeFileWrite,
        Self::BeforeFileDelete,
        Self::BeforeSecretAccess,
        Self::BeforePrivilegeChange,
        Self::BeforePolicyChange,
        Self::BeforeAdapterActivation,
        Self::AfterAction,
    ];

    /// Bitmask bit for lock-free `AtomicUsize` interest checks (`0..19` fits in 32-bit and 64-bit `usize`).
    pub const fn bit(self) -> usize {
        1usize << (self as usize)
    }

    pub const fn is_post_hoc(self) -> bool {
        matches!(self, Self::AfterAction)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforePaste => "before_paste",
            Self::BeforeBroadcast => "before_broadcast",
            Self::BeforeAgentWrite => "before_agent_write",
            Self::BeforeExternalWrite => "before_external_write",
            Self::BeforeClose => "before_close",
            Self::BeforeProtectionChange => "before_protection_change",
            Self::BeforeCommand => "before_command",
            Self::BeforeProcessSpawn => "before_process_spawn",
            Self::BeforeToolCall => "before_tool_call",
            Self::BeforeAgentAction => "before_agent_action",
            Self::BeforeNetworkRequest => "before_network_request",
            Self::BeforeFileRead => "before_file_read",
            Self::BeforeFileWrite => "before_file_write",
            Self::BeforeFileDelete => "before_file_delete",
            Self::BeforeSecretAccess => "before_secret_access",
            Self::BeforePrivilegeChange => "before_privilege_change",
            Self::BeforePolicyChange => "before_policy_change",
            Self::BeforeAdapterActivation => "before_adapter_activation",
            Self::AfterAction => "after_action",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "before_paste" => Some(Self::BeforePaste),
            "before_broadcast" => Some(Self::BeforeBroadcast),
            "before_agent_write" => Some(Self::BeforeAgentWrite),
            "before_external_write" => Some(Self::BeforeExternalWrite),
            "before_close" => Some(Self::BeforeClose),
            "before_protection_change" => Some(Self::BeforeProtectionChange),
            "before_command" => Some(Self::BeforeCommand),
            "before_process_spawn" => Some(Self::BeforeProcessSpawn),
            "before_tool_call" => Some(Self::BeforeToolCall),
            "before_agent_action" => Some(Self::BeforeAgentAction),
            "before_network_request" => Some(Self::BeforeNetworkRequest),
            "before_file_read" => Some(Self::BeforeFileRead),
            "before_file_write" => Some(Self::BeforeFileWrite),
            "before_file_delete" => Some(Self::BeforeFileDelete),
            "before_secret_access" => Some(Self::BeforeSecretAccess),
            "before_privilege_change" => Some(Self::BeforePrivilegeChange),
            "before_policy_change" => Some(Self::BeforePolicyChange),
            "before_adapter_activation" => Some(Self::BeforeAdapterActivation),
            "after_action" => Some(Self::AfterAction),
            _ => None,
        }
    }

    pub const fn to_legacy_policy_hook(self) -> Option<PolicyHookKind> {
        match self {
            Self::BeforePaste => Some(PolicyHookKind::BeforePaste),
            Self::BeforeBroadcast => Some(PolicyHookKind::BeforeBroadcast),
            Self::BeforeAgentWrite => Some(PolicyHookKind::BeforeAgentWrite),
            Self::BeforeExternalWrite => Some(PolicyHookKind::BeforeExternalWrite),
            Self::BeforeClose => Some(PolicyHookKind::BeforeClose),
            Self::BeforeProtectionChange => Some(PolicyHookKind::BeforeProtectionChange),
            Self::BeforeCommand => Some(PolicyHookKind::BeforeCommand),
            _ => None,
        }
    }
}

impl From<PolicyHookKind> for ExecutionHookKind {
    fn from(value: PolicyHookKind) -> Self {
        match value {
            PolicyHookKind::BeforePaste => Self::BeforePaste,
            PolicyHookKind::BeforeBroadcast => Self::BeforeBroadcast,
            PolicyHookKind::BeforeAgentWrite => Self::BeforeAgentWrite,
            PolicyHookKind::BeforeExternalWrite => Self::BeforeExternalWrite,
            PolicyHookKind::BeforeClose => Self::BeforeClose,
            PolicyHookKind::BeforeProtectionChange => Self::BeforeProtectionChange,
            PolicyHookKind::BeforeCommand => Self::BeforeCommand,
        }
    }
}

impl fmt::Display for ExecutionHookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target affected by an `ExecutionRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionTarget {
    Scope {
        scope: ScopeRef,
        protection: EffectiveProtection,
    },
    Pane {
        window_id: u64,
        tab_id: u64,
        pane_id: u64,
        protection: EffectiveProtection,
    },
    FilePath {
        path: String,
        #[serde(default)]
        resolved: Option<String>,
    },
    NetworkEndpoint {
        host: String,
        port: u16,
        scheme: String,
    },
    Process {
        pid: u32,
        program: String,
    },
    SecretRef {
        ref_id: String,
        scope: ScopeRef,
    },
    Adapter {
        adapter_id: String,
    },
    Policy {
        policy_id: PolicyId,
    },
}

/// Normalized kind of resource referenced in an execution request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    File,
    Directory,
    NetworkEndpoint,
    SecretRef,
    Process,
    Scope,
    Tool,
    Policy,
    Adapter,
    Custom(String),
}

/// Sensitivity classification of an execution resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTier {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Protected = 3,
    Restricted = 4,
}

/// Normalized resource descriptor with secrets stripped before IPC or audit emission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResource {
    pub kind: ResourceKind,
    pub uri_or_id: String,
    pub scope: ScopeRef,
    pub sensitivity: SensitivityTier,
}

impl ExecutionResource {
    /// Creates an `ExecutionResource` while redacting any accidental embedded credentials.
    pub fn sanitized(
        kind: ResourceKind,
        uri_or_id: &str,
        scope: ScopeRef,
        sensitivity: SensitivityTier,
    ) -> Self {
        Self {
            kind,
            uri_or_id: redact_secrets(uri_or_id).0,
            scope,
            sensitivity,
        }
    }
}

/// Origin surface that submitted an execution request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOrigin {
    InteractiveUi,
    HeadlessHost,
    ControlSocket,
    McpStdio,
    PluginRpc,
    AgentHook,
    ProcessMonitor,
    Daemon,
}

/// Scope level to which a policy or capability applies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ExecutionScope {
    Global,
    Application(String),
    Workspace(String),
    Profile(String),
    Group(String),
    Tab(String),
    Session(ExecutionSessionId),
    Agent(String),
    Terminal(String),
    Process(u32),
    Adapter(String),
}

impl ExecutionScope {
    pub const fn scope_level(&self) -> PolicyScopeLevel {
        match self {
            Self::Global => PolicyScopeLevel::Global,
            Self::Application(_) => PolicyScopeLevel::Application,
            Self::Workspace(_) => PolicyScopeLevel::Workspace,
            Self::Profile(_) => PolicyScopeLevel::Profile,
            Self::Group(_) => PolicyScopeLevel::Group,
            Self::Tab(_) => PolicyScopeLevel::Tab,
            Self::Session(_) => PolicyScopeLevel::Session,
            Self::Agent(_) | Self::Terminal(_) | Self::Process(_) => PolicyScopeLevel::ActorKind,
            Self::Adapter(_) => PolicyScopeLevel::Adapter,
        }
    }
}

/// Default-deny typed execution capability required to perform a mediated action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCapability {
    ReadScope,
    WriteScope,
    SpawnProcess,
    InvokeTool,
    AccessFile,
    AccessNetwork,
    BrokerSecretRef,
    ManagePolicy,
    RegisterAdapter,
}
