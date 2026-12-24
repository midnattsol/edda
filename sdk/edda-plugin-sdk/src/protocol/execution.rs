use super::*;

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

/// All 19 execution hooks (`7` preserved + `11` new pre-hooks + `1` post-hoc `AfterAction`).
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTier {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Protected = 3,
    Restricted = 4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResource {
    pub kind: ResourceKind,
    pub uri_or_id: String,
    pub scope: ScopeRef,
    pub sensitivity: SensitivityTier,
}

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

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCoverage {
    #[default]
    Unknown,
    Unsupported,
    Unavailable,
    Degraded,
    Observed,
    Cooperative,
    Enforced,
}

impl ExecutionCoverage {
    pub const fn strength_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Unsupported => 1,
            Self::Unavailable => 2,
            Self::Degraded => 3,
            Self::Observed => 4,
            Self::Cooperative => 5,
            Self::Enforced => 6,
        }
    }

    pub const fn satisfies(self, minimum: Self) -> bool {
        self.strength_rank() >= minimum.strength_rank()
    }

    pub const fn is_downgrade(from: Self, to: Self) -> bool {
        to.strength_rank() < from.strength_rank()
    }

    pub const fn can_block_pre_exec(self) -> bool {
        matches!(self, Self::Enforced | Self::Cooperative)
    }

    pub const fn is_os_enforced(self) -> bool {
        matches!(self, Self::Enforced)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Degraded => "degraded",
            Self::Observed => "observed",
            Self::Cooperative => "cooperative",
            Self::Enforced => "enforced",
        }
    }
}

impl fmt::Display for ExecutionCoverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageDomain {
    CommandExec,
    ToolCall,
    FileSystem,
    Network,
    ProcessTree,
    CredentialAccess,
}

impl CoverageDomain {
    pub const ALL: [Self; 6] = [
        Self::CommandExec,
        Self::ToolCall,
        Self::FileSystem,
        Self::Network,
        Self::ProcessTree,
        Self::CredentialAccess,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageTransition {
    pub domain: CoverageDomain,
    pub previous: ExecutionCoverage,
    pub current: ExecutionCoverage,
    pub is_downgrade: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageChangeEvent {
    pub session_id: ExecutionSessionId,
    pub transition: CoverageTransition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionCoverageSnapshot {
    pub domains: BTreeMap<CoverageDomain, ExecutionCoverage>,
}

impl SessionCoverageSnapshot {
    pub fn with_uniform(coverage: ExecutionCoverage) -> Self {
        let mut domains = BTreeMap::new();
        for d in CoverageDomain::ALL {
            domains.insert(d, coverage);
        }
        Self { domains }
    }

    pub fn get(&self, domain: CoverageDomain) -> ExecutionCoverage {
        self.domains
            .get(&domain)
            .copied()
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    pub fn update(
        &mut self,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: impl Into<String>,
    ) -> Option<CoverageTransition> {
        let previous = self.get(domain);
        self.domains.insert(domain, new_coverage);
        if previous == new_coverage {
            return None;
        }
        Some(CoverageTransition {
            domain,
            previous,
            current: new_coverage,
            is_downgrade: ExecutionCoverage::is_downgrade(previous, new_coverage),
            reason: reason.into(),
        })
    }

    pub fn minimum_coverage(&self) -> ExecutionCoverage {
        CoverageDomain::ALL
            .into_iter()
            .map(|d| self.get(d))
            .min_by_key(|c| c.strength_rank())
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    pub fn satisfies_minimum(
        &self,
        minimum: ExecutionCoverage,
        domain: Option<CoverageDomain>,
    ) -> bool {
        match domain {
            Some(d) => self.get(d).satisfies(minimum),
            None => self.minimum_coverage().satisfies(minimum),
        }
    }
}
