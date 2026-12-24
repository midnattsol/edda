use super::*;

/// Pre-flight evaluation of a [`SandboxPolicy`] against probed runtime [`SandboxCapabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPlan {
    pub level: SandboxLevel,
    pub capabilities: SandboxCapabilities,
    pub can_launch: bool,
    pub missing_requirements: Vec<String>,
    pub projected_coverage: SessionCoverageSnapshot,
    pub notes: Vec<String>,
}

/// Environment variable injected into sandboxed children when `NetworkMode::BrokeredEndpoints`
/// runs via a local loopback broker proxy.
pub const EDDA_NET_BROKER_ENV: &str = "EDDA_NET_BROKER";

/// Adapter bridge environment variables scrubbed from non-adapter PTY spawns so ordinary
/// interactive user shells and descendants never inherit adapter credentials.
pub const ADAPTER_BRIDGE_ENV_SCRUB_KEYS: [&str; 4] = [
    "EDDA_ADAPTER_BRIDGE",
    "EDDA_ADAPTER_TOKEN",
    "EDDA_EXECUTION_SESSION_ID",
    "EDDA_HOST_APP_ID",
];

/// Classification of the launched child target for environment scoping and coverage accounting.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LaunchTarget {
    UserShell,
    AgentAdapter { adapter_id: String },
    PluginCommand { plugin_id: String },
    SshSession { destination: String },
    DaemonPty,
}

impl LaunchTarget {
    /// Returns `true` only when the target is an explicit consented agent adapter launch
    /// eligible to receive scoped `EDDA_ADAPTER_*` credentials.
    pub const fn allows_adapter_bridge_env(&self) -> bool {
        matches!(self, Self::AgentAdapter { .. })
    }
}

/// Endpoint metadata for an active [`net::LocalBrokerProxy`] attached to a sandboxed launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBrokerProxyEndpoint {
    pub addr: SocketAddr,
    pub mode: NetworkMode,
}

impl LocalBrokerProxyEndpoint {
    pub fn new(addr: SocketAddr, mode: NetworkMode) -> Self {
        Self { addr, mode }
    }

    pub fn from_proxy(proxy: &net::LocalBrokerProxy, mode: NetworkMode) -> Self {
        Self {
            addr: proxy.addr(),
            mode,
        }
    }

    pub fn env_value(&self) -> String {
        format!("tcp://{}", self.addr)
    }
}

/// Honest post-spawn report describing the OS sandbox primitives actually applied to a child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxAppliedReport {
    pub session_id: ExecutionSessionId,
    pub target: LaunchTarget,
    pub requested_level: SandboxLevel,
    pub applied_level: SandboxLevel,
    pub applied_primitives: Vec<String>,
    pub degraded_reasons: Vec<String>,
    pub coverage: SessionCoverageSnapshot,
    pub broker_addr: Option<SocketAddr>,
}

impl SandboxAppliedReport {
    pub fn from_spawn(
        session_id: ExecutionSessionId,
        target: LaunchTarget,
        requested_level: SandboxLevel,
        spawned: &SandboxedSpawn,
        broker_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            session_id,
            target,
            requested_level,
            applied_level: spawned.applied_level,
            applied_primitives: spawned.applied_primitives.clone(),
            degraded_reasons: spawned.degraded_reasons.clone(),
            coverage: spawned.coverage.clone(),
            broker_addr,
        }
    }

    /// Returns `true` when OS kernel confinement (`Restricted`/`Strict`) actually applied
    /// enforcement primitives on the child process.
    pub fn is_os_enforced(&self) -> bool {
        self.applied_level >= SandboxLevel::Restricted
            && !self.applied_primitives.is_empty()
            && (self
                .coverage
                .get(CoverageDomain::CommandExec)
                .is_os_enforced()
                || self
                    .coverage
                    .get(CoverageDomain::FileSystem)
                    .is_os_enforced())
    }
}

/// Common launch contract shared across interactive PTY, daemon PTY, plugin, SSH, and
/// headless supervised launches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLaunchPlan {
    pub target: LaunchTarget,
    pub policy: SandboxPolicy,
    pub plan: SandboxPlan,
    pub session_id: ExecutionSessionId,
    pub extra_env: BTreeMap<String, String>,
    pub scrub_env_keys: Vec<String>,
    pub broker_endpoint: Option<LocalBrokerProxyEndpoint>,
}

impl SandboxLaunchPlan {
    pub fn new(
        target: LaunchTarget,
        session_id: ExecutionSessionId,
        policy: SandboxPolicy,
        plan: SandboxPlan,
    ) -> Self {
        let scrub_env_keys = if target.allows_adapter_bridge_env() {
            Vec::new()
        } else {
            ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .iter()
                .map(|k| (*k).to_owned())
                .collect()
        };
        Self {
            target,
            policy,
            plan,
            session_id,
            extra_env: BTreeMap::new(),
            scrub_env_keys,
            broker_endpoint: None,
        }
    }

    pub fn with_extra_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        if !self.target.allows_adapter_bridge_env()
            && ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .iter()
                .any(|scrub| scrub.eq_ignore_ascii_case(&key))
        {
            return self;
        }
        self.extra_env.insert(key, value.into());
        self
    }

    pub fn with_broker_endpoint(mut self, endpoint: LocalBrokerProxyEndpoint) -> Self {
        self.extra_env
            .insert(EDDA_NET_BROKER_ENV.to_owned(), endpoint.env_value());
        self.broker_endpoint = Some(endpoint);
        self
    }

    pub fn can_launch(&self) -> bool {
        self.policy.level != SandboxLevel::Strict || self.plan.can_launch
    }

    pub fn into_applied_report(
        &self,
        applied_primitives: Vec<String>,
        degraded_reasons: Vec<String>,
        coverage: SessionCoverageSnapshot,
    ) -> SandboxAppliedReport {
        SandboxAppliedReport {
            session_id: self.session_id.clone(),
            target: self.target.clone(),
            requested_level: self.policy.level,
            applied_level: self.plan.level,
            applied_primitives,
            degraded_reasons,
            coverage,
            broker_addr: self.broker_endpoint.as_ref().map(|ep| ep.addr),
        }
    }
}

/// Command specification passed to [`ExecutionSandbox::spawn_command`].
#[derive(Debug, Clone)]
pub struct SandboxCommand<'a> {
    pub program: &'a OsStr,
    pub args: &'a [OsString],
    pub cwd: Option<&'a Path>,
    pub env_clear: bool,
    pub envs: &'a [(OsString, OsString)],
}

impl<'a> SandboxCommand<'a> {
    pub fn new(program: &'a OsStr, args: &'a [OsString]) -> Self {
        Self {
            program,
            args,
            cwd: None,
            env_clear: false,
            envs: &[],
        }
    }
}

/// Cross-platform child process handle produced by [`ExecutionSandbox::spawn_command`].
pub enum SandboxedChild {
    Std(Child),
    #[cfg(target_os = "windows")]
    Win32(windows::Win32SandboxedChild),
}

impl SandboxedChild {
    pub fn id(&self) -> u32 {
        match self {
            Self::Std(c) => c.id(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.id(),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Std(c) => c.wait(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.wait(),
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Std(c) => c.try_wait(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.try_wait(),
        }
    }

    pub fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Std(c) => c.kill(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.kill(),
        }
    }

    pub fn wait_with_output(self) -> io::Result<Output> {
        match self {
            Self::Std(c) => c.wait_with_output(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.wait_with_output(),
        }
    }

    pub fn as_std_mut(&mut self) -> Option<&mut Child> {
        match self {
            Self::Std(c) => Some(c),
            #[cfg(target_os = "windows")]
            Self::Win32(_) => None,
        }
    }
}

/// Launched child process plus honest report of applied OS primitives and resulting coverage.
pub struct SandboxedSpawn {
    pub child: SandboxedChild,
    pub applied_level: SandboxLevel,
    pub applied_primitives: Vec<String>,
    pub degraded_reasons: Vec<String>,
    pub coverage: SessionCoverageSnapshot,
    pub capabilities: SandboxCapabilities,
    pub(crate) _backend_guard: Option<Box<dyn Any + Send + Sync>>,
}

impl fmt::Debug for SandboxedSpawn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedSpawn")
            .field("pid", &self.child.id())
            .field("applied_level", &self.applied_level)
            .field("applied_primitives", &self.applied_primitives)
            .field("degraded_reasons", &self.degraded_reasons)
            .field("coverage", &self.coverage)
            .finish()
    }
}
