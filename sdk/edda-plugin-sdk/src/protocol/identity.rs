use super::*;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityTrust {
    VerifiedOs,
    VerifiedChannel,
    Declared,
    Unknown,
}

impl IdentityTrust {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::VerifiedOs | Self::VerifiedChannel)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessFingerprint {
    pub pid: u32,
    pub start_time: u64,
}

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionRequestId(pub u64);

impl fmt::Display for ExecutionRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "req:{}", self.0)
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorizationId(pub u64);

impl fmt::Display for AuthorizationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "auth:{}", self.0)
    }
}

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
