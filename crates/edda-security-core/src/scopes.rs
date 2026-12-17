//! Generalized, host-agnostic scope & context model.
//!
//! Enables Edda (`Application -> Workspace -> Group -> Tab -> Terminal -> Process`),
//! Space-oriented hosts such as Cynamon or `edda-headless-host`
//! (`Application -> Workspace -> Session -> Agent -> Process`), and future Rust hosts
//! to share the exact same policy, protection digest, and plugin RPC abstractions
//! without requiring UI windows, tabs, groups, or PTYs.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::protection::{EffectiveProtection, ScopeTargetDigest};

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

/// Structural capability advertised by a host application during plugin/adapter initialization.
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

    /// Computes a canonical, order-independent `ScopeTargetDigest` over all scopes in this snapshot.
    pub fn scope_digest(&self) -> ScopeTargetDigest {
        let pairs: Vec<(ScopeRef, EffectiveProtection)> = self
            .scopes
            .iter()
            .map(|node| (node.scope.clone(), node.protection))
            .collect();
        ScopeTargetDigest::compute(self.policy_epoch, &pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

    #[test]
    fn host_context_snapshot_supports_multi_host_scope_hierarchies() {
        let prot = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let unprot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);

        // Space / headless host with Workspace -> Session -> Agent -> Process (no tabs/groups/PTY)
        let mut space_ctx = HostContextSnapshot::new(
            "headless-workspace-host",
            vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::PROCESS.to_owned(),
            ],
            7,
        );
        let ws = ScopeRef::workspace("space-alpha");
        let ses = ScopeRef::session("ses-01");
        let ag = ScopeRef::agent("codex-agent");
        let proc_ref = ScopeRef::process(8812);
        let custom_ref = ScopeRef::custom("space_partition", "eu-west");

        space_ctx.active_scope = Some(ag.clone());
        space_ctx.scopes = vec![
            HostScopeNode {
                scope: ws.clone(),
                parent: Some(ScopeRef::application("headless-workspace-host")),
                label: "space-alpha".to_owned(),
                is_active: true,
                protection: prot,
                metadata: BTreeMap::new(),
            },
            HostScopeNode {
                scope: ses.clone(),
                parent: Some(ws.clone()),
                label: "ses-01".to_owned(),
                is_active: true,
                protection: prot,
                metadata: BTreeMap::new(),
            },
            HostScopeNode {
                scope: ag.clone(),
                parent: Some(ses.clone()),
                label: "codex-agent".to_owned(),
                is_active: true,
                protection: prot,
                metadata: BTreeMap::new(),
            },
            HostScopeNode {
                scope: proc_ref,
                parent: Some(ag.clone()),
                label: "8812".to_owned(),
                is_active: false,
                protection: unprot,
                metadata: BTreeMap::new(),
            },
            HostScopeNode {
                scope: custom_ref.clone(),
                parent: Some(ws),
                label: "eu-west".to_owned(),
                is_active: false,
                protection: prot,
                metadata: BTreeMap::new(),
            },
        ];

        assert!(space_ctx.has_capability(HostCapability::WORKSPACE));
        assert!(space_ctx.has_capability(HostCapability::AGENT));
        assert!(!space_ctx.has_capability(HostCapability::TAB));
        assert!(!space_ctx.has_capability(HostCapability::GROUP));
        assert!(!space_ctx.has_capability(HostCapability::TERMINAL));
        assert!(space_ctx.any_protected());
        assert_eq!(
            space_ctx.find_scope(&ag).map(|n| n.label.as_str()),
            Some("codex-agent")
        );

        let d1 = space_ctx.scope_digest();
        space_ctx.scopes.reverse();
        let d2 = space_ctx.scope_digest();
        assert_eq!(d1, d2);
        assert_eq!(d1.scope_count, 5);
        assert_eq!(d1.epoch, 7);

        let json = serde_json::to_string(&space_ctx).unwrap();
        let parsed: HostContextSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, space_ctx);
        assert_eq!(custom_ref.to_string(), "space_partition:eu-west");
    }

    #[test]
    fn scope_kind_covers_all_standard_variants() {
        let all = [
            ScopeKind::Application,
            ScopeKind::Workspace,
            ScopeKind::Session,
            ScopeKind::Agent,
            ScopeKind::Terminal,
            ScopeKind::Tab,
            ScopeKind::Group,
            ScopeKind::Process,
            ScopeKind::Custom("tenant".to_owned()),
        ];
        for kind in all {
            let json = serde_json::to_string(&kind).unwrap();
            let roundtrip: ScopeKind = serde_json::from_str(&json).unwrap();
            assert_eq!(roundtrip, kind);
        }
    }
}
