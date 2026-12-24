use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyHookOverride {
    pub enabled: bool,
    pub enforcement: PolicyEnforcement,
}

impl Default for PolicyHookOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            enforcement: PolicyEnforcement::Mandatory,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Configurable OS sandbox mode, kept strictly separate from `profile`, `group`,
/// `Protected Mode`, and `policy`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SandboxModeConfig {
    #[default]
    Off,
    Observe,
    Restricted,
    Strict,
}

/// Configurable network mediation mode for sandboxed sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxNetworkMode {
    Disabled,
    LoopbackOnly,
    #[default]
    BrokeredEndpoints,
}

/// Sandbox policy configuration (`[security.sandbox]`, `[profiles.<id>.sandbox]`,
/// `[groups.<id>.sandbox]`, `[workspaces.<name>.sandbox]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    pub mode: SandboxModeConfig,
    pub network: SandboxNetworkMode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_workspace_writes: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_coverage: Option<ExecutionCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_open_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u64>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: SandboxModeConfig::Off,
            network: SandboxNetworkMode::BrokeredEndpoints,
            allowed_hosts: Vec::new(),
            allow_workspace_writes: true,
            minimum_coverage: None,
            max_memory_bytes: None,
            max_open_files: None,
            max_processes: None,
        }
    }
}

impl SandboxConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Configurable policy rule declared in `config.toml` at global, workspace, profile,
/// group, or tab scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRuleConfig {
    pub rule_id: String,
    pub enforcement: PolicyEnforcement,
    pub decision: PolicyDecisionKind,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_es: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<ExecutionHookKind>,
}

impl Default for PolicyRuleConfig {
    fn default() -> Self {
        Self {
            rule_id: String::new(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: String::new(),
            reason_es: None,
            code: None,
            hooks: Vec::new(),
        }
    }
}

impl PolicyRuleConfig {
    pub fn applies_to_hook(&self, hook: Option<ExecutionHookKind>) -> bool {
        if self.hooks.is_empty() {
            return true;
        }
        hook.is_some_and(|h| self.hooks.contains(&h))
    }

    pub fn to_scoped_rule(
        &self,
        scope_level: PolicyScopeLevel,
        scope_id: Option<String>,
    ) -> ScopedPolicyRule {
        ScopedPolicyRule {
            rule_id: self.rule_id.clone(),
            scope_level,
            scope_id,
            enforcement: self.enforcement,
            decision: self.decision,
            reason: self.reason.clone(),
            reason_es: self.reason_es.clone(),
            code: self.code.clone(),
        }
    }
}

/// Policy configuration block separated cleanly from `profile`, `group`, `Protected Mode`,
/// and `sandbox`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScopedPolicyConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<PolicyEnforcement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_write_policy: Option<ExternalWritePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_coverage: Option<ExecutionCoverage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PolicyRuleConfig>,
}

impl ScopedPolicyConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Audit retention & rotation settings (`[security.audit]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditRetentionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub max_file_mb: u32,
    pub max_rotated_files: usize,
    pub retention_days: u32,
    #[serde(default = "default_true")]
    pub redact_on_ingest: bool,
}

impl Default for AuditRetentionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_mb: (edda_exec_runtime::audit::DEFAULT_MAX_FILE_BYTES / (1024 * 1024)) as u32,
            max_rotated_files: edda_exec_runtime::audit::DEFAULT_MAX_ROTATED_FILES,
            retention_days: 30,
            redact_on_ingest: true,
        }
    }
}

impl AuditRetentionConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Named tab group configuration (`[groups.<name>]`), separating group defaults,
/// Protected Mode default, policy, and sandbox cleanly from profiles.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GroupConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_protected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<ScopedPolicyConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    #[serde(default = "default_true")]
    pub confirm_protected_multiline_paste: bool,
    pub confirm_all_multiline_paste: bool,
    #[serde(default = "default_true")]
    pub confirm_close_protected_running: bool,
    #[serde(default = "default_true")]
    pub exclude_protected_from_broadcast: bool,
    #[serde(default = "default_true")]
    pub require_broadcast_reconfirm: bool,
    pub external_write_policy: ExternalWritePolicy,
    #[serde(default = "default_true")]
    pub gate_spawn_cmd_on_protected: bool,
    pub reduced_motion: MotionPreference,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub auto_protect_profile_ids: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub migrated_production_profiles: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub policy_overrides: BTreeMap<String, PolicyHookOverride>,
    #[serde(skip_serializing_if = "ScopedPolicyConfig::is_default")]
    pub policy: ScopedPolicyConfig,
    #[serde(skip_serializing_if = "SandboxConfig::is_default")]
    pub sandbox: SandboxConfig,
    #[serde(skip_serializing_if = "AuditRetentionConfig::is_default")]
    pub audit: AuditRetentionConfig,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            confirm_protected_multiline_paste: true,
            confirm_all_multiline_paste: false,
            confirm_close_protected_running: true,
            exclude_protected_from_broadcast: true,
            require_broadcast_reconfirm: true,
            external_write_policy: ExternalWritePolicy::Confirm,
            gate_spawn_cmd_on_protected: true,
            reduced_motion: MotionPreference::Auto,
            auto_protect_profile_ids: BTreeSet::new(),
            migrated_production_profiles: BTreeSet::new(),
            policy_overrides: BTreeMap::new(),
            policy: ScopedPolicyConfig::default(),
            sandbox: SandboxConfig::default(),
            audit: AuditRetentionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ConsentedPluginRecord {
    pub capability_fingerprint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub granted_capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub granted_events: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub granted_policies: Vec<PolicyHookKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted_execution_hooks: Vec<ExecutionHookKind>,
    pub entrypoint_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PluginsConfig {
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub enabled_plugins: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub consented_adapters: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub search_paths: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub consented_plugins: BTreeMap<String, ConsentedPluginRecord>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub plugin_settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
}
