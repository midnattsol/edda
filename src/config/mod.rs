//! Sectioned TOML configuration (`~/.config/edda/config.toml`) and keybinding matcher.

mod shortcuts;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::i18n::Language;
use crate::policy::{
    ExternalWritePolicy, PolicyDecisionKind, PolicyEnforcement, PolicyHookKind,
    PolicyPrecedenceResolver, PolicyScopeLevel, ResolvedPolicyOutcome, ScopedPolicyRule,
};
use crate::protection::MotionPreference;
use crate::workspaces::WorkspaceConfig;
use edda::execution::{ExecutionCoverage, ExecutionHookKind};
use edda::llm::redact_secrets;

pub use shortcuts::matches_shortcut;

pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 2;

pub const MIN_FONT_SIZE: f32 = 8.0;
pub const MAX_FONT_SIZE: f32 = 40.0;
pub const MIN_LINE_HEIGHT: f32 = 0.9;
pub const MAX_LINE_HEIGHT: f32 = 2.0;
pub(crate) const MIN_WINDOW_WIDTH: f32 = 480.0;
const MAX_WINDOW_WIDTH: f32 = 4096.0;
pub(crate) const MIN_WINDOW_HEIGHT: f32 = 320.0;
const MAX_WINDOW_HEIGHT: f32 = 2160.0;
pub const MIN_WINDOW_OPACITY: f32 = 0.2;
pub const MAX_WINDOW_OPACITY: f32 = 1.0;
const DEFAULT_CURSOR_BLINK_INTERVAL_MS: u64 = 530;
const MIN_CURSOR_BLINK_INTERVAL_MS: u64 = 150;
const MAX_CURSOR_BLINK_INTERVAL_MS: u64 = 2_000;

fn default_opacity() -> f32 {
    1.0
}

fn default_cursor_blink_interval_ms() -> u64 {
    DEFAULT_CURSOR_BLINK_INTERVAL_MS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CursorBlinkConfig {
    /// Respect terminal DECSCUSR blink bit (`1,3,5` blink; `2,4,6` steady).
    #[default]
    Auto,
    /// Always blink (unless hidden).
    On,
    /// Never blink.
    Off,
}

impl<'de> Deserialize<'de> for CursorBlinkConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = CursorBlinkConfig;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or \"auto\"|\"on\"|\"off\"")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v {
                    CursorBlinkConfig::On
                } else {
                    CursorBlinkConfig::Off
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v.trim().to_ascii_lowercase().as_str() {
                    "auto" => Ok(CursorBlinkConfig::Auto),
                    "on" | "true" => Ok(CursorBlinkConfig::On),
                    "off" | "false" => Ok(CursorBlinkConfig::Off),
                    other => Err(de::Error::unknown_variant(other, &["auto", "on", "off"])),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

pub fn effective_cursor_blinking(cfg: CursorBlinkConfig, term_blinking: bool) -> bool {
    match cfg {
        CursorBlinkConfig::Auto => term_blinking,
        CursorBlinkConfig::On => true,
        CursorBlinkConfig::Off => false,
    }
}

fn default_legacy_schema_version() -> u32 {
    0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EddaConfig {
    /// Monotonically increasing schema version for idempotent config migrations.
    #[serde(default = "default_legacy_schema_version")]
    pub config_schema_version: u32,
    /// Theme preset: carbon, ghostty, catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper.
    pub theme: String,
    /// UI language: `"es"` (default) or `"en"`.
    pub language: Language,
    pub font: FontConfig,
    pub window: WindowConfig,
    pub terminal: TerminalConfig,
    pub control: ControlConfig,
    pub security: SecurityConfig,
    pub plugins: PluginsConfig,
    pub keybindings: KeybindingsConfig,
    #[serde(default)]
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, crate::profiles::Profile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, GroupConfig>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, WorkspaceConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snippets: Vec<SnippetConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetConfig {
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub run: bool,
    /// Optional category derived from the filename inside `~/.config/edda/snippets/<cat>.toml`.
    #[serde(skip)]
    pub category: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SnippetFile {
    Multi { snippets: Vec<SnippetConfig> },
    Single(SnippetConfig),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlScope {
    None,
    Shared,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlConfig {
    /// Enables the local Unix socket (`edda ctl` / `edda mcp`). Disabled by default for security.
    pub enabled: bool,
    /// Allows `edda ctl` / `edda mcp` to open new tabs and splits (automatically shared).
    pub allow_spawn: bool,
    /// Which panes can be read: `"none"`, `"shared"` (default, opt-in per pane), or `"all"`.
    pub allow_read: ControlScope,
    /// Which panes can receive input: `"none"`, `"shared"` (default, opt-in per pane), or `"all"`.
    pub allow_send: ControlScope,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_spawn: true,
            allow_read: ControlScope::Shared,
            allow_send: ControlScope::Shared,
        }
    }
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FontConfig {
    pub family: String,
    pub size: f32,
    pub line_height: f32,
    pub ligatures: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionPersistence {
    Never,
    Selected,
    Always,
}

impl SessionPersistence {
    pub const OPTIONS: [Self; 3] = [Self::Never, Self::Selected, Self::Always];

    pub fn uses_daemon(self) -> bool {
        self != Self::Never
    }

    pub fn keeps(self, marked: bool) -> bool {
        self == Self::Always || (self == Self::Selected && marked)
    }
}

fn deserialize_persistence<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<SessionPersistence, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Setting {
        Mode(SessionPersistence),
        Legacy(bool),
    }
    Ok(match Setting::deserialize(d)? {
        Setting::Mode(mode) => mode,
        Setting::Legacy(true) => SessionPersistence::Always,
        Setting::Legacy(false) => SessionPersistence::Never,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowConfig {
    pub width: f32,
    pub height: f32,
    pub padding_x: f32,
    pub padding_y: f32,
    #[serde(default = "default_opacity")]
    pub opacity: f32,
    #[serde(default)]
    pub blur: bool,
    pub confirm_close_running: bool,
    pub close_on_exit: bool,
    pub restore_session: bool,
    /// Which tabs to detach when closing a window. Older configs used a boolean.
    #[serde(deserialize_with = "deserialize_persistence")]
    pub persist_sessions: SessionPersistence,
    /// Auto-reap detached daemon PTYs untouched for this many days (default: 30; 0 disables expiry).
    pub daemon_detached_ttl_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalConfig {
    pub right_click: RightClick,
    pub scrollback_lines: usize,
    pub shell: Option<String>,
    /// Desktop notification threshold in seconds for background long commands (`0` = disabled).
    pub notify_long_command_secs: u64,
    #[serde(default)]
    pub cursor_blink: CursorBlinkConfig,
    #[serde(default = "default_cursor_blink_interval_ms")]
    pub cursor_blink_interval_ms: u64,
    #[serde(default)]
    pub shell_integration: bool,
}

/// Ghostty-inspired Linux defaults, plus Alt+Arrow split navigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeybindingsConfig {
    pub new_window: String,
    pub new_tab: String,
    pub close_pane: String,
    pub split_right: String,
    pub split_down: String,
    pub focus_left: String,
    pub focus_right: String,
    pub focus_up: String,
    pub focus_down: String,
    pub next_tab: String,
    pub prev_tab: String,
    pub copy: String,
    pub copy_for_llm: String,
    pub paste: String,
    pub paste_redacted: String,
    pub search: String,
    pub live_filter: String,
    pub toggle_diff: String,
    pub history_search: String,
    pub command_palette: String,
    pub snippets: String,
    pub toggle_zoom: String,
    pub toggle_broadcast: String,
    pub jump_attention: String,
    pub mission_control: String,
    pub ssh_connect: String,
    pub rename_tab: String,
    pub open_settings: String,
    pub reload_config: String,
    pub cycle_theme: String,
}

impl Default for FontConfig {
    fn default() -> Self {
        Self {
            family: "MesloLGS NF".to_owned(),
            size: 14.0,
            line_height: 1.18,
            ligatures: true,
        }
    }
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            width: 1180.0,
            height: 760.0,
            padding_x: 12.0,
            padding_y: 8.0,
            opacity: 1.0,
            blur: false,
            confirm_close_running: true,
            close_on_exit: true,
            restore_session: false,
            persist_sessions: SessionPersistence::Selected,
            daemon_detached_ttl_days: 30,
        }
    }
}

impl TerminalConfig {
    /// Effective scrollback line limit passed to `rio-vt` (`0` = unlimited -> 1,000,000 lines).
    pub fn effective_scrollback_lines(&self) -> usize {
        if self.scrollback_lines == 0 {
            1_000_000
        } else {
            self.scrollback_lines
        }
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RightClick {
    #[default]
    Auto,
    Menu,
    Application,
}

impl RightClick {
    pub const OPTIONS: [Self; 3] = [Self::Auto, Self::Menu, Self::Application];
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            right_click: RightClick::Auto,
            scrollback_lines: 5_000,
            shell: None,
            notify_long_command_secs: 0,
            cursor_blink: CursorBlinkConfig::Auto,
            cursor_blink_interval_ms: DEFAULT_CURSOR_BLINK_INTERVAL_MS,
            shell_integration: false,
        }
    }
}

#[cfg(target_os = "macos")]
fn os_key(mac: &str, _other: &str) -> String {
    mac.to_owned()
}
#[cfg(not(target_os = "macos"))]
fn os_key(_mac: &str, other: &str) -> String {
    other.to_owned()
}

impl Default for KeybindingsConfig {
    fn default() -> Self {
        Self {
            new_window: os_key("cmd+n", "ctrl+shift+n"),
            new_tab: os_key("cmd+t", "ctrl+shift+t"),
            close_pane: os_key("cmd+w", "ctrl+shift+w"),
            split_right: os_key("cmd+d", "ctrl+shift+o"),
            split_down: os_key("cmd+shift+d", "ctrl+shift+e"),
            focus_left: "alt+left".to_owned(),
            focus_right: "alt+right".to_owned(),
            focus_up: "alt+up".to_owned(),
            focus_down: "alt+down".to_owned(),
            next_tab: "ctrl+tab".to_owned(),
            prev_tab: "ctrl+shift+tab".to_owned(),
            copy: os_key("cmd+c", "ctrl+shift+c"),
            copy_for_llm: os_key("cmd+shift+y", "ctrl+shift+y"),
            paste: os_key("cmd+v", "ctrl+shift+v"),
            paste_redacted: os_key("cmd+alt+v", "ctrl+alt+v"),
            search: os_key("cmd+f", "ctrl+shift+f"),
            live_filter: os_key("cmd+shift+g", "ctrl+shift+g"),
            toggle_diff: os_key("cmd+alt+d", "ctrl+shift+d"),
            history_search: "ctrl+r".to_owned(),
            command_palette: os_key("cmd+shift+p", "ctrl+shift+p"),
            snippets: os_key("cmd+shift+k", "ctrl+shift+k"),
            toggle_zoom: os_key("cmd+shift+enter", "ctrl+shift+z"),
            toggle_broadcast: os_key("cmd+shift+b", "ctrl+shift+b"),
            jump_attention: os_key("cmd+shift+space", "ctrl+shift+space"),
            mission_control: os_key("cmd+shift+m", "ctrl+shift+m"),
            ssh_connect: os_key("cmd+shift+s", "ctrl+shift+s"),
            rename_tab: "f2".to_owned(),
            open_settings: os_key("cmd+,", "ctrl+,"),
            reload_config: os_key("cmd+shift+,", "ctrl+shift+,"),
            cycle_theme: os_key("cmd+shift+l", "ctrl+shift+l"),
        }
    }
}

impl Default for EddaConfig {
    fn default() -> Self {
        Self {
            config_schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            theme: crate::theme::DEFAULT_THEME.to_owned(),
            language: Language::default(),
            font: FontConfig::default(),
            window: WindowConfig::default(),
            terminal: TerminalConfig::default(),
            control: ControlConfig::default(),
            security: SecurityConfig::default(),
            plugins: PluginsConfig::default(),
            keybindings: KeybindingsConfig::default(),
            profiles: BTreeMap::new(),
            groups: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            snippets: Vec::new(),
        }
    }
}

/// Summary of an idempotent `config.toml` migration pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MigrationReport {
    pub from_version: u32,
    pub to_version: u32,
    pub migrated_profiles: Vec<String>,
    pub normalized_fields: usize,
    pub changed: bool,
}

/// Context passed into [`EddaConfig::resolve_scoped_policy`] to evaluate deterministic
/// precedence across `HostMandatory > Application > Global > Workspace > Profile >
/// Group > Tab > Session > Adapter > ActorKind > Plugin`.
#[derive(Debug, Clone, Default)]
pub struct PolicyResolutionContext<'a> {
    pub hook: Option<ExecutionHookKind>,
    pub workspace: Option<&'a str>,
    pub profile: Option<&'a str>,
    pub group: Option<&'a str>,
    pub tab_policy: Option<&'a ScopedPolicyConfig>,
    pub host_mandatory_rules: Vec<ScopedPolicyRule>,
    pub application_rules: Vec<ScopedPolicyRule>,
    pub session_rules: Vec<ScopedPolicyRule>,
    pub adapter_rules: Vec<ScopedPolicyRule>,
    pub actor_rules: Vec<ScopedPolicyRule>,
    pub plugin_rules: Vec<ScopedPolicyRule>,
}

/// Result of a safe hot-reload (`Ctrl+Shift+,`) comparison against the running config.
///
/// Security, policy, plugin, theme, and language updates never require restarting
/// active shell processes (`requires_shell_restart` remains `false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigReloadDelta {
    pub theme_changed: bool,
    pub language_changed: bool,
    pub font_changed: bool,
    pub window_appearance_changed: bool,
    pub terminal_scrollback_changed: bool,
    pub control_changed: bool,
    pub security_changed: bool,
    pub plugins_changed: bool,
    pub profiles_changed: bool,
    pub groups_changed: bool,
    pub workspaces_changed: bool,
    pub policy_revision_bump_needed: bool,
    pub requires_shell_restart: bool,
    pub migration: MigrationReport,
}

static CONFIG_SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl EddaConfig {
    pub fn config_path() -> Option<PathBuf> {
        crate::platform::config_dir().map(|d| d.join("config.toml"))
    }

    pub fn load_or_create() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        Self::load_or_create_at(&path)
    }

    /// Reads an existing configuration file without creating `config.toml` if missing.
    pub fn load_existing() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        Self::load_existing_at(&path)
    }

    fn parse_config_str(raw: &str, path: &Path) -> Self {
        match toml::from_str::<Self>(raw) {
            Ok(mut cfg) => {
                cfg.clamp();
                if let Err(err) = cfg.validate_no_plaintext_secrets() {
                    eprintln!("edda: {err} (redacting in memory)");
                    let _ = cfg.redact_plaintext_secrets();
                }
                cfg
            }
            Err(err) => {
                eprintln!("edda: invalid config at {}: {err}", path.display());
                Self::default()
            }
        }
    }

    pub(crate) fn load_existing_at(path: &Path) -> Self {
        match Self::default().prepare_hot_reload_from(path) {
            Ok((cfg, _delta)) => cfg,
            Err(err) => match std::fs::read_to_string(path) {
                Ok(raw) => {
                    eprintln!(
                        "edda: hot-reload validation note at {}: {err}",
                        path.display()
                    );
                    Self::parse_config_str(&raw, path)
                }
                Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => Self::default(),
                Err(io_err) => {
                    eprintln!(
                        "edda: failed to read config at {}: {io_err}",
                        path.display()
                    );
                    Self::default()
                }
            },
        }
    }

    pub(crate) fn load_or_create_at(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => Self::parse_config_str(&raw, path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let default = Self::default();
                let _ = crate::platform::atomic_write(path, default.to_commented_toml().as_bytes());
                default
            }
            Err(err) => {
                eprintln!("edda: failed to read config at {}: {err}", path.display());
                Self::default()
            }
        }
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<(), String> {
        let _guard = CONFIG_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut copy = self.clone();
        copy.clamp();
        copy.validate_no_plaintext_secrets()?;
        let rendered =
            toml::to_string_pretty(&copy).map_err(|err| format!("serialize config: {err}"))?;
        if redact_secrets(&rendered).1 > 0 {
            return Err(
                "Refused to persist config.toml containing plaintext secret-like values; \
                 store secrets in the OS keyring and reference variable names in [profiles.<id>.secrets]"
                    .to_owned(),
            );
        }
        crate::platform::atomic_write(path, rendered.as_bytes())
    }

    pub fn save(&self) {
        if let Some(path) = Self::config_path()
            && let Err(err) = self.save_to(&path)
        {
            eprintln!("edda: failed to save config: {err}");
        }
    }

    pub fn state_path() -> Option<PathBuf> {
        Self::config_path().map(|p| p.with_file_name("state.toml"))
    }

    pub fn snippets_dir() -> Option<PathBuf> {
        Self::config_path().map(|p| p.with_file_name("snippets"))
    }

    /// Loads snippets from `~/.config/edda/snippets/*.toml` (both single-snippet and multi-snippet
    /// `[[snippets]]` files) followed by any inline `[[snippets]]` in `config.toml`.
    pub fn load_all_snippets(&self) -> Vec<SnippetConfig> {
        let mut out = Self::snippets_dir()
            .map(|dir| load_snippets_from_dir(&dir))
            .unwrap_or_default();
        out.extend(self.snippets.iter().cloned());
        out
    }

    pub fn load_window_size(&self) -> (f32, f32) {
        if let Some(st) = Self::load_state() {
            return (
                clamp_finite(
                    st.width,
                    MIN_WINDOW_WIDTH,
                    MAX_WINDOW_WIDTH,
                    self.window.width,
                ),
                clamp_finite(
                    st.height,
                    MIN_WINDOW_HEIGHT,
                    MAX_WINDOW_HEIGHT,
                    self.window.height,
                ),
            );
        }
        (self.window.width, self.window.height)
    }

    pub fn save_window_size(width: f32, height: f32) {
        if !width.is_finite()
            || !height.is_finite()
            || width < MIN_WINDOW_WIDTH
            || height < MIN_WINDOW_HEIGHT
        {
            return;
        }
        let st = WindowState {
            width: width.round(),
            height: height.round(),
        };
        Self::write_state(&st);
    }

    fn load_state() -> Option<WindowState> {
        toml::from_str::<WindowState>(&std::fs::read_to_string(Self::state_path()?).ok()?).ok()
    }

    fn write_state(st: &WindowState) {
        let Some(path) = Self::state_path() else {
            return;
        };
        Self::write_state_at(&path, st);
    }

    fn write_state_at(path: &Path, st: &WindowState) {
        if let Ok(raw) = toml::to_string_pretty(st) {
            let _ = crate::platform::atomic_write(path, raw.as_bytes());
        }
    }

    pub fn to_commented_toml(&self) -> String {
        let body = toml::to_string_pretty(self).unwrap_or_default();
        format!(
            "# Edda terminal configuration (~/.config/edda/config.toml)\n\
             # Reload live with Ctrl+Shift+,\n\
             # Themes: carbon, ghostty, catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper\n\
             # Language: \"es\" or \"en\"\n\
             # Named workspaces: [workspaces.<name>] with root and [[workspaces.<name>.tabs]]\n\n\
             {body}"
        )
    }

    pub(crate) fn clamp(&mut self) {
        let (df, dw) = (FontConfig::default(), WindowConfig::default());
        self.font.size = clamp_finite(self.font.size, MIN_FONT_SIZE, MAX_FONT_SIZE, df.size);
        self.font.line_height = clamp_finite(
            self.font.line_height,
            MIN_LINE_HEIGHT,
            MAX_LINE_HEIGHT,
            df.line_height,
        );
        if self.terminal.scrollback_lines != 0 {
            self.terminal.scrollback_lines = self.terminal.scrollback_lines.clamp(100, 100_000);
        }
        self.terminal.notify_long_command_secs = self.terminal.notify_long_command_secs.min(86_400);
        self.terminal.cursor_blink_interval_ms = self
            .terminal
            .cursor_blink_interval_ms
            .clamp(MIN_CURSOR_BLINK_INTERVAL_MS, MAX_CURSOR_BLINK_INTERVAL_MS);
        self.window.padding_x = clamp_finite(self.window.padding_x, 0.0, 64.0, dw.padding_x);
        self.window.padding_y = clamp_finite(self.window.padding_y, 0.0, 64.0, dw.padding_y);
        self.window.opacity = clamp_finite(
            self.window.opacity,
            MIN_WINDOW_OPACITY,
            MAX_WINDOW_OPACITY,
            dw.opacity,
        );
        self.window.width = clamp_finite(
            self.window.width,
            MIN_WINDOW_WIDTH,
            MAX_WINDOW_WIDTH,
            dw.width,
        );
        self.window.height = clamp_finite(
            self.window.height,
            MIN_WINDOW_HEIGHT,
            MAX_WINDOW_HEIGHT,
            dw.height,
        );
        let _ = self.migrate();
    }

    /// Runs versioned, idempotent `config.toml` migrations in place, preserving all
    /// existing user settings, profiles, groups, workspaces, and opt-outs.
    pub fn migrate(&mut self) -> MigrationReport {
        let from_version = self.config_schema_version;
        let mut migrated_profiles = Vec::new();
        let mut normalized_fields = 0usize;
        let mut changed = false;

        // v0 -> v1: legacy `profile.production = true` one-time migration preserving user opt-out.
        for (id, profile) in &self.profiles {
            if profile.production && !self.security.migrated_production_profiles.contains(id) {
                self.security
                    .migrated_production_profiles
                    .insert(id.clone());
                self.security.auto_protect_profile_ids.insert(id.clone());
                migrated_profiles.push(id.clone());
                changed = true;
            }
        }

        if self.config_schema_version < 1 {
            let before_len = self.plugins.search_paths.len();
            self.plugins.search_paths.retain(|p| !p.trim().is_empty());
            for path in &mut self.plugins.search_paths {
                let trimmed = path.trim().to_owned();
                if &trimmed != path {
                    *path = trimmed;
                    normalized_fields += 1;
                    changed = true;
                }
            }
            if self.plugins.search_paths.len() != before_len {
                normalized_fields += before_len - self.plugins.search_paths.len();
                changed = true;
            }
        }

        // v1 -> v2: normalize sandbox host allowlist & audit bounds, bump schema version.
        if self.config_schema_version < CURRENT_CONFIG_SCHEMA_VERSION {
            let mut normalized_hosts = Vec::new();
            let mut seen_hosts = BTreeSet::new();
            for host in &self.security.sandbox.allowed_hosts {
                let clean = host.trim().to_ascii_lowercase();
                if !clean.is_empty() && seen_hosts.insert(clean.clone()) {
                    normalized_hosts.push(clean);
                }
            }
            if normalized_hosts != self.security.sandbox.allowed_hosts {
                self.security.sandbox.allowed_hosts = normalized_hosts;
                normalized_fields += 1;
            }

            let clamped_mb = self.security.audit.max_file_mb.clamp(1, 256);
            if clamped_mb != self.security.audit.max_file_mb {
                self.security.audit.max_file_mb = clamped_mb;
                normalized_fields += 1;
            }
            let clamped_rotated = self.security.audit.max_rotated_files.clamp(1, 64);
            if clamped_rotated != self.security.audit.max_rotated_files {
                self.security.audit.max_rotated_files = clamped_rotated;
                normalized_fields += 1;
            }

            self.config_schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
            changed = true;
        }

        MigrationReport {
            from_version,
            to_version: self.config_schema_version,
            migrated_profiles,
            normalized_fields,
            changed,
        }
    }

    /// Validates that no plaintext secrets (API keys, tokens, passwords, PEM keys,
    /// or credentialed URLs) are embedded in `profiles.*.env`, `snippets`, or `plugin_settings`.
    pub fn validate_no_plaintext_secrets(&self) -> Result<(), String> {
        for (id, profile) in &self.profiles {
            profile.validate_no_plaintext_secrets(id)?;
        }
        for snippet in &self.snippets {
            if redact_secrets(&snippet.text).1 > 0 {
                return Err(format!(
                    "snippet '{}' contains a plaintext secret pattern; use secret references instead",
                    snippet.name
                ));
            }
        }
        for (plugin_id, settings) in &self.plugins.plugin_settings {
            for (k, val) in settings {
                if json_contains_plaintext_secret(k, val) {
                    return Err(format!(
                        "plugin '{plugin_id}' setting '{k}' contains a plaintext secret pattern"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Redacts any accidental plaintext secret patterns in memory, returning the number
    /// of redactions performed.
    pub fn redact_plaintext_secrets(&mut self) -> usize {
        let mut count = 0usize;
        for profile in self.profiles.values_mut() {
            count += profile.redact_plaintext_secrets();
        }
        for snippet in &mut self.snippets {
            let (clean, n) = redact_secrets(&snippet.text);
            if n > 0 {
                snippet.text = clean;
                count += n;
            }
        }
        for settings in self.plugins.plugin_settings.values_mut() {
            for (k, val) in settings.iter_mut() {
                count += redact_json_secrets(k, val);
            }
        }
        count
    }

    /// Resolves policy rules across all configuration layers using `PolicyPrecedenceResolver`
    /// (`HostMandatory > Application > Global > Workspace > Profile > Group > Tab >
    /// Session > Adapter > ActorKind > Plugin`). Lower scopes may tighten (`Allow -> Confirm -> Deny`)
    /// but can never silently weaken mandatory higher-scope rules.
    pub fn resolve_scoped_policy(
        &self,
        ctx: &PolicyResolutionContext<'_>,
    ) -> ResolvedPolicyOutcome {
        let mut rules: Vec<ScopedPolicyRule> = Vec::new();
        rules.extend(ctx.host_mandatory_rules.iter().cloned());
        rules.extend(ctx.application_rules.iter().cloned());

        let push_policy_block = |out: &mut Vec<ScopedPolicyRule>,
                                 block: &ScopedPolicyConfig,
                                 level: PolicyScopeLevel,
                                 scope_id: Option<String>| {
            if block.enabled == Some(false) {
                return;
            }
            if let Some(ext_pol) = block.external_write_policy
                && matches!(
                    ctx.hook,
                    None | Some(
                        ExecutionHookKind::BeforeExternalWrite
                            | ExecutionHookKind::BeforeAgentWrite
                    )
                )
            {
                let dec = match ext_pol {
                    ExternalWritePolicy::Allow => PolicyDecisionKind::Allow,
                    ExternalWritePolicy::Confirm => PolicyDecisionKind::Confirm,
                    ExternalWritePolicy::Deny => PolicyDecisionKind::Deny,
                };
                if dec != PolicyDecisionKind::Allow {
                    out.push(ScopedPolicyRule {
                        rule_id: format!("scope_external_write_{level:?}"),
                        scope_level: level,
                        scope_id: scope_id.clone(),
                        enforcement: block.enforcement.unwrap_or(PolicyEnforcement::Mandatory),
                        decision: dec,
                        reason: "External write restricted by scope policy".to_owned(),
                        reason_es: Some(
                            "Escritura externa restringida por la política de ámbito".to_owned(),
                        ),
                        code: Some("scoped_external_write_policy".to_owned()),
                    });
                }
            }
            for r in &block.rules {
                if r.applies_to_hook(ctx.hook) {
                    out.push(r.to_scoped_rule(level, scope_id.clone()));
                }
            }
        };

        push_policy_block(
            &mut rules,
            &self.security.policy,
            PolicyScopeLevel::Global,
            None,
        );

        if let Some(ws_name) = ctx.workspace
            && let Some(ws) = self.workspaces.get(ws_name)
            && let Some(pol) = &ws.policy
        {
            push_policy_block(
                &mut rules,
                pol,
                PolicyScopeLevel::Workspace,
                Some(ws_name.to_owned()),
            );
        }

        if let Some(prof_id) = ctx.profile
            && let Some(prof) = self.profiles.get(prof_id)
            && let Some(pol) = &prof.policy
        {
            push_policy_block(
                &mut rules,
                pol,
                PolicyScopeLevel::Profile,
                Some(prof_id.to_owned()),
            );
        }

        if let Some(grp_id) = ctx.group
            && let Some(grp) = self.groups.get(grp_id)
            && let Some(pol) = &grp.policy
        {
            push_policy_block(
                &mut rules,
                pol,
                PolicyScopeLevel::Group,
                Some(grp_id.to_owned()),
            );
        }

        if let Some(tab_pol) = ctx.tab_policy {
            push_policy_block(&mut rules, tab_pol, PolicyScopeLevel::Tab, None);
        }

        rules.extend(ctx.session_rules.iter().cloned());
        rules.extend(ctx.adapter_rules.iter().cloned());
        rules.extend(ctx.actor_rules.iter().cloned());
        rules.extend(ctx.plugin_rules.iter().cloned());

        PolicyPrecedenceResolver::resolve(&rules)
    }

    /// Resolves effective [`SandboxConfig`] for a context (`Global -> Workspace -> Profile -> Group -> Tab`),
    /// monotonically tightening (`Strict > Restricted > Observe > Off`) and intersecting
    /// `BrokeredEndpoints` `allowed_hosts` so lower scopes never widen an existing restriction.
    pub fn effective_sandbox(
        &self,
        workspace: Option<&str>,
        profile: Option<&str>,
        group: Option<&str>,
        tab_sandbox: Option<&SandboxConfig>,
    ) -> SandboxConfig {
        let normalize_hosts = |hosts: &[String]| -> Vec<String> {
            let mut out = Vec::new();
            for host in hosts {
                let clean = host.trim().to_ascii_lowercase();
                if !clean.is_empty() && !out.contains(&clean) {
                    out.push(clean);
                }
            }
            out
        };

        let mut eff = self.security.sandbox.clone();
        eff.allowed_hosts = normalize_hosts(&eff.allowed_hosts);
        if eff.network == SandboxNetworkMode::Disabled {
            eff.allowed_hosts.clear();
        } else if eff.network == SandboxNetworkMode::LoopbackOnly {
            eff.allowed_hosts
                .retain(|h| matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1"));
        }

        let merge = |dst: &mut SandboxConfig, src: &SandboxConfig| {
            if src.mode > dst.mode {
                dst.mode = src.mode;
            }
            match (dst.network, src.network) {
                (SandboxNetworkMode::Disabled, _) | (_, SandboxNetworkMode::Disabled) => {
                    dst.network = SandboxNetworkMode::Disabled;
                }
                (SandboxNetworkMode::LoopbackOnly, _) | (_, SandboxNetworkMode::LoopbackOnly) => {
                    dst.network = SandboxNetworkMode::LoopbackOnly;
                }
                _ => {}
            }
            if !src.allow_workspace_writes {
                dst.allow_workspace_writes = false;
            }

            let src_hosts = normalize_hosts(&src.allowed_hosts);
            match dst.network {
                SandboxNetworkMode::Disabled => {
                    dst.allowed_hosts.clear();
                }
                SandboxNetworkMode::LoopbackOnly => {
                    dst.allowed_hosts
                        .retain(|h| matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1"));
                    if !src_hosts.is_empty() && !dst.allowed_hosts.is_empty() {
                        dst.allowed_hosts.retain(|h| src_hosts.contains(h));
                    }
                }
                SandboxNetworkMode::BrokeredEndpoints => {
                    if !dst.allowed_hosts.is_empty() {
                        if !src_hosts.is_empty() {
                            dst.allowed_hosts.retain(|h| src_hosts.contains(h));
                            if dst.allowed_hosts.is_empty() {
                                // Disjoint non-empty allowlists intersect to zero allowed hosts: fail closed.
                                dst.network = SandboxNetworkMode::Disabled;
                            }
                        }
                    } else if !src_hosts.is_empty() {
                        dst.allowed_hosts = src_hosts;
                    }
                }
            }

            if let Some(min_cov) = src.minimum_coverage {
                dst.minimum_coverage = Some(match dst.minimum_coverage {
                    Some(prev) if prev.strength_rank() >= min_cov.strength_rank() => prev,
                    _ => min_cov,
                });
            }
            let tighten_limit = |dst_lim: &mut Option<u64>, src_lim: Option<u64>| {
                if let Some(val) = src_lim.filter(|&v| v > 0) {
                    *dst_lim = Some(match *dst_lim {
                        Some(prev) => prev.min(val),
                        None => val,
                    });
                }
            };
            tighten_limit(&mut dst.max_memory_bytes, src.max_memory_bytes);
            tighten_limit(&mut dst.max_open_files, src.max_open_files);
            tighten_limit(&mut dst.max_processes, src.max_processes);
        };

        if let Some(ws) = workspace.and_then(|name| self.workspaces.get(name))
            && let Some(sb) = &ws.sandbox
        {
            merge(&mut eff, sb);
        }
        if let Some(prof) = profile.and_then(|id| self.profiles.get(id))
            && let Some(sb) = &prof.sandbox
        {
            merge(&mut eff, sb);
        }
        if let Some(grp) = group.and_then(|id| self.groups.get(id))
            && let Some(sb) = &grp.sandbox
        {
            merge(&mut eff, sb);
        }
        if let Some(sb) = tab_sandbox {
            merge(&mut eff, sb);
        }
        eff
    }

    /// Loads and migrates an updated `config.toml` from `path` for live hot-reload
    /// without killing running shells (`requires_shell_restart == false`), refusing
    /// configs containing plaintext secrets.
    pub fn prepare_hot_reload_from(
        &self,
        path: &Path,
    ) -> Result<(Self, ConfigReloadDelta), String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read config at {}: {e}", path.display()))?;
        let mut next: Self =
            toml::from_str(&raw).map_err(|e| format!("parse config at {}: {e}", path.display()))?;
        let migration = next.migrate();
        next.clamp();
        next.validate_no_plaintext_secrets()?;
        let delta = self.diff_hot_reload(&next, migration);
        Ok((next, delta))
    }

    pub fn diff_hot_reload(&self, next: &Self, migration: MigrationReport) -> ConfigReloadDelta {
        let theme_changed = self.theme != next.theme;
        let language_changed = self.language != next.language;
        let font_changed = self.font.family != next.font.family
            || (self.font.size - next.font.size).abs() > f32::EPSILON
            || (self.font.line_height - next.font.line_height).abs() > f32::EPSILON
            || self.font.ligatures != next.font.ligatures;
        let window_appearance_changed = (self.window.opacity - next.window.opacity).abs()
            > f32::EPSILON
            || self.window.blur != next.window.blur;
        let terminal_scrollback_changed =
            self.terminal.scrollback_lines != next.terminal.scrollback_lines;
        let control_changed = self.control.enabled != next.control.enabled
            || self.control.allow_spawn != next.control.allow_spawn
            || self.control.allow_read != next.control.allow_read
            || self.control.allow_send != next.control.allow_send;
        let security_changed = self.security != next.security;
        let plugins_changed = self.plugins != next.plugins;
        let profiles_changed = self.profiles != next.profiles;
        let groups_changed = self.groups != next.groups;
        let workspaces_changed = self.workspaces != next.workspaces;
        let policy_revision_bump_needed = security_changed
            || plugins_changed
            || profiles_changed
            || groups_changed
            || workspaces_changed;

        ConfigReloadDelta {
            theme_changed,
            language_changed,
            font_changed,
            window_appearance_changed,
            terminal_scrollback_changed,
            control_changed,
            security_changed,
            plugins_changed,
            profiles_changed,
            groups_changed,
            workspaces_changed,
            policy_revision_bump_needed,
            requires_shell_restart: false,
            migration,
        }
    }
}

fn is_sensitive_setting_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "ref_id" | "secret_ref" | "secret_ref_id" | "secrets"
    ) {
        return false;
    }
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("private_key")
}

fn json_contains_plaintext_secret(key: &str, value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => {
            if redact_secrets(s).1 > 0 {
                return true;
            }
            if is_sensitive_setting_key(key)
                && !s.trim().is_empty()
                && !s.trim().starts_with("sec:")
                && !s.trim().starts_with("[REDACTED")
            {
                return true;
            }
            false
        }
        serde_json::Value::Array(items) => {
            items.iter().any(|v| json_contains_plaintext_secret(key, v))
        }
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| json_contains_plaintext_secret(k, v)),
        _ => false,
    }
}

fn redact_json_secrets(key: &str, value: &mut serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(s) => {
            let (clean, n) = redact_secrets(s);
            if n > 0 {
                *s = clean;
                return n;
            }
            if is_sensitive_setting_key(key)
                && !s.trim().is_empty()
                && !s.trim().starts_with("sec:")
                && !s.trim().starts_with("[REDACTED")
            {
                *s = "[REDACTED]".to_owned();
                return 1;
            }
            0
        }
        serde_json::Value::Array(items) => {
            items.iter_mut().map(|v| redact_json_secrets(key, v)).sum()
        }
        serde_json::Value::Object(map) => {
            map.iter_mut().map(|(k, v)| redact_json_secrets(k, v)).sum()
        }
        _ => 0,
    }
}

fn load_snippets_from_dir(dir: &std::path::Path) -> Vec<SnippetConfig> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let category = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(parsed) = toml::from_str::<SnippetFile>(&raw) else {
            continue;
        };
        let list = match parsed {
            SnippetFile::Multi { snippets } => snippets,
            SnippetFile::Single(one) => vec![one],
        };
        for mut snip in list {
            if !snip.name.trim().is_empty() && !snip.text.is_empty() {
                snip.category = category.clone();
                out.push(snip);
            }
        }
    }
    out
}

#[inline]
fn clamp_finite(val: f32, min: f32, max: f32, fallback: f32) -> f32 {
    if val.is_finite() {
        val.clamp(min, max)
    } else {
        fallback
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WindowState {
    width: f32,
    height: f32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_modes_and_legacy_settings() {
        use SessionPersistence::*;
        for (value, mode) in [
            ("true", Always),
            ("false", Never),
            ("\"selected\"", Selected),
            ("\"never\"", Never),
            ("\"always\"", Always),
        ] {
            let config: WindowConfig =
                toml::from_str(&format!("persist_sessions = {value}")).unwrap();
            assert_eq!(config.persist_sessions, mode);
        }
        let empty: WindowConfig = toml::from_str("").unwrap();
        assert_eq!(empty.persist_sessions, Selected);
        assert!(!Never.keeps(true) && !Never.keeps(false));
        assert!(Selected.keeps(true) && !Selected.keeps(false));
        assert!(Always.keeps(true) && Always.keeps(false));
    }

    #[test]
    fn parses_default_toml_clamps_values_and_keeps_security_defaults() {
        let parsed: EddaConfig =
            toml::from_str(&EddaConfig::default().to_commented_toml()).expect("valid toml");
        assert_eq!(parsed.theme, "carbon");
        assert_eq!(parsed.font.family, "MesloLGS NF");
        assert!(parsed.font.ligatures);
        assert_eq!(parsed.language, Language::Es);
        assert_eq!(parsed.window.opacity, 1.0);
        assert!(!parsed.window.restore_session);
        assert_eq!(parsed.window.persist_sessions, SessionPersistence::Selected);
        assert_eq!(parsed.window.daemon_detached_ttl_days, 30);
        assert_eq!(parsed.terminal.cursor_blink, CursorBlinkConfig::Auto);
        assert_eq!(parsed.terminal.cursor_blink_interval_ms, 530);
        assert!(!parsed.terminal.shell_integration);
        assert!(!parsed.control.enabled);
        assert!(parsed.control.allow_spawn);
        assert_eq!(parsed.control.allow_read, ControlScope::Shared);
        assert_eq!(parsed.control.allow_send, ControlScope::Shared);

        let mut bad = EddaConfig::default();
        bad.font.size = f32::NAN;
        bad.window.width = f32::INFINITY;
        bad.window.opacity = f32::NAN;
        bad.terminal.scrollback_lines = 10;
        bad.terminal.notify_long_command_secs = 999_999;
        bad.terminal.cursor_blink_interval_ms = 20;
        bad.clamp();
        assert_eq!(bad.font.size, FontConfig::default().size);
        assert_eq!(bad.window.width, WindowConfig::default().width);
        assert_eq!(bad.window.opacity, 1.0);
        assert_eq!(bad.terminal.scrollback_lines, 100);
        assert_eq!(bad.terminal.notify_long_command_secs, 86_400);
        assert_eq!(bad.terminal.cursor_blink_interval_ms, 150);

        bad.window.opacity = 0.05;
        bad.terminal.cursor_blink_interval_ms = 10_000;
        bad.terminal.scrollback_lines = 0;
        bad.clamp();
        assert_eq!(bad.window.opacity, 0.2);
        assert_eq!(bad.terminal.cursor_blink_interval_ms, 2_000);
        assert_eq!(bad.terminal.scrollback_lines, 0);
        assert_eq!(bad.terminal.effective_scrollback_lines(), 1_000_000);
    }

    #[test]
    fn backwards_compatible_with_legacy_config_and_parses_blink_and_lang() {
        let mut cfg: EddaConfig = toml::from_str(
            "theme = \"nord\"\n[window]\nwidth = 1024.0\n[terminal]\nscrollback_lines = 8000\n",
        )
        .unwrap();
        cfg.clamp();
        assert_eq!(
            (cfg.theme.as_str(), cfg.language, cfg.window.opacity),
            ("nord", Language::Es, 1.0)
        );
        assert_eq!(
            (
                cfg.terminal.cursor_blink,
                cfg.terminal.cursor_blink_interval_ms,
                cfg.terminal.shell_integration
            ),
            (CursorBlinkConfig::Auto, 530, false)
        );
        assert!(cfg.workspaces.is_empty());

        let mut custom: EddaConfig = toml::from_str("language = \"en\"\n[window]\nopacity = 0.85\n[terminal]\ncursor_blink = true\nshell_integration = true\n").unwrap();
        custom.clamp();
        assert_eq!(
            (
                custom.language,
                custom.terminal.cursor_blink,
                custom.terminal.shell_integration
            ),
            (Language::En, CursorBlinkConfig::On, true)
        );
        assert!((custom.window.opacity - 0.85).abs() < 1e-6);

        let off_cfg: EddaConfig = toml::from_str("[terminal]\ncursor_blink = false\n").unwrap();
        assert_eq!(off_cfg.terminal.cursor_blink, CursorBlinkConfig::Off);
        assert!(effective_cursor_blinking(CursorBlinkConfig::Auto, true));
        assert!(!effective_cursor_blinking(CursorBlinkConfig::Auto, false));
        assert!(effective_cursor_blinking(CursorBlinkConfig::On, false));
        assert!(!effective_cursor_blinking(CursorBlinkConfig::Off, true));
    }

    #[test]
    fn loads_single_and_multi_snippet_files_and_skips_empty_in_config() {
        let tmp = std::env::temp_dir().join(format!("edda-snippets-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("git.toml"),
            "name = \"Status\"\ntext = \"git status -sb\"\nrun = true\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("ai.toml"),
            "[[snippets]]\nname = \"Audit\"\ntext = \"Audita esto\"\nrun = false\n\
             [[snippets]]\nname = \"Review\"\ntext = \"Revisa PR\"\n",
        )
        .unwrap();
        std::fs::write(tmp.join("ignore.txt"), "not toml").unwrap();

        let loaded = load_snippets_from_dir(&tmp);
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].category.as_deref(), Some("ai"));
        assert_eq!(loaded[0].name, "Audit");
        assert_eq!(loaded[1].name, "Review");
        assert_eq!(loaded[2].category.as_deref(), Some("git"));
        assert_eq!(loaded[2].name, "Status");
        assert!(loaded[2].run);

        let serialized = toml::to_string_pretty(&EddaConfig::default()).unwrap();
        assert!(!serialized.contains("snippets = []"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_or_create_at_only_writes_on_not_found_and_write_state_is_atomic() {
        let root = std::env::temp_dir().join(format!(
            "edda-cfg-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // 1. NotFound creates defaults atomically.
        let missing_cfg = root.join("nested").join("config.toml");
        let cfg = EddaConfig::load_or_create_at(&missing_cfg);
        assert_eq!(cfg.theme, EddaConfig::default().theme);
        assert!(missing_cfg.is_file());

        // 2. Invalid TOML returns default without overwriting user's file.
        let invalid_cfg = root.join("broken.toml");
        let broken_body = "this is = [not valid toml\n";
        std::fs::write(&invalid_cfg, broken_body).unwrap();
        let cfg2 = EddaConfig::load_or_create_at(&invalid_cfg);
        assert_eq!(cfg2.theme, EddaConfig::default().theme);
        assert_eq!(std::fs::read_to_string(&invalid_cfg).unwrap(), broken_body);

        // 3. IsADirectory (non-NotFound error) does not remove or overwrite directory.
        let dir_as_cfg = root.join("dir_as_config.toml");
        std::fs::create_dir_all(&dir_as_cfg).unwrap();
        let marker = dir_as_cfg.join("keep.txt");
        std::fs::write(&marker, "keep").unwrap();
        let _ = EddaConfig::load_or_create_at(&dir_as_cfg);
        assert!(dir_as_cfg.is_dir());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "keep");

        // 4. PermissionDenied (when not running as root) does not overwrite file.
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let locked_cfg = root.join("locked.toml");
            let original = "theme = \"nord\"\n";
            std::fs::write(&locked_cfg, original).unwrap();
            std::fs::set_permissions(&locked_cfg, std::fs::Permissions::from_mode(0o000)).unwrap();
            let _ = EddaConfig::load_or_create_at(&locked_cfg);
            std::fs::set_permissions(&locked_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(std::fs::read_to_string(&locked_cfg).unwrap(), original);
        }

        // 5. write_state_at writes atomically with no leftover temp files.
        let state_path = root.join("state_dir").join("state.toml");
        let st = WindowState {
            width: 1280.0,
            height: 800.0,
        };
        EddaConfig::write_state_at(&state_path, &st);
        let parsed: WindowState =
            toml::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!((parsed.width, parsed.height), (1280.0, 800.0));
        let leftovers: Vec<_> = std::fs::read_dir(state_path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // 6. load_existing_at reads existing files without creating missing files.
        let uncreated_cfg = root.join("never_created").join("config.toml");
        let cfg_missing = EddaConfig::load_existing_at(&uncreated_cfg);
        assert_eq!(cfg_missing.theme, EddaConfig::default().theme);
        assert!(!uncreated_cfg.exists());
        let existing_cfg = root.join("existing.toml");
        std::fs::write(&existing_cfg, "theme = \"nord\"\n").unwrap();
        let cfg_loaded = EddaConfig::load_existing_at(&existing_cfg);
        assert_eq!(cfg_loaded.theme, "nord");

        // 7. Concurrent save_to calls remain serialized and produce valid TOML.
        let concurrent_cfg = root.join("concurrent.toml");
        std::thread::scope(|s| {
            for idx in 0..8usize {
                let path = &concurrent_cfg;
                s.spawn(move || {
                    let cfg = EddaConfig {
                        theme: if idx.is_multiple_of(2) {
                            "nord"
                        } else {
                            "vesper"
                        }
                        .to_owned(),
                        ..Default::default()
                    };
                    cfg.save_to(path).unwrap();
                });
            }
        });
        let final_cfg = EddaConfig::load_existing_at(&concurrent_cfg);
        assert!(final_cfg.theme == "nord" || final_cfg.theme == "vesper");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn security_and_plugins_config_defaults_and_roundtrip() {
        let cfg = EddaConfig::default();
        assert!(cfg.security.confirm_protected_multiline_paste);
        assert!(!cfg.security.confirm_all_multiline_paste);
        assert!(cfg.security.confirm_close_protected_running);
        assert!(cfg.security.exclude_protected_from_broadcast);
        assert!(cfg.security.require_broadcast_reconfirm);
        assert_eq!(
            cfg.security.external_write_policy,
            ExternalWritePolicy::Confirm
        );
        assert!(cfg.security.gate_spawn_cmd_on_protected);
        assert_eq!(cfg.security.reduced_motion, MotionPreference::Auto);
        assert!(cfg.security.auto_protect_profile_ids.is_empty());
        assert!(cfg.security.migrated_production_profiles.is_empty());
        assert!(cfg.plugins.enabled_plugins.is_empty());
        assert!(cfg.plugins.consented_plugins.is_empty());

        let mut custom = cfg;
        custom.security.external_write_policy = ExternalWritePolicy::Deny;
        custom.security.reduced_motion = MotionPreference::Reduced;
        custom.security.policy_overrides.insert(
            "com.example.aws-shield:before_paste".to_owned(),
            PolicyHookOverride {
                enabled: true,
                enforcement: PolicyEnforcement::Advisory,
            },
        );
        custom
            .plugins
            .enabled_plugins
            .insert("com.example.aws-shield".to_owned());
        custom.plugins.consented_plugins.insert(
            "com.example.aws-shield".to_owned(),
            ConsentedPluginRecord {
                capability_fingerprint: "abc123".to_owned(),
                granted_capabilities: vec!["context.read".to_owned()],
                granted_events: vec!["tab.protection_changed".to_owned()],
                granted_policies: vec![PolicyHookKind::BeforePaste],
                granted_execution_hooks: vec![ExecutionHookKind::BeforeToolCall],
                entrypoint_sha256: "deadbeef".to_owned(),
                entrypoint_path: Some("bin/aws-shield".to_owned()),
            },
        );
        custom
            .plugins
            .plugin_settings
            .entry("com.example.aws-shield".to_owned())
            .or_default()
            .insert("strict".to_owned(), serde_json::json!(true));

        let raw = toml::to_string_pretty(&custom).expect("serialize config");
        let parsed: EddaConfig = toml::from_str(&raw).expect("roundtrip config");
        assert_eq!(parsed.security, custom.security);
        assert_eq!(parsed.plugins, custom.plugins);
    }

    #[test]
    fn production_profile_migration_is_idempotent_and_preserves_user_opt_out() {
        let dir = std::env::temp_dir().join(format!("edda-prod-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");

        std::fs::write(
            &path,
            r#"
[profiles.prod]
name = "Prod"
production = true

[profiles.dev]
name = "Dev"
production = false
"#,
        )
        .unwrap();

        // First load migrates `prod` into both sets.
        let mut loaded = EddaConfig::load_existing_at(&path);
        assert!(loaded.security.auto_protect_profile_ids.contains("prod"));
        assert!(
            loaded
                .security
                .migrated_production_profiles
                .contains("prod")
        );
        assert!(!loaded.security.auto_protect_profile_ids.contains("dev"));

        // User opts out by removing `prod` from `auto_protect_profile_ids`, keeping `production = true`.
        loaded.security.auto_protect_profile_ids.remove("prod");
        loaded.save_to(&path).unwrap();

        // Reloading must NOT re-add `prod` to `auto_protect_profile_ids`.
        let reloaded = EddaConfig::load_existing_at(&path);
        assert!(!reloaded.security.auto_protect_profile_ids.contains("prod"));
        assert!(
            reloaded
                .security
                .migrated_production_profiles
                .contains("prod")
        );
        assert!(reloaded.profiles["prod"].production);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn separates_profile_group_protected_mode_policy_and_sandbox_cleanly() {
        let raw = r#"
config_schema_version = 2

[security]
external_write_policy = "confirm"

[security.sandbox]
mode = "observe"
network = "loopback_only"
allowed_hosts = ["api.internal"]

[[security.policy.rules]]
rule_id = "global-confirm"
enforcement = "mandatory"
decision = "confirm"
reason = "Global gate"

[groups.backend]
color = 2
default_protected = true

[groups.backend.sandbox]
mode = "restricted"

[[groups.backend.policy.rules]]
rule_id = "group-deny-delete"
enforcement = "mandatory"
decision = "deny"
reason = "No file delete in backend group"
hooks = ["before_file_delete"]

[profiles.deploy]
name = "Deploy"
secrets = ["DEPLOY_TOKEN"]

[profiles.deploy.sandbox]
mode = "strict"

[workspaces.prod]
root = "/srv/prod"

[[workspaces.prod.tabs]]
title = "App"
profile = "deploy"
group = "backend"
protected = true
"#;
        let cfg: EddaConfig = toml::from_str(raw).expect("valid separated schema");
        assert_eq!(cfg.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert_eq!(cfg.security.sandbox.mode, SandboxModeConfig::Observe);
        assert_eq!(
            cfg.security.sandbox.network,
            SandboxNetworkMode::LoopbackOnly
        );
        assert_eq!(cfg.groups["backend"].default_protected, Some(true));
        assert_eq!(
            cfg.groups["backend"].sandbox.as_ref().unwrap().mode,
            SandboxModeConfig::Restricted
        );
        assert_eq!(
            cfg.profiles["deploy"].sandbox.as_ref().unwrap().mode,
            SandboxModeConfig::Strict
        );
        assert_eq!(
            cfg.profiles["deploy"].secrets,
            vec!["DEPLOY_TOKEN".to_owned()]
        );
        assert_eq!(cfg.workspaces["prod"].tabs[0].protected, Some(true));

        let eff_sb = cfg.effective_sandbox(Some("prod"), Some("deploy"), Some("backend"), None);
        assert_eq!(eff_sb.mode, SandboxModeConfig::Strict);
        assert_eq!(eff_sb.network, SandboxNetworkMode::LoopbackOnly);

        // Lower scope attempting to downgrade Strict -> Off cannot weaken effective sandbox.
        let weaker_tab = SandboxConfig {
            mode: SandboxModeConfig::Off,
            network: SandboxNetworkMode::BrokeredEndpoints,
            ..Default::default()
        };
        let still_strict = cfg.effective_sandbox(
            Some("prod"),
            Some("deploy"),
            Some("backend"),
            Some(&weaker_tab),
        );
        assert_eq!(still_strict.mode, SandboxModeConfig::Strict);
        assert_eq!(still_strict.network, SandboxNetworkMode::LoopbackOnly);
    }

    #[test]
    fn deterministic_policy_precedence_forbids_weakening_mandatory_rules() {
        let mut cfg = EddaConfig::default();
        cfg.security.policy.rules.push(PolicyRuleConfig {
            rule_id: "global-mandatory-confirm".to_owned(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Global requires confirmation".to_owned(),
            reason_es: None,
            code: Some("global_confirm".to_owned()),
            hooks: vec![ExecutionHookKind::BeforeCommand],
        });
        let prof = crate::profiles::Profile {
            policy: Some(ScopedPolicyConfig {
                rules: vec![PolicyRuleConfig {
                    rule_id: "profile-allow".to_owned(),
                    enforcement: PolicyEnforcement::Mandatory,
                    decision: PolicyDecisionKind::Allow,
                    reason: "Profile tries to allow".to_owned(),
                    reason_es: None,
                    code: None,
                    hooks: vec![ExecutionHookKind::BeforeCommand],
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        cfg.profiles.insert("dev".to_owned(), prof);

        // Lower scope Allow must NOT weaken Global Confirm.
        let ctx = PolicyResolutionContext {
            hook: Some(ExecutionHookKind::BeforeCommand),
            profile: Some("dev"),
            plugin_rules: vec![ScopedPolicyRule {
                rule_id: "plugin-allow".to_owned(),
                scope_level: PolicyScopeLevel::Plugin,
                scope_id: Some("p1".to_owned()),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Allow,
                reason: String::new(),
                reason_es: None,
                code: None,
            }],
            ..Default::default()
        };
        let out = cfg.resolve_scoped_policy(&ctx);
        assert_eq!(out.decision, PolicyDecisionKind::Confirm);
        assert!(!out.blocked_by_host_mandatory);

        // Lower scope CAN tighten Confirm -> Deny, and HostMandatory Deny short-circuits.
        let mut tightened_ctx = ctx;
        tightened_ctx.session_rules.push(ScopedPolicyRule {
            rule_id: "session-deny".to_owned(),
            scope_level: PolicyScopeLevel::Session,
            scope_id: Some("s1".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Deny,
            reason: "Session denies command".to_owned(),
            reason_es: None,
            code: None,
        });
        assert_eq!(
            cfg.resolve_scoped_policy(&tightened_ctx).decision,
            PolicyDecisionKind::Deny
        );

        tightened_ctx.host_mandatory_rules.push(ScopedPolicyRule {
            rule_id: "host-mandatory-deny".to_owned(),
            scope_level: PolicyScopeLevel::HostMandatory,
            scope_id: None,
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Deny,
            reason: "Host mandatory block".to_owned(),
            reason_es: None,
            code: Some("host_deny".to_owned()),
        });
        let host_out = cfg.resolve_scoped_policy(&tightened_ctx);
        assert_eq!(host_out.decision, PolicyDecisionKind::Deny);
        assert!(host_out.blocked_by_host_mandatory);
    }

    #[test]
    fn versioned_migrations_are_idempotent_and_preserve_user_settings() {
        let legacy_raw = r#"
theme = "tokyo-night"
language = "en"

[plugins]
search_paths = ["  ", "  /opt/edda-plugins  "]

[security.sandbox]
allowed_hosts = [" API.Example.COM ", "api.example.com", ""]

[security.audit]
max_file_mb = 999
max_rotated_files = 0

[profiles.prod]
name = "Production"
production = true
cwd = "/srv/app"

[workspaces.ops]
root = "/srv/ops"
[[workspaces.ops.tabs]]
title = "Console"
profile = "prod"
"#;
        let mut cfg: EddaConfig = toml::from_str(legacy_raw).expect("parse legacy config");
        assert_eq!(cfg.config_schema_version, 0);

        let report1 = cfg.migrate();
        assert!(report1.changed);
        assert_eq!(report1.from_version, 0);
        assert_eq!(report1.to_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert_eq!(report1.migrated_profiles, vec!["prod".to_owned()]);
        assert_eq!(cfg.theme, "tokyo-night");
        assert_eq!(cfg.language, Language::En);
        assert_eq!(cfg.plugins.search_paths, vec!["/opt/edda-plugins"]);
        assert_eq!(cfg.security.sandbox.allowed_hosts, vec!["api.example.com"]);
        assert_eq!(cfg.security.audit.max_file_mb, 256);
        assert_eq!(cfg.security.audit.max_rotated_files, 1);
        assert!(cfg.workspaces.contains_key("ops"));
        assert!(cfg.security.auto_protect_profile_ids.contains("prod"));

        // Second migration pass must be a strict no-op.
        let report2 = cfg.migrate();
        assert!(!report2.changed);
        assert!(report2.migrated_profiles.is_empty());
        assert_eq!(report2.normalized_fields, 0);
    }

    #[test]
    fn refuses_to_persist_plaintext_secrets_and_supports_safe_hot_reload() {
        let dir = std::env::temp_dir().join(format!("edda-cfg-sec-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");

        let mut cfg = EddaConfig::default();
        let mut prof = crate::profiles::Profile::default();
        prof.common.env.insert(
            "OPENAI_API_KEY".to_owned(),
            "sk-proj-1234567890abcdefghijklmnop".to_owned(),
        );
        cfg.profiles.insert("ai".to_owned(), prof);

        // Save must refuse plaintext secret and leave disk untouched.
        let err = cfg.save_to(&cfg_path).unwrap_err();
        assert!(err.contains("plaintext"));
        assert!(!cfg_path.exists());

        // Redacting in memory allows clean persistence with zero secret bytes on disk.
        assert!(cfg.redact_plaintext_secrets() > 0);
        cfg.save_to(&cfg_path).unwrap();
        let on_disk = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!on_disk.contains("sk-proj-1234567890"));

        // Hot reload with updated theme and security policy bumps policy revision without restarting shells.
        let live = EddaConfig::load_existing_at(&cfg_path);
        let mut updated = live.clone();
        updated.theme = "nord".to_owned();
        updated.security.external_write_policy = ExternalWritePolicy::Deny;
        updated.save_to(&cfg_path).unwrap();

        let (reloaded, delta) = live.prepare_hot_reload_from(&cfg_path).unwrap();
        assert_eq!(reloaded.theme, "nord");
        assert!(delta.theme_changed);
        assert!(delta.security_changed);
        assert!(delta.policy_revision_bump_needed);
        assert!(!delta.requires_shell_restart);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_sandbox_intersects_allowed_hosts_and_never_widens() {
        let mut cfg = EddaConfig::default();
        cfg.security.sandbox = SandboxConfig {
            mode: SandboxModeConfig::Restricted,
            network: SandboxNetworkMode::BrokeredEndpoints,
            allowed_hosts: vec!["api.internal".to_owned(), "logs.internal".to_owned()],
            allow_workspace_writes: true,
            minimum_coverage: Some(ExecutionCoverage::Cooperative),
            ..Default::default()
        };
        cfg.profiles.insert(
            "narrow".to_owned(),
            crate::profiles::Profile {
                sandbox: Some(SandboxConfig {
                    mode: SandboxModeConfig::Observe,
                    network: SandboxNetworkMode::BrokeredEndpoints,
                    allowed_hosts: vec!["api.internal".to_owned(), "evil.example".to_owned()],
                    allow_workspace_writes: true,
                    minimum_coverage: Some(ExecutionCoverage::Observed),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        cfg.profiles.insert(
            "disjoint".to_owned(),
            crate::profiles::Profile {
                sandbox: Some(SandboxConfig {
                    mode: SandboxModeConfig::Restricted,
                    network: SandboxNetworkMode::BrokeredEndpoints,
                    allowed_hosts: vec!["evil.example".to_owned()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        );

        let eff_narrow = cfg.effective_sandbox(None, Some("narrow"), None, None);
        assert_eq!(eff_narrow.mode, SandboxModeConfig::Restricted);
        assert_eq!(eff_narrow.network, SandboxNetworkMode::BrokeredEndpoints);
        assert_eq!(eff_narrow.allowed_hosts, vec!["api.internal".to_owned()]);
        assert_eq!(
            eff_narrow.minimum_coverage,
            Some(ExecutionCoverage::Cooperative)
        );

        // Disjoint non-empty allowlist intersects to zero hosts and fails closed to Disabled.
        let eff_disjoint = cfg.effective_sandbox(None, Some("disjoint"), None, None);
        assert_eq!(eff_disjoint.network, SandboxNetworkMode::Disabled);
        assert!(eff_disjoint.allowed_hosts.is_empty());

        // When higher scope has no allowed_hosts restriction, lower scope can tighten by setting it.
        cfg.security.sandbox.allowed_hosts.clear();
        let eff_from_unrestricted = cfg.effective_sandbox(None, Some("narrow"), None, None);
        assert_eq!(
            eff_from_unrestricted.allowed_hosts,
            vec!["api.internal".to_owned(), "evil.example".to_owned()]
        );
    }

    #[test]
    fn consented_plugin_record_deserializes_legacy_and_v11_execution_hooks() {
        let legacy: ConsentedPluginRecord = toml::from_str(
            r#"
capability_fingerprint = "fp1"
granted_policies = ["before_paste"]
entrypoint_sha256 = "abc"
"#,
        )
        .expect("legacy consent record without granted_execution_hooks");
        assert!(legacy.granted_execution_hooks.is_empty());
        assert_eq!(legacy.granted_policies, vec![PolicyHookKind::BeforePaste]);

        let v11: ConsentedPluginRecord = toml::from_str(
            r#"
capability_fingerprint = "fp2"
granted_policies = ["before_paste"]
granted_execution_hooks = ["before_tool_call", "before_secret_access"]
entrypoint_sha256 = "def"
"#,
        )
        .expect("v1.1 consent record with granted_execution_hooks");
        assert_eq!(
            v11.granted_execution_hooks,
            vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeSecretAccess
            ]
        );
    }

    #[test]
    fn effective_sandbox_tightens_resource_limits_and_preserves_consented_adapters() {
        let mut cfg = toml::from_str::<EddaConfig>(
            r#"
[plugins]
consented_adapters = ["claude-code"]

[security.sandbox]
mode = "restricted"
max_memory_bytes = 1073741824
max_open_files = 1024

[profiles.tight.sandbox]
max_memory_bytes = 536870912
max_open_files = 2048
max_processes = 64
"#,
        )
        .expect("valid sandbox/adapter config");
        cfg.clamp();
        assert!(cfg.plugins.consented_adapters.contains("claude-code"));

        let eff = cfg.effective_sandbox(None, Some("tight"), None, None);
        assert_eq!(eff.max_memory_bytes, Some(536_870_912));
        assert_eq!(eff.max_open_files, Some(1024));
        assert_eq!(eff.max_processes, Some(64));
    }
}
