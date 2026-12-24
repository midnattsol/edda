//! Sectioned TOML configuration (`~/.config/edda/config.toml`) and keybinding matcher.

mod policy;
mod reload;
mod security;
mod shortcuts;
mod storage;
#[cfg(test)]
mod tests;

pub use security::*;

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

pub use edda_control::ControlScope;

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

#[inline]
fn clamp_finite(val: f32, min: f32, max: f32, fallback: f32) -> f32 {
    if val.is_finite() {
        val.clamp(min, max)
    } else {
        fallback
    }
}
