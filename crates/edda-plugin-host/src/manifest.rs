//! Strict `plugin.toml` (`schema_version = 1`) parser, security path validator,
//! range-overlap protocol negotiation (`"1.0"` & `"1.1"`), `PluginKind` role taxonomy,
//! 19-hook execution policy parsing, multi-directory discovery, and local install/update/uninstall.

mod discovery;
mod validation;

pub use discovery::*;
pub use validation::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use edda_security_core::execution::ExecutionHookKind;
use edda_security_core::policy::PolicyHookKind;
use serde::{Deserialize, Serialize};

use crate::bus::PluginEventKind;
use crate::capabilities::{PluginCapability, hash_file_sha256};

/// Supported `plugin.toml` schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Minimum host RPC protocol version supported by this crate (`"1.0"`).
pub const HOST_MIN_PROTOCOL: (u32, u32) = (1, 0);
/// Maximum host RPC protocol version supported by this crate (`"1.1"`).
pub const HOST_MAX_PROTOCOL: (u32, u32) = (1, 1);
/// Current highest Edda plugin RPC protocol version (`"1.1"`).
pub const CURRENT_PROTOCOL_VERSION: (u32, u32) = HOST_MAX_PROTOCOL;
pub const CURRENT_PROTOCOL_VERSION_STR: &str = "1.1";

fn default_true() -> bool {
    true
}

/// Four-role plugin/adapter taxonomy separating adapters, policy evaluators,
/// general utility plugins, and sandboxed execution backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    Adapter,
    PolicyPlugin,
    #[default]
    UtilityPlugin,
    SupervisedExecutionBackend,
}

impl PluginKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adapter => "adapter",
            Self::PolicyPlugin => "policy_plugin",
            Self::UtilityPlugin => "utility_plugin",
            Self::SupervisedExecutionBackend => "supervised_execution_backend",
        }
    }

    pub const fn is_adapter_role(self) -> bool {
        matches!(self, Self::Adapter | Self::SupervisedExecutionBackend)
    }
}

impl fmt::Display for PluginKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level `plugin.toml` manifest (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    #[serde(default)]
    pub kind: PluginKind,
    pub min_edda_protocol: String,
    pub max_edda_protocol: String,
    pub entrypoints: ManifestEntrypoints,
    #[serde(default)]
    pub activation: ManifestActivation,
    #[serde(default)]
    pub capabilities: ManifestCapabilities,
    #[serde(default)]
    pub contributions: ManifestContributions,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntrypoints {
    #[serde(rename = "linux-x86_64")]
    pub linux_x86_64: Option<String>,
    #[serde(rename = "linux-aarch64")]
    pub linux_aarch64: Option<String>,
    #[serde(rename = "macos-aarch64")]
    pub macos_aarch64: Option<String>,
    #[serde(rename = "macos-x86_64")]
    pub macos_x86_64: Option<String>,
    #[serde(rename = "windows-x86_64")]
    pub windows_x86_64: Option<String>,
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestActivation {
    #[serde(default)]
    pub on_startup: bool,
    #[serde(default = "default_true")]
    pub on_command: bool,
    #[serde(default)]
    pub on_workspace: Vec<String>,
    #[serde(default)]
    pub on_protected_mode: bool,
    #[serde(default)]
    pub on_event: Vec<String>,
}

impl Default for ManifestActivation {
    fn default() -> Self {
        Self {
            on_startup: false,
            on_command: true,
            on_workspace: Vec::new(),
            on_protected_mode: false,
            on_event: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestCapabilities {
    #[serde(default)]
    pub requested: Vec<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ManifestContributions {
    pub commands: Vec<CommandContribution>,
    pub context_menu: Vec<ContextMenuContribution>,
    pub notifications: Vec<NotificationContribution>,
    pub actions: Vec<ActionContribution>,
    pub policy_confirmations: Vec<PolicyConfirmationContribution>,
    pub settings: Vec<SettingContribution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandContribution {
    pub id: String,
    pub title_en: String,
    pub title_es: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuTarget {
    Tab,
    Pane,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionFilter {
    #[default]
    Any,
    Protected,
    Unprotected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextMenuContribution {
    pub target: ContextMenuTarget,
    pub command_id: String,
    pub title_en: String,
    pub title_es: String,
    #[serde(default)]
    pub when_protected: ProtectionFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationLevel {
    Info,
    Warn,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationContribution {
    pub id: String,
    pub level: NotificationLevel,
    pub title_en: String,
    pub title_es: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSurface {
    Palette,
    CommandBar,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionContribution {
    pub id: String,
    pub command_id: String,
    pub label_en: String,
    pub label_es: String,
    pub surface: ActionSurface,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfirmationContribution {
    pub hook: String,
    pub title_en: String,
    pub title_es: String,
    pub detail_en: String,
    pub detail_es: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingKind {
    Bool,
    String,
    Enum,
    Int,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingContribution {
    pub key: String,
    pub kind: SettingKind,
    pub default: serde_json::Value,
    #[serde(default)]
    pub options: Vec<String>,
    pub label_en: String,
    pub label_es: String,
}

/// Errors produced during `plugin.toml` parsing, validation, discovery, or local installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    Io(String),
    Parse(String),
    UnsupportedSchemaVersion(u32),
    InvalidField(String),
    IncompatibleProtocol { min: String, max: String },
    MissingEntrypointForPlatform(String),
    UnsafeEntrypointPath(String),
    NonExecutableEntrypoint(String),
    UnknownCapability(String),
    UnknownEvent(String),
    UnknownPolicyHook(String),
    DuplicatePluginId { id: String, existing_dir: String },
    AlreadyInstalled(String),
    NotInstalled(String),
}

impl ManifestError {
    /// Returns `true` when the error represents an incompatible schema/protocol/platform entry
    /// rather than a syntax error, mapping cleanly to `PluginState::Incompatible`.
    pub const fn is_incompatible(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedSchemaVersion(_)
                | Self::IncompatibleProtocol { .. }
                | Self::MissingEntrypointForPlatform(_)
                | Self::DuplicatePluginId { .. }
        )
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Parse(msg) => write!(f, "manifest parse error: {msg}"),
            Self::UnsupportedSchemaVersion(v) => {
                write!(
                    f,
                    "unsupported schema_version {v} (expected {MANIFEST_SCHEMA_VERSION})"
                )
            }
            Self::InvalidField(msg) => write!(f, "invalid manifest field: {msg}"),
            Self::IncompatibleProtocol { min, max } => write!(
                f,
                "incompatible protocol range [{min}..={max}] for host protocol [{}.{}..={}.{}]",
                HOST_MIN_PROTOCOL.0, HOST_MIN_PROTOCOL.1, HOST_MAX_PROTOCOL.0, HOST_MAX_PROTOCOL.1
            ),
            Self::MissingEntrypointForPlatform(plat) => {
                write!(f, "no entrypoint declared for platform '{plat}'")
            }
            Self::UnsafeEntrypointPath(msg) => write!(f, "unsafe entrypoint path: {msg}"),
            Self::NonExecutableEntrypoint(msg) => {
                write!(f, "entrypoint is missing or not executable: {msg}")
            }
            Self::UnknownCapability(cap) => write!(f, "unknown capability '{cap}'"),
            Self::UnknownEvent(ev) => write!(f, "unknown event topic '{ev}'"),
            Self::UnknownPolicyHook(hook) => write!(f, "unknown policy hook '{hook}'"),
            Self::DuplicatePluginId { id, existing_dir } => {
                write!(
                    f,
                    "duplicate plugin id '{id}' (already loaded from {existing_dir})"
                )
            }
            Self::AlreadyInstalled(id) => write!(f, "plugin '{id}' is already installed"),
            Self::NotInstalled(id) => write!(f, "plugin '{id}' is not installed"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// Fully validated plugin manifest + resolved canonical paths, binary digest, and negotiated protocol.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedManifest {
    pub manifest: PluginManifest,
    pub plugin_root: PathBuf,
    pub manifest_path: PathBuf,
    pub resolved_entrypoint: PathBuf,
    pub entrypoint_sha256: String,
    pub negotiated_protocol: (u32, u32),
    pub negotiated_protocol_str: String,
    pub capabilities: Vec<PluginCapability>,
    pub events: Vec<PluginEventKind>,
    pub policies: Vec<PolicyHookKind>,
    pub execution_policies: Vec<ExecutionHookKind>,
    pub activation_events: Vec<PluginEventKind>,
}

/// Details captured when a discovered `plugin.toml` fails validation.
#[derive(Debug, Clone, PartialEq)]
pub struct InvalidManifestEntry {
    pub plugin_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub id_hint: Option<String>,
    pub name_hint: Option<String>,
    pub version_hint: Option<String>,
    pub author_hint: Option<String>,
    pub error: ManifestError,
}

/// Outcome of scanning a plugin directory during discovery.
#[derive(Debug, Clone, PartialEq)]
pub enum DiscoveredManifestEntry {
    Valid(Box<ValidatedManifest>),
    Invalid(Box<InvalidManifestEntry>),
}

/// Returns the canonical platform key matching `[entrypoints]` in `plugin.toml`.
pub const fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unsupported"
    }
}

#[cfg(test)]
mod tests;
