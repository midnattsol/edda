//! Strict `plugin.toml` (`schema_version = 1`) parser, security path validator,
//! range-overlap protocol negotiation (`"1.0"` & `"1.1"`), `PluginKind` role taxonomy,
//! 19-hook execution policy parsing, multi-directory discovery, and local install/update/uninstall.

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

/// Validates a plugin ID (`[a-z0-9._-]`, 3..=64 chars, no `..`, no path separators).
pub fn validate_plugin_id(id: &str) -> Result<(), ManifestError> {
    if !(3..=64).contains(&id.len()) {
        return Err(ManifestError::InvalidField(
            "id must be 3..=64 ASCII characters".to_owned(),
        ));
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(ManifestError::InvalidField(
            "id cannot start/end with '.' or contain '..'".to_owned(),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ManifestError::InvalidField(
            "id must match ASCII [a-z0-9._-]".to_owned(),
        ));
    }
    Ok(())
}

/// Validates strict SemVer `MAJOR.MINOR.PATCH` (with optional `-prerelease` / `+build`).
pub fn validate_semver(version: &str) -> Result<(), ManifestError> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return Err(ManifestError::InvalidField(
            "version cannot be empty".to_owned(),
        ));
    }
    let without_build = trimmed.split_once('+').map_or(trimmed, |(left, _)| left);
    let core = without_build
        .split_once('-')
        .map_or(without_build, |(left, _)| left);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(ManifestError::InvalidField(format!(
            "version '{version}' must be MAJOR.MINOR.PATCH"
        )));
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ManifestError::InvalidField(format!(
                "version '{version}' contains non-numeric SemVer component"
            )));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(ManifestError::InvalidField(format!(
                "version '{version}' has leading zero in SemVer component"
            )));
        }
    }
    Ok(())
}

fn parse_protocol_version(raw: &str) -> Result<(u32, u32), ManifestError> {
    let trimmed = raw.trim();
    let Some((maj, min)) = trimmed.split_once('.') else {
        return Err(ManifestError::InvalidField(format!(
            "protocol version '{raw}' must be MAJOR.MINOR"
        )));
    };
    let major: u32 = maj
        .parse()
        .map_err(|_| ManifestError::InvalidField(format!("invalid protocol major '{raw}'")))?;
    let minor: u32 = min
        .parse()
        .map_err(|_| ManifestError::InvalidField(format!("invalid protocol minor '{raw}'")))?;
    Ok((major, minor))
}

/// Negotiates the highest overlapping protocol version between a plugin's `[min_proto..=max_proto]`
/// and `[HOST_MIN_PROTOCOL..=HOST_MAX_PROTOCOL]`.
pub fn negotiate_protocol_range(
    min_proto: (u32, u32),
    max_proto: (u32, u32),
) -> Option<(u32, u32)> {
    let low = min_proto.max(HOST_MIN_PROTOCOL);
    let high = max_proto.min(HOST_MAX_PROTOCOL);
    if low <= high { Some(high) } else { None }
}

/// Checks whether a declared relative entrypoint string is syntactically safe (no URLs, no `..`,
/// no absolute or drive-prefixed path).
pub fn validate_relative_entrypoint_str(raw: &str) -> Result<(), ManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ManifestError::UnsafeEntrypointPath(
            "entrypoint path is empty".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.contains("://")
    {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "remote URLs are forbidden in entrypoints: '{trimmed}'"
        )));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "absolute path forbidden: '{trimmed}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "drive-prefixed path forbidden: '{trimmed}'"
        )));
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "absolute path forbidden: '{trimmed}'"
        )));
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ManifestError::UnsafeEntrypointPath(format!(
                "path traversal forbidden: '{trimmed}'"
            )));
        }
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "path traversal '..' forbidden: '{trimmed}'"
        )));
    }
    Ok(())
}

impl ManifestEntrypoints {
    pub fn select_for_platform(&self, platform_key: &str) -> Option<&str> {
        let specific = match platform_key {
            "linux-x86_64" => self.linux_x86_64.as_deref(),
            "linux-aarch64" => self.linux_aarch64.as_deref(),
            "macos-aarch64" => self.macos_aarch64.as_deref(),
            "macos-x86_64" => self.macos_x86_64.as_deref(),
            "windows-x86_64" => self.windows_x86_64.as_deref(),
            _ => None,
        };
        specific.or(self.entrypoint.as_deref())
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "exe" | "cmd" | "bat"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

/// Parses and validates a `plugin.toml` manifest inside `plugin_dir`.
pub fn load_and_validate_manifest(plugin_dir: &Path) -> Result<ValidatedManifest, ManifestError> {
    let manifest_path = plugin_dir.join("plugin.toml");
    let raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| ManifestError::Io(format!("read {}: {e}", manifest_path.display())))?;
    parse_and_validate_manifest(&raw, plugin_dir, &manifest_path)
}

/// Parses and validates raw TOML manifest text against `plugin_dir`.
pub fn parse_and_validate_manifest(
    raw_toml: &str,
    plugin_dir: &Path,
    manifest_path: &Path,
) -> Result<ValidatedManifest, ManifestError> {
    let manifest: PluginManifest =
        toml::from_str(raw_toml).map_err(|e| ManifestError::Parse(e.to_string()))?;

    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ManifestError::UnsupportedSchemaVersion(
            manifest.schema_version,
        ));
    }

    validate_plugin_id(&manifest.id)?;
    if manifest.name.trim().is_empty() || manifest.name.len() > 128 {
        return Err(ManifestError::InvalidField(
            "name must be non-empty and <= 128 bytes".to_owned(),
        ));
    }
    validate_semver(&manifest.version)?;
    if manifest.author.trim().is_empty() {
        return Err(ManifestError::InvalidField(
            "author cannot be empty".to_owned(),
        ));
    }
    if manifest.description.trim().is_empty() {
        return Err(ManifestError::InvalidField(
            "description cannot be empty".to_owned(),
        ));
    }

    let min_proto = parse_protocol_version(&manifest.min_edda_protocol)?;
    let max_proto = parse_protocol_version(&manifest.max_edda_protocol)?;
    if min_proto > max_proto {
        return Err(ManifestError::InvalidField(format!(
            "min_edda_protocol ({}) > max_edda_protocol ({})",
            manifest.min_edda_protocol, manifest.max_edda_protocol
        )));
    }
    let negotiated_protocol = negotiate_protocol_range(min_proto, max_proto).ok_or_else(|| {
        ManifestError::IncompatibleProtocol {
            min: manifest.min_edda_protocol.clone(),
            max: manifest.max_edda_protocol.clone(),
        }
    })?;
    let negotiated_protocol_str = format!("{}.{}", negotiated_protocol.0, negotiated_protocol.1);

    // Validate capabilities, events, policies (all 19 hooks), and activation triggers.
    let mut capabilities = Vec::with_capacity(manifest.capabilities.requested.len());
    let mut cap_set = BTreeSet::new();
    for raw_cap in &manifest.capabilities.requested {
        let cap = PluginCapability::from_str_name(raw_cap)
            .ok_or_else(|| ManifestError::UnknownCapability(raw_cap.clone()))?;
        if cap_set.insert(cap) {
            capabilities.push(cap);
        }
    }

    let mut events = Vec::with_capacity(manifest.capabilities.events.len());
    let mut ev_set = BTreeSet::new();
    for raw_ev in &manifest.capabilities.events {
        let ev = PluginEventKind::from_topic(raw_ev)
            .ok_or_else(|| ManifestError::UnknownEvent(raw_ev.clone()))?;
        if !ev.is_authorized_by(&capabilities) {
            return Err(ManifestError::InvalidField(format!(
                "event '{}' requires capability '{}'",
                ev.as_topic(),
                ev.required_capability().as_str()
            )));
        }
        if ev_set.insert(ev) {
            events.push(ev);
        }
    }

    let mut policies = Vec::new();
    let mut execution_policies = Vec::with_capacity(manifest.capabilities.policies.len());
    let mut pol_set = BTreeSet::new();
    for raw_pol in &manifest.capabilities.policies {
        let hook = ExecutionHookKind::from_str_name(raw_pol)
            .ok_or_else(|| ManifestError::UnknownPolicyHook(raw_pol.clone()))?;
        if pol_set.insert(hook) {
            execution_policies.push(hook);
            if let Some(legacy) = hook.to_legacy_policy_hook() {
                policies.push(legacy);
            }
        }
    }
    if !execution_policies.is_empty()
        && !capabilities.contains(&PluginCapability::PolicyHook)
        && !capabilities.contains(&PluginCapability::ExecutionEvaluate)
    {
        return Err(ManifestError::InvalidField(format!(
            "declared policy hooks require capability '{}' or '{}'",
            PluginCapability::PolicyHook.as_str(),
            PluginCapability::ExecutionEvaluate.as_str(),
        )));
    }

    let mut activation_events = Vec::with_capacity(manifest.activation.on_event.len());
    for raw_ev in &manifest.activation.on_event {
        let ev = PluginEventKind::from_topic(raw_ev)
            .ok_or_else(|| ManifestError::UnknownEvent(raw_ev.clone()))?;
        if !ev.is_authorized_by(&capabilities) {
            return Err(ManifestError::InvalidField(format!(
                "activation.on_event '{}' requires capability '{}'",
                ev.as_topic(),
                ev.required_capability().as_str()
            )));
        }
        if !activation_events.contains(&ev) {
            activation_events.push(ev);
        }
    }

    validate_contributions(&manifest.contributions)?;

    // Resolve and strictly contain the platform entrypoint inside canonical `plugin_root`.
    let platform_key = current_platform_key();
    let rel_entrypoint = manifest
        .entrypoints
        .select_for_platform(platform_key)
        .ok_or_else(|| ManifestError::MissingEntrypointForPlatform(platform_key.to_owned()))?;
    validate_relative_entrypoint_str(rel_entrypoint)?;

    let canonical_root = std::fs::canonicalize(plugin_dir).map_err(|e| {
        ManifestError::Io(format!(
            "canonicalize plugin root {}: {e}",
            plugin_dir.display()
        ))
    })?;
    let joined = canonical_root.join(rel_entrypoint);
    let resolved_entrypoint = std::fs::canonicalize(&joined).map_err(|e| {
        ManifestError::NonExecutableEntrypoint(format!("{} ({e})", joined.display()))
    })?;
    if !resolved_entrypoint.starts_with(&canonical_root) {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "entrypoint '{}' escapes plugin root via symlink",
            rel_entrypoint
        )));
    }
    if !is_executable_file(&resolved_entrypoint) {
        return Err(ManifestError::NonExecutableEntrypoint(
            resolved_entrypoint.display().to_string(),
        ));
    }

    let entrypoint_sha256 = hash_file_sha256(&resolved_entrypoint).map_err(ManifestError::Io)?;

    Ok(ValidatedManifest {
        manifest,
        plugin_root: canonical_root,
        manifest_path: manifest_path.to_path_buf(),
        resolved_entrypoint,
        entrypoint_sha256,
        negotiated_protocol,
        negotiated_protocol_str,
        capabilities,
        events,
        policies,
        execution_policies,
        activation_events,
    })
}

fn validate_contributions(contrib: &ManifestContributions) -> Result<(), ManifestError> {
    let mut cmd_ids = BTreeSet::new();
    for cmd in &contrib.commands {
        if cmd.id.trim().is_empty()
            || cmd.title_en.trim().is_empty()
            || cmd.title_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "contribution command requires non-empty id, title_en, title_es".to_owned(),
            ));
        }
        if !cmd_ids.insert(cmd.id.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "duplicate contribution command id '{}'",
                cmd.id
            )));
        }
    }

    for item in &contrib.context_menu {
        if item.command_id.trim().is_empty()
            || item.title_en.trim().is_empty()
            || item.title_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "context_menu item requires command_id, title_en, title_es".to_owned(),
            ));
        }
        if !cmd_ids.contains(item.command_id.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "context_menu references undeclared command_id '{}'",
                item.command_id
            )));
        }
    }

    for item in &contrib.actions {
        if item.id.trim().is_empty()
            || item.command_id.trim().is_empty()
            || item.label_en.trim().is_empty()
            || item.label_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "action contribution requires id, command_id, label_en, label_es".to_owned(),
            ));
        }
        if !cmd_ids.contains(item.command_id.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "action '{}' references undeclared command_id '{}'",
                item.id, item.command_id
            )));
        }
    }

    for notif in &contrib.notifications {
        if notif.id.trim().is_empty()
            || notif.title_en.trim().is_empty()
            || notif.title_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "notification contribution requires id, title_en, title_es".to_owned(),
            ));
        }
    }

    for pol in &contrib.policy_confirmations {
        if ExecutionHookKind::from_str_name(&pol.hook).is_none() {
            return Err(ManifestError::UnknownPolicyHook(pol.hook.clone()));
        }
        if pol.title_en.trim().is_empty()
            || pol.title_es.trim().is_empty()
            || pol.detail_en.trim().is_empty()
            || pol.detail_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "policy_confirmations requires non-empty EN/ES title and detail".to_owned(),
            ));
        }
    }

    let mut setting_keys = BTreeSet::new();
    for setting in &contrib.settings {
        if setting.key.trim().is_empty()
            || setting.label_en.trim().is_empty()
            || setting.label_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "setting contribution requires key, label_en, label_es".to_owned(),
            ));
        }
        if !setting_keys.insert(setting.key.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "duplicate setting key '{}'",
                setting.key
            )));
        }
        let type_ok = match setting.kind {
            SettingKind::Bool => setting.default.is_boolean(),
            SettingKind::String => setting.default.is_string(),
            SettingKind::Int => setting.default.as_i64().is_some(),
            SettingKind::Enum => setting.default.as_str().is_some_and(|val| {
                setting.options.is_empty() || setting.options.iter().any(|opt| opt == val)
            }),
        };
        if !type_ok {
            return Err(ManifestError::InvalidField(format!(
                "setting '{}' default does not match kind {:?}",
                setting.key, setting.kind
            )));
        }
    }

    Ok(())
}

/// Extracts minimal hint fields when full validation fails so UI/CLI can still identify broken manifests.
fn extract_hints(
    manifest_path: &Path,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    #[derive(Deserialize)]
    struct Hints {
        id: Option<String>,
        name: Option<String>,
        version: Option<String>,
        author: Option<String>,
    }
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return (None, None, None, None);
    };
    let Ok(h) = toml::from_str::<Hints>(&raw) else {
        return (None, None, None, None);
    };
    (h.id, h.name, h.version, h.author)
}

/// Discovers and validates all `<dir>/<plugin>/plugin.toml` manifests across `search_dirs`
/// deterministically, flagging duplicate plugin IDs without overwriting earlier entries.
pub fn discover_manifests_in_dirs(search_dirs: &[PathBuf]) -> Vec<DiscoveredManifestEntry> {
    let mut results = Vec::new();
    let mut seen_ids: BTreeMap<String, PathBuf> = BTreeMap::new();

    for dir in search_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut subdirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();

        for plugin_dir in subdirs {
            let manifest_path = plugin_dir.join("plugin.toml");
            if !manifest_path.is_file() {
                continue;
            }
            match load_and_validate_manifest(&plugin_dir) {
                Ok(validated) => {
                    let id = validated.manifest.id.clone();
                    if let Some(existing) = seen_ids.get(&id) {
                        results.push(DiscoveredManifestEntry::Invalid(Box::new(
                            InvalidManifestEntry {
                                plugin_dir,
                                manifest_path,
                                id_hint: Some(id.clone()),
                                name_hint: Some(validated.manifest.name.clone()),
                                version_hint: Some(validated.manifest.version.clone()),
                                author_hint: Some(validated.manifest.author.clone()),
                                error: ManifestError::DuplicatePluginId {
                                    id,
                                    existing_dir: existing.display().to_string(),
                                },
                            },
                        )));
                    } else {
                        seen_ids.insert(id, plugin_dir);
                        results.push(DiscoveredManifestEntry::Valid(Box::new(validated)));
                    }
                }
                Err(error) => {
                    let (id_hint, name_hint, version_hint, author_hint) =
                        extract_hints(&manifest_path);
                    results.push(DiscoveredManifestEntry::Invalid(Box::new(
                        InvalidManifestEntry {
                            plugin_dir,
                            manifest_path,
                            id_hint,
                            name_hint,
                            version_hint,
                            author_hint,
                            error,
                        },
                    )));
                }
            }
        }
    }

    results
}

fn copy_dir_contained(src_root: &Path, src: &Path, dst: &Path) -> Result<(), ManifestError> {
    std::fs::create_dir_all(dst)
        .map_err(|e| ManifestError::Io(format!("create dir {}: {e}", dst.display())))?;
    let entries = std::fs::read_dir(src)
        .map_err(|e| ManifestError::Io(format!("read dir {}: {e}", src.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| ManifestError::Io(format!("read dir entry: {e}")))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| ManifestError::Io(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(ManifestError::UnsafeEntrypointPath(format!(
                "symlinks are forbidden in plugin package: {}",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(&path).map_err(|e| {
            ManifestError::UnsafeEntrypointPath(format!("canonicalize {}: {e}", path.display()))
        })?;
        if !canonical.starts_with(src_root) {
            return Err(ManifestError::UnsafeEntrypointPath(format!(
                "source path {} escapes plugin root",
                path.display()
            )));
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_contained(src_root, &path, &target)?;
        } else if meta.is_file() {
            std::fs::copy(&path, &target)
                .map_err(|e| ManifestError::Io(format!("copy {}: {e}", target.display())))?;
            std::fs::set_permissions(&target, meta.permissions()).map_err(|e| {
                ManifestError::Io(format!("set permissions {}: {e}", target.display()))
            })?;
        }
    }
    Ok(())
}

/// Installs a validated local plugin directory into `target_plugins_dir/<id>`.
pub fn install_local_plugin(
    source_dir: &Path,
    target_plugins_dir: &Path,
) -> Result<ValidatedManifest, ManifestError> {
    let validated = load_and_validate_manifest(source_dir)?;
    let plugin_id = validated.manifest.id.clone();

    std::fs::create_dir_all(target_plugins_dir).map_err(|e| {
        ManifestError::Io(format!(
            "create plugins dir {}: {e}",
            target_plugins_dir.display()
        ))
    })?;

    let dest_dir = target_plugins_dir.join(&plugin_id);
    if dest_dir.exists() {
        return Err(ManifestError::AlreadyInstalled(plugin_id));
    }

    let staging_dir =
        target_plugins_dir.join(format!(".staging-{plugin_id}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging_dir);
    if let Err(err) =
        copy_dir_contained(&validated.plugin_root, &validated.plugin_root, &staging_dir)
    {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&staging_dir, &dest_dir) {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(ManifestError::Io(format!(
            "install move to {}: {err}",
            dest_dir.display()
        )));
    }
    load_and_validate_manifest(&dest_dir)
}

/// Updates an already-installed local plugin inside `target_plugins_dir/<id>` safely via staging.
pub fn update_local_plugin(
    source_dir: &Path,
    target_plugins_dir: &Path,
) -> Result<ValidatedManifest, ManifestError> {
    let validated = load_and_validate_manifest(source_dir)?;
    let plugin_id = validated.manifest.id.clone();
    let dest_dir = target_plugins_dir.join(&plugin_id);
    if !dest_dir.exists() {
        return Err(ManifestError::NotInstalled(plugin_id));
    }

    let pid = std::process::id();
    let staging_dir = target_plugins_dir.join(format!(".staging-update-{plugin_id}-{pid}"));
    let backup_dir = target_plugins_dir.join(format!(".backup-update-{plugin_id}-{pid}"));
    let _ = std::fs::remove_dir_all(&staging_dir);
    let _ = std::fs::remove_dir_all(&backup_dir);

    if let Err(err) =
        copy_dir_contained(&validated.plugin_root, &validated.plugin_root, &staging_dir)
    {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    std::fs::rename(&dest_dir, &backup_dir).map_err(|e| {
        let _ = std::fs::remove_dir_all(&staging_dir);
        ManifestError::Io(format!("backup existing {}: {e}", dest_dir.display()))
    })?;

    if let Err(err) = std::fs::rename(&staging_dir, &dest_dir) {
        let _ = std::fs::rename(&backup_dir, &dest_dir);
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(ManifestError::Io(format!(
            "activate updated {}: {err}",
            dest_dir.display()
        )));
    }

    let _ = std::fs::remove_dir_all(&backup_dir);
    load_and_validate_manifest(&dest_dir)
}

/// Uninstalls an installed local plugin directory inside `target_plugins_dir` safely.
pub fn uninstall_local_plugin(
    plugin_id: &str,
    target_plugins_dir: &Path,
) -> Result<(), ManifestError> {
    validate_plugin_id(plugin_id)?;
    let canonical_parent = std::fs::canonicalize(target_plugins_dir)
        .map_err(|_| ManifestError::NotInstalled(plugin_id.to_owned()))?;
    let target = canonical_parent.join(plugin_id);
    if !target.exists() {
        return Err(ManifestError::NotInstalled(plugin_id.to_owned()));
    }
    let canonical_target = std::fs::canonicalize(&target)
        .map_err(|e| ManifestError::Io(format!("canonicalize {}: {e}", target.display())))?;
    if !canonical_target.starts_with(&canonical_parent) || canonical_target == canonical_parent {
        return Err(ManifestError::UnsafeEntrypointPath(
            "uninstall target escapes plugins directory".to_owned(),
        ));
    }
    std::fs::remove_dir_all(&canonical_target)
        .map_err(|e| ManifestError::Io(format!("remove {}: {e}", canonical_target.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-manifest-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_dummy_exec(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn valid_manifest_toml(
        entrypoint: &str,
        min_proto: &str,
        max_proto: &str,
        caps: &str,
    ) -> String {
        format!(
            r#"
schema_version = 1
id = "com.example.hello-edda"
name = "Hello Edda"
version = "0.1.0"
author = "Example Contributors"
description = "Minimal reference plugin"
min_edda_protocol = "{min_proto}"
max_edda_protocol = "{max_proto}"

[entrypoints]
entrypoint = "{entrypoint}"
args = ["--stdio"]

[activation]
on_startup = false
on_command = true
on_protected_mode = true
on_event = ["tab.protection_changed"]

[capabilities]
requested = [{caps}]
events = ["tab.protection_changed"]
policies = ["before_paste"]

[contributions]
[[contributions.commands]]
id = "greet"
title_en = "Hello Edda: Inspect"
title_es = "Hello Edda: Inspeccionar"

[[contributions.context_menu]]
target = "tab"
command_id = "greet"
title_en = "Inspect Tab"
title_es = "Inspeccionar pestaña"
when_protected = "protected"

[[contributions.settings]]
key = "strict"
kind = "bool"
default = true
label_en = "Strict mode"
label_es = "Modo estricto"
"#
        )
    }

    #[test]
    fn validates_valid_manifest_and_negotiates_v1_0_and_v1_1_ranges() {
        let root = fresh_temp_dir("valid");
        let plugin_dir = root.join("hello-edda");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        let bin_rel = if cfg!(windows) {
            "bin/hello.bat"
        } else {
            "bin/hello"
        };
        write_dummy_exec(&plugin_dir.join(bin_rel));

        // Legacy 1.0..1.0 defaults kind to UtilityPlugin and negotiates "1.0".
        let toml_v10 = valid_manifest_toml(
            bin_rel,
            "1.0",
            "1.0",
            r#""context.read", "commands.register", "policy.evaluate""#,
        );
        std::fs::write(plugin_dir.join("plugin.toml"), toml_v10).unwrap();

        let validated = load_and_validate_manifest(&plugin_dir).expect("manifest should validate");
        assert_eq!(validated.manifest.id, "com.example.hello-edda");
        assert_eq!(validated.manifest.kind, PluginKind::UtilityPlugin);
        assert_eq!(validated.negotiated_protocol, (1, 0));
        assert_eq!(validated.negotiated_protocol_str, "1.0");
        assert_eq!(validated.capabilities.len(), 3);
        assert_eq!(
            validated.events,
            vec![PluginEventKind::TabProtectionChanged]
        );
        assert_eq!(validated.policies, vec![PolicyHookKind::BeforePaste]);
        assert_eq!(
            validated.execution_policies,
            vec![ExecutionHookKind::BeforePaste]
        );
        assert_eq!(validated.entrypoint_sha256.len(), 64);

        // 1.0..1.1 negotiates "1.1".
        let toml_range = valid_manifest_toml(
            bin_rel,
            "1.0",
            "1.1",
            r#""context.read", "commands.register", "policy.evaluate""#,
        );
        let v_range =
            parse_and_validate_manifest(&toml_range, &plugin_dir, &plugin_dir.join("plugin.toml"))
                .unwrap();
        assert_eq!(v_range.negotiated_protocol, (1, 1));
        assert_eq!(v_range.negotiated_protocol_str, "1.1");

        // 1.1..1.5 negotiates "1.1".
        let toml_v11 = valid_manifest_toml(
            bin_rel,
            "1.1",
            "1.5",
            r#""context.read", "commands.register", "execution.evaluate""#,
        );
        let v11 =
            parse_and_validate_manifest(&toml_v11, &plugin_dir, &plugin_dir.join("plugin.toml"))
                .unwrap();
        assert_eq!(v11.negotiated_protocol, (1, 1));
        assert_eq!(v11.negotiated_protocol_str, "1.1");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_all_plugin_kinds_and_all_nineteen_execution_hooks() {
        let root = fresh_temp_dir("hooks19");
        let plugin_dir = root.join("adapter");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        let bin_rel = if cfg!(windows) {
            "bin/adapter.bat"
        } else {
            "bin/adapter"
        };
        write_dummy_exec(&plugin_dir.join(bin_rel));

        let all_hooks_toml: String = ExecutionHookKind::ALL
            .iter()
            .map(|h| format!("\"{}\"", h.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let policy_conf_blocks: String = ExecutionHookKind::ALL
            .iter()
            .map(|h| {
                format!(
                    r#"
[[contributions.policy_confirmations]]
hook = "{}"
title_en = "Confirm {}"
title_es = "Confirmar {}"
detail_en = "Detail EN"
detail_es = "Detalle ES"
"#,
                    h.as_str(),
                    h.as_str(),
                    h.as_str()
                )
            })
            .collect();

        for (kind_str, expected_kind) in [
            ("adapter", PluginKind::Adapter),
            ("policy_plugin", PluginKind::PolicyPlugin),
            ("utility_plugin", PluginKind::UtilityPlugin),
            (
                "supervised_execution_backend",
                PluginKind::SupervisedExecutionBackend,
            ),
        ] {
            let toml = format!(
                r#"
schema_version = 1
id = "com.example.full-adapter"
name = "Full Adapter"
version = "0.1.0"
author = "Edda"
description = "All 19 hooks and role taxonomy"
kind = "{kind_str}"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "{bin_rel}"

[capabilities]
requested = ["agent.register", "agent.session", "agent.observe", "agent.authorize", "agent.tool_call", "execution.evaluate", "execution.observe", "execution.coverage", "credential.broker_ref"]
policies = [{all_hooks_toml}]

[contributions]
{policy_conf_blocks}
"#
            );
            let validated =
                parse_and_validate_manifest(&toml, &plugin_dir, &plugin_dir.join("plugin.toml"))
                    .expect("all 19 hooks and R3 caps should validate");
            assert_eq!(validated.manifest.kind, expected_kind);
            assert_eq!(validated.execution_policies.len(), 19);
            assert_eq!(validated.policies.len(), 7);
            assert_eq!(validated.capabilities.len(), 9);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unknown_fields_bad_schema_unknown_caps_and_incompatible_protocol() {
        let root = fresh_temp_dir("invalid");
        let plugin_dir = root.join("bad");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        let bin_rel = if cfg!(windows) { "bin/p.bat" } else { "bin/p" };
        write_dummy_exec(&plugin_dir.join(bin_rel));

        // Unknown field rejected by deny_unknown_fields.
        let unknown_field = format!(
            "{}\nextra_unknown = 42\n",
            valid_manifest_toml(bin_rel, "1.0", "1.0", r#""context.read""#)
        );
        assert!(matches!(
            parse_and_validate_manifest(
                &unknown_field,
                &plugin_dir,
                &plugin_dir.join("plugin.toml")
            ),
            Err(ManifestError::Parse(_))
        ));

        // Bad schema_version.
        let bad_schema = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""context.read""#)
            .replace("schema_version = 1", "schema_version = 99");
        assert!(matches!(
            parse_and_validate_manifest(&bad_schema, &plugin_dir, &plugin_dir.join("plugin.toml")),
            Err(ManifestError::UnsupportedSchemaVersion(99))
        ));

        // Unknown capability.
        let unknown_cap = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""root.shell""#);
        assert!(matches!(
            parse_and_validate_manifest(&unknown_cap, &plugin_dir, &plugin_dir.join("plugin.toml")),
            Err(ManifestError::UnknownCapability(_))
        ));

        // Incompatible protocol version.
        let incompat = valid_manifest_toml(
            bin_rel,
            "2.0",
            "2.5",
            r#""context.read", "policy.evaluate""#,
        );
        let err =
            parse_and_validate_manifest(&incompat, &plugin_dir, &plugin_dir.join("plugin.toml"))
                .unwrap_err();
        assert!(err.is_incompatible());

        // Missing policy capability for declared policy hooks.
        let missing_policy_cap = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""context.read""#);
        assert!(matches!(
            parse_and_validate_manifest(
                &missing_policy_cap,
                &plugin_dir,
                &plugin_dir.join("plugin.toml")
            ),
            Err(ManifestError::InvalidField(_))
        ));

        // Missing context.read capability for declared events.
        let missing_event_cap = valid_manifest_toml(bin_rel, "1.0", "1.0", r#""policy.evaluate""#);
        assert!(matches!(
            parse_and_validate_manifest(
                &missing_event_cap,
                &plugin_dir,
                &plugin_dir.join("plugin.toml")
            ),
            Err(ManifestError::InvalidField(_))
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_remote_urls_dotdot_traversal_and_symlink_escapes() {
        let root = fresh_temp_dir("escape");
        let plugin_dir = root.join("plugin");
        let outside = root.join("outside-bin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        write_dummy_exec(&outside);

        for bad_ep in [
            "https://evil.example.com/plugin",
            "http://127.0.0.1/plugin",
            "file:///tmp/plugin",
            "../outside-bin",
            "/bin/sh",
        ] {
            let toml =
                valid_manifest_toml(bad_ep, "1.0", "1.0", r#""context.read", "policy.evaluate""#);
            assert!(matches!(
                parse_and_validate_manifest(&toml, &plugin_dir, &plugin_dir.join("plugin.toml")),
                Err(ManifestError::UnsafeEntrypointPath(_))
            ));
        }

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, plugin_dir.join("escaped-link")).unwrap();
            let toml = valid_manifest_toml(
                "escaped-link",
                "1.0",
                "1.0",
                r#""context.read", "policy.evaluate""#,
            );
            assert!(matches!(
                parse_and_validate_manifest(&toml, &plugin_dir, &plugin_dir.join("plugin.toml")),
                Err(ManifestError::UnsafeEntrypointPath(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_duplicate_ids_and_supports_local_install_update_uninstall() {
        let root = fresh_temp_dir("lifecycle");
        let src_a = root.join("src_a");
        let src_b = root.join("src_b");
        let plugins_dir = root.join("installed");
        std::fs::create_dir_all(&src_a).unwrap();
        std::fs::create_dir_all(&src_b).unwrap();
        std::fs::create_dir_all(&plugins_dir).unwrap();

        let bin_rel = if cfg!(windows) { "bin/p.bat" } else { "bin/p" };
        write_dummy_exec(&src_a.join(bin_rel));
        write_dummy_exec(&src_b.join(bin_rel));

        let toml_v1 = valid_manifest_toml(
            bin_rel,
            "1.0",
            "1.0",
            r#""context.read", "policy.evaluate""#,
        );
        let toml_v2 = valid_manifest_toml(
            bin_rel,
            "1.0",
            "1.0",
            r#""context.read", "policy.evaluate""#,
        )
        .replace("0.1.0", "0.2.0");
        std::fs::write(src_a.join("plugin.toml"), &toml_v1).unwrap();
        std::fs::write(src_b.join("plugin.toml"), &toml_v2).unwrap();

        // Install v1.
        let installed = install_local_plugin(&src_a, &plugins_dir).unwrap();
        assert_eq!(installed.manifest.version, "0.1.0");
        assert!(matches!(
            install_local_plugin(&src_a, &plugins_dir),
            Err(ManifestError::AlreadyInstalled(_))
        ));

        // Update to v2.
        let updated = update_local_plugin(&src_b, &plugins_dir).unwrap();
        assert_eq!(updated.manifest.version, "0.2.0");

        // Duplicate discovery across two search dirs flags second entry.
        let dup_dir = root.join("dup_search");
        std::fs::create_dir_all(dup_dir.join("copy")).unwrap();
        write_dummy_exec(&dup_dir.join("copy").join(bin_rel));
        std::fs::write(dup_dir.join("copy").join("plugin.toml"), &toml_v1).unwrap();
        let discovered = discover_manifests_in_dirs(&[plugins_dir.clone(), dup_dir]);
        assert_eq!(discovered.len(), 2);
        assert!(matches!(discovered[0], DiscoveredManifestEntry::Valid(_)));
        assert!(matches!(
            &discovered[1],
            DiscoveredManifestEntry::Invalid(invalid)
                if matches!(invalid.error, ManifestError::DuplicatePluginId { .. })
        ));

        // Uninstall removes installed dir safely and rejects traversal.
        assert!(uninstall_local_plugin("../escape", &plugins_dir).is_err());
        uninstall_local_plugin("com.example.hello-edda", &plugins_dir).unwrap();
        assert!(!plugins_dir.join("com.example.hello-edda").exists());

        #[cfg(unix)]
        {
            // Directory symlink cycle inside source plugin is rejected cleanly without infinite recursion.
            std::os::unix::fs::symlink(&src_a, src_a.join("cycle")).unwrap();
            assert!(matches!(
                install_local_plugin(&src_a, &plugins_dir),
                Err(ManifestError::UnsafeEntrypointPath(_))
            ));
        }

        assert!(validate_semver("0.1.0+build.1").is_ok());
        assert!(validate_semver("0.1.0-alpha.1+build.2").is_ok());

        let _ = std::fs::remove_dir_all(&root);
    }
}
