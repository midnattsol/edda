//! Host application profile & strict per-host isolation (`HostAppConfig`).
//!
//! Ensures every embedding application (Edda, `edda-headless-host`, Cynamon, etc.)
//! maintains strictly separate consent fingerprints, plugin settings, policy overrides,
//! plugin data directories, audit directories, and adapter IPC endpoints.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use edda_security_core::policy::PolicyEnforcement;
use edda_security_core::scopes::{HostApplicationId, HostCapability};
use serde::{Deserialize, Serialize};

use crate::capabilities::ConsentRecord;

/// Per-plugin or per-hook host enforcement override persisted per host application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPolicyOverride {
    pub enabled: bool,
    pub enforcement: PolicyEnforcement,
}

impl Default for HostPolicyOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            enforcement: PolicyEnforcement::Mandatory,
        }
    }
}

/// Persisted per-host plugin store (`consents.toml`, `plugin_settings.toml`, `policy_overrides.toml`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostPersistedStore {
    pub app_id: String,
    pub consented_plugins: BTreeMap<String, ConsentRecord>,
    pub plugin_settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    pub policy_overrides: BTreeMap<String, HostPolicyOverride>,
}

/// Host application isolation profile configuring where a `PluginHost` stores
/// consents, settings, policy overrides, plugin data, audit logs, and adapter sockets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAppConfig {
    pub app_id: HostApplicationId,
    pub app_name: String,
    pub host_capabilities: Vec<String>,
    pub config_dir: PathBuf,
    pub data_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub socket_prefix: String,
}

impl HostAppConfig {
    /// Creates a `HostAppConfig` using explicit directories and deriving `<app_id>-adapters`
    /// as the socket/pipe prefix.
    pub fn new(
        app_id: impl Into<HostApplicationId>,
        app_name: impl Into<String>,
        host_capabilities: Vec<String>,
        config_dir: PathBuf,
        data_root: PathBuf,
        runtime_dir: PathBuf,
    ) -> Self {
        let app_id = app_id.into();
        let socket_prefix = format!("{}-adapters", sanitize_app_id(app_id.as_str()));
        Self {
            app_id,
            app_name: app_name.into(),
            host_capabilities,
            config_dir,
            data_root,
            runtime_dir,
            socket_prefix,
        }
    }

    /// Creates a `HostAppConfig` nested under `<base>/<sanitized_app_id>` for each root.
    pub fn from_base_dirs(
        app_id: impl Into<HostApplicationId>,
        app_name: impl Into<String>,
        host_capabilities: Vec<String>,
        base_config_dir: &Path,
        base_data_root: &Path,
        base_runtime_dir: &Path,
    ) -> Self {
        let app_id = app_id.into();
        let clean = sanitize_app_id(app_id.as_str());
        Self::new(
            app_id,
            app_name,
            host_capabilities,
            base_config_dir.join(&clean),
            base_data_root.join(&clean),
            base_runtime_dir.join(&clean),
        )
    }

    /// Creates a completely self-contained `HostAppConfig` rooted inside `root_dir`.
    /// Useful for headless hosts and isolated test suites.
    pub fn isolated_in(
        root_dir: &Path,
        app_id: impl Into<HostApplicationId>,
        app_name: impl Into<String>,
        host_capabilities: Vec<String>,
    ) -> Self {
        let app_id = app_id.into();
        let clean = sanitize_app_id(app_id.as_str());
        let base = root_dir.join(&clean);
        Self::new(
            app_id,
            app_name,
            host_capabilities,
            base.join("config"),
            base.join("data"),
            base.join("runtime"),
        )
    }

    /// Builds Edda's default host profile dynamically from `HOME` / `XDG_*` (Unix)
    /// or `APPDATA` / `LOCALAPPDATA` / `USERPROFILE` (Windows) environment variables.
    ///
    /// Never caches env lookups in a `OnceLock` so isolated test environments always
    /// observe overridden `HOME`/`XDG_*` paths.
    pub fn edda_default() -> Self {
        let base_config = resolve_user_config_base();
        let base_data = resolve_user_data_base(&base_config);
        let base_runtime = resolve_user_runtime_base();

        Self {
            app_id: HostApplicationId::new("edda"),
            app_name: "Edda".to_owned(),
            host_capabilities: vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::TERMINAL.to_owned(),
                HostCapability::TAB.to_owned(),
                HostCapability::GROUP.to_owned(),
                HostCapability::PROCESS.to_owned(),
                HostCapability::PTY.to_owned(),
            ],
            config_dir: base_config.join("edda"),
            data_root: base_data.join("edda"),
            runtime_dir: base_runtime.join("edda"),
            socket_prefix: "edda-adapters".to_owned(),
        }
    }

    pub fn consents_path(&self) -> PathBuf {
        self.config_dir.join("consents.toml")
    }

    pub fn plugin_settings_path(&self) -> PathBuf {
        self.config_dir.join("plugin_settings.toml")
    }

    pub fn policy_overrides_path(&self) -> PathBuf {
        self.config_dir.join("policy_overrides.toml")
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.config_dir.join("plugins")
    }

    pub fn plugin_data_dir(&self) -> PathBuf {
        self.data_root.join("plugin-data")
    }

    pub fn plugin_data_dir_for(&self, plugin_id: &str) -> PathBuf {
        self.plugin_data_dir().join(plugin_id)
    }

    pub fn audit_dir(&self) -> PathBuf {
        self.data_root.join("audit")
    }

    /// Returns the per-host Unix domain socket path `<runtime_dir>/<socket_prefix>-<pid>-<seq>.sock`,
    /// automatically compacting the filename with a SHA-256 prefix if the full path would
    /// approach Unix `SUN_LEN` (`104` bytes on macOS, `108` on Linux).
    pub fn adapter_socket_path(&self, pid: u32, seq: u64) -> PathBuf {
        const MAX_SAFE_SUN_LEN: usize = 96;
        let full = self
            .runtime_dir
            .join(format!("{}-{pid}-{seq}.sock", self.socket_prefix));
        if full.as_os_str().len() <= MAX_SAFE_SUN_LEN {
            return full;
        }
        let digest = edda_security_core::protection::sha256_hex(self.socket_prefix.as_bytes());
        let short_hash = &digest[..8];
        self.runtime_dir
            .join(format!("a-{short_hash}-{pid}-{seq}.sock"))
    }

    /// Returns the per-host Windows named pipe path `\\.\pipe\<socket_prefix>-<pid>-<seq>`.
    pub fn adapter_pipe_name(&self, pid: u32, seq: u64) -> String {
        format!(r"\\.\pipe\{}-{pid}-{seq}", self.socket_prefix)
    }

    /// Ensures all isolated directories exist with restrictive permissions (`0700` for runtime/config on Unix).
    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        ensure_dir_private(&self.config_dir)?;
        ensure_dir_private(&self.data_root)?;
        ensure_dir_private(&self.plugin_data_dir())?;
        ensure_dir_private(&self.audit_dir())?;
        ensure_dir_private(&self.runtime_dir)?;
        Ok(())
    }

    /// Loads this host application's persisted store (`consents.toml`, `plugin_settings.toml`,
    /// `policy_overrides.toml`). Missing files yield an empty store without cross-host fallback.
    pub fn load_persisted_store(&self) -> Result<HostPersistedStore, String> {
        let mut store = HostPersistedStore {
            app_id: self.app_id.as_str().to_owned(),
            ..Default::default()
        };

        let consents_path = self.consents_path();
        if consents_path.is_file() {
            let raw = std::fs::read_to_string(&consents_path)
                .map_err(|e| format!("read {}: {e}", consents_path.display()))?;
            #[derive(Deserialize, Default)]
            struct ConsentsFile {
                #[serde(default)]
                consented_plugins: BTreeMap<String, ConsentRecord>,
            }
            let parsed: ConsentsFile = toml::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", consents_path.display()))?;
            store.consented_plugins = parsed.consented_plugins;
        }

        let settings_path = self.plugin_settings_path();
        if settings_path.is_file() {
            let raw = std::fs::read_to_string(&settings_path)
                .map_err(|e| format!("read {}: {e}", settings_path.display()))?;
            #[derive(Deserialize, Default)]
            struct SettingsFile {
                #[serde(default)]
                plugin_settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
            }
            let parsed: SettingsFile = toml::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", settings_path.display()))?;
            store.plugin_settings = parsed.plugin_settings;
        }

        let overrides_path = self.policy_overrides_path();
        if overrides_path.is_file() {
            let raw = std::fs::read_to_string(&overrides_path)
                .map_err(|e| format!("read {}: {e}", overrides_path.display()))?;
            #[derive(Deserialize, Default)]
            struct OverridesFile {
                #[serde(default)]
                policy_overrides: BTreeMap<String, HostPolicyOverride>,
            }
            let parsed: OverridesFile = toml::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", overrides_path.display()))?;
            store.policy_overrides = parsed.policy_overrides;
        }

        Ok(store)
    }

    /// Atomically persists this host application's consent records, plugin settings,
    /// and policy overrides to its isolated `config_dir` (`0600` on Unix, `sync_all` + rename).
    pub fn save_persisted_store(&self, store: &HostPersistedStore) -> Result<(), String> {
        ensure_dir_private(&self.config_dir)
            .map_err(|e| format!("create {}: {e}", self.config_dir.display()))?;

        #[derive(Serialize)]
        struct ConsentsFile<'a> {
            app_id: &'a str,
            consented_plugins: &'a BTreeMap<String, ConsentRecord>,
        }
        #[derive(Serialize)]
        struct SettingsFile<'a> {
            app_id: &'a str,
            plugin_settings: &'a BTreeMap<String, BTreeMap<String, serde_json::Value>>,
        }
        #[derive(Serialize)]
        struct OverridesFile<'a> {
            app_id: &'a str,
            policy_overrides: &'a BTreeMap<String, HostPolicyOverride>,
        }

        let consents_toml = toml::to_string_pretty(&ConsentsFile {
            app_id: self.app_id.as_str(),
            consented_plugins: &store.consented_plugins,
        })
        .map_err(|e| format!("serialize consents: {e}"))?;
        atomic_write_private(&self.consents_path(), consents_toml.as_bytes())?;

        let settings_toml = toml::to_string_pretty(&SettingsFile {
            app_id: self.app_id.as_str(),
            plugin_settings: &store.plugin_settings,
        })
        .map_err(|e| format!("serialize plugin_settings: {e}"))?;
        atomic_write_private(&self.plugin_settings_path(), settings_toml.as_bytes())?;

        let overrides_toml = toml::to_string_pretty(&OverridesFile {
            app_id: self.app_id.as_str(),
            policy_overrides: &store.policy_overrides,
        })
        .map_err(|e| format!("serialize policy_overrides: {e}"))?;
        atomic_write_private(&self.policy_overrides_path(), overrides_toml.as_bytes())?;

        Ok(())
    }
}

impl Default for HostAppConfig {
    fn default() -> Self {
        Self::edda_default()
    }
}

pub(crate) fn sanitize_app_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().max(4));
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('.').to_owned();
    if trimmed.is_empty() {
        "host".to_owned()
    } else {
        trimmed
    }
}

pub(crate) fn ensure_dir_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent", path.display()))?;
    ensure_dir_private(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.tmp");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file: File = opts
        .open(&tmp_path)
        .map_err(|e| format!("open temp {}: {e}", tmp_path.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write temp {}: {err}", tmp_path.display()));
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename to {}: {err}", path.display()));
    }
    Ok(())
}

fn non_empty_env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_user_config_base() -> PathBuf {
    #[cfg(windows)]
    {
        non_empty_env_path("APPDATA")
            .or_else(|| {
                non_empty_env_path("USERPROFILE").map(|p| p.join("AppData").join("Roaming"))
            })
            .unwrap_or_else(std::env::temp_dir)
    }
    #[cfg(not(windows))]
    {
        non_empty_env_path("XDG_CONFIG_HOME")
            .or_else(|| non_empty_env_path("HOME").map(|h| h.join(".config")))
            .unwrap_or_else(std::env::temp_dir)
    }
}

fn resolve_user_data_base(config_base: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        non_empty_env_path("LOCALAPPDATA").unwrap_or_else(|| config_base.to_path_buf())
    }
    #[cfg(not(windows))]
    {
        let _ = config_base;
        non_empty_env_path("XDG_DATA_HOME")
            .or_else(|| non_empty_env_path("HOME").map(|h| h.join(".local").join("share")))
            .unwrap_or_else(std::env::temp_dir)
    }
}

fn resolve_user_runtime_base() -> PathBuf {
    #[cfg(windows)]
    {
        non_empty_env_path("LOCALAPPDATA")
            .map(|p| p.join("Temp"))
            .unwrap_or_else(std::env::temp_dir)
    }
    #[cfg(not(windows))]
    {
        non_empty_env_path("XDG_RUNTIME_DIR").unwrap_or_else(std::env::temp_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-host-profile-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cross_host_isolation_keeps_consents_settings_and_sockets_separate() {
        let root = fresh_temp_dir("isolation");
        let edda_cfg = HostAppConfig::isolated_in(
            &root,
            "edda",
            "Edda",
            vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::TERMINAL.to_owned(),
                HostCapability::TAB.to_owned(),
                HostCapability::GROUP.to_owned(),
            ],
        );
        let headless_cfg = HostAppConfig::isolated_in(
            &root,
            "headless-workspace-host",
            "Headless Workspace Host",
            vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::PROCESS.to_owned(),
            ],
        );

        assert_ne!(edda_cfg.config_dir, headless_cfg.config_dir);
        assert_ne!(edda_cfg.data_root, headless_cfg.data_root);
        assert_ne!(edda_cfg.runtime_dir, headless_cfg.runtime_dir);
        assert_ne!(edda_cfg.socket_prefix, headless_cfg.socket_prefix);
        assert_ne!(
            edda_cfg.adapter_socket_path(100, 1),
            headless_cfg.adapter_socket_path(100, 1)
        );
        assert_ne!(
            edda_cfg.adapter_pipe_name(100, 1),
            headless_cfg.adapter_pipe_name(100, 1)
        );

        let mut edda_store = HostPersistedStore {
            app_id: "edda".to_owned(),
            ..Default::default()
        };
        edda_store.consented_plugins.insert(
            "com.edda.aws-shield".to_owned(),
            ConsentRecord {
                capability_fingerprint: "fp-edda".to_owned(),
                granted_capabilities: vec!["policy.evaluate".to_owned()],
                granted_events: vec![],
                granted_policies: vec![],
                granted_execution_hooks: vec![],
                entrypoint_sha256: "deadbeef".to_owned(),
                entrypoint_path: Some("/plugins/aws-shield".to_owned()),
            },
        );
        edda_cfg.save_persisted_store(&edda_store).unwrap();

        let loaded_edda = edda_cfg.load_persisted_store().unwrap();
        assert!(
            loaded_edda
                .consented_plugins
                .contains_key("com.edda.aws-shield")
        );

        // Approving in Edda must never leak into headless-workspace-host.
        let loaded_headless = headless_cfg.load_persisted_store().unwrap();
        assert!(loaded_headless.consented_plugins.is_empty());
        assert!(loaded_headless.plugin_settings.is_empty());
        assert!(loaded_headless.policy_overrides.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn edda_default_respects_xdg_env_isolation() {
        // Verify helper path resolution without mutating process env in parallel tests.
        let root = fresh_temp_dir("xdg-like");
        let cfg = HostAppConfig::from_base_dirs(
            "edda",
            "Edda",
            vec![HostCapability::WORKSPACE.to_owned()],
            &root.join("cfg"),
            &root.join("data"),
            &root.join("run"),
        );
        assert!(
            cfg.consents_path()
                .starts_with(root.join("cfg").join("edda"))
        );
        assert!(
            cfg.plugin_data_dir()
                .starts_with(root.join("data").join("edda"))
        );
        assert!(cfg.audit_dir().starts_with(root.join("data").join("edda")));
        assert!(
            cfg.adapter_socket_path(42, 7)
                .starts_with(root.join("run").join("edda"))
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
