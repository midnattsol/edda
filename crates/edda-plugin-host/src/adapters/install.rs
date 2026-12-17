//! Consented, atomic configuration installer/uninstaller for external agent adapters.
//!
//! Guarantees:
//! - Never silently mutates or overwrites existing agent configs without explicit [`InstallConsent`].
//! - Creates a rollback backup before modifying an existing file.
//! - Uses `write temp (0600) + fsync (sync_all) + rename` for crash-safe atomic replacement.
//! - Preserves all user-defined hooks, keys, and settings during both install and uninstall.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::host_profile::ensure_dir_private;

pub const EDDA_MANAGED_MARKER_KEY: &str = "edda_adapter_id";

static INSTALL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterTargetKind {
    ClaudeCode,
    CodexCli,
    GeminiCli,
}

/// Explicit user consent controlling adapter config installation and overwrite behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallConsent {
    pub approved: bool,
    pub allow_overwrite: bool,
}

impl InstallConsent {
    pub const fn denied() -> Self {
        Self {
            approved: false,
            allow_overwrite: false,
        }
    }

    pub const fn install_only() -> Self {
        Self {
            approved: true,
            allow_overwrite: false,
        }
    }

    pub const fn allow_update() -> Self {
        Self {
            approved: true,
            allow_overwrite: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    ConsentRequired,
    OverwriteRequiresConsent(String),
    UnsafeTargetPath(String),
    ParseError(String),
    Io(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConsentRequired => {
                f.write_str("explicit user consent is required to modify agent configuration")
            }
            Self::OverwriteRequiresConsent(msg) => {
                write!(
                    f,
                    "existing adapter entry requires overwrite consent: {msg}"
                )
            }
            Self::UnsafeTargetPath(msg) => write!(f, "unsafe config target path: {msg}"),
            Self::ParseError(msg) => write!(f, "config parse error: {msg}"),
            Self::Io(msg) => write!(f, "config I/O error: {msg}"),
        }
    }
}

impl std::error::Error for InstallError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicInstallResult {
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub modified: bool,
}

fn validate_target_not_symlink(target_path: &Path) -> Result<(), InstallError> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(InstallError::UnsafeTargetPath(format!(
            "refusing to modify symlinked config file {}",
            target_path.display()
        )));
    }
    Ok(())
}

fn atomic_replace_with_backup(
    target_path: &Path,
    new_bytes: &[u8],
) -> Result<Option<PathBuf>, InstallError> {
    validate_target_not_symlink(target_path)?;
    let parent = target_path
        .parent()
        .ok_or_else(|| InstallError::UnsafeTargetPath("target path has no parent".to_owned()))?;
    ensure_dir_private(parent).map_err(|e| InstallError::Io(format!("create dir: {e}")))?;

    let seq = INSTALL_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");

    let backup_path = if target_path.exists() {
        let bak = parent.join(format!(".{file_name}.edda-bak.{pid}.{seq}"));
        std::fs::copy(target_path, &bak)
            .map_err(|e| InstallError::Io(format!("create backup {}: {e}", bak.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600));
        }
        Some(bak)
    } else {
        None
    };

    let tmp_path = parent.join(format!(".{file_name}.edda-tmp.{pid}.{seq}"));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp_file: File = opts
        .open(&tmp_path)
        .map_err(|e| InstallError::Io(format!("open temp {}: {e}", tmp_path.display())))?;
    if let Err(err) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(InstallError::Io(format!(
            "write/sync temp {}: {err}",
            tmp_path.display()
        )));
    }
    drop(tmp_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        if let Some(bak) = &backup_path {
            let _ = std::fs::copy(bak, target_path);
        }
        return Err(InstallError::Io(format!(
            "atomic rename to {}: {err}",
            target_path.display()
        )));
    }

    Ok(backup_path)
}

/// Atomically installs or updates an Edda-managed hook entry inside a JSON agent configuration
/// file (such as Claude Code `settings.json`, Gemini `settings.json`, or Codex `hooks.json`),
/// preserving all user-configured hooks and keys.
pub fn install_json_hook_entry(
    target_path: &Path,
    adapter_id: &str,
    hook_event_name: &str,
    mut hook_entry: serde_json::Value,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;

    let mut root: serde_json::Value = if target_path.exists() {
        let raw = std::fs::read_to_string(target_path)
            .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?
        }
    } else {
        serde_json::json!({})
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("root JSON value must be an object".to_owned()))?;

    let entry_obj = hook_entry
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("hook_entry must be a JSON object".to_owned()))?;
    entry_obj.insert(
        EDDA_MANAGED_MARKER_KEY.to_owned(),
        serde_json::Value::String(adapter_id.to_owned()),
    );

    let hooks_val = root_obj
        .entry("hooks")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
        InstallError::ParseError("'hooks' field must be a JSON object".to_owned())
    })?;

    let list_val = hooks_obj
        .entry(hook_event_name.to_owned())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let list = list_val.as_array_mut().ok_or_else(|| {
        InstallError::ParseError(format!("'hooks.{hook_event_name}' must be an array"))
    })?;

    let existing_idx = list.iter().position(|item| {
        item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) == Some(adapter_id)
    });

    match existing_idx {
        Some(idx) => {
            if list[idx] == hook_entry {
                return Ok(AtomicInstallResult {
                    target_path: target_path.to_path_buf(),
                    backup_path: None,
                    modified: false,
                });
            }
            if !consent.allow_overwrite {
                return Err(InstallError::OverwriteRequiresConsent(format!(
                    "{adapter_id} under hooks.{hook_event_name}"
                )));
            }
            list[idx] = hook_entry;
        }
        None => {
            list.push(hook_entry);
        }
    }

    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded)?;

    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically uninstalls only the Edda-managed hook entries matching `adapter_id` from a JSON
/// agent configuration file, leaving all user-configured hooks untouched.
pub fn uninstall_json_hook_entry(
    target_path: &Path,
    adapter_id: &str,
    hook_event_name: &str,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;
    if !target_path.exists() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let raw = std::fs::read_to_string(target_path)
        .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
    let mut root: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?;
    let Some(root_obj) = root.as_object_mut() else {
        return Err(InstallError::ParseError(
            "root JSON value must be an object".to_owned(),
        ));
    };

    let mut removed = false;
    if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut())
        && let Some(list) = hooks_obj
            .get_mut(hook_event_name)
            .and_then(|v| v.as_array_mut())
    {
        let before = list.len();
        list.retain(|item| {
            item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) != Some(adapter_id)
        });
        removed = list.len() != before;
    }

    if !removed {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded)?;

    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically installs or updates a managed table section `[<section>]` in a TOML config file.
pub fn install_toml_section(
    target_path: &Path,
    section_key: &str,
    section_table: toml::map::Map<String, toml::Value>,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;

    let mut root_table: toml::map::Map<String, toml::Value> = if target_path.exists() {
        let raw = std::fs::read_to_string(target_path)
            .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
        if raw.trim().is_empty() {
            toml::map::Map::new()
        } else {
            toml::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?
        }
    } else {
        toml::map::Map::new()
    };

    let new_val = toml::Value::Table(section_table);
    if let Some(existing) = root_table.get(section_key) {
        if existing == &new_val {
            return Ok(AtomicInstallResult {
                target_path: target_path.to_path_buf(),
                backup_path: None,
                modified: false,
            });
        }
        if !consent.allow_overwrite {
            return Err(InstallError::OverwriteRequiresConsent(format!(
                "TOML section [{section_key}]"
            )));
        }
    }
    root_table.insert(section_key.to_owned(), new_val);

    let encoded =
        toml::to_string_pretty(&root_table).map_err(|e| InstallError::ParseError(e.to_string()))?;
    let backup_path = atomic_replace_with_backup(target_path, encoded.as_bytes())?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically removes a managed TOML section `[<section>]`, preserving all other keys.
pub fn uninstall_toml_section(
    target_path: &Path,
    section_key: &str,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;
    if !target_path.exists() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let raw = std::fs::read_to_string(target_path)
        .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
    let mut root_table: toml::map::Map<String, toml::Value> =
        toml::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?;
    if root_table.remove(section_key).is_none() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let encoded =
        toml::to_string_pretty(&root_table).map_err(|e| InstallError::ParseError(e.to_string()))?;
    let backup_path = atomic_replace_with_backup(target_path, encoded.as_bytes())?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-install-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_json_install_and_uninstall_respect_consent_and_preserve_user_hooks() {
        let root = fresh_temp_dir("json");
        let settings_path = root.join("settings.json");

        // Pre-existing user config with user-owned hook and custom settings.
        let initial = serde_json::json!({
            "theme": "dark",
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Read",
                        "hooks": [{ "type": "command", "command": "/usr/local/bin/user-hook" }]
                    }
                ]
            }
        });
        std::fs::write(
            &settings_path,
            serde_json::to_string_pretty(&initial).unwrap(),
        )
        .unwrap();

        let edda_entry = serde_json::json!({
            "matcher": "*",
            "hooks": [{ "type": "command", "command": "/opt/edda/claude-hook" }]
        });

        // 1. Refused without consent.
        assert_eq!(
            install_json_hook_entry(
                &settings_path,
                "com.edda.adapter.claude-code",
                "PreToolUse",
                edda_entry.clone(),
                &InstallConsent::denied(),
            ),
            Err(InstallError::ConsentRequired)
        );

        // 2. Consented install creates backup & merges alongside user hook.
        let res = install_json_hook_entry(
            &settings_path,
            "com.edda.adapter.claude-code",
            "PreToolUse",
            edda_entry.clone(),
            &InstallConsent::install_only(),
        )
        .unwrap();
        assert!(res.modified);
        assert!(res.backup_path.as_ref().is_some_and(|p| p.exists()));

        let after_install: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(after_install["theme"], "dark");
        let pre_hooks = after_install["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_hooks.len(), 2);

        // 3. Idempotent re-install with identical payload returns modified = false.
        let idem = install_json_hook_entry(
            &settings_path,
            "com.edda.adapter.claude-code",
            "PreToolUse",
            edda_entry,
            &InstallConsent::install_only(),
        )
        .unwrap();
        assert!(!idem.modified);

        // 4. Changing existing Edda entry without allow_overwrite fails.
        let updated_entry = serde_json::json!({
            "matcher": "Bash",
            "hooks": [{ "type": "command", "command": "/opt/edda/claude-hook-v2" }]
        });
        assert!(matches!(
            install_json_hook_entry(
                &settings_path,
                "com.edda.adapter.claude-code",
                "PreToolUse",
                updated_entry.clone(),
                &InstallConsent::install_only(),
            ),
            Err(InstallError::OverwriteRequiresConsent(_))
        ));

        // 5. Overwrite succeeds with allow_update().
        let upd = install_json_hook_entry(
            &settings_path,
            "com.edda.adapter.claude-code",
            "PreToolUse",
            updated_entry,
            &InstallConsent::allow_update(),
        )
        .unwrap();
        assert!(upd.modified);

        // 6. Uninstall removes ONLY Edda entry and preserves user hook.
        let uninst = uninstall_json_hook_entry(
            &settings_path,
            "com.edda.adapter.claude-code",
            "PreToolUse",
            &InstallConsent::install_only(),
        )
        .unwrap();
        assert!(uninst.modified);

        let after_uninstall: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        let remaining = after_uninstall["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0]["matcher"], "Read");
        assert_eq!(after_uninstall["theme"], "dark");

        let _ = std::fs::remove_dir_all(&root);
    }
}
