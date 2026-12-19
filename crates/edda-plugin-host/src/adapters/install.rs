//! Consented, atomic configuration installer/uninstaller for external agent adapters.
//!
//! Guarantees:
//! - Never silently mutates or overwrites existing agent configs without explicit [`InstallConsent`].
//! - Creates a rollback backup before modifying an existing file.
//! - Uses `write temp (0600) + fsync (sync_all) + rename` for crash-safe atomic replacement.
//! - Preserves all user-defined hooks, keys, and settings during both install and uninstall.

use edda_adapter_install::{FileError, atomic_replace_with_backup, validate_target_not_symlink};
use std::fmt;
use std::path::Path;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

pub const EDDA_MANAGED_MARKER_KEY: &str = "edda_adapter_id";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterTargetKind {
    ClaudeCode,
    CodexCli,
    GeminiCli,
}

/// Explicit user consent controlling adapter config installation and overwrite behavior.
pub use edda_adapter_install::{AtomicInstallResult, InstallConsent};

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

impl From<FileError> for InstallError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::UnsafeTargetPath(msg) => Self::UnsafeTargetPath(msg),
            FileError::Io(msg) => Self::Io(msg),
        }
    }
}

/// Atomically installs or updates an Edda-managed hook entry inside a JSON agent configuration
/// file (such as Claude Code `settings.json`, Gemini `settings.json`, or Codex `hooks.json`),
/// preserving all user-configured hooks and keys.
pub fn install_json_hook_entry(
    target_path: &Path,
    adapter_id: &str,
    hook_event_name: &str,
    hook_entry: serde_json::Value,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    install_json_hooks(
        target_path,
        adapter_id,
        [(hook_event_name, hook_entry)],
        consent,
    )
}

/// Validate and commit an entire set of hooks in one atomic replacement.
pub fn install_json_hooks<'a>(
    target_path: &Path,
    adapter_id: &str,
    entries: impl IntoIterator<Item = (&'a str, serde_json::Value)>,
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

    let mut modified = false;
    for (hook_event_name, mut hook_entry) in entries {
        let entry_obj = hook_entry.as_object_mut().ok_or_else(|| {
            InstallError::ParseError("hook_entry must be a JSON object".to_owned())
        })?;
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
                let duplicate = |item: &serde_json::Value| {
                    item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) == Some(adapter_id)
                };
                if list[idx] == hook_entry && !list[idx + 1..].iter().any(duplicate) {
                    continue;
                }
                if !consent.allow_overwrite {
                    return Err(InstallError::OverwriteRequiresConsent(format!(
                        "{adapter_id} under hooks.{hook_event_name}"
                    )));
                }
                list[idx] = hook_entry;
                // Keep the first position and preserve the order of every unrelated hook.
                for i in (idx + 1..list.len()).rev() {
                    if duplicate(&list[i]) {
                        list.remove(i);
                    }
                }
            }
            None => {
                list.push(hook_entry);
            }
        }

        modified = true;
    }
    if !modified {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified,
        });
    }
    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded, "config")?;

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
    uninstall_json_hooks(target_path, adapter_id, [hook_event_name], consent)
}

pub fn uninstall_json_hooks<'a>(
    target_path: &Path,
    adapter_id: &str,
    events: impl IntoIterator<Item = &'a str>,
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
    for hook_event_name in events {
        if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut())
            && let Some(list) = hooks_obj
                .get_mut(hook_event_name)
                .and_then(|v| v.as_array_mut())
        {
            let before = list.len();
            list.retain(|item| {
                item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) != Some(adapter_id)
            });
            removed |= list.len() != before;
        }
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
    let backup_path = atomic_replace_with_backup(target_path, &encoded, "config")?;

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
    let backup_path = atomic_replace_with_backup(target_path, encoded.as_bytes(), "config")?;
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
    let backup_path = atomic_replace_with_backup(target_path, encoded.as_bytes(), "config")?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Native Antigravity hook files store named groups at the root, without a hooks array.
pub fn update_named_hook_group(
    target_path: &Path,
    name: &str,
    group: Option<serde_json::Value>,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;
    let mut root: serde_json::Value = match std::fs::read_to_string(target_path) {
        Ok(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?
        }
        Ok(_) => serde_json::json!({}),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(InstallError::Io(e.to_string())),
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("expected hook groups".into()))?;
    if obj.get(name) == group.as_ref() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_owned(),
            backup_path: None,
            modified: false,
        });
    }
    if obj.contains_key(name) && !consent.allow_overwrite {
        return Err(InstallError::OverwriteRequiresConsent(name.to_owned()));
    }
    if let Some(value) = group {
        obj.insert(name.to_owned(), value);
    } else {
        obj.remove(name);
    }
    let mut bytes =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    bytes.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &bytes, "config")?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_owned(),
        backup_path,
        modified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_temp_dir(label: &str) -> std::path::PathBuf {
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
