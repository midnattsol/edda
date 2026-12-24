//! Atomic Consented `hooks.json` & `config.toml` Installer / Uninstaller

use super::*;
use edda_adapter_install::{FileError, atomic_replace_with_backup, validate_target_not_symlink};
use std::fmt;
use std::path::Path;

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
                f.write_str("explicit user consent is required to modify Codex configuration")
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

fn build_codex_hook_entry(hook_command: &str, event: &str) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "hooks": [
            {
                "type": "command",
                "command": hook_command
            }
        ],
        EDDA_MANAGED_MARKER_KEY: ADAPTER_ID
    });
    if matches!(event, "PreToolUse" | "PostToolUse")
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert(
            "matcher".to_owned(),
            serde_json::Value::String("*".to_owned()),
        );
    }
    entry
}

/// Atomically installs Edda hooks into a caller-supplied Codex `hooks.json` file.
pub fn install_codex_hooks_json(
    target_path: &Path,
    adapter_binary_command: &str,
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
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            InstallError::ParseError("'hooks' field must be a JSON object".to_owned())
        })?;

    let hook_cmd = format!("{adapter_binary_command} hook");
    let mut changed = false;

    for event in CODEX_HOOK_EVENTS {
        let desired = if event == "UserPromptSubmit" {
            build_codex_hook_entry(&format!("{adapter_binary_command} turn-hook"), event)
        } else {
            build_codex_hook_entry(&hook_cmd, event)
        };
        let list = hooks_obj
            .entry(event.to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| InstallError::ParseError(format!("'hooks.{event}' must be an array")))?;

        let existing_idx = list.iter().position(|item| {
            item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) == Some(ADAPTER_ID)
        });
        match existing_idx {
            Some(idx) => {
                if list[idx] != desired {
                    if !consent.allow_overwrite {
                        return Err(InstallError::OverwriteRequiresConsent(format!(
                            "{ADAPTER_ID} under hooks.{event}"
                        )));
                    }
                    list[idx] = desired;
                    changed = true;
                }
            }
            None => {
                list.push(desired);
                changed = true;
            }
        }
    }

    if !changed {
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

/// Atomically removes only Edda-managed entries from a caller-supplied Codex `hooks.json` file.
pub fn uninstall_codex_hooks_json(
    target_path: &Path,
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
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("root JSON value must be an object".to_owned()))?;

    let mut removed = false;
    if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut()) {
        for event in CODEX_HOOK_EVENTS {
            if let Some(list) = hooks_obj.get_mut(event).and_then(|v| v.as_array_mut()) {
                let before = list.len();
                list.retain(|item| {
                    item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) != Some(ADAPTER_ID)
                });
                if list.len() != before {
                    removed = true;
                }
            }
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

fn format_codex_toml_snippet(adapter_binary_command: &str) -> String {
    let escaped = adapter_binary_command
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!(
        "{TOML_SNIPPET_BEGIN}\n[hooks.edda]\nedda_adapter_id = \"{ADAPTER_ID}\"\ncommand = \"{escaped} hook\"\nevents = [\"SessionStart\", \"PreToolUse\", \"PostToolUse\", \"Stop\"]\n{TOML_SNIPPET_END}\n"
    )
}

fn find_toml_snippet_range(raw: &str) -> Result<Option<(usize, usize)>, InstallError> {
    let Some(start) = raw.find(TOML_SNIPPET_BEGIN) else {
        return Ok(None);
    };
    let rest = &raw[start..];
    let Some(rel_end) = rest.find(TOML_SNIPPET_END) else {
        return Err(InstallError::ParseError(
            "unterminated Edda Codex TOML snippet block".to_owned(),
        ));
    };
    let mut end = start + rel_end + TOML_SNIPPET_END.len();
    if raw[end..].starts_with("\r\n") {
        end += 2;
    } else if raw[end..].starts_with('\n') {
        end += 1;
    }
    Ok(Some((start, end)))
}

/// Atomically installs or updates Edda's `[hooks.edda]` snippet inside a caller-supplied
/// Codex `config.toml` file, preserving all existing user settings and comments.
pub fn install_codex_config_toml_snippet(
    target_path: &Path,
    adapter_binary_command: &str,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;

    let existing = if target_path.exists() {
        std::fs::read_to_string(target_path)
            .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?
    } else {
        String::new()
    };

    let desired = format_codex_toml_snippet(adapter_binary_command);
    let updated = match find_toml_snippet_range(&existing)? {
        Some((start, end)) => {
            let current_block = &existing[start..end];
            if current_block == desired {
                return Ok(AtomicInstallResult {
                    target_path: target_path.to_path_buf(),
                    backup_path: None,
                    modified: false,
                });
            }
            if !consent.allow_overwrite {
                return Err(InstallError::OverwriteRequiresConsent(
                    "TOML snippet [hooks.edda]".to_owned(),
                ));
            }
            let mut out = String::with_capacity(existing.len() + desired.len());
            out.push_str(&existing[..start]);
            out.push_str(&desired);
            out.push_str(&existing[end..]);
            out
        }
        None => {
            let mut out = existing;
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&desired);
            out
        }
    };

    let backup_path = atomic_replace_with_backup(target_path, updated.as_bytes(), "config")?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically removes only Edda's `[hooks.edda]` snippet from a caller-supplied Codex `config.toml`.
pub fn uninstall_codex_config_toml_snippet(
    target_path: &Path,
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

    let existing = std::fs::read_to_string(target_path)
        .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
    let Some((start, end)) = find_toml_snippet_range(&existing)? else {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    };

    let mut out = String::with_capacity(existing.len());
    out.push_str(existing[..start].trim_end_matches('\n'));
    let suffix = &existing[end..];
    if !out.is_empty() && !suffix.is_empty() {
        out.push('\n');
    }
    out.push_str(suffix);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }

    let backup_path = atomic_replace_with_backup(target_path, out.as_bytes(), "config")?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}
