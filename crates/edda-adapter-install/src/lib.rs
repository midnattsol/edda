//! Shared file operations for adapter configuration. Callers handle consent and format-specific edits.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static INSTALL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    UnsafeTargetPath(String),
    Io(String),
}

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
pub struct AtomicInstallResult {
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub modified: bool,
}

pub fn ensure_dir_private(path: &Path) -> std::io::Result<()> {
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

pub fn validate_target_not_symlink(target_path: &Path) -> Result<(), FileError> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(FileError::UnsafeTargetPath(format!(
            "refusing to modify symlinked config file {}",
            target_path.display()
        )));
    }
    Ok(())
}

pub fn atomic_replace_with_backup(
    target_path: &Path,
    new_bytes: &[u8],
    fallback_name: &str,
) -> Result<Option<PathBuf>, FileError> {
    validate_target_not_symlink(target_path)?;
    let parent = target_path
        .parent()
        .ok_or_else(|| FileError::UnsafeTargetPath("target path has no parent".to_owned()))?;
    ensure_dir_private(parent).map_err(|e| FileError::Io(format!("create dir: {e}")))?;

    let seq = INSTALL_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback_name);

    let backup_path = if target_path.exists() {
        let bak = parent.join(format!(".{file_name}.edda-bak.{pid}.{seq}"));
        std::fs::copy(target_path, &bak)
            .map_err(|e| FileError::Io(format!("create backup {}: {e}", bak.display())))?;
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
        .map_err(|e| FileError::Io(format!("open temp {}: {e}", tmp_path.display())))?;
    if let Err(err) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(FileError::Io(format!(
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
        return Err(FileError::Io(format!(
            "atomic rename to {}: {err}",
            target_path.display()
        )));
    }

    Ok(backup_path)
}
