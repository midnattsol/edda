//! Shared file operations for adapter configuration. Callers handle consent and format-specific edits.
mod batch;
#[cfg(feature = "formats")]
pub mod formats;
pub use batch::{FileEdit, commit_edits};

use std::path::{Component, Path, PathBuf};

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
    // A trailing slash or "/." otherwise makes lstat follow a directory link.
    let target_path = target_path.components().as_path();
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

fn canonicalize_deepest_existing(path: &Path) -> Result<PathBuf, FileError> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(mut canon) => {
                for seg in tail.into_iter().rev() {
                    canon.push(seg);
                }
                return Ok(canon);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Err(FileError::Io(format!(
                        "canonicalize {}: {err}",
                        path.display()
                    )));
                };
                tail.push(name);
                if !existing.pop() {
                    return Err(FileError::Io(format!(
                        "canonicalize {}: {err}",
                        path.display()
                    )));
                }
                if existing.as_os_str().is_empty() {
                    let mut canon = std::fs::canonicalize(Path::new("."))
                        .map_err(|e| FileError::Io(format!("canonicalize .: {e}")))?;
                    for seg in tail.into_iter().rev() {
                        canon.push(seg);
                    }
                    return Ok(canon);
                }
            }
            Err(err) => {
                return Err(FileError::Io(format!(
                    "canonicalize {}: {err}",
                    path.display()
                )));
            }
        }
    }
}

/// Verifies that `target_path` is strictly contained within `base_dir` without traversing any
/// `..` segments or symlinks along the relative path from `base_dir` to `target_path`.
pub fn validate_path_within_base(base_dir: &Path, target_path: &Path) -> Result<(), FileError> {
    // CODEX_HOME and XDG_CONFIG_HOME may themselves name a symlink.
    // Resolving both sides first would bless the same redirected root.
    validate_target_not_symlink(base_dir)?;
    let rel = target_path.strip_prefix(base_dir).map_err(|_| {
        FileError::UnsafeTargetPath(format!(
            "target path {} is outside base directory {}",
            target_path.display(),
            base_dir.display()
        ))
    })?;

    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FileError::UnsafeTargetPath(format!(
                    "target path {} contains disallowed traversal component outside {}",
                    target_path.display(),
                    base_dir.display()
                )));
            }
        }
    }

    let mut cur = base_dir.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(FileError::UnsafeTargetPath(format!(
                        "refusing to traverse or modify symlinked path {} (under base {})",
                        cur.display(),
                        base_dir.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(FileError::Io(format!("inspect {}: {err}", cur.display())));
                }
            }
        }
    }

    let canon_base = canonicalize_deepest_existing(base_dir)?;
    let canon_target = canonicalize_deepest_existing(target_path)?;
    if !canon_target.starts_with(&canon_base) {
        return Err(FileError::UnsafeTargetPath(format!(
            "resolved target path {} escapes base directory {}",
            canon_target.display(),
            canon_base.display()
        )));
    }

    Ok(())
}

pub fn atomic_replace_with_backup(
    target_path: &Path,
    new_bytes: &[u8],
    _fallback_name: &str,
) -> Result<Option<PathBuf>, FileError> {
    let mut edit = FileEdit::read(target_path)?;
    edit.replace(new_bytes.to_vec());
    Ok(edit.commit()?.backup_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};

    pub(super) fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-adapter-install-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn atomic_replace_with_backup_preserves_existing_parent_dir_mode() {
        use std::os::unix::fs::PermissionsExt;

        let root = fresh_temp_dir("parent-mode");
        let fake_home = root.join("home");
        std::fs::create_dir_all(&fake_home).unwrap();
        std::fs::set_permissions(&fake_home, std::fs::Permissions::from_mode(0o755)).unwrap();

        let target = fake_home.join(".claude.json");
        let bak1 = atomic_replace_with_backup(&target, b"{\"v\":1}\n", "claude.json").unwrap();
        assert!(bak1.is_none());
        let mode_after_create = std::fs::metadata(&fake_home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_create, 0o755);

        let bak2 = atomic_replace_with_backup(&target, b"{\"v\":2}\n", "claude.json").unwrap();
        let bak_path = bak2.expect("expected backup on overwrite");
        assert!(bak_path.exists());
        assert_eq!(
            std::fs::metadata(&bak_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mode_after_update = std::fs::metadata(&fake_home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_update, 0o755);

        // Missing nested parent dirs are created without altering fake_home permissions.
        let nested_target = fake_home
            .join(".claude")
            .join("nested")
            .join("settings.json");
        atomic_replace_with_backup(&nested_target, b"{}\n", "settings.json").unwrap();
        assert!(nested_target.exists());
        assert_eq!(
            std::fs::metadata(&fake_home).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_path_within_base_accepts_clean_paths_and_rejects_traversal() {
        let root = fresh_temp_dir("traversal");
        let base = root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        assert!(validate_path_within_base(&base, &base.join(".claude/settings.json")).is_ok());

        let sibling = outside.join("secret.json");
        assert!(matches!(
            validate_path_within_base(&base, &sibling),
            Err(FileError::UnsafeTargetPath(_))
        ));

        let dotdot = base
            .join(".claude")
            .join("..")
            .join("..")
            .join("outside")
            .join("secret.json");
        assert!(matches!(
            validate_path_within_base(&base, &dotdot),
            Err(FileError::UnsafeTargetPath(_))
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn validate_path_within_base_rejects_symlinks_and_allows_base_ancestor_symlink() {
        use std::os::unix::fs::symlink;

        let root = fresh_temp_dir("symlinks");
        let real_root = root.join("real");
        let base = real_root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // Intermediate symlinked directory (.claude -> outside)
        symlink(&outside, base.join(".claude")).unwrap();
        assert!(matches!(
            validate_path_within_base(&base, &base.join(".claude/settings.json")),
            Err(FileError::UnsafeTargetPath(_))
        ));

        // Nested intermediate symlink (.gemini/config -> outside)
        std::fs::create_dir_all(base.join(".gemini")).unwrap();
        symlink(&outside, base.join(".gemini/config")).unwrap();
        assert!(matches!(
            validate_path_within_base(&base, &base.join(".gemini/config/hooks.json")),
            Err(FileError::UnsafeTargetPath(_))
        ));

        // Leaf symlink (.claude.json -> outside/target.json, even dangling)
        symlink(outside.join("target.json"), base.join(".claude.json")).unwrap();
        assert!(matches!(
            validate_path_within_base(&base, &base.join(".claude.json")),
            Err(FileError::UnsafeTargetPath(_))
        ));

        // OS-level ancestor symlink above base_dir (like /tmp -> /private/tmp) must still work
        let alias_root = root.join("alias");
        symlink(&real_root, &alias_root).unwrap();
        for link in [&alias_root, &alias_root.join(""), &alias_root.join(".")] {
            assert!(matches!(
                validate_path_within_base(link, &link.join("config.toml")),
                Err(FileError::UnsafeTargetPath(_))
            ));
        }
        let aliased_base = alias_root.join("home");
        assert!(
            validate_path_within_base(&aliased_base, &aliased_base.join(".codex/config.toml"))
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
