use super::*;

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
