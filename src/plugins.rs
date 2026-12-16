//! Zero-bloat external plugin discovery (`~/.config/edda/plugins/` and `edda-<name>` on `$PATH`),
//! following the `git` / `kubectl` external-executable model.
//!
//! External plugins are launched in ephemeral local tabs (without daemon persistence) and may be
//! platform-specific (for example, `edda-arcade` targets Unix TTYs only).

use std::path::{Path, PathBuf};

use crate::config::EddaConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEntry {
    pub name: String,
    pub path: PathBuf,
}

/// Returns the user plugins directory (`~/.config/edda/plugins` or `%APPDATA%\edda\plugins`).
pub fn plugins_dir() -> Option<PathBuf> {
    EddaConfig::config_path().map(|p| p.with_file_name("plugins"))
}

/// Discovers executable plugins inside `plugins_dir()`, sorted alphabetically by name.
pub fn discover_plugins() -> Vec<PluginEntry> {
    plugins_dir()
        .map(|dir| discover_plugins_in(&dir))
        .unwrap_or_default()
}

/// Resolves a plugin executable by short `name` (e.g. `"arcade"` -> `edda-arcade`),
/// checking `plugins_dir()` first and then `edda-<name>` on `$PATH`.
pub fn find_plugin(name: &str) -> Option<PathBuf> {
    let clean = name.trim();
    if clean.is_empty()
        || clean.contains(['/', '\\'])
        || clean.starts_with('-')
        || clean.contains("..")
    {
        return None;
    }
    if let Some(hit) = discover_plugins()
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(clean))
    {
        return Some(hit.path);
    }
    find_in_path(&format!("edda-{clean}"))
}

fn discover_plugins_in(dir: &Path) -> Vec<PluginEntry> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !is_executable_file(&path) {
            continue;
        }
        let Some(name) = plugin_name_from_path(&path) else {
            continue;
        };
        out.push(PluginEntry { name, path });
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
    out
}

fn plugin_name_from_path(path: &Path) -> Option<String> {
    let raw = path.file_name()?.to_str()?;
    if raw.starts_with('.') {
        return None;
    }
    let without_ext = strip_exec_ext(raw);
    let clean = without_ext
        .strip_prefix("edda-")
        .unwrap_or(without_ext)
        .trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

fn strip_exec_ext(name: &str) -> &str {
    for ext in [".exe", ".cmd", ".bat", ".sh"] {
        if let Some(stem) = name.strip_suffix(ext) {
            return stem;
        }
    }
    name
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

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{bin}.{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_executable_plugins_and_strips_edda_prefix() {
        let tmp = std::env::temp_dir().join(format!("edda-plugins-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let p1 = tmp.join("edda-arcade");
        let p2 = tmp.join("notes.txt");
        std::fs::write(&p1, "#!/bin/sh\n").unwrap();
        std::fs::write(&p2, "readme").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p1, std::fs::Permissions::from_mode(0o755)).unwrap();
            let found = discover_plugins_in(&tmp);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].name, "arcade");
            assert_eq!(found[0].path, p1);
        }

        assert_eq!(
            plugin_name_from_path(Path::new("/x/edda-arcade.exe")),
            Some("arcade".to_owned())
        );
        assert_eq!(
            plugin_name_from_path(Path::new("/x/edda-mame")),
            Some("mame".to_owned())
        );
        assert_eq!(plugin_name_from_path(Path::new("/x/.hidden")), None);
        assert_eq!(find_plugin(""), None);
        assert_eq!(find_plugin("../escape"), None);
        assert_eq!(find_plugin("-flag"), None);
        assert_eq!(find_plugin("sub/dir"), None);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
