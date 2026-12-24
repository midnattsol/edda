use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessPaths {
    pub kind: Harness,
    pub skill_path: PathBuf,
    pub mcp_path: PathBuf,
    pub hooks_path: Option<PathBuf>,
    detect_dirs: Vec<PathBuf>,
}

pub(super) type Roots = BTreeMap<&'static str, PathBuf>;

/// Keys are profile flags declared by the bundled catalog. An explicit home
/// isolates callers from all inherited overrides unless a flag opts back in.
#[derive(Clone, Debug)]
pub struct Profile {
    pub home: PathBuf,
    pub roots: Roots,
}

impl Profile {
    pub(super) fn resolve(home: Option<PathBuf>, mut roots: Roots) -> Result<Self, InstallError> {
        if let Some(home) = home {
            return Ok(Self { home, roots });
        }
        let home = edda_platform::home_dir()
            .ok_or_else(|| InstallError::Io("could not determine home directory".into()))?;
        for spec in agent_catalog::roots() {
            if let Some(value) = std::env::var_os(&spec.env).filter(|v| !v.is_empty()) {
                roots.entry(&spec.flag).or_insert_with(|| value.into());
            }
        }
        Ok(Self { home, roots })
    }

    /// The first path is the trusted base for containment checks. When no
    /// override is selected, check the default profile itself under HOME.
    fn directory(&self, agent: &Agent) -> (&Path, PathBuf) {
        if let Some(spec) = &agent.root {
            if let Some(root) = self.roots.get(spec.flag.as_str()) {
                return (root, root.clone());
            }
            return (&self.home, self.home.join(&spec.default));
        }
        (&self.home, self.home.clone())
    }

    pub(super) fn base(&self, kind: Harness) -> &Path {
        self.directory(kind.agent).0
    }

    pub(super) fn hook_path(&self, adapter: Adapter) -> (&Path, PathBuf) {
        let (base, dir) = self.directory(adapter.agent);
        (base, dir.join(adapter.config))
    }

    pub fn paths(&self, kind: Harness) -> HarnessPaths {
        let (_, dir) = self.directory(kind.agent);
        HarnessPaths {
            kind,
            skill_path: dir
                .join(&kind.mcp.skills)
                .join(skill::EDDA_TIELINE_SKILL_DIR)
                .join(skill::EDDA_TIELINE_SKILL_FILE),
            mcp_path: dir.join(&kind.mcp.file),
            hooks_path: kind.adapter().map(|adapter| self.hook_path(adapter).1),
            detect_dirs: kind.mcp.detect.iter().map(|d| dir.join(d)).collect(),
        }
    }
}

/// Protect the standard locations as well as environment-selected profiles.
/// This only supplies paths for the execution policy and does not create files.
pub fn protected_config_files() -> Vec<PathBuf> {
    Profile::resolve(None, Roots::default())
        .map(|profile| profile.protected_files())
        .unwrap_or_default()
}

impl Profile {
    fn protected_files(&self) -> Vec<PathBuf> {
        let defaults = Self {
            home: self.home.clone(),
            roots: Roots::default(),
        };
        let mut files = BTreeSet::new();
        for profile in [self, &defaults] {
            for kind in Harness::all() {
                let paths = profile.paths(kind);
                if let Ok(state) = mcp::record_path(&paths.mcp_path) {
                    files.insert(state);
                }
                files.insert(paths.mcp_path);
                files.insert(paths.skill_path);
            }
            for adapter in Adapter::all() {
                files.insert(profile.hook_path(adapter).1);
            }
        }
        files.into_iter().collect()
    }
}

pub fn resolve_edda_mcp_command() -> String {
    if let Ok(exe) = std::env::current_exe()
        && exe.file_stem().and_then(|s| s.to_str()) == Some("edda")
        && exe.is_file()
        && let Some(s) = exe.to_str()
    {
        return s.to_owned();
    }
    let name = format!("edda{}", std::env::consts::EXE_SUFFIX);
    if let Some(found) = find_executable(&name, std::iter::empty())
        && let Some(s) = found.to_str()
    {
        return s.to_owned();
    }
    "edda".to_owned()
}

pub(super) fn detect_harness_within_base(
    paths: &HarnessPaths,
    base_dir: &Path,
    path_env: Option<&OsStr>,
) -> bool {
    if paths
        .detect_dirs
        .iter()
        .any(|d| validate_path_within_base(base_dir, d).is_ok() && d.is_dir())
    {
        return true;
    }
    if validate_path_within_base(base_dir, &paths.mcp_path).is_ok() && paths.mcp_path.is_file() {
        return true;
    }
    if let Some(raw_path) = path_env {
        for bin in &paths.kind.agent.programs {
            let name = format!("{bin}{}", std::env::consts::EXE_SUFFIX);
            if find_executable_in_path(&name, std::iter::empty(), raw_path).is_some() {
                return true;
            }
        }
    }
    false
}

pub fn find_executable(name: &str, preferred: impl Iterator<Item = PathBuf>) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    find_executable_in_path(name, preferred, &path)
}

fn find_executable_in_path(
    name: &str,
    preferred: impl Iterator<Item = PathBuf>,
    path_env: &OsStr,
) -> Option<PathBuf> {
    preferred
        .chain(std::env::split_paths(path_env))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|file| {
            let Ok(meta) = file.metadata() else {
                return false;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 == 0 {
                    return false;
                }
            }
            meta.is_file()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda_exec_runtime::fs_mediation::{
        FsAccessKind, FsMediationDecision, FsMediator, FsPolicyConfig,
    };

    #[test]
    fn protected_locations_cover_the_active_and_default_profiles_without_blocking_neighbors() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path();
        let profile = Profile {
            home: base.into(),
            roots: Roots::from([
                ("--codex-home", base.join("custom")),
                ("--xdg-config-home", base.join("custom-xdg")),
            ]),
        };
        let mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![base.into()],
            protected_files: profile.protected_files(),
            ..FsPolicyConfig::default()
        });
        for file in [
            "custom/config.toml",
            "custom/hooks.json",
            "custom/.config.toml.edda-state.json",
            "custom/skills/edda-tieline/SKILL.md",
            ".codex/skills/edda-tieline/SKILL.md",
            ".claude.json",
            ".gemini/config/mcp_config.json",
            ".gemini/config/hooks.json",
            ".config/opencode/opencode.json",
            "custom-xdg/opencode/opencode.json",
        ] {
            let path = base.join(file);
            assert!(
                matches!(
                    mediator.check_access(&path, FsAccessKind::Create).unwrap(),
                    FsMediationDecision::Denied {
                        host_mandatory: true,
                        ..
                    }
                ),
                "{file}"
            );
            assert!(
                matches!(
                    mediator.check_access(&path, FsAccessKind::Read).unwrap(),
                    FsMediationDecision::RequiresConfirmation { .. }
                ),
                "{file}"
            );
        }
        for file in [
            "custom/project.toml",
            "custom-xdg/editor.json",
            ".claude.json.example",
        ] {
            assert!(
                mediator
                    .check_access(&base.join(file), FsAccessKind::Write)
                    .unwrap()
                    .is_allowed()
            );
        }
        assert_eq!(std::fs::read_dir(base).unwrap().count(), 0);
    }
}
