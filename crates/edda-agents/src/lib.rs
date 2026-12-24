//! Agent hook, MCP server, and `edda-tieline` skill configuration shared by
//! Settings and the `edda adapters` / `edda agents` CLIs.

pub mod catalog;
use edda_adapter_install::formats::{
    AtomicInstallResult, EDDA_MANAGED_MARKER_KEY, InstallConsent, InstallError,
    validate_path_within_base, validate_target_not_symlink,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use edda_adapter_install::{FileEdit, commit_edits};

mod cli;
mod detection;
mod hooks;
mod launch;
mod mcp;
mod paths;
mod skill;
#[cfg(test)]
mod tests;

pub use cli::{run_agents_cli, run_cli};
pub use detection::{detect_agent_from_text, looks_like_agent_label};
pub use hooks::{Adapter, HookStatus};
pub use launch::{agent_command, resolve_agent};
use paths::find_executable;
pub use paths::{HarnessPaths, Profile, protected_config_files};
use paths::{detect_harness_within_base, resolve_edda_mcp_command};

use crate::catalog::{self as agent_catalog, Agent, Mcp, McpFormat};

/// A client with an installable MCP profile. A hooks-only adapter or a name
/// recognized on screen can't be selected by the agent installer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Harness {
    agent: &'static Agent,
    mcp: &'static Mcp,
}

impl Harness {
    fn all() -> impl Iterator<Item = Self> {
        agent_catalog::agents().iter().filter_map(|agent| {
            Some(Self {
                agent,
                mcp: agent.mcp.as_ref()?,
            })
        })
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::all().find(|h| h.agent.matches(name.trim()))
    }

    pub fn key(self) -> &'static str {
        &self.agent.key
    }

    pub fn label(self) -> &'static str {
        &self.agent.label
    }

    fn adapter(self) -> Option<Adapter> {
        Adapter::for_agent(self.agent)
    }

    fn mcp_managed_id(self) -> &'static str {
        &self.mcp.id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigStatus {
    Missing,
    Custom,
    Stale,
    Configured,
}

impl ConfigStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Custom => "custom",
            Self::Stale => "stale",
            Self::Configured => "configured",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessStatus {
    pub kind: Harness,
    pub paths: HarnessPaths,
    pub detected: bool,
    pub mcp_status: ConfigStatus,
    pub skill_status: ConfigStatus,
    pub hooks_status: Option<ConfigStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupOptions {
    pub mcp: bool,
    pub skill: bool,
    pub hooks: bool,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            mcp: true,
            skill: true,
            hooks: false,
        }
    }
}

impl Profile {
    fn inspect(
        &self,
        kind: Harness,
        command: mcp::Command<'_>,
        path_env: Option<&OsStr>,
    ) -> HarnessStatus {
        let paths = self.paths(kind);
        let base = self.base(kind);
        let allowed = |path: &Path| validate_path_within_base(base, path).is_ok();
        let detected = detect_harness_within_base(&paths, base, path_env);
        let mcp_status = if allowed(&paths.mcp_path) {
            mcp::status(kind, &paths.mcp_path, command)
        } else {
            ConfigStatus::Missing
        };
        let skill_status = if allowed(&paths.skill_path) {
            skill::status(&paths.skill_path)
        } else {
            ConfigStatus::Missing
        };
        let hooks_status = paths.hooks_path.as_ref().and_then(|path| {
            let adapter = kind.adapter()?;
            let status = if allowed(path) {
                adapter.hook_status(path)
            } else {
                HookStatus::Missing
            };
            Some(match status {
                HookStatus::Configured => ConfigStatus::Configured,
                HookStatus::Stale => ConfigStatus::Stale,
                HookStatus::Missing => ConfigStatus::Missing,
            })
        });
        HarnessStatus {
            kind,
            paths,
            detected,
            mcp_status,
            skill_status,
            hooks_status,
        }
    }

    fn scan(&self, command: mcp::Command<'_>, path: Option<&OsStr>) -> Vec<HarnessStatus> {
        Harness::all()
            .map(|kind| self.inspect(kind, command, path))
            .collect()
    }
}

pub fn scan_default_harnesses() -> Vec<HarnessStatus> {
    Profile::resolve(None, Default::default())
        .map(|p| p.scan(mcp::Command::Saved, std::env::var_os("PATH").as_deref()))
        .unwrap_or_default()
}

#[derive(Debug)]
pub struct HarnessOpOutcome {
    pub kind: Harness,
    pub mcp: bool,
    pub skill: bool,
    pub hooks: bool,
    pub preserved_skill: bool,
}

impl HarnessOpOutcome {
    fn any_modified(&self) -> bool {
        self.mcp || self.skill || self.hooks
    }
}

#[derive(Clone, Copy)]
enum Action<'a> {
    Install(mcp::Command<'a>),
    Uninstall,
}

impl Action<'_> {
    fn installing(self) -> bool {
        matches!(self, Self::Install(_))
    }
}

/// A single-mode --path can be outside the default profile, but not outside
/// an explicitly selected root. Always reject symlinks to other profiles.
fn validate_destination(base: Option<&Path>, path: &Path) -> Result<(), InstallError> {
    if let Some(base) = base {
        validate_path_within_base(base, path)?;
    } else {
        for component in path.ancestors() {
            validate_target_not_symlink(component)?;
        }
    }
    Ok(())
}

struct Operation<'a> {
    profile: &'a Profile,
    action: Action<'a>,
    options: SetupOptions,
    path: Option<&'a Path>,
    explicit_root: bool,
    consent: InstallConsent,
}

impl<'a> Operation<'a> {
    fn new(profile: &'a Profile, action: Action<'a>, options: SetupOptions) -> Self {
        Self {
            profile,
            action,
            options,
            path: None,
            explicit_root: false,
            consent: InstallConsent::allow_update(),
        }
    }

    fn destination<'b>(&'b self, default: &'b Path, base: &Path) -> Result<&'b Path, InstallError> {
        let path = self.path.unwrap_or(default);
        let base = (self.path.is_none() || self.explicit_root).then_some(base);
        validate_destination(base, path)?;
        Ok(path)
    }

    fn prepare(
        &self,
        kind: Harness,
        edits: &mut Vec<FileEdit>,
    ) -> Result<HarnessOpOutcome, InstallError> {
        let paths = self.profile.paths(kind);
        let base = self.profile.base(kind);
        let mut result = HarnessOpOutcome {
            kind,
            mcp: false,
            skill: false,
            hooks: false,
            preserved_skill: false,
        };
        let install = self.action.installing();
        if self.options.mcp {
            let path = self.destination(&paths.mcp_path, base)?;
            let command = match self.action {
                Action::Install(command) => command,
                Action::Uninstall => mcp::Command::Saved,
            };
            let pair = mcp::prepare(kind, path, install, command, &self.consent)?;
            result.mcp = pair.iter().any(FileEdit::modified);
            edits.extend(pair);
        }
        if self.options.skill {
            let path = self.destination(&paths.skill_path, base)?;
            let (edit, preserved) = skill::prepare(path, install, self.options.mcp, &self.consent)?;
            result.preserved_skill = preserved;
            result.skill = edit.modified();
            edits.push(edit);
        }
        if self.options.hooks
            && let Some(adapter) = kind.adapter()
            && let Some(path) = paths.hooks_path.as_deref()
        {
            let path = self.destination(path, base)?;
            let edit = adapter.prepare_hooks(path, install, &self.consent)?;
            result.hooks = edit.modified();
            edits.push(edit);
        }
        Ok(result)
    }

    /// Parse and validate every selected file, including the last profile,
    /// before creating any directories, temporary files or backups.
    fn apply(&self, kinds: &[Harness]) -> Result<Vec<HarnessOpOutcome>, InstallError> {
        let mut edits = Vec::new();
        let mut outcomes = Vec::with_capacity(kinds.len());
        for &kind in kinds {
            outcomes.push(self.prepare(kind, &mut edits)?);
        }
        commit_edits(edits)?;
        Ok(outcomes)
    }
}

pub fn apply_default_harnesses(
    kinds: &[Harness],
    install: bool,
) -> Result<Vec<HarnessOpOutcome>, InstallError> {
    let profile = Profile::resolve(None, Default::default())?;
    let action = if install {
        Action::Install(mcp::Command::Saved)
    } else {
        Action::Uninstall
    };
    Operation::new(&profile, action, SetupOptions::default()).apply(kinds)
}
