//! Filesystem mediation (`FsMediator`): canonical path resolution, symlink/junction
//! escape & loop defense, case-sensitivity normalization, TOCTOU-safe `openat`/`O_NOFOLLOW`
//! file access, and unoverridable protection of host config, audit, adapter, and secret paths.

mod files;
mod paths;
mod protected;

use files::{OpenMode, open_regular_file_no_follow};
use paths::{access_label, best_effort_canonicalize, is_host_mandatory_deny, resolve_components};
pub use paths::{normalize_path_key, path_starts_with};

use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::path::{Component, Path, PathBuf};

use edda_security_core::execution::ExecutionTarget;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_SYMLINK_DEPTH: usize = 16;

/// Requested filesystem operation evaluated by [`FsMediator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsAccessKind {
    Read,
    Write,
    Create,
    Delete,
    ListDir,
    Execute,
}

impl FsAccessKind {
    pub const fn is_mutating(self) -> bool {
        matches!(self, Self::Write | Self::Create | Self::Delete)
    }
}

/// Errors produced during filesystem path resolution, policy validation, or TOCTOU-safe opening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsMediationError {
    EmptyPath,
    InvalidComponent { path: String, reason: String },
    SymlinkLoop { path: String, max_depth: usize },
    SymlinkEscape { path: String, resolved: String },
    ProtectedHostPath { path: String, rule: String },
    OutsideAllowedRoots { path: String, resolved: String },
    ReadOnlyViolation { path: String },
    Io { path: String, message: String },
}

impl fmt::Display for FsMediationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPath => f.write_str("filesystem path is empty"),
            Self::InvalidComponent { path, reason } => {
                write!(f, "invalid path component in '{path}': {reason}")
            }
            Self::SymlinkLoop { path, max_depth } => {
                write!(
                    f,
                    "symlink loop detected resolving '{path}' (max depth {max_depth})"
                )
            }
            Self::SymlinkEscape { path, resolved } => {
                write!(
                    f,
                    "symlink escape blocked for '{path}' (resolved to '{resolved}')"
                )
            }
            Self::ProtectedHostPath { path, rule } => {
                write!(f, "protected host path '{path}' blocked by rule '{rule}'")
            }
            Self::OutsideAllowedRoots { path, resolved } => {
                write!(
                    f,
                    "path '{path}' resolved to '{resolved}' outside allowed workspace roots"
                )
            }
            Self::ReadOnlyViolation { path } => {
                write!(f, "mutating access denied on read-only path '{path}'")
            }
            Self::Io { path, message } => write!(f, "filesystem I/O error for '{path}': {message}"),
        }
    }
}

impl std::error::Error for FsMediationError {}

/// Policy configuration for [`FsMediator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsPolicyConfig {
    /// Allowed workspace/session roots. When empty, non-protected paths are permitted
    /// subject to `allow_workspace_writes` and protected-path rules.
    pub allowed_roots: Vec<PathBuf>,
    /// Roots permitted for read/list only (mutating operations denied).
    pub read_only_roots: Vec<PathBuf>,
    /// Host application config directories (e.g. `<config_dir>/<app_id>/`).
    pub host_config_dirs: Vec<PathBuf>,
    /// Host application data/audit/runtime directories (e.g. `audit/`, `plugin-data/`, runtime sockets).
    pub host_data_dirs: Vec<PathBuf>,
    /// Explicit directories protected against agent-initiated writes.
    pub agent_config_dirs: Vec<PathBuf>,
    /// Individual configuration files. Siblings in shared directories stay writable.
    #[serde(default)]
    pub protected_files: Vec<PathBuf>,
    /// Base directory for anchoring relative paths (defaults to process CWD when `None`).
    pub base_dir: Option<PathBuf>,
    /// Whether writes inside `allowed_roots` are permitted.
    pub allow_workspace_writes: bool,
    /// Whether symlinks whose final resolved path stays within `allowed_roots` are allowed.
    pub follow_symlinks_within_roots: bool,
    /// Maximum symlink expansion depth before declaring a symlink loop.
    pub max_symlink_depth: usize,
    /// Whether path & pattern matching uses case-insensitive normalization
    /// (defaults to `true` on Windows/macOS, `false` on Linux).
    pub case_insensitive: bool,
}

impl Default for FsPolicyConfig {
    fn default() -> Self {
        Self {
            allowed_roots: Vec::new(),
            read_only_roots: Vec::new(),
            host_config_dirs: Vec::new(),
            host_data_dirs: Vec::new(),
            agent_config_dirs: Vec::new(),
            protected_files: Vec::new(),
            base_dir: None,
            allow_workspace_writes: true,
            follow_symlinks_within_roots: true,
            max_symlink_depth: DEFAULT_MAX_SYMLINK_DEPTH,
            case_insensitive: cfg!(any(windows, target_os = "macos")),
        }
    }
}

/// Canonical resolution metadata produced by [`FsMediator::resolve_path`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsResolution {
    pub requested: PathBuf,
    pub canonical: PathBuf,
    pub normalized_key: String,
    pub existed: bool,
    pub traversed_symlinks: usize,
    pub within_allowed_roots: bool,
    pub within_read_only_roots: bool,
    pub protected_rule: Option<String>,
}

/// Outcome of evaluating a filesystem access request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum FsMediationDecision {
    Allowed {
        resolution: FsResolution,
    },
    RequiresConfirmation {
        resolution: FsResolution,
        reason: String,
    },
    Denied {
        resolution: Option<FsResolution>,
        reason: String,
        host_mandatory: bool,
    },
}

impl FsMediationDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied { .. })
    }
}

/// Host-agnostic filesystem mediator enforcing canonicalization, symlink defense,
/// case-sensitivity normalization, TOCTOU-safe opens, and host/secret path protection.
#[derive(Debug, Clone)]
pub struct FsMediator {
    config: FsPolicyConfig,
    canonical_allowed_roots: Vec<PathBuf>,
    canonical_read_only_roots: Vec<PathBuf>,
    canonical_host_config_dirs: Vec<PathBuf>,
    canonical_host_data_dirs: Vec<PathBuf>,
    canonical_agent_config_dirs: Vec<PathBuf>,
    protected_file_keys: HashSet<String>,
}

impl FsMediator {
    /// Creates a new [`FsMediator`], pre-canonicalizing configured root and protected directories.
    pub fn new(config: FsPolicyConfig) -> Self {
        let base = config
            .base_dir
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));
        let max_depth = config.max_symlink_depth.max(1);

        let canonical_allowed_roots = config
            .allowed_roots
            .iter()
            .map(|p| best_effort_canonicalize(p, &base, max_depth))
            .collect();
        let canonical_read_only_roots = config
            .read_only_roots
            .iter()
            .map(|p| best_effort_canonicalize(p, &base, max_depth))
            .collect();
        let canonical_host_config_dirs = config
            .host_config_dirs
            .iter()
            .map(|p| best_effort_canonicalize(p, &base, max_depth))
            .collect();
        let canonical_host_data_dirs = config
            .host_data_dirs
            .iter()
            .map(|p| best_effort_canonicalize(p, &base, max_depth))
            .collect();
        let canonical_agent_config_dirs = config
            .agent_config_dirs
            .iter()
            .map(|p| best_effort_canonicalize(p, &base, max_depth))
            .collect();

        let mut protected_file_keys = HashSet::new();
        for path in &config.protected_files {
            // Keep the configured name if a link is replaced after policy loading.
            let configured = base.join(path);
            let resolved = best_effort_canonicalize(path, &base, max_depth);
            for name in [&configured, &resolved] {
                protected_file_keys.insert(normalize_path_key(name, config.case_insensitive));
            }
        }

        Self {
            config,
            protected_file_keys,
            canonical_allowed_roots,
            canonical_read_only_roots,
            canonical_host_config_dirs,
            canonical_host_data_dirs,
            canonical_agent_config_dirs,
        }
    }

    /// Convenience constructor isolating host config/data/runtime dirs and allowed workspace roots.
    pub fn from_host_dirs(
        host_config_dir: PathBuf,
        host_data_dir: PathBuf,
        host_runtime_dir: PathBuf,
        allowed_roots: Vec<PathBuf>,
    ) -> Self {
        Self::new(FsPolicyConfig {
            allowed_roots,
            host_config_dirs: vec![host_config_dir],
            host_data_dirs: vec![host_data_dir, host_runtime_dir],
            ..FsPolicyConfig::default()
        })
    }

    pub fn config(&self) -> &FsPolicyConfig {
        &self.config
    }

    /// Resolves `path` component-by-component with bounded symlink expansion, detecting loops
    /// and normalizing case when configured.
    pub fn resolve_path(&self, path: &Path) -> Result<FsResolution, FsMediationError> {
        let raw_str = path.to_string_lossy();
        if path.as_os_str().is_empty() {
            return Err(FsMediationError::EmptyPath);
        }
        if raw_str.contains('\0') {
            return Err(FsMediationError::InvalidComponent {
                path: raw_str.into_owned(),
                reason: "embedded NUL byte".to_owned(),
            });
        }

        let base = self
            .config
            .base_dir
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .ok_or_else(|| FsMediationError::Io {
                path: raw_str.into_owned(),
                message: "unable to determine working directory".to_owned(),
            })?;

        let max_depth = self.config.max_symlink_depth.max(1);
        let (canonical, traversed_symlinks) = resolve_components(
            path,
            &base,
            max_depth,
            self.config.follow_symlinks_within_roots,
        )?;

        let existed = std::fs::symlink_metadata(&canonical).is_ok();
        let normalized_key = normalize_path_key(&canonical, self.config.case_insensitive);

        let within_allowed_roots = self
            .canonical_allowed_roots
            .iter()
            .any(|root| path_starts_with(&canonical, root, self.config.case_insensitive));
        let within_read_only_roots = self
            .canonical_read_only_roots
            .iter()
            .any(|root| path_starts_with(&canonical, root, self.config.case_insensitive));

        // Preserve more restrictive secret rules (which can also deny reads).
        let protected_rule = self.classify_protected_rule(&canonical).or_else(|| {
            let protected = self.protected_file_keys.contains(&normalized_key)
                || (traversed_symlinks > 0
                    && !self.protected_file_keys.is_empty()
                    && self.protected_file_keys.contains(&normalize_path_key(
                        &base.join(path),
                        self.config.case_insensitive,
                    )));
            protected.then(|| "protected_config_file".to_owned())
        });

        Ok(FsResolution {
            requested: path.to_path_buf(),
            canonical,
            normalized_key,
            existed,
            traversed_symlinks,
            within_allowed_roots,
            within_read_only_roots,
            protected_rule,
        })
    }

    /// Evaluates `access` against `path`, enforcing protected host/agent/secret rules,
    /// symlink/junction escape rules, and allowed/read-only workspace boundaries.
    pub fn check_access(
        &self,
        path: &Path,
        access: FsAccessKind,
    ) -> Result<FsMediationDecision, FsMediationError> {
        let resolution = self.resolve_path(path)?;

        // 1. HostMandatory unoverridable protection for host config, audit, plugin-data,
        //    runtime sockets, agent config dirs, and secret/credential files.
        if let Some(rule) = &resolution.protected_rule {
            if is_host_mandatory_deny(rule, access) {
                return Ok(FsMediationDecision::Denied {
                    reason: format!(
                        "Access '{}' to '{}' blocked by HostMandatory rule '{}'",
                        access_label(access),
                        resolution.canonical.display(),
                        rule
                    ),
                    resolution: Some(resolution),
                    host_mandatory: true,
                });
            }
            return Ok(FsMediationDecision::RequiresConfirmation {
                reason: format!(
                    "Sensitive path '{}' matched rule '{}'",
                    resolution.canonical.display(),
                    rule
                ),
                resolution,
            });
        }

        // 2. Enforce allowed_roots / read_only_roots.
        let has_root_restrictions =
            !self.canonical_allowed_roots.is_empty() || !self.canonical_read_only_roots.is_empty();

        if has_root_restrictions && !resolution.within_allowed_roots {
            if resolution.within_read_only_roots {
                if access.is_mutating() {
                    return Ok(FsMediationDecision::Denied {
                        reason: format!(
                            "Mutating access denied inside read-only root '{}'",
                            resolution.canonical.display()
                        ),
                        resolution: Some(resolution),
                        host_mandatory: false,
                    });
                }
                return Ok(FsMediationDecision::Allowed { resolution });
            }

            if resolution.traversed_symlinks > 0 {
                return Err(FsMediationError::SymlinkEscape {
                    path: path.display().to_string(),
                    resolved: resolution.canonical.display().to_string(),
                });
            }

            return Ok(FsMediationDecision::Denied {
                reason: format!(
                    "Path '{}' resolved to '{}' outside allowed roots",
                    path.display(),
                    resolution.canonical.display()
                ),
                resolution: Some(resolution),
                host_mandatory: false,
            });
        }

        // 3. Read-only root check even when path is also under a broader allowed root.
        if access.is_mutating() && resolution.within_read_only_roots {
            return Ok(FsMediationDecision::Denied {
                reason: format!(
                    "Mutating access denied on read-only path '{}'",
                    resolution.canonical.display()
                ),
                resolution: Some(resolution),
                host_mandatory: false,
            });
        }

        // 4. Workspace write toggle.
        if access.is_mutating() && !self.config.allow_workspace_writes {
            return Ok(FsMediationDecision::Denied {
                reason: format!(
                    "Workspace writes disabled by sandbox policy for '{}'",
                    resolution.canonical.display()
                ),
                resolution: Some(resolution),
                host_mandatory: false,
            });
        }

        Ok(FsMediationDecision::Allowed { resolution })
    }

    /// Converts `path` into a normalized `ExecutionTarget::FilePath`, including its canonical
    /// resolution when safe resolution succeeds.
    pub fn to_execution_target(&self, path: &Path) -> ExecutionTarget {
        let resolved = self
            .resolve_path(path)
            .ok()
            .map(|r| r.canonical.display().to_string());
        ExecutionTarget::FilePath {
            path: path.display().to_string(),
            resolved,
        }
    }

    /// TOCTOU-safe read open.
    ///
    /// On Unix, walks the verified canonical path component-by-component using `openat`
    /// with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` and opens the leaf with `O_NOFOLLOW`,
    /// rejecting any symlink swapped in after resolution (`ELOOP`).
    pub fn open_read_safe(&self, path: &Path) -> Result<File, FsMediationError> {
        let resolution = self.require_allowed(path, FsAccessKind::Read)?;
        open_regular_file_no_follow(&resolution.canonical, OpenMode::Read)
    }

    /// TOCTOU-safe write/create open.
    ///
    /// On Unix, opens the verified parent directory with `O_DIRECTORY | O_NOFOLLOW` and
    /// opens/creates the leaf file with `O_NOFOLLOW | O_CLOEXEC` (`0600` mode on create).
    pub fn open_write_safe(
        &self,
        path: &Path,
        create: bool,
        truncate: bool,
    ) -> Result<File, FsMediationError> {
        let access = if create {
            FsAccessKind::Create
        } else {
            FsAccessKind::Write
        };
        let resolution = self.require_allowed(path, access)?;
        open_regular_file_no_follow(&resolution.canonical, OpenMode::Write { create, truncate })
    }

    fn require_allowed(
        &self,
        path: &Path,
        access: FsAccessKind,
    ) -> Result<FsResolution, FsMediationError> {
        match self.check_access(path, access)? {
            FsMediationDecision::Allowed { resolution } => Ok(resolution),
            FsMediationDecision::RequiresConfirmation { resolution, reason } => {
                Err(FsMediationError::ProtectedHostPath {
                    path: resolution.canonical.display().to_string(),
                    rule: reason,
                })
            }
            FsMediationDecision::Denied {
                resolution,
                reason,
                host_mandatory,
            } => {
                let target_str = resolution
                    .as_ref()
                    .map(|r| r.canonical.display().to_string())
                    .unwrap_or_else(|| path.display().to_string());
                if host_mandatory {
                    Err(FsMediationError::ProtectedHostPath {
                        path: target_str,
                        rule: reason,
                    })
                } else if resolution
                    .as_ref()
                    .is_some_and(|r| r.within_read_only_roots)
                {
                    Err(FsMediationError::ReadOnlyViolation { path: target_str })
                } else {
                    Err(FsMediationError::OutsideAllowedRoots {
                        path: path.display().to_string(),
                        resolved: target_str,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
