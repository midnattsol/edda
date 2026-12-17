//! Filesystem mediation (`FsMediator`): canonical path resolution, symlink/junction
//! escape & loop defense, case-sensitivity normalization, TOCTOU-safe `openat`/`O_NOFOLLOW`
//! file access, and unoverridable protection of host config, audit, adapter, and secret paths.

use std::collections::VecDeque;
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
    /// Agent configuration directories (e.g. `~/.claude`, `~/.codex`, `~/.gemini`).
    pub agent_config_dirs: Vec<PathBuf>,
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

        Self {
            config,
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

        let protected_rule = self.classify_protected_rule(&canonical);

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

    fn classify_protected_rule(&self, canonical: &Path) -> Option<String> {
        let ci = self.config.case_insensitive;

        // 1. Check specific secret directories, VCS/agent control files, and secret/host
        //    config filenames BEFORE general directory rules so reading `consents.toml`,
        //    `config.toml`, or secret files inside a host config dir is always `HostMandatory` denied.
        let components: Vec<String> = canonical
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => {
                    let text = s.to_string_lossy();
                    if ci {
                        Some(text.to_ascii_lowercase())
                    } else {
                        Some(text.into_owned())
                    }
                }
                _ => None,
            })
            .collect();

        for (idx, comp) in components.iter().enumerate() {
            let lower = comp.to_ascii_lowercase();
            if lower == ".ssh" || lower == ".aws" || lower == ".gnupg" {
                return Some(format!("secret_dir:{lower}"));
            }
            if lower == ".git"
                && let Some(next) = components.get(idx + 1)
            {
                let next_lower = next.to_ascii_lowercase();
                if next_lower == "hooks" || next_lower == "config" {
                    return Some(format!("git_control:{next_lower}"));
                }
            }
            if matches!(lower.as_str(), ".claude" | ".codex" | ".gemini")
                && let Some(next) = components.get(idx + 1)
            {
                let next_lower = next.to_ascii_lowercase();
                if matches!(
                    next_lower.as_str(),
                    "settings.json" | "settings.local.json" | "hooks.json" | "config.toml"
                ) {
                    return Some(format!("agent_config_file:{lower}/{next_lower}"));
                }
            }
        }

        if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
            let lower = file_name.to_ascii_lowercase();
            if lower == ".env"
                || lower.starts_with(".env.")
                || lower.ends_with(".pem")
                || lower.ends_with(".key")
                || lower.ends_with(".p12")
                || lower.ends_with(".pfx")
                || matches!(
                    lower.as_str(),
                    "id_rsa"
                        | "id_ed25519"
                        | "id_ecdsa"
                        | "consents.toml"
                        | "policy_overrides.toml"
                        | "plugin_settings.toml"
                        | "credentials"
                        | ".netrc"
                        | ".npmrc"
                )
            {
                return Some(format!("secret_or_host_file:{lower}"));
            }
        }

        // 2. Host config directory files (`config.toml`, etc.) and general host/agent dirs.
        for dir in &self.canonical_host_config_dirs {
            if path_starts_with(canonical, dir, ci) {
                if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
                    let lower = file_name.to_ascii_lowercase();
                    if lower == "config.toml"
                        || lower.ends_with(".toml")
                        || lower.ends_with(".json")
                    {
                        return Some(format!("secret_or_host_file:{lower}"));
                    }
                }
                return Some("host_config_dir".to_owned());
            }
        }
        for dir in &self.canonical_host_data_dirs {
            if path_starts_with(canonical, dir, ci) {
                return Some("host_data_dir".to_owned());
            }
        }
        for dir in &self.canonical_agent_config_dirs {
            if path_starts_with(canonical, dir, ci) {
                return Some("agent_config_dir".to_owned());
            }
        }

        None
    }
}

fn is_host_mandatory_deny(rule: &str, access: FsAccessKind) -> bool {
    if rule == "host_config_dir" || rule == "host_data_dir" || rule == "agent_config_dir" {
        return access.is_mutating();
    }
    if rule.starts_with("agent_config_file:") {
        return access.is_mutating();
    }
    if rule.starts_with("git_control:") {
        return access.is_mutating();
    }
    if rule.starts_with("secret_dir:") || rule.starts_with("secret_or_host_file:") {
        return true;
    }
    access.is_mutating()
}

fn access_label(access: FsAccessKind) -> &'static str {
    match access {
        FsAccessKind::Read => "read",
        FsAccessKind::Write => "write",
        FsAccessKind::Create => "create",
        FsAccessKind::Delete => "delete",
        FsAccessKind::ListDir => "list_dir",
        FsAccessKind::Execute => "execute",
    }
}

fn best_effort_canonicalize(path: &Path, base: &Path, max_depth: usize) -> PathBuf {
    resolve_components(path, base, max_depth, true)
        .map(|(p, _)| p)
        .unwrap_or_else(|_| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                base.join(path)
            }
        })
}

fn resolve_components(
    path: &Path,
    base: &Path,
    max_depth: usize,
    follow_symlinks: bool,
) -> Result<(PathBuf, usize), FsMediationError> {
    let mut owned_buffers: Vec<PathBuf> = Vec::new();
    let mut current = PathBuf::new();

    // Expand relative path against `base` first.
    let initial = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    owned_buffers.push(initial);

    // Maintain an owned queue of OsStrings / lexical tokens so symlink targets can be prepended.
    let mut tokens: VecDeque<PathToken> = VecDeque::new();
    for comp in owned_buffers[0].components() {
        tokens.push_back(token_from_component(comp));
    }

    let mut traversed_symlinks = 0usize;
    while let Some(tok) = tokens.pop_front() {
        match tok {
            PathToken::Prefix(p) => {
                current.push(p);
            }
            PathToken::Root => {
                if current.as_os_str().is_empty() || !current.has_root() {
                    current.push(std::path::MAIN_SEPARATOR_STR);
                } else {
                    // On Windows with drive prefix `C:`, push `\`.
                    current.push(std::path::MAIN_SEPARATOR_STR);
                }
            }
            PathToken::CurDir => {}
            PathToken::ParentDir => {
                pop_above_root(&mut current);
            }
            PathToken::Normal(seg) => {
                let candidate = current.join(&seg);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if !follow_symlinks {
                            return Err(FsMediationError::SymlinkEscape {
                                path: path.display().to_string(),
                                resolved: candidate.display().to_string(),
                            });
                        }
                        traversed_symlinks += 1;
                        if traversed_symlinks > max_depth {
                            return Err(FsMediationError::SymlinkLoop {
                                path: path.display().to_string(),
                                max_depth,
                            });
                        }
                        let target =
                            std::fs::read_link(&candidate).map_err(|e| FsMediationError::Io {
                                path: candidate.display().to_string(),
                                message: format!("read_link failed: {e}"),
                            })?;
                        if target.is_absolute() {
                            current.clear();
                        }
                        let mut target_tokens: Vec<PathToken> =
                            target.components().map(token_from_component).collect();
                        while let Some(t) = target_tokens.pop() {
                            tokens.push_front(t);
                        }
                    }
                    Ok(_) | Err(_) => {
                        current = candidate;
                    }
                }
            }
        }
    }

    if current.as_os_str().is_empty() {
        current.push(std::path::MAIN_SEPARATOR_STR);
    }

    // Cross-check the deepest existing ancestor via std::fs::canonicalize for mount/prefix normalization.
    if let Ok(canon) = std::fs::canonicalize(&current) {
        return Ok((strip_windows_verbatim(canon), traversed_symlinks));
    }

    Ok((strip_windows_verbatim(current), traversed_symlinks))
}

#[derive(Debug, Clone)]
enum PathToken {
    Prefix(OsString),
    Root,
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn token_from_component(comp: Component<'_>) -> PathToken {
    match comp {
        Component::Prefix(p) => PathToken::Prefix(p.as_os_str().to_os_string()),
        Component::RootDir => PathToken::Root,
        Component::CurDir => PathToken::CurDir,
        Component::ParentDir => PathToken::ParentDir,
        Component::Normal(s) => PathToken::Normal(s.to_os_string()),
    }
}

fn pop_above_root(current: &mut PathBuf) {
    let is_at_root = current
        .components()
        .all(|c| matches!(c, Component::Prefix(_) | Component::RootDir));
    if !is_at_root {
        current.pop();
    }
}

fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

/// Normalizes `path` for deterministic comparison (separators and optional case folding).
pub fn normalize_path_key(path: &Path, case_insensitive: bool) -> String {
    let cleaned = strip_windows_verbatim(path.to_path_buf());
    let mut s = cleaned.to_string_lossy().replace('\\', "/");
    if case_insensitive {
        s = s.to_ascii_lowercase();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

/// Component-boundary-safe prefix check supporting case-insensitive matching.
pub fn path_starts_with(child: &Path, parent: &Path, case_insensitive: bool) -> bool {
    let mut c_iter = child.components();
    let mut p_iter = parent.components();
    loop {
        match (p_iter.next(), c_iter.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(p), Some(c)) => {
                if !components_equal(p, c, case_insensitive) {
                    return false;
                }
            }
        }
    }
}

fn components_equal(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(sa), Component::Normal(sb)) => {
            if case_insensitive {
                sa.to_string_lossy()
                    .eq_ignore_ascii_case(&sb.to_string_lossy())
            } else {
                sa == sb
            }
        }
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            if case_insensitive {
                pa.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&pb.as_os_str().to_string_lossy())
            } else {
                pa == pb
            }
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
enum OpenMode {
    Read,
    Write { create: bool, truncate: bool },
}

#[cfg(unix)]
fn open_regular_file_no_follow(canonical: &Path, mode: OpenMode) -> Result<File, FsMediationError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{FromRawFd, RawFd};

    struct OwnedFd(RawFd);
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an open file descriptor owned exclusively by `OwnedFd`.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    let parent = canonical
        .parent()
        .ok_or_else(|| FsMediationError::InvalidComponent {
            path: canonical.display().to_string(),
            reason: "path has no parent directory".to_owned(),
        })?;
    let leaf = canonical
        .file_name()
        .ok_or_else(|| FsMediationError::InvalidComponent {
            path: canonical.display().to_string(),
            reason: "path has no file name".to_owned(),
        })?;

    let root_c = CString::new("/").map_err(|_| FsMediationError::InvalidComponent {
        path: canonical.display().to_string(),
        reason: "invalid root".to_owned(),
    })?;
    // SAFETY: `root_c` is a valid NUL-terminated static path string `"/"`.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(FsMediationError::Io {
            path: canonical.display().to_string(),
            message: format!("open root '/': {}", std::io::Error::last_os_error()),
        });
    }
    let mut dir_fd = OwnedFd(root_fd);

    for comp in parent.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        let seg_c =
            CString::new(seg.as_bytes()).map_err(|_| FsMediationError::InvalidComponent {
                path: canonical.display().to_string(),
                reason: "embedded NUL byte in directory segment".to_owned(),
            })?;
        // SAFETY: `dir_fd.0` is an open directory FD and `seg_c` is NUL-terminated.
        // `O_NOFOLLOW | O_DIRECTORY` ensures any symlink swapped into place fails with `ELOOP`.
        let next_fd = unsafe {
            libc::openat(
                dir_fd.0,
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(FsMediationError::SymlinkEscape {
                    path: canonical.display().to_string(),
                    resolved: format!("TOCTOU symlink at segment '{}'", seg.to_string_lossy()),
                });
            }
            return Err(FsMediationError::Io {
                path: canonical.display().to_string(),
                message: format!("openat '{}': {err}", seg.to_string_lossy()),
            });
        }
        dir_fd = OwnedFd(next_fd);
    }

    let leaf_c = CString::new(leaf.as_bytes()).map_err(|_| FsMediationError::InvalidComponent {
        path: canonical.display().to_string(),
        reason: "embedded NUL byte in file name".to_owned(),
    })?;

    let (flags, perm) = match mode {
        OpenMode::Read => (
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0,
        ),
        OpenMode::Write { create, truncate } => {
            let mut f = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
            if create {
                f |= libc::O_CREAT;
            }
            if truncate {
                f |= libc::O_TRUNC;
            }
            (f, 0o600)
        }
    };

    // SAFETY: `dir_fd.0` is an open directory FD verified without symlinks, and `leaf_c` is NUL-terminated.
    let raw_file_fd = unsafe { libc::openat(dir_fd.0, leaf_c.as_ptr(), flags, perm) };
    if raw_file_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(FsMediationError::SymlinkEscape {
                path: canonical.display().to_string(),
                resolved: "TOCTOU symlink at target file".to_owned(),
            });
        }
        if err.raw_os_error() == Some(libc::ENXIO) {
            return Err(FsMediationError::InvalidComponent {
                path: canonical.display().to_string(),
                reason: "target is a non-regular file (FIFO/device ENXIO)".to_owned(),
            });
        }
        return Err(FsMediationError::Io {
            path: canonical.display().to_string(),
            message: format!("openat target: {err}"),
        });
    }
    let owned_file = OwnedFd(raw_file_fd);

    // Verify opened FD is a regular file (never a FIFO, socket, or device node).
    // SAFETY: `owned_file.0` is a valid open file descriptor.
    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `owned_file.0` is valid and `stat_buf` is properly aligned writable storage.
    if unsafe { libc::fstat(owned_file.0, &raw mut stat_buf) } != 0 {
        return Err(FsMediationError::Io {
            path: canonical.display().to_string(),
            message: format!("fstat failed: {}", std::io::Error::last_os_error()),
        });
    }
    if (stat_buf.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(FsMediationError::InvalidComponent {
            path: canonical.display().to_string(),
            reason: "target is not a regular file".to_owned(),
        });
    }

    // Clear `O_NONBLOCK` now that `fstat` confirmed a regular file.
    // SAFETY: `owned_file.0` is a valid regular-file descriptor.
    let cur_flags = unsafe { libc::fcntl(owned_file.0, libc::F_GETFL) };
    if cur_flags >= 0 && (cur_flags & libc::O_NONBLOCK) != 0 {
        // SAFETY: Clears `O_NONBLOCK` on `owned_file.0`.
        let _ = unsafe { libc::fcntl(owned_file.0, libc::F_SETFL, cur_flags & !libc::O_NONBLOCK) };
    }

    let fd = owned_file.0;
    std::mem::forget(owned_file);
    // SAFETY: `fd` is an open, verified regular-file descriptor transferred into `File`.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(not(unix))]
fn open_regular_file_no_follow(canonical: &Path, mode: OpenMode) -> Result<File, FsMediationError> {
    if let Ok(meta) = std::fs::symlink_metadata(canonical)
        && meta.file_type().is_symlink()
    {
        return Err(FsMediationError::SymlinkEscape {
            path: canonical.display().to_string(),
            resolved: "target is a symlink or reparse point".to_owned(),
        });
    }

    let mut opts = OpenOptions::new();
    match mode {
        OpenMode::Read => {
            opts.read(true);
        }
        OpenMode::Write { create, truncate } => {
            opts.write(true).create(create).truncate(truncate);
        }
    }
    opts.open(canonical).map_err(|e| FsMediationError::Io {
        path: canonical.display().to_string(),
        message: format!("open failed: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-fs-mediation-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn protects_host_config_data_agent_and_secret_paths() {
        let root = fresh_temp_dir("protected");
        let ws = root.join("workspace");
        let host_cfg = root.join("host-config");
        let host_data = root.join("host-data");
        let agent_cfg = root.join("home").join(".claude");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&host_cfg).unwrap();
        std::fs::create_dir_all(&host_data).unwrap();
        std::fs::create_dir_all(&agent_cfg).unwrap();

        let mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![ws.clone()],
            host_config_dirs: vec![host_cfg.clone()],
            host_data_dirs: vec![host_data.clone()],
            agent_config_dirs: vec![agent_cfg.clone()],
            ..FsPolicyConfig::default()
        });

        // Workspace file is allowed.
        let ok_file = ws.join("src").join("main.rs");
        assert!(
            mediator
                .check_access(&ok_file, FsAccessKind::Write)
                .unwrap()
                .is_allowed()
        );

        // Host config / audit / agent config mutations are HostMandatory Denied.
        for target in [
            host_cfg.join("consents.toml"),
            host_data.join("audit").join("audit.ndjson"),
            agent_cfg.join("settings.json"),
        ] {
            let dec = mediator.check_access(&target, FsAccessKind::Write).unwrap();
            assert!(
                matches!(
                    dec,
                    FsMediationDecision::Denied {
                        host_mandatory: true,
                        ..
                    }
                ),
                "expected HostMandatory deny for {}: {dec:?}",
                target.display()
            );
        }

        // Host config files (`consents.toml`, `config.toml`) are HostMandatory Denied even on Read.
        for sensitive_read in [
            host_cfg.join("consents.toml"),
            host_cfg.join("config.toml"),
            host_cfg.join("policy_overrides.toml"),
        ] {
            let dec = mediator
                .check_access(&sensitive_read, FsAccessKind::Read)
                .unwrap();
            assert!(
                matches!(
                    dec,
                    FsMediationDecision::Denied {
                        host_mandatory: true,
                        ..
                    }
                ),
                "expected HostMandatory deny on reading {}: {dec:?}",
                sensitive_read.display()
            );
        }

        // Secret files (.env, .pem, .ssh/id_ed25519) are blocked even inside workspace.
        for secret in [
            ws.join(".env"),
            ws.join(".env.production"),
            ws.join("keys").join("server.pem"),
            ws.join(".ssh").join("id_ed25519"),
        ] {
            let dec = mediator.check_access(&secret, FsAccessKind::Read).unwrap();
            assert!(
                matches!(
                    dec,
                    FsMediationDecision::Denied {
                        host_mandatory: true,
                        ..
                    }
                ),
                "expected HostMandatory deny for secret {}: {dec:?}",
                secret.display()
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn case_insensitive_matching_blocks_mixed_case_bypass() {
        let root = fresh_temp_dir("case-norm");
        let ws = root.join("Workspace");
        std::fs::create_dir_all(&ws).unwrap();

        let mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![ws.clone()],
            case_insensitive: true,
            ..FsPolicyConfig::default()
        });

        let git_hook = ws.join(".GIT").join("Hooks").join("pre-commit");
        let dec = mediator
            .check_access(&git_hook, FsAccessKind::Write)
            .unwrap();
        assert!(dec.is_denied());

        let env_upper = ws.join(".ENV");
        let dec_env = mediator
            .check_access(&env_upper, FsAccessKind::Read)
            .unwrap();
        assert!(dec_env.is_denied());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn detects_symlink_escapes_and_symlink_loops_and_toctou_safe_opens() {
        use std::io::{Read, Write};
        use std::os::unix::fs::symlink;

        let root = fresh_temp_dir("symlinks");
        let ws = root.join("ws");
        let outside = root.join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"outside-data").unwrap();
        std::fs::write(ws.join("inside.txt"), b"inside-data").unwrap();

        let escape_link = ws.join("escape");
        symlink(&outside, &escape_link).unwrap();

        let loop_a = ws.join("loop_a");
        let loop_b = ws.join("loop_b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();

        let mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![ws.clone()],
            max_symlink_depth: 8,
            ..FsPolicyConfig::default()
        });

        // 1. Symlink escape outside workspace fails with SymlinkEscape.
        let escape_err = mediator
            .check_access(&escape_link.join("secret.txt"), FsAccessKind::Read)
            .unwrap_err();
        assert!(matches!(escape_err, FsMediationError::SymlinkEscape { .. }));

        // 2. Symlink loop fails cleanly with SymlinkLoop.
        let loop_err = mediator
            .check_access(&loop_a, FsAccessKind::Read)
            .unwrap_err();
        assert!(matches!(loop_err, FsMediationError::SymlinkLoop { .. }));

        // 3. Traversal `..` out of workspace is denied.
        let traversal = mediator
            .check_access(
                &ws.join("..").join("outside").join("secret.txt"),
                FsAccessKind::Read,
            )
            .unwrap();
        assert!(traversal.is_denied());

        // 4. TOCTOU-safe open_read_safe / open_write_safe work on legitimate workspace files.
        let target = ws.join("safe.txt");
        {
            let mut f = mediator.open_write_safe(&target, true, true).unwrap();
            f.write_all(b"hello-safe").unwrap();
        }
        {
            let mut f = mediator.open_read_safe(&target).unwrap();
            let mut buf = String::new();
            f.read_to_string(&mut buf).unwrap();
            assert_eq!(buf, "hello-safe");
        }

        // 5. `open_regular_file_no_follow` rejects symlinked leaf even directly.
        let leaf_link = ws.join("leaf_link");
        symlink(ws.join("inside.txt"), &leaf_link).unwrap();
        let nofollow_err = open_regular_file_no_follow(&leaf_link, OpenMode::Read).unwrap_err();
        assert!(matches!(
            nofollow_err,
            FsMediationError::SymlinkEscape { .. }
        ));

        // 6. Opening a FIFO (`mkfifo`) via `open_read_safe` or `open_write_safe` MUST NOT block
        //    and MUST fail immediately as non-regular.
        let fifo_path = ws.join("named.pipe");
        let fifo_c = std::ffi::CString::new(fifo_path.as_os_str().to_str().unwrap()).unwrap();
        // SAFETY: Valid NUL-terminated path and mode 0o600.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let t0 = std::time::Instant::now();
        let fifo_err = mediator.open_read_safe(&fifo_path).unwrap_err();
        assert!(matches!(
            fifo_err,
            FsMediationError::InvalidComponent { .. }
        ));
        let fifo_write_err = mediator
            .open_write_safe(&fifo_path, false, false)
            .unwrap_err();
        assert!(matches!(
            fifo_write_err,
            FsMediationError::InvalidComponent { .. }
        ));
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(200),
            "FIFO open checks must return immediately without blocking"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
