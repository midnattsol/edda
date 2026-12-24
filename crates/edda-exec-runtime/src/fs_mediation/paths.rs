use super::*;

pub(super) fn is_host_mandatory_deny(rule: &str, access: FsAccessKind) -> bool {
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

pub(super) fn access_label(access: FsAccessKind) -> &'static str {
    match access {
        FsAccessKind::Read => "read",
        FsAccessKind::Write => "write",
        FsAccessKind::Create => "create",
        FsAccessKind::Delete => "delete",
        FsAccessKind::ListDir => "list_dir",
        FsAccessKind::Execute => "execute",
    }
}

pub(super) fn best_effort_canonicalize(path: &Path, base: &Path, max_depth: usize) -> PathBuf {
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

pub(super) fn resolve_components(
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
