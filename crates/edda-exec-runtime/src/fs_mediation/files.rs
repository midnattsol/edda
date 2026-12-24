use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) enum OpenMode {
    Read,
    Write { create: bool, truncate: bool },
}

#[cfg(unix)]
pub(super) fn open_regular_file_no_follow(
    canonical: &Path,
    mode: OpenMode,
) -> Result<File, FsMediationError> {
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
pub(super) fn open_regular_file_no_follow(
    canonical: &Path,
    mode: OpenMode,
) -> Result<File, FsMediationError> {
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
