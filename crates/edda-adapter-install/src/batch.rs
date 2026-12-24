//! Prepare a set of related config edits before publishing any of them.
//! Each replacement is atomic. If a later publication fails, undo earlier ones
//! in reverse order. A process crash between renames is not a group transaction.

use crate::{AtomicInstallResult, FileError, canonicalize_deepest_existing};
use std::collections::HashSet;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn io_error(action: &str, path: &Path, err: io::Error) -> FileError {
    FileError::Io(format!("{action} {}: {err}", path.display()))
}

fn read_file(path: &Path) -> Result<Option<Vec<u8>>, FileError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(FileError::UnsafeTargetPath(format!(
            "expected a regular file at {}",
            path.display()
        ))),
        Ok(_) => fs::read(path)
            .map(Some)
            .map_err(|e| io_error("read", path, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_error("inspect", path, e)),
    }
}

/// A snapshot and its intended replacement. Reading and editing never writes to disk.
#[derive(Debug)]
pub struct FileEdit {
    path: PathBuf,
    destination: PathBuf,
    original: Option<Vec<u8>>,
    desired: Option<Vec<u8>>,
    keep_backup: bool,
}

impl FileEdit {
    pub fn read(path: &Path) -> Result<Self, FileError> {
        let original = read_file(path)?;
        Ok(Self {
            path: path.to_owned(),
            destination: canonicalize_deepest_existing(path)?,
            desired: original.clone(),
            original,
            keep_backup: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn original(&self) -> Option<&[u8]> {
        self.original.as_deref()
    }

    pub fn replace(&mut self, data: Vec<u8>) {
        self.desired = Some(data);
    }

    pub fn remove(&mut self) {
        self.desired = None;
    }

    /// Keep a rollback copy only until commit, for installer-owned metadata.
    pub fn temporary_backup(&mut self) {
        self.keep_backup = false;
    }

    pub fn modified(&self) -> bool {
        self.original != self.desired
    }

    pub fn commit(self) -> Result<AtomicInstallResult, FileError> {
        Ok(commit_edits(vec![self])?.remove(0))
    }

    fn verify(&self, expected: &Option<Vec<u8>>) -> Result<(), FileError> {
        if canonicalize_deepest_existing(&self.path)? != self.destination {
            return Err(FileError::UnsafeTargetPath(format!(
                "{} was redirected during installation",
                self.path.display()
            )));
        }
        if read_file(&self.path)? != *expected {
            return Err(FileError::Io(format!(
                "{} changed during installation",
                self.path.display()
            )));
        }
        Ok(())
    }
}

/// A file created exclusively by this transaction. Drop cleans up abandoned stages.
struct Scratch(PathBuf);

impl Scratch {
    fn write(target: &Path, tag: &str, bytes: &[u8]) -> Result<Self, FileError> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        loop {
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                target.with_file_name(format!(".{name}.edda-{tag}.{}.{seq}", std::process::id()));
            let mut file = match options.open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io_error("create", &path, e)),
            };
            let scratch = Self(path);
            let result = file.write_all(bytes).and_then(|_| file.sync_all());
            drop(file);
            result.map_err(|e| io_error("write", &scratch.0, e))?;
            return Ok(scratch);
        }
    }

    fn retain(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }

    fn publish(self, target: &Path) -> Result<(), FileError> {
        fs::rename(&self.0, target).map_err(|e| io_error("rename to", target, e))?;
        self.retain();
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

struct Prepared {
    edit: FileEdit,
    next: Option<Scratch>,
    previous: Option<Scratch>,
    permissions: Option<Permissions>,
}

impl Prepared {
    fn stage(edit: FileEdit) -> Result<Self, FileError> {
        let mut pending = Self {
            edit,
            next: None,
            previous: None,
            permissions: None,
        };
        let edit = &pending.edit;
        if !edit.modified() {
            return Ok(pending);
        }
        let path = &edit.path;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(parent)
                .map_err(|e| io_error("create directory", parent, e))?;
        }
        if let Some(data) = &edit.original {
            pending.permissions = Some(
                fs::metadata(path)
                    .map_err(|e| io_error("inspect", path, e))?
                    .permissions(),
            );
            pending.previous = Some(Scratch::write(path, "bak", data)?);
        }
        if let Some(data) = &edit.desired {
            pending.next = Some(Scratch::write(path, "tmp", data)?);
        }
        Ok(pending)
    }

    fn publish(&mut self) -> Result<(), FileError> {
        self.edit.verify(&self.edit.original)?;
        let path = &self.edit.path;
        if let Some(next) = self.next.take() {
            next.publish(path)?;
        } else if self.edit.modified() {
            fs::remove_file(path).map_err(|e| io_error("remove", path, e))?;
        }
        Ok(())
    }

    fn undo(&mut self) -> Result<(), FileError> {
        if !self.edit.modified() {
            return Ok(());
        }
        // Keep the recovery copy if a concurrent edit or an I/O failure prevents undo.
        let previous = self.previous.take().map(Scratch::retain);
        self.edit.verify(&self.edit.desired)?;
        let path = &self.edit.path;
        if let Some(backup) = previous {
            fs::rename(&backup, path).map_err(|e| io_error("restore from", &backup, e))?;
            if let Some(mode) = self.permissions.take() {
                fs::set_permissions(path, mode)
                    .map_err(|e| io_error("restore permissions", path, e))?;
            }
        } else {
            fs::remove_file(path).map_err(|e| io_error("undo creation", path, e))?;
        }
        Ok(())
    }

    fn finish(self) -> AtomicInstallResult {
        AtomicInstallResult {
            modified: self.edit.modified(),
            target_path: self.edit.path,
            backup_path: self
                .previous
                .filter(|_| self.edit.keep_backup)
                .map(Scratch::retain),
        }
    }
}

fn publish_all(mut pending: Vec<Prepared>) -> Result<Vec<AtomicInstallResult>, FileError> {
    for index in 0..pending.len() {
        if let Err(error) = pending[index].publish() {
            let failures: Vec<_> = pending[..index]
                .iter_mut()
                .rev()
                .filter_map(|file| file.undo().err())
                .collect();
            if failures.is_empty() {
                return Err(error);
            }
            return Err(FileError::Io(format!(
                "{error:?}, rollback failures: {failures:?}"
            )));
        }
    }
    Ok(pending.into_iter().map(Prepared::finish).collect())
}

/// Validate all destinations, stage every new file and backup, then publish in order.
pub fn commit_edits(edits: Vec<FileEdit>) -> Result<Vec<AtomicInstallResult>, FileError> {
    let mut paths = HashSet::new();
    for edit in &edits {
        if !paths.insert(edit.destination.as_path()) {
            return Err(FileError::UnsafeTargetPath(format!(
                "duplicate destination {}",
                edit.path.display()
            )));
        }
    }
    for edit in &edits {
        // A profile may point at another client's future config file. Creating
        // that profile directory would block both the write and a later retry.
        if let Some(parent) = edit
            .destination
            .ancestors()
            .skip(1)
            .find(|p| paths.contains(p))
        {
            return Err(FileError::UnsafeTargetPath(format!(
                "{} cannot be both an installation file and a directory",
                parent.display()
            )));
        }
        edit.verify(&edit.original)?;
    }
    let pending = edits
        .into_iter()
        .map(Prepared::stage)
        .collect::<Result<_, _>>()?;
    publish_all(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fresh_temp_dir;

    #[cfg(unix)]
    #[test]
    fn redirected_parent_is_detected_before_staging_new_files() {
        let dir = fresh_temp_dir("redirect");
        let parent = dir.join("profile");
        let other = dir.join("unrelated");
        fs::create_dir(&other).unwrap();
        let mut edit = FileEdit::read(&parent.join("config.json")).unwrap();
        edit.replace(b"{}".to_vec());
        std::os::unix::fs::symlink(&other, &parent).unwrap();
        assert!(matches!(edit.commit(), Err(FileError::UnsafeTargetPath(_))));
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_change_restores_previous_updates_and_preserves_external_edit() {
        let dir = fresh_temp_dir("rollback");
        let a = dir.join("config.json");
        let b = dir.join("state");
        let c = dir.join("skill");
        let d = dir.join("hooks");
        fs::write(&a, "old").unwrap();
        fs::write(&c, "removed").unwrap();
        let mut pending = Vec::new();
        for path in [&a, &b, &c, &d] {
            let mut change = FileEdit::read(path).unwrap();
            if path == &c {
                change.remove();
            } else {
                change.replace(b"new".to_vec());
            }
            pending.push(Prepared::stage(change).unwrap());
        }
        fs::write(&d, "external").unwrap();
        assert!(publish_all(pending).is_err());
        assert_eq!(fs::read_to_string(a).unwrap(), "old");
        assert!(!b.exists());
        assert_eq!(fs::read_to_string(c).unwrap(), "removed");
        assert_eq!(fs::read_to_string(d).unwrap(), "external");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        fs::remove_dir_all(dir).unwrap();
    }
}
