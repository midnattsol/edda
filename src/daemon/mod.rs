//! Persistent PTY session daemon (`edda daemon`) so shells, builds, SSH sessions, and AI agents
//! survive closing or upgrading Edda windows.

/// Mission Control only enables destructive actions on a verified inventory.
#[cfg(unix)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum DaemonStatus {
    #[default]
    Offline,
    Unavailable,
    Incompatible,
    UnknownAttachments,
    Limited,
    Pending,
    Current,
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct DaemonStatus;

#[cfg(not(unix))]
impl DaemonStatus {
    pub fn inventory_unknown(self) -> bool {
        false
    }
    pub fn can_terminate(self) -> bool {
        false
    }
    pub fn notice(self, _en: bool) -> Option<&'static str> {
        None
    }
}

#[cfg(unix)]
impl DaemonStatus {
    pub fn inventory_unknown(self) -> bool {
        matches!(
            self,
            Self::UnknownAttachments | Self::Incompatible | Self::Unavailable
        )
    }

    pub fn can_terminate(self) -> bool {
        matches!(self, Self::Pending | Self::Current)
    }

    pub fn notice(self, en: bool) -> Option<&'static str> {
        Some(match (self, en) {
            (Self::Offline | Self::Current, _) => return None,
            (Self::Unavailable, true) => {
                "Cannot reach the session daemon. Reopen Mission Control to retry."
            }
            (Self::Unavailable, false) => {
                "No se pudo consultar el servicio de sesiones. Vuelve a abrir Mission Control."
            }
            (Self::Incompatible, true) => {
                "Incompatible session service. Existing sessions are still running."
            }
            (Self::Incompatible, false) => {
                "Servicio de sesiones incompatible. Las sesiones existentes siguen en ejecución."
            }
            (Self::UnknownAttachments, true) => {
                "Update pending. The old service cannot identify background sessions. Your sessions are preserved."
            }
            (Self::UnknownAttachments, false) => {
                "Actualización pendiente. El servicio anterior no distingue las sesiones en segundo plano. Tus sesiones se conservan."
            }
            (Self::Limited, true) => {
                "Safe termination unavailable. You can resume sessions and close them individually."
            }
            (Self::Limited, false) => {
                "El cierre seguro no está disponible. Puedes recuperar las sesiones y cerrarlas por separado."
            }
            (Self::Pending, true) => {
                "Update pending. The new daemon will start after the last session ends."
            }
            (Self::Pending, false) => {
                "Actualización pendiente. El nuevo servicio se usará cuando termine la última sesión."
            }
        })
    }
}

#[cfg(unix)]
pub mod client;
#[cfg(unix)]
pub mod protocol;
#[cfg(unix)]
pub mod server;
#[cfg(all(unix, test))]
mod tests;

#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

/// Default TTL (days) before an unattached daemon PTY is automatically reaped.
#[cfg(unix)]
pub const DEFAULT_DETACHED_TTL_DAYS: u64 = 30;

/// Returns the local Unix socket path for the persistent PTY daemon (`~/.cache/edda/daemon.sock`).
#[cfg(unix)]
pub fn daemon_socket_path() -> PathBuf {
    let dir = crate::platform::cache_dir().unwrap_or_else(|| {
        let uid = unsafe { libc::geteuid() };
        PathBuf::from(format!("/tmp/edda-{uid}"))
    });
    let _ = ensure_secure_daemon_dir(&dir);
    dir.join("daemon.sock")
}

/// Ensures `dir` exists as a non-symlink directory owned by the current UID with `0o700` mode.
#[cfg(unix)]
pub(crate) fn ensure_secure_daemon_dir(dir: &std::path::Path) -> Result<(), String> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("create daemon dir {}: {e}", dir.display()))?;
        }
        Err(e) => {
            return Err(format!("stat daemon dir {}: {e}", dir.display()));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "daemon dir {} is a symlink or not a directory",
                    dir.display()
                ));
            }
        }
    }

    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("stat daemon dir {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "daemon dir {} is a symlink or not a directory",
            dir.display()
        ));
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        return Err(format!(
            "daemon dir {} owned by uid {} (expected {uid})",
            dir.display(),
            meta.uid()
        ));
    }
    if (meta.permissions().mode() & 0o777) != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Entrypoint for `edda daemon [status | ls | stop | --ttl-days <N>]` CLI subcommand.
pub fn run_daemon_cli(args: &[String]) -> i32 {
    #[cfg(unix)]
    {
        match args.first().map(String::as_str) {
            Some("status") => match client::status_report() {
                Ok(report) => {
                    println!("{report}");
                    0
                }
                Err(err) => {
                    eprintln!("edda daemon status: {err}");
                    1
                }
            },
            Some("ls" | "list") => match client::list_daemon_panes() {
                Ok(panes) if panes.is_empty() => {
                    println!("edda daemon: no active persistent PTYs.");
                    0
                }
                Ok(panes) => {
                    println!("{:<6} {:<10} {:<10} STATUS", "ID", "PID", "CLIENTS");
                    for p in panes {
                        let pid = p
                            .shell_pid
                            .map_or_else(|| "-".to_owned(), |v| v.to_string());
                        let status = if !p.alive {
                            "exited".to_owned()
                        } else if p.attached_clients.is_none() {
                            "unknown".to_owned()
                        } else if p.attached_clients != Some(0) {
                            "attached".to_owned()
                        } else if let Some(secs) = p.detached_secs {
                            format!("detached ({})", format_age(secs))
                        } else {
                            "detached".to_owned()
                        };
                        println!(
                            "{:<6} {:<10} {:<10} {}",
                            p.id,
                            pid,
                            p.attached_clients
                                .map_or_else(|| "?".into(), |n| n.to_string()),
                            status
                        );
                    }
                    0
                }
                Err(err) => {
                    eprintln!("edda daemon ls: {err}");
                    1
                }
            },
            Some("stop" | "shutdown") => match client::stop_daemon() {
                Ok(()) => {
                    println!("edda daemon: stopped.");
                    0
                }
                Err(err) => {
                    eprintln!("edda daemon stop: {err}");
                    1
                }
            },
            _ => {
                let mut ttl_days = DEFAULT_DETACHED_TTL_DAYS;
                let mut i = 0;
                while i < args.len() {
                    if args[i] == "--ttl-days"
                        && let Some(val) = args.get(i + 1)
                        && let Ok(parsed) = val.parse::<u64>()
                    {
                        ttl_days = parsed;
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
                let ttl =
                    (ttl_days > 0).then(|| Duration::from_secs(ttl_days.saturating_mul(86_400)));
                match server::run_daemon_server(&daemon_socket_path(), ttl) {
                    Ok(()) => 0,
                    Err(err) => {
                        eprintln!("edda daemon: {err}");
                        1
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        eprintln!(
            "edda daemon: persistent PTY sessions are currently supported on Unix (Linux/macOS)."
        );
        1
    }
}

#[cfg(unix)]
fn format_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}
