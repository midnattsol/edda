//! Persistent PTY session daemon (`edda daemon`) so shells, builds, SSH sessions, and AI agents
//! survive closing or upgrading Edda windows.

#[cfg(unix)]
pub mod protocol;
#[cfg(unix)]
pub mod client;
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
    if let Some(dir) = crate::platform::cache_dir() {
        let _ = std::fs::create_dir_all(&dir);
        return dir.join("daemon.sock");
    }
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/edda-{uid}-daemon.sock"))
}

/// Entrypoint for `edda daemon [ls | stop | --ttl-days <N>]` CLI subcommand.
pub fn run_daemon_cli(args: &[String]) -> i32 {
    #[cfg(unix)]
    {
        match args.first().map(String::as_str) {
            Some("ls" | "list") => match client::list_daemon_panes() {
                Ok(panes) if panes.is_empty() => {
                    println!("edda daemon: no active persistent PTYs.");
                    0
                }
                Ok(panes) => {
                    println!("{:<6} {:<10} {:<10} STATUS", "ID", "PID", "CLIENTS");
                    for p in panes {
                        let pid = p.shell_pid.map_or_else(|| "-".to_owned(), |v| v.to_string());
                        let status = if !p.alive {
                            "exited".to_owned()
                        } else if p.attached_clients > 0 {
                            "attached".to_owned()
                        } else if let Some(secs) = p.detached_secs {
                            format!("detached ({})", format_age(secs))
                        } else {
                            "detached".to_owned()
                        };
                        println!("{:<6} {:<10} {:<10} {}", p.id, pid, p.attached_clients, status);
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
                let ttl = (ttl_days > 0).then(|| Duration::from_secs(ttl_days.saturating_mul(86_400)));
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
        eprintln!("edda daemon: persistent PTY sessions are currently supported on Unix (Linux/macOS).");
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
