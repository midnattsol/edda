//! Persistent PTY session daemon (`edda daemon`) so shells, builds, SSH sessions, and AI agents
//! survive closing or upgrading Edda windows.

pub mod protocol;
#[cfg(unix)]
pub mod client;
#[cfg(unix)]
pub mod server;

use std::path::PathBuf;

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

/// Entrypoint for `edda daemon` CLI subcommand.
pub fn run_daemon_cli() -> i32 {
    #[cfg(unix)]
    {
        match server::run_daemon_server(&daemon_socket_path()) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("edda daemon: {err}");
                1
            }
        }
    }
    #[cfg(not(unix))]
    {
        eprintln!("edda daemon: persistent PTY sessions are currently supported on Unix (Linux/macOS).");
        1
    }
}
