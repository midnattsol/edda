//! Local `tieline/1` IPC server (`edda ctl`) and `tieline::mcp_bridge` stdio MCP server (`edda mcp`).

mod cli;
mod coord;
pub use coord::run_coord_cli;
mod mcp;
mod protocol;
mod server;

use std::path::PathBuf;
use std::time::Duration;

pub use cli::run_ctl_cli;
pub use mcp::run_mcp_stdio;
pub use protocol::{
    ControlErrorCode, ControlRequest, ControlResponse, PendingControlRequest, edda_manifest,
    resolve_peer_name,
};
pub use server::ControlServer;

pub(crate) const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub(super) const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const WAIT_PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

pub(super) fn runtime_dir_from(xdg_runtime_dir: Option<&str>) -> PathBuf {
    if let Some(dir) = xdg_runtime_dir.filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        std::env::temp_dir().join(format!("edda-{uid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir()
    }
}

pub(super) fn runtime_dir() -> PathBuf {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    runtime_dir_from(xdg.as_deref())
}

pub fn default_socket_path() -> PathBuf {
    // A shell belongs to the window that created it, even after another opens.
    std::env::var_os("EDDA_SOCKET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime_dir().join("edda.sock"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_dir_scopes_fallback_by_uid_on_unix() {
        assert_eq!(
            runtime_dir_from(Some("/run/user/1000")),
            PathBuf::from("/run/user/1000")
        );

        let fallback_none = runtime_dir_from(None);
        let fallback_empty = runtime_dir_from(Some(""));
        assert_eq!(fallback_none, fallback_empty);

        #[cfg(unix)]
        {
            let uid = unsafe { libc::geteuid() };
            assert_eq!(
                fallback_none,
                std::env::temp_dir().join(format!("edda-{uid}"))
            );
        }
        #[cfg(not(unix))]
        {
            assert_eq!(fallback_none, std::env::temp_dir());
        }
    }
}
