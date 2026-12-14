//! Local `tieline/1` IPC server (`edda ctl`) and `tieline::mcp_bridge` stdio MCP server (`edda mcp`).

mod cli;
mod mcp;
mod protocol;
mod server;

use std::path::PathBuf;
use std::time::Duration;

pub use cli::run_ctl_cli;
pub use mcp::run_mcp_stdio;
pub use protocol::{
    ControlRequest, ControlResponse, PendingControlRequest, edda_manifest, resolve_peer_name,
};
pub use server::ControlServer;

pub(super) const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub(super) const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const WAIT_PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

pub(super) fn runtime_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    std::env::temp_dir()
}

pub fn default_socket_path() -> PathBuf {
    // A shell belongs to the window that created it, even after another opens.
    std::env::var_os("EDDA_SOCKET")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime_dir().join("edda.sock"))
}
