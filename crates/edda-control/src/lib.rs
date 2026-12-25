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
    ControlConfirmResolution, ControlErrorCode, ControlExecutionMetadata, ControlRequest,
    ControlResponse, PendingControlRequest, edda_manifest, resolve_peer_name,
};
pub use server::ControlServer;

/// Process-qualified Tieline alias, also valid when the hub lists just `edda`.
pub fn service_id(instance_pid: u32) -> String {
    format!("edda@{instance_pid}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlScope {
    None,
    Shared,
    All,
}

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub(crate) const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const WAIT_PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn runtime_dir_from(xdg_runtime_dir: Option<&str>) -> PathBuf {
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

pub fn runtime_dir() -> PathBuf {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    runtime_dir_from(xdg.as_deref())
}

/// Only an unscoped client may discover another socket if the default is gone.
pub(crate) fn inherited_socket() -> Option<PathBuf> {
    tieline::resolve_socket_path("EDDA_SOCKET", None)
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
