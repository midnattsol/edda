//! Track the endpoints in an unpinned MCP session. Checking the directory
//! does not fetch manifests or discard Tieline's pooled sessions.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use tieline::Hub;

#[derive(Debug, Hash, PartialEq, Eq)]
struct Endpoint {
    path: PathBuf,
    #[cfg(unix)]
    identity: Option<(u64, u64, i64, i64)>,
}

impl Endpoint {
    fn new(path: PathBuf) -> Self {
        // A service may restart and bind the same pathname. Follow the fallback
        // alias here so a new target is also recognized.
        #[cfg(unix)]
        let identity = path.metadata().ok().map(|meta| {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
        });
        Self {
            path,
            #[cfg(unix)]
            identity,
        }
    }
}

pub(super) struct Discovery {
    directory: PathBuf,
    fallback: PathBuf,
    known: Mutex<HashSet<Endpoint>>,
}

impl Discovery {
    pub(super) fn new(directory: &Path, fallback: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            fallback: fallback.to_owned(),
            known: Mutex::new(Self::snapshot(directory, fallback)),
        }
    }

    fn snapshot(directory: &Path, fallback: &Path) -> HashSet<Endpoint> {
        let mut endpoints: HashSet<_> = tieline::discover_services_in(directory)
            .into_iter()
            .map(|e| Endpoint::new(e.socket_path))
            .collect();
        if !cfg!(windows) && fallback.exists() {
            endpoints.insert(Endpoint::new(fallback.to_owned()));
        }
        endpoints
    }

    /// Catalog requests always refresh. Tool calls need new manifests only
    /// after a change or when the cached routes cannot select a destination.
    pub(super) fn refresh(&self, hub: &Hub, force: bool) {
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Self::snapshot(&self.directory, &self.fallback);
        if force || *known != now {
            *known = now;
            if hub.refresh() == 0 && !cfg!(windows) && self.fallback.exists() {
                let _ = hub.register_socket("edda", self.fallback.clone());
            }
        }
    }
}

pub(super) fn ensure_route(hub: &Hub, discovery: Option<&Discovery>, service: &str) {
    // A listener can disappear without unlinking its socket. Recheck a
    // missing or ambiguous route even if the directory snapshot is unchanged.
    // A lone Edda route is named "edda" even when addressed by its PID.
    let resolved = hub.resolve(service).is_ok()
        || (service
            .strip_prefix("edda@")
            .is_some_and(|id| id.parse::<u32>().is_ok())
            && hub.resolve("edda").is_ok());
    if let Some(discovery) = discovery {
        discovery.refresh(hub, !resolved);
    } else if !resolved {
        // A pinned hub retries only its explicitly registered socket.
        hub.refresh();
    }
}

pub(super) fn open_hub(
    socket: Option<PathBuf>,
    directory: &Path,
    fallback: &Path,
) -> (Hub, Option<Discovery>) {
    let hub = Hub::new();
    if let Some(socket) = socket {
        let hub = hub.with_pinned_only();
        // Pin the chosen window once, even when the caller supplied a symlink.
        #[cfg(unix)]
        let socket = socket.canonicalize().unwrap_or_else(|_| {
            socket
                .read_link()
                .map(|target| socket.with_file_name(target))
                .unwrap_or(socket)
        });
        if !hub.register_socket("edda", socket) {
            eprintln!("edda mcp: selected socket unavailable, waiting for the same endpoint");
        }
        return (hub, None);
    }
    let discovery = Discovery::new(directory, fallback);
    hub.refresh_in(directory);
    #[cfg(not(windows))]
    if hub.services().is_empty() && fallback.exists() {
        let _ = hub.register_socket("edda", fallback.to_owned());
    }
    (hub, Some(discovery))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tieline::{Response, Server, ServerConfig};

    fn serve(path: &Path, tool: &str, count: Arc<AtomicUsize>) -> Server {
        let mut manifest = crate::edda_manifest(None);
        manifest.tool = tool.to_owned();
        Server::bind(ServerConfig::new(path), move |request| {
            assert_eq!(request.op, "describe");
            count.fetch_add(1, Ordering::SeqCst);
            Response::ok(json!(manifest))
        })
        .unwrap()
    }

    #[test]
    fn ambiguous_routes_recover_when_a_service_stops_responding_at_the_same_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pid = std::process::id();
        let live = dir.path().join(format!("edda-{pid}.sock"));
        let count = Arc::new(AtomicUsize::new(0));
        let _first = serve(&live, "edda", count.clone());
        let present = Arc::new(AtomicBool::new(true));
        let available = present.clone();
        let other = dir.path().join("edda.sock");
        let _second = Server::bind(ServerConfig::new(&other), move |req| {
            assert_eq!(req.op, "describe");
            if available.load(Ordering::SeqCst) {
                Response::ok(json!(crate::edda_manifest(None)))
            } else {
                Response::err(tieline::ErrorCode::NotFound, "service stopped")
            }
        })
        .unwrap();
        let (hub, discovery) = open_hub(None, dir.path(), &dir.path().join("missing.sock"));
        assert_eq!(
            hub.resolve("edda").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        ensure_route(&hub, discovery.as_ref(), &format!("edda@{pid}"));
        assert_eq!(count.load(Ordering::SeqCst), 1);
        present.store(false, Ordering::SeqCst);
        ensure_route(&hub, discovery.as_ref(), "edda");
        assert_eq!(hub.resolve("edda").unwrap().endpoint.socket_path, live);
        assert!(other.exists());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn stable_routes_reuse_manifests_and_detect_addition_removal_and_replacement() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("services");
        std::fs::DirBuilder::new().create(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pid = std::process::id();
        let fallback = root.path().join("edda.sock");
        let sock = dir.join(format!("edda-{pid}.sock"));
        let other_count = Arc::new(AtomicUsize::new(0));
        let edda_count = Arc::new(AtomicUsize::new(0));
        let server = serve(&sock, "edda", edda_count.clone());
        let _other = serve(
            &dir.join(format!("other-{pid}.sock")),
            "other",
            other_count.clone(),
        );
        let (hub, discovery) = open_hub(None, &dir, &fallback);
        let route = |name: &str| ensure_route(&hub, discovery.as_ref(), name);
        for _ in 0..3 {
            route("edda");
            route(&format!("edda@{pid}"));
        }
        assert_eq!(other_count.load(Ordering::SeqCst), 1);
        assert_eq!(edda_count.load(Ordering::SeqCst), 1);
        let second = serve(&dir.join("edda.sock"), "edda", edda_count.clone());
        route("edda");
        assert_eq!(
            hub.resolve("edda").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        drop(second);
        route("edda");
        assert!(hub.resolve("edda").is_ok());
        let count = edda_count.load(Ordering::SeqCst);
        drop(server);
        let _new_server = serve(&sock, "edda", edda_count.clone());
        route("edda");
        assert_eq!(edda_count.load(Ordering::SeqCst), count + 1);
    }
}
