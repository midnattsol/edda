//! Network mediation (`NetworkMode`, `AllowedEndpoint`, `NetMediator`, and `LocalBrokerProxy`).
//!
//! Deliberately avoids global TLS MITM proxies or privileged global OS firewall mutations
//! (`iptables`/`nftables`/Windows Firewall). Enforces `Disabled`, `LoopbackOnly`, and
//! `BrokeredEndpoints` via pre-connect host/IP mediation and unprivileged local loopback
//! brokering.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use edda_security_core::execution::ExecutionTarget;
use serde::{Deserialize, Serialize};

/// Allowlisted network endpoint for [`NetworkMode::BrokeredEndpoints`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AllowedEndpoint {
    /// Exact hostname/IP or wildcard subdomain (`*.example.com`).
    pub host: String,
    /// Optional exact port (`None` permits any port for the matched host).
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional scheme (`"http"`, `"https"`, etc.).
    #[serde(default)]
    pub scheme: Option<String>,
}

impl AllowedEndpoint {
    pub fn new(
        host: impl Into<String>,
        port: Option<u16>,
        scheme: Option<impl Into<String>>,
    ) -> Self {
        Self {
            host: normalize_host(&host.into()),
            port,
            scheme: scheme.map(|s| s.into().trim().to_ascii_lowercase()),
        }
    }

    pub fn host_port(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, Some(port), Option::<String>::None)
    }

    pub fn matches(&self, host: &str, port: u16, scheme: Option<&str>) -> bool {
        if let Some(req_port) = self.port
            && req_port != port
        {
            return false;
        }
        if let Some(req_scheme) = &self.scheme {
            let Some(actual) = scheme else {
                return false;
            };
            if !actual.trim().eq_ignore_ascii_case(req_scheme) {
                return false;
            }
        }
        let target = normalize_host(host);
        if target.is_empty() || self.host.is_empty() {
            return false;
        }
        // Never allow bare `*` wildcard bypasses.
        if self.host == "*" {
            return false;
        }
        if let Some(suffix) = self.host.strip_prefix("*.") {
            if target == suffix {
                return false;
            }
            return target.ends_with(&format!(".{suffix}"));
        }
        target == self.host
    }
}

/// Network isolation mode applied by [`ExecutionSandbox`](super::ExecutionSandbox) and [`NetMediator`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetworkMode {
    /// All outbound and loopback IP networking disabled.
    Disabled,
    /// Only loopback addresses (`127.0.0.0/8`, `::1`, `localhost`) allowed.
    LoopbackOnly,
    /// Default-deny external networking; only explicitly brokered endpoints (and optional
    /// loopback) are permitted.
    BrokeredEndpoints {
        allow_loopback: bool,
        #[serde(default)]
        allowed_endpoints: Vec<AllowedEndpoint>,
    },
}

impl Default for NetworkMode {
    fn default() -> Self {
        Self::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        }
    }
}

/// Mediation decision returned by [`NetMediator::evaluate_connect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum NetworkMediationDecision {
    Allow { endpoint: String, reason: String },
    Deny { endpoint: String, reason: String },
}

impl NetworkMediationDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetMediationError {
    Denied { endpoint: String, reason: String },
    InvalidEndpoint(String),
    ResolutionFailed(String),
    ConnectFailed(String),
}

impl fmt::Display for NetMediationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied { endpoint, reason } => {
                write!(f, "network access to '{endpoint}' denied: {reason}")
            }
            Self::InvalidEndpoint(ep) => write!(f, "invalid network endpoint: '{ep}'"),
            Self::ResolutionFailed(msg) => write!(f, "endpoint resolution failed: {msg}"),
            Self::ConnectFailed(msg) => write!(f, "network connect failed: {msg}"),
        }
    }
}

impl std::error::Error for NetMediationError {}

/// Host-agnostic network mediator evaluating outbound requests against [`NetworkMode`].
#[derive(Debug, Clone)]
pub struct NetMediator {
    mode: NetworkMode,
}

impl NetMediator {
    pub fn new(mode: NetworkMode) -> Self {
        Self { mode }
    }

    pub fn mode(&self) -> &NetworkMode {
        &self.mode
    }

    /// Returns `true` if `host` is a literal loopback address (`127.x.x.x`, `::1`) or `"localhost"`.
    pub fn is_loopback_host(host: &str) -> bool {
        let norm = normalize_host(host);
        if norm == "localhost" {
            return true;
        }
        norm.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Evaluates whether connecting to `(host, port, scheme)` is permitted by [`NetworkMode`].
    pub fn evaluate_connect(
        &self,
        host: &str,
        port: u16,
        scheme: Option<&str>,
    ) -> NetworkMediationDecision {
        let norm_host = normalize_host(host);
        let endpoint = format!("{norm_host}:{port}");
        if norm_host.is_empty() || port == 0 {
            return NetworkMediationDecision::Deny {
                endpoint,
                reason: "empty host or port 0".to_owned(),
            };
        }

        match &self.mode {
            NetworkMode::Disabled => NetworkMediationDecision::Deny {
                endpoint,
                reason: "network mode is Disabled".to_owned(),
            },
            NetworkMode::LoopbackOnly => {
                if Self::is_loopback_host(&norm_host) {
                    NetworkMediationDecision::Allow {
                        endpoint,
                        reason: "loopback host permitted in LoopbackOnly mode".to_owned(),
                    }
                } else {
                    NetworkMediationDecision::Deny {
                        endpoint,
                        reason: "non-loopback destination blocked in LoopbackOnly mode".to_owned(),
                    }
                }
            }
            NetworkMode::BrokeredEndpoints {
                allow_loopback,
                allowed_endpoints,
            } => {
                if *allow_loopback && Self::is_loopback_host(&norm_host) {
                    return NetworkMediationDecision::Allow {
                        endpoint,
                        reason: "loopback host permitted by BrokeredEndpoints policy".to_owned(),
                    };
                }
                if allowed_endpoints
                    .iter()
                    .any(|rule| rule.matches(&norm_host, port, scheme))
                {
                    return NetworkMediationDecision::Allow {
                        endpoint,
                        reason: "matched brokered endpoint allowlist".to_owned(),
                    };
                }
                NetworkMediationDecision::Deny {
                    endpoint,
                    reason: "destination not in BrokeredEndpoints allowlist".to_owned(),
                }
            }
        }
    }

    pub fn to_execution_target(host: &str, port: u16, scheme: &str) -> ExecutionTarget {
        ExecutionTarget::NetworkEndpoint {
            host: normalize_host(host),
            port,
            scheme: scheme.trim().to_ascii_lowercase(),
        }
    }

    /// Mediates and opens a TCP connection without ever contacting disallowed targets.
    /// Re-verifies resolved IP addresses in `LoopbackOnly` mode to prevent DNS rebinding.
    pub fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, NetMediationError> {
        self.connect_tcp_with_scheme(host, port, None, timeout)
    }

    /// Mediates and opens a TCP connection evaluating optional `scheme` against
    /// [`AllowedEndpoint`] rules.
    pub fn connect_tcp_with_scheme(
        &self,
        host: &str,
        port: u16,
        scheme: Option<&str>,
        timeout: Duration,
    ) -> Result<TcpStream, NetMediationError> {
        let decision = self.evaluate_connect(host, port, scheme);
        if let NetworkMediationDecision::Deny { endpoint, reason } = decision {
            return Err(NetMediationError::Denied { endpoint, reason });
        }

        let norm_host = normalize_host(host);
        let addrs: Vec<SocketAddr> = if let Ok(ip) = norm_host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            (norm_host.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| {
                    NetMediationError::ResolutionFailed(format!("{norm_host}:{port}: {e}"))
                })?
                .collect()
        };

        if addrs.is_empty() {
            return Err(NetMediationError::ResolutionFailed(format!(
                "no addresses resolved for {norm_host}:{port}"
            )));
        }

        // Re-check resolved IP addresses to prevent localhost->external DNS rebinding.
        if matches!(self.mode, NetworkMode::LoopbackOnly) {
            for addr in &addrs {
                if !addr.ip().is_loopback() {
                    return Err(NetMediationError::Denied {
                        endpoint: format!("{norm_host}:{port}"),
                        reason: format!(
                            "resolved IP {} is non-loopback in LoopbackOnly mode",
                            addr.ip()
                        ),
                    });
                }
            }
        }

        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(NetMediationError::ConnectFailed(
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".to_owned()),
        ))
    }
}

/// Unprivileged local loopback TCP broker proxy used to mediate outbound connections
/// deterministically without global TLS MITM or OS firewall mutations.
pub struct LocalBrokerProxy {
    listen_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LocalBrokerProxy {
    /// Starts an unprivileged loopback broker listening on `127.0.0.1:0`.
    pub fn start(mediator: NetMediator) -> Result<Self, NetMediationError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| NetMediationError::ConnectFailed(format!("bind broker proxy: {e}")))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| NetMediationError::ConnectFailed(format!("local_addr: {e}")))?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let shutdown_bg = Arc::clone(&shutdown);
        let workers_bg = Arc::clone(&workers);
        let accept_thread = thread::Builder::new()
            .name("edda-net-broker".to_owned())
            .spawn(move || {
                for stream_res in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = stream_res else {
                        if shutdown_bg.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    };
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let med = mediator.clone();
                    if let Ok(h) = thread::Builder::new()
                        .name("edda-net-broker-conn".to_owned())
                        .spawn(move || handle_broker_client(stream, &med))
                    {
                        let mut guard = workers_bg
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.retain(|existing| !existing.is_finished());
                        guard.push(h);
                    }
                }
            })
            .map_err(|e| NetMediationError::ConnectFailed(format!("spawn broker thread: {e}")))?;

        Ok(Self {
            listen_addr,
            shutdown,
            workers,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Client helper: connects through the local broker to `(target_host, target_port)`.
    pub fn connect_via_broker(
        broker_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, NetMediationError> {
        Self::connect_via_broker_with_scheme(broker_addr, target_host, target_port, None, timeout)
    }

    /// Client helper: connects through the local broker preserving an explicit `scheme`
    /// (e.g. `Some("https")`) so scheme-restricted `AllowedEndpoint` rules are enforced end-to-end.
    pub fn connect_via_broker_with_scheme(
        broker_addr: SocketAddr,
        target_host: &str,
        target_port: u16,
        scheme: Option<&str>,
        timeout: Duration,
    ) -> Result<TcpStream, NetMediationError> {
        let mut stream = TcpStream::connect_timeout(&broker_addr, timeout)
            .map_err(|e| NetMediationError::ConnectFailed(format!("connect broker: {e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let req = match scheme.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => format!("CONNECT {s}://{target_host}:{target_port}\n"),
            None => format!("CONNECT {target_host}:{target_port}\n"),
        };
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| NetMediationError::ConnectFailed(format!("write broker CONNECT: {e}")))?;

        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| NetMediationError::ConnectFailed(format!("clone stream: {e}")))?,
        );
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| NetMediationError::ConnectFailed(format!("read broker reply: {e}")))?;
        let trimmed = line.trim();
        if trimmed == "OK" {
            Ok(stream)
        } else if let Some(reason) = trimmed.strip_prefix("DENY ") {
            Err(NetMediationError::Denied {
                endpoint: format!("{target_host}:{target_port}"),
                reason: reason.to_owned(),
            })
        } else {
            Err(NetMediationError::ConnectFailed(format!(
                "unexpected broker response: '{trimmed}'"
            )))
        }
    }

    pub fn shutdown(&mut self) {
        if self.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(100));
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        let handles = std::mem::take(
            &mut *self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for LocalBrokerProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_broker_client(mut client: TcpStream, mediator: &NetMediator) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(2)));

    let mut line = String::new();
    let Ok(reader_stream) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    if reader.read_line(&mut line).is_err() {
        return;
    }

    let trimmed = line.trim();
    let Some(target) = trimmed.strip_prefix("CONNECT ") else {
        let _ = client.write_all(b"DENY invalid command\n");
        return;
    };
    let Some((scheme, host, port)) = parse_connect_target(target) else {
        let _ = client.write_all(b"DENY invalid host:port\n");
        return;
    };

    match mediator.connect_tcp_with_scheme(&host, port, scheme.as_deref(), Duration::from_secs(2)) {
        Ok(mut upstream) => {
            if client.write_all(b"OK\n").is_err() || client.flush().is_err() {
                return;
            }
            let _ = client.set_read_timeout(None);
            let _ = upstream.set_read_timeout(None);
            if let (Ok(mut c_read), Ok(mut u_write)) = (client.try_clone(), upstream.try_clone()) {
                let t1 = thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = c_read.read(&mut buf) {
                        if n == 0 || u_write.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = u_write.shutdown(std::net::Shutdown::Write);
                });
                let mut buf = [0u8; 4096];
                while let Ok(n) = upstream.read(&mut buf) {
                    if n == 0 || client.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = client.shutdown(std::net::Shutdown::Write);
                let _ = t1.join();
            }
        }
        Err(err) => {
            let msg = format!("DENY {err}\n");
            let _ = client.write_all(msg.as_bytes());
        }
    }
}

fn parse_connect_target(raw: &str) -> Option<(Option<String>, String, u16)> {
    let trimmed = raw.trim();
    let (scheme, host_port) = if let Some((s, rest)) = trimmed.split_once("://") {
        let clean = s.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        (Some(clean), rest)
    } else {
        (None, trimmed)
    };
    let (host, port) = parse_host_port(host_port)?;
    Some((scheme, host, port))
}

fn parse_host_port(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        let port = after.parse::<u16>().ok()?;
        return Some((host.to_owned(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((host.to_owned(), port))
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_offline_echo_server() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf) {
                    let _ = stream.write_all(&buf[..n]);
                }
            }
        });
        (addr, handle)
    }

    #[test]
    fn offline_broker_allows_loopback_and_blocks_disabled_or_disallowed() {
        let (echo_addr, echo_handle) = spawn_offline_echo_server();

        // 1. LoopbackOnly allows loopback mock server and denies external host without touching network.
        let loop_med = NetMediator::new(NetworkMode::LoopbackOnly);
        assert!(
            loop_med
                .evaluate_connect("127.0.0.1", echo_addr.port(), None)
                .is_allowed()
        );
        assert!(
            !loop_med
                .evaluate_connect("example.com", 443, Some("https"))
                .is_allowed()
        );
        assert!(
            loop_med
                .connect_tcp("example.com", 443, Duration::from_millis(200))
                .is_err()
        );

        let mut proxy = LocalBrokerProxy::start(loop_med).unwrap();
        let mut conn = LocalBrokerProxy::connect_via_broker(
            proxy.addr(),
            "127.0.0.1",
            echo_addr.port(),
            Duration::from_secs(2),
        )
        .unwrap();
        conn.write_all(b"ping").unwrap();
        conn.flush().unwrap();
        let mut reply = [0u8; 4];
        conn.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
        drop(conn);

        let denied = LocalBrokerProxy::connect_via_broker(
            proxy.addr(),
            "198.51.100.1",
            443,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(denied, NetMediationError::Denied { .. }));
        proxy.shutdown();
        let _ = echo_handle.join();

        // 2. Disabled blocks even 127.0.0.1 offline.
        let disabled = NetMediator::new(NetworkMode::Disabled);
        assert!(
            disabled
                .connect_tcp("127.0.0.1", 80, Duration::from_millis(100))
                .is_err()
        );

        // 3. BrokeredEndpoints enforces exact host/port/scheme and wildcard rules (rejects bare `*`).
        let brokered = NetMediator::new(NetworkMode::BrokeredEndpoints {
            allow_loopback: false,
            allowed_endpoints: vec![
                AllowedEndpoint::new("*.internal.local", Some(8443), Some("https")),
                AllowedEndpoint::new("*", Some(443), Option::<String>::None),
            ],
        });
        assert!(
            brokered
                .evaluate_connect("api.internal.local", 8443, Some("https"))
                .is_allowed()
        );
        assert!(
            !brokered
                .evaluate_connect("api.internal.local", 8080, Some("https"))
                .is_allowed()
        );
        assert!(
            !brokered
                .evaluate_connect("evil.com", 443, Some("https"))
                .is_allowed()
        );
        assert!(
            !brokered
                .evaluate_connect("127.0.0.1", 8443, Some("https"))
                .is_allowed()
        );

        // 4. End-to-end LocalBrokerProxy scheme forwarding (`AllowedEndpoint` with `Some("https")`).
        let (echo_addr2, echo_handle2) = spawn_offline_echo_server();
        let scheme_brokered = NetMediator::new(NetworkMode::BrokeredEndpoints {
            allow_loopback: false,
            allowed_endpoints: vec![AllowedEndpoint::new(
                "127.0.0.1",
                Some(echo_addr2.port()),
                Some("https"),
            )],
        });
        let mut scheme_proxy = LocalBrokerProxy::start(scheme_brokered).unwrap();

        // Missing or wrong scheme is denied by proxy.
        assert!(matches!(
            LocalBrokerProxy::connect_via_broker(
                scheme_proxy.addr(),
                "127.0.0.1",
                echo_addr2.port(),
                Duration::from_secs(1),
            ),
            Err(NetMediationError::Denied { .. })
        ));
        assert!(matches!(
            LocalBrokerProxy::connect_via_broker_with_scheme(
                scheme_proxy.addr(),
                "127.0.0.1",
                echo_addr2.port(),
                Some("http"),
                Duration::from_secs(1),
            ),
            Err(NetMediationError::Denied { .. })
        ));

        // Matching scheme ("https") succeeds offline through proxy.
        let mut ok_scheme_conn = LocalBrokerProxy::connect_via_broker_with_scheme(
            scheme_proxy.addr(),
            "127.0.0.1",
            echo_addr2.port(),
            Some("https"),
            Duration::from_secs(2),
        )
        .unwrap();
        ok_scheme_conn.write_all(b"tls!").unwrap();
        ok_scheme_conn.flush().unwrap();
        let mut buf2 = [0u8; 4];
        ok_scheme_conn.read_exact(&mut buf2).unwrap();
        assert_eq!(&buf2, b"tls!");
        drop(ok_scheme_conn);

        scheme_proxy.shutdown();
        let _ = echo_handle2.join();
    }
}
