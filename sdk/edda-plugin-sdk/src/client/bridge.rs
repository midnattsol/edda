use super::*;

/// Local-only IPC endpoint for [`AdapterClient`] (zero open HTTP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

impl AdapterEndpoint {
    /// Parses a local endpoint path (`unix:///...`, `/path/to.sock`, or `\\.\pipe\...`),
    /// explicitly rejecting any network/HTTP URL.
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ClientError::InvalidConfig(
                "adapter endpoint cannot be empty".to_owned(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
            || lower.starts_with("tcp://")
        {
            return Err(ClientError::InvalidConfig(format!(
                "network/HTTP endpoints are forbidden for adapter bridge: '{trimmed}'"
            )));
        }
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            if rest.trim().is_empty() {
                return Err(ClientError::InvalidConfig(
                    "unix:// endpoint path is empty".to_owned(),
                ));
            }
            return Ok(Self::UnixSocket(PathBuf::from(rest)));
        }
        if trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with("//./pipe/") {
            return Ok(Self::WindowsNamedPipe(trimmed.to_owned()));
        }
        Ok(Self::UnixSocket(PathBuf::from(trimmed)))
    }
}

impl fmt::Display for AdapterEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(p) => write!(f, "{}", p.display()),
            Self::WindowsNamedPipe(name) => f.write_str(name),
        }
    }
}

/// Configuration for [`AdapterClient`], binding an authenticated local endpoint and
/// 256-bit CSPRNG bearer token (`EDDA_ADAPTER_TOKEN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterClientConfig {
    pub endpoint: AdapterEndpoint,
    pub token: String,
    pub timeout: Duration,
}

impl AdapterClientConfig {
    pub fn new(endpoint: AdapterEndpoint, token: impl Into<String>) -> Result<Self, ClientError> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(ClientError::InvalidConfig(
                "adapter bearer token cannot be empty".to_owned(),
            ));
        }
        Ok(Self {
            endpoint,
            token,
            timeout: DEFAULT_ADAPTER_BRIDGE_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads `EDDA_ADAPTER_TOKEN` from process environment for a given local `endpoint`.
    pub fn with_token_from_env(endpoint: AdapterEndpoint) -> Result<Self, ClientError> {
        let token = std::env::var(EDDA_ADAPTER_TOKEN_ENV).map_err(|_| {
            ClientError::InvalidConfig(format!(
                "missing environment variable {EDDA_ADAPTER_TOKEN_ENV}"
            ))
        })?;
        Self::new(endpoint, token)
    }

    /// Reads endpoint (`EDDA_ADAPTER_BRIDGE`, `EDDA_ADAPTER_ENDPOINT`, or `EDDA_ADAPTER_SOCKET`)
    /// and `EDDA_ADAPTER_TOKEN` from process environment.
    pub fn from_env() -> Result<Self, ClientError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    fn from_env_with<F: Fn(&str) -> Option<String>>(get_env: F) -> Result<Self, ClientError> {
        let raw_endpoint = get_env(EDDA_ADAPTER_BRIDGE_ENV)
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                get_env(EDDA_ADAPTER_ENDPOINT_ENV).filter(|v| !v.trim().is_empty())
            })
            .or_else(|| get_env(EDDA_ADAPTER_SOCKET_ENV).filter(|v| !v.trim().is_empty()))
            .ok_or_else(|| {
                ClientError::InvalidConfig(format!(
                    "missing {EDDA_ADAPTER_BRIDGE_ENV} / {EDDA_ADAPTER_ENDPOINT_ENV} / {EDDA_ADAPTER_SOCKET_ENV}"
                ))
            })?;
        let endpoint = AdapterEndpoint::parse(&raw_endpoint)?;
        let token = get_env(EDDA_ADAPTER_TOKEN_ENV).ok_or_else(|| {
            ClientError::InvalidConfig(format!(
                "missing environment variable {EDDA_ADAPTER_TOKEN_ENV}"
            ))
        })?;
        Self::new(endpoint, token)
    }
}

/// Authenticated local IPC client used by agent adapters to call `AdapterBridge`
/// over Unix domain sockets or Windows named pipes (zero open HTTP).
pub struct AdapterClient {
    config: AdapterClientConfig,
    next_id: AtomicI64,
}

impl AdapterClient {
    pub fn new(config: AdapterClientConfig) -> Result<Self, ClientError> {
        if config.token.trim().is_empty() {
            return Err(ClientError::InvalidConfig(
                "adapter bearer token cannot be empty".to_owned(),
            ));
        }
        Ok(Self {
            config,
            next_id: AtomicI64::new(1),
        })
    }

    pub fn from_env() -> Result<Self, ClientError> {
        Self::new(AdapterClientConfig::from_env()?)
    }

    pub fn endpoint(&self) -> &AdapterEndpoint {
        &self.config.endpoint
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = timeout;
        self
    }

    /// Executes a single authenticated `BridgeRequestFrame` over arbitrary `Read`/`Write` streams.
    pub fn call_io<R: Read, W: Write>(
        &self,
        reader_stream: R,
        mut writer_stream: W,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let id = RpcId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
        let frame_req = BridgeRequestFrame::new(id, &self.config.token, method, params);
        let encoded = encode_ndjson_frame(&frame_req).map_err(|err| {
            if err.message == "FrameTooLarge" {
                ClientError::FrameTooLarge
            } else {
                ClientError::Remote(err)
            }
        })?;
        writer_stream
            .write_all(&encoded)
            .and_then(|()| writer_stream.flush())
            .map_err(|e| ClientError::Io(e.to_string()))?;

        let mut reader = BufReader::new(reader_stream);
        let line = match read_ndjson_line_bounded(&mut reader) {
            Ok(Some(l)) => l,
            Ok(None) => return Err(ClientError::TransportClosed),
            Err(FrameReadError::FrameTooLarge { .. }) => return Err(ClientError::FrameTooLarge),
            Err(FrameReadError::Io(msg)) => return Err(ClientError::Io(msg)),
        };
        let resp = parse_bridge_response_line(&line).map_err(ClientError::Remote)?;
        if let Some(err) = resp.error {
            return Err(ClientError::Remote(err));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Sends a single authenticated request over the configured local UDS / Windows Named Pipe.
    pub fn call_raw(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        match &self.config.endpoint {
            AdapterEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let stream = std::os::unix::net::UnixStream::connect(path)
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    let _ = stream.set_read_timeout(Some(self.config.timeout));
                    let _ = stream.set_write_timeout(Some(self.config.timeout));
                    let reader_stream = stream
                        .try_clone()
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    self.call_io(reader_stream, stream, method, params)
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, method, params);
                    Err(ClientError::Io(
                        "unix domain sockets unavailable on this OS".to_owned(),
                    ))
                }
            }
            AdapterEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    let file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(pipe_name)
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    let reader_file = file
                        .try_clone()
                        .map_err(|e| ClientError::Io(e.to_string()))?;
                    self.call_io(reader_file, file, method, params)
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, method, params);
                    Err(ClientError::Io(
                        "windows named pipes unavailable on this OS".to_owned(),
                    ))
                }
            }
        }
    }

    pub fn call_typed<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ClientError> {
        let val =
            serde_json::to_value(params).map_err(|e| ClientError::Serialize(e.to_string()))?;
        let raw = self.call_raw(method, val)?;
        serde_json::from_value(raw).map_err(|e| ClientError::Deserialize(e.to_string()))
    }

    pub fn register(
        &self,
        params: &AgentRegisterParams,
    ) -> Result<AgentRegisterResult, ClientError> {
        self.call_typed(METHOD_AGENT_REGISTER, params)
    }

    pub fn session(&self, params: &AgentSessionParams) -> Result<AgentSessionResult, ClientError> {
        self.call_typed(METHOD_AGENT_SESSION, params)
    }

    pub fn observe(&self, params: &AgentObserveParams) -> Result<AgentObserveResult, ClientError> {
        self.call_typed(METHOD_AGENT_OBSERVE, params)
    }

    pub fn authorize(
        &self,
        params: &AgentAuthorizeParams,
    ) -> Result<AgentAuthorizeResult, ClientError> {
        self.call_typed(METHOD_AGENT_AUTHORIZE, params)
    }

    pub fn tool_call(
        &self,
        params: &AgentToolCallParams,
    ) -> Result<AgentToolCallResult, ClientError> {
        self.call_typed(METHOD_AGENT_TOOL_CALL, params)
    }

    pub fn evaluate_execution(
        &self,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, ClientError> {
        self.call_typed(METHOD_EXECUTION_EVALUATE, params)
    }

    pub fn coverage(
        &self,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, ClientError> {
        self.call_typed(METHOD_EXECUTION_COVERAGE, params)
    }

    /// Queries the status of a non-blocking pending human confirmation (`agent/confirm_status`)
    /// without holding a bridge socket blocked across interactive UI confirmation.
    pub fn query_confirm_status(
        &self,
        adapter_id: &str,
        session_id: &str,
        pending_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        self.call_raw(
            "agent/confirm_status",
            serde_json::json!({
                "adapter_id": adapter_id,
                "session_id": session_id,
                "pending_id": pending_id,
            }),
        )
    }
}

#[cfg(test)]
mod tests;
