use super::*;

type PendingWaiters = Arc<Mutex<HashMap<RpcId, mpsc::SyncSender<RpcResponse>>>>;

enum OutboundCmd {
    Frame(Vec<u8>),
    Close,
}

/// Bidirectional JSON-RPC 2.0 NDJSON connection over child `stdin`/`stdout`/`stderr` streams.
pub struct RpcConnection {
    plugin_id: String,
    outbound_tx: mpsc::SyncSender<OutboundCmd>,
    close_requested: Arc<AtomicBool>,
    pending: PendingWaiters,
    next_id: AtomicI64,
    alive: Arc<AtomicBool>,
    outbound_dropped: Arc<AtomicU64>,
    frame_too_large_count: Arc<AtomicU64>,
    diagnostics: DiagnosticRingBuffer,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl RpcConnection {
    /// Starts dedicated writer, stdout reader, stderr reader, and inbound worker threads
    /// over arbitrary `Write`/`Read` streams (real child stdio pipes or in-memory test pipes).
    pub fn spawn_io<W, ROut, RErr>(
        plugin_id: String,
        generation: u64,
        stdin: W,
        stdout: ROut,
        stderr: RErr,
        handler: Arc<dyn RpcHostHandler>,
        diagnostics: DiagnosticRingBuffer,
    ) -> Arc<Self>
    where
        W: Write + Send + 'static,
        ROut: Read + Send + 'static,
        RErr: Read + Send + 'static,
    {
        let (outbound_tx, outbound_rx) = mpsc::sync_channel::<OutboundCmd>(OUTBOUND_QUEUE_CAPACITY);
        let (inbound_req_tx, inbound_req_rx) =
            mpsc::sync_channel::<RpcRequest>(INBOUND_REQUEST_QUEUE_CAPACITY);
        let pending: PendingWaiters = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let close_requested = Arc::new(AtomicBool::new(false));
        let outbound_dropped = Arc::new(AtomicU64::new(0));
        let frame_too_large_count = Arc::new(AtomicU64::new(0));

        let conn = Arc::new(Self {
            plugin_id: plugin_id.clone(),
            outbound_tx: outbound_tx.clone(),
            close_requested: Arc::clone(&close_requested),
            pending: Arc::clone(&pending),
            next_id: AtomicI64::new(1),
            alive: Arc::clone(&alive),
            outbound_dropped: Arc::clone(&outbound_dropped),
            frame_too_large_count: Arc::clone(&frame_too_large_count),
            diagnostics: diagnostics.clone(),
            threads: Mutex::new(Vec::with_capacity(4)),
        });

        let mut handles = Vec::with_capacity(4);

        // 1. Writer thread
        {
            let alive_w = Arc::clone(&alive);
            let close_w = Arc::clone(&close_requested);
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-wr-{plugin_id}"))
                .spawn(move || {
                    let mut writer = stdin;
                    while !close_w.load(Ordering::Acquire) {
                        match outbound_rx.recv() {
                            Ok(OutboundCmd::Frame(frame)) => {
                                if writer.write_all(&frame).is_err() || writer.flush().is_err() {
                                    break;
                                }
                            }
                            Ok(OutboundCmd::Close) | Err(_) => break,
                        }
                    }
                    drop(writer);
                    alive_w.store(false, Ordering::Release);
                })
            {
                handles.push(h);
            }
        }

        // 2. Inbound request worker thread (decoupled from stdout reader so responses never deadlock)
        {
            let pid = plugin_id.clone();
            let handler_w = Arc::clone(&handler);
            let tx_w = outbound_tx.clone();
            let dropped_w = Arc::clone(&outbound_dropped);
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-in-{plugin_id}"))
                .spawn(move || {
                    while let Ok(req) = inbound_req_rx.recv() {
                        let resp = match handler_w.handle_request(&pid, &req.method, req.params) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(err) => RpcResponse::err(req.id, err),
                        };
                        match encode_ndjson_frame(&resp) {
                            Ok(frame) => {
                                if tx_w.try_send(OutboundCmd::Frame(frame)).is_err() {
                                    dropped_w.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(err) => {
                                let fallback = RpcResponse::err(resp.id, err);
                                if let Ok(frame) = encode_ndjson_frame(&fallback) {
                                    let _ = tx_w.try_send(OutboundCmd::Frame(frame));
                                }
                            }
                        }
                    }
                })
            {
                handles.push(h);
            }
        }

        // 3. Stdout NDJSON reader thread
        {
            let pid = plugin_id.clone();
            let alive_r = Arc::clone(&alive);
            let pending_r = Arc::clone(&pending);
            let tx_r = outbound_tx;
            let dropped_r = Arc::clone(&outbound_dropped);
            let ftl_r = Arc::clone(&frame_too_large_count);
            let diag_r = diagnostics.clone();
            let handler_r = Arc::clone(&handler);
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-rd-{plugin_id}"))
                .spawn(move || {
                    let mut reader = BufReader::new(stdout);
                    loop {
                        match read_ndjson_line_bounded(&mut reader) {
                            Ok(Some(line)) => {
                                if line.is_empty() {
                                    continue;
                                }
                                match parse_incoming_rpc_line(&line) {
                                    Ok(IncomingRpcMessage::Response(resp)) => {
                                        let waiter = {
                                            let mut guard = pending_r
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            guard.remove(&resp.id)
                                        };
                                        if let Some(ch) = waiter {
                                            let _ = ch.send(resp);
                                        }
                                    }
                                    Ok(IncomingRpcMessage::Request(req)) => {
                                        let req_id = req.id.clone();
                                        if inbound_req_tx.try_send(req).is_err() {
                                            dropped_r.fetch_add(1, Ordering::Relaxed);
                                            let busy = RpcResponse::err(
                                                req_id,
                                                RpcErrorObject::new(
                                                    ERR_INTERNAL,
                                                    "host request queue saturated",
                                                ),
                                            );
                                            if let Ok(frame) = encode_ndjson_frame(&busy) {
                                                let _ = tx_r.try_send(OutboundCmd::Frame(frame));
                                            }
                                        }
                                    }
                                    Ok(IncomingRpcMessage::Notification(notif)) => {
                                        handler_r.handle_notification(
                                            &pid,
                                            &notif.method,
                                            notif.params,
                                        );
                                    }
                                    Err(err) => {
                                        diag_r.push_line(&format!(
                                            "[rpc-error {}] {}",
                                            err.code, err.message
                                        ));
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(FrameReadError::FrameTooLarge { bytes_seen }) => {
                                ftl_r.fetch_add(1, Ordering::Relaxed);
                                let err_obj = RpcErrorObject::frame_too_large(bytes_seen);
                                diag_r.push_line(&format!(
                                    "[rpc-error {}] {} ({bytes_seen} bytes > {MAX_FRAME_BYTES})",
                                    err_obj.code, err_obj.message
                                ));
                            }
                            Err(FrameReadError::Io(msg)) => {
                                diag_r.push_line(&format!("[stdout-io] {msg}"));
                                break;
                            }
                        }
                    }

                    alive_r.store(false, Ordering::Release);
                    {
                        let mut guard = pending_r
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.clear();
                    }
                    handler_r.on_transport_closed(&pid, generation);
                })
            {
                handles.push(h);
            }
        }

        // 4. Dedicated stderr diagnostic reader thread (never parsed as RPC; lossy UTF-8 & bounded)
        {
            let diag_err = diagnostics;
            if let Ok(h) = thread::Builder::new()
                .name(format!("edda-rpc-err-{plugin_id}"))
                .spawn(move || {
                    let mut reader = BufReader::new(stderr);
                    while let Some(line) = read_stderr_line_bounded(&mut reader) {
                        diag_err.push_line(&line);
                    }
                })
            {
                handles.push(h);
            }
        }

        {
            let mut tguard = conn
                .threads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *tguard = handles;
        }
        conn
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn outbound_dropped_count(&self) -> u64 {
        self.outbound_dropped.load(Ordering::Relaxed)
    }

    pub fn frame_too_large_count(&self) -> u64 {
        self.frame_too_large_count.load(Ordering::Relaxed)
    }

    pub fn stderr_lines(&self) -> Vec<String> {
        self.diagnostics.snapshot()
    }

    /// Sends a JSON-RPC notification non-blockingly over the bounded queue.
    pub fn notify(&self, method: &str, params: serde_json::Value) -> Result<(), RpcTransportError> {
        if !self.is_alive() {
            return Err(RpcTransportError::Disconnected);
        }
        let notif = RpcNotification {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: method.to_owned(),
            params,
        };
        let frame = encode_ndjson_frame(&notif).map_err(|err| {
            if err.code == ERR_FRAME_TOO_LARGE {
                self.frame_too_large_count.fetch_add(1, Ordering::Relaxed);
                RpcTransportError::FrameTooLarge
            } else {
                RpcTransportError::RemoteError(err)
            }
        })?;
        self.outbound_tx
            .try_send(OutboundCmd::Frame(frame))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => {
                    self.outbound_dropped.fetch_add(1, Ordering::Relaxed);
                    RpcTransportError::QueueFull
                }
                mpsc::TrySendError::Disconnected(_) => RpcTransportError::Disconnected,
            })
    }

    /// Sends a JSON-RPC request and awaits response up to `timeout`, issuing `$/cancelRequest`
    /// if the deadline expires.
    pub fn request(
        &self,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, RpcTransportError> {
        if !self.is_alive() {
            return Err(RpcTransportError::Disconnected);
        }
        let id = RpcId::Number(self.next_id.fetch_add(1, Ordering::Relaxed));
        let req = RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.clone(),
            method: method.to_owned(),
            params,
        };
        let frame = encode_ndjson_frame(&req).map_err(|err| {
            if err.code == ERR_FRAME_TOO_LARGE {
                self.frame_too_large_count.fetch_add(1, Ordering::Relaxed);
                RpcTransportError::FrameTooLarge
            } else {
                RpcTransportError::RemoteError(err)
            }
        })?;

        let (resp_tx, resp_rx) = mpsc::sync_channel::<RpcResponse>(1);
        {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(id.clone(), resp_tx);
        }

        if let Err(send_err) = self.outbound_tx.try_send(OutboundCmd::Frame(frame)) {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&id);
            return Err(match send_err {
                mpsc::TrySendError::Full(_) => {
                    self.outbound_dropped.fetch_add(1, Ordering::Relaxed);
                    RpcTransportError::QueueFull
                }
                mpsc::TrySendError::Disconnected(_) => RpcTransportError::Disconnected,
            });
        }

        match resp_rx.recv_timeout(timeout) {
            Ok(resp) => {
                if let Some(err) = resp.error {
                    Err(RpcTransportError::RemoteError(err))
                } else {
                    Ok(resp.result.unwrap_or(serde_json::Value::Null))
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                {
                    let mut guard = self
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.remove(&id);
                }
                let _ = self.notify("$/cancelRequest", serde_json::json!({ "id": id }));
                Err(RpcTransportError::Timeout)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(RpcTransportError::Disconnected),
        }
    }

    /// Performs the `initialize` -> `initialized` protocol handshake supporting `"1.0"` and `"1.1"`.
    pub fn initialize(
        &self,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcTransportError> {
        let raw_params = serde_json::to_value(params)
            .map_err(|e| RpcTransportError::InvalidResponse(e.to_string()))?;
        let raw_result = self.request("initialize", raw_params, INITIALIZE_TIMEOUT)?;
        let init_res: InitializeResult = serde_json::from_value(raw_result)
            .map_err(|e| RpcTransportError::InvalidResponse(e.to_string()))?;
        if let Some(proto) = &init_res.protocol_version {
            let valid = if params.protocol_version == RPC_PROTOCOL_VERSION {
                proto == RPC_PROTOCOL_VERSION
            } else {
                is_supported_protocol_version(proto)
            };
            if !valid {
                return Err(RpcTransportError::InvalidResponse(format!(
                    "unsupported plugin protocol_version '{proto}' (expected '{}')",
                    params.protocol_version
                )));
            }
        }
        self.notify("initialized", serde_json::json!({}))?;
        Ok(init_res)
    }

    /// Signals the writer thread to exit and drop `ChildStdin` (EOF).
    fn close_outbound_writer(&self) {
        self.close_requested.store(true, Ordering::Release);
        let _ = self.outbound_tx.try_send(OutboundCmd::Close);
    }

    /// Sends a graceful `shutdown` RPC request with `SHUTDOWN_TIMEOUT`, then closes `stdin`.
    pub fn shutdown_graceful(&self) -> Result<(), RpcTransportError> {
        if !self.is_alive() {
            self.close_outbound_writer();
            return Ok(());
        }
        let res = self.request("shutdown", serde_json::json!({}), SHUTDOWN_TIMEOUT);
        self.alive.store(false, Ordering::Release);
        self.close_outbound_writer();
        res.map(|_| ())
    }

    /// Marks the connection closed, signals `stdin` close, and wakes any pending request waiters.
    pub fn close_and_clear_waiters(&self) {
        self.alive.store(false, Ordering::Release);
        self.close_outbound_writer();
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }

    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }
}

/// Bridges [`crate::bus::PluginEventBus`] deliveries directly onto an active
/// [`RpcConnection`] outbound queue without blocking.
pub struct RpcEventSink {
    conn: Arc<RpcConnection>,
}

impl RpcEventSink {
    pub fn new(conn: Arc<RpcConnection>) -> Self {
        Self { conn }
    }
}

impl EventSubscriberSink for RpcEventSink {
    fn try_send_event(&self, event: DispatchedEvent) -> bool {
        if !self.conn.is_alive() {
            return false;
        }
        let Ok(params) = serde_json::to_value(&event) else {
            return false;
        };
        self.conn.notify("event.emit", params).is_ok()
    }
}
