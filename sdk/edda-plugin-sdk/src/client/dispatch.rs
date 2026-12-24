use super::*;

enum InboundItem {
    Request(RpcRequest),
    Notification(RpcNotification),
}

/// Executes a [`PluginHandler`] or [`ExecutionPluginHandler`] over process `stdin`/`stdout`
/// or arbitrary `Read`/`Write` streams.
pub struct PluginClient;

impl PluginClient {
    /// Runs the plugin RPC loop over `std::io::stdin()` and `std::io::stdout()`.
    pub fn run_stdio<H: PluginHandler>(handler: &mut H) -> Result<(), ClientError> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        Self::run_io(stdin, stdout, handler)
    }

    /// Runs a v1.1 [`ExecutionPluginHandler`] over `std::io::stdin()` and `std::io::stdout()`.
    pub fn run_execution_stdio<H: ExecutionPluginHandler>(
        handler: &mut H,
    ) -> Result<(), ClientError> {
        let mut adapted = ExecutionPluginAdapter::new(handler);
        Self::run_stdio(&mut adapted)
    }

    /// Runs a v1.1 [`ExecutionPluginHandler`] over arbitrary `Read + Send` and `Write + Send` streams.
    pub fn run_execution_io<R, W, H>(
        reader: R,
        writer: W,
        handler: &mut H,
    ) -> Result<(), ClientError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
        H: ExecutionPluginHandler,
    {
        let mut adapted = ExecutionPluginAdapter::new(handler);
        Self::run_io(reader, writer, &mut adapted)
    }

    /// Runs the plugin RPC loop over arbitrary `Read + Send` and `Write + Send` streams.
    ///
    /// Uses a dedicated reader thread so synchronous callbacks (`on_command`, `on_event`, etc.)
    /// can make concurrent RPC calls back to the Edda host without deadlocking. Exits cleanly
    /// right after sending the `shutdown` response without blocking on `stdin` EOF.
    pub fn run_io<R, W, H>(reader: R, writer: W, handler: &mut H) -> Result<(), ClientError>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
        H: PluginHandler,
    {
        let transport = Arc::new(SharedTransport::new(writer));
        let ops: Arc<dyn TransportOps> = Arc::clone(&transport) as Arc<dyn TransportOps>;
        let ctx = PluginContext { transport: ops };
        let (inbound_tx, inbound_rx) = mpsc::sync_channel::<InboundItem>(INBOUND_CHANNEL_CAPACITY);

        let transport_rd = Arc::clone(&transport);
        let reader_handle = thread::spawn(move || -> Result<(), ClientError> {
            let mut buf_reader = BufReader::new(reader);
            let mut result = Ok(());
            loop {
                match read_ndjson_line_bounded(&mut buf_reader) {
                    Ok(Some(line)) => {
                        if line.is_empty() {
                            continue;
                        }
                        match parse_incoming_rpc_line(&line) {
                            Ok(IncomingRpcMessage::Response(resp)) => {
                                let waiter = {
                                    let mut pending = transport_rd
                                        .pending
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    pending.remove(&resp.id)
                                };
                                if let Some(ch) = waiter {
                                    let _ = ch.send(resp);
                                }
                            }
                            Ok(IncomingRpcMessage::Request(req)) => {
                                if inbound_tx.send(InboundItem::Request(req)).is_err() {
                                    break;
                                }
                            }
                            Ok(IncomingRpcMessage::Notification(notif)) => {
                                if inbound_tx.send(InboundItem::Notification(notif)).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "[edda-plugin-sdk] invalid incoming RPC frame {}: {}",
                                    err.code,
                                    err.message
                                );
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(FrameReadError::FrameTooLarge { bytes_seen }) => {
                        let _ = writeln!(
                            std::io::stderr(),
                            "[edda-plugin-sdk] dropped oversized incoming frame ({bytes_seen} bytes)"
                        );
                    }
                    Err(FrameReadError::Io(msg)) => {
                        result = Err(ClientError::Io(msg));
                        break;
                    }
                }
            }
            transport_rd.close_and_fail_waiters();
            result
        });

        let mut exited_on_shutdown = false;
        while let Ok(item) = inbound_rx.recv() {
            match item {
                InboundItem::Request(req) => {
                    let should_exit = dispatch_request(&transport, &ctx, handler, req)?;
                    if should_exit {
                        exited_on_shutdown = true;
                        break;
                    }
                }
                InboundItem::Notification(notif) => {
                    dispatch_notification(&ctx, handler, notif);
                }
            }
        }

        drop(inbound_rx);
        if exited_on_shutdown {
            transport.close_and_fail_waiters();
            return Ok(());
        }

        match reader_handle.join() {
            Ok(res) => res,
            Err(_) => Err(ClientError::Io("reader thread panicked".to_owned())),
        }
    }
}

fn dispatch_request<W: Write + Send, H: PluginHandler>(
    transport: &Arc<SharedTransport<W>>,
    ctx: &PluginContext,
    handler: &mut H,
    req: RpcRequest,
) -> Result<bool, ClientError> {
    match req.method.as_str() {
        "initialize" => match serde_json::from_value::<InitializeParamsV11>(req.params) {
            Ok(params) => {
                {
                    let mut guard = transport
                        .init
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.protocol_version = if params.protocol_version.trim().is_empty() {
                        RPC_PROTOCOL_VERSION.to_owned()
                    } else {
                        params.protocol_version.trim().to_owned()
                    };
                    guard.plugin_id = params.plugin_id.clone();
                    guard.locale = if params.locale.trim().is_empty() {
                        "en".to_owned()
                    } else {
                        params.locale.clone()
                    };
                    guard.granted_capabilities = params.granted_capabilities.clone();
                    guard.subscribed_events = params.subscribed_events.clone();
                    guard.settings = params.settings.clone();
                    guard.host_app_id = params.host_app_id.clone();
                    guard.host_capabilities = params.host_capabilities.clone();
                }
                let resp = match handler.on_initialize_v11(ctx, &params) {
                    Ok(mut init_res) => {
                        if init_res.protocol_version.is_none() {
                            let fallback =
                                if params.protocol_version.trim() == RPC_PROTOCOL_VERSION_1_1 {
                                    RPC_PROTOCOL_VERSION_1_1
                                } else {
                                    RPC_PROTOCOL_VERSION
                                };
                            init_res.protocol_version = Some(fallback.to_owned());
                        }
                        match serde_json::to_value(init_res) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(e) => {
                                RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string()))
                            }
                        }
                    }
                    Err(err) => RpcResponse::err(req.id, err),
                };
                transport.send_response(resp)?;
                Ok(false)
            }
            Err(e) => {
                transport.send_response(RpcResponse::err(
                    req.id,
                    RpcErrorObject::invalid_params(format!("invalid initialize params: {e}")),
                ))?;
                Ok(false)
            }
        },
        "command.execute" => match serde_json::from_value::<CommandExecuteParams>(req.params) {
            Ok(cmd) => {
                let resp = match handler.on_command(ctx, &cmd.command_id, cmd.args) {
                    Ok(val) => RpcResponse::ok(req.id, val),
                    Err(err) => RpcResponse::err(req.id, err),
                };
                transport.send_response(resp)?;
                Ok(false)
            }
            Err(e) => {
                transport.send_response(RpcResponse::err(
                    req.id,
                    RpcErrorObject::invalid_params(format!("invalid command.execute params: {e}")),
                ))?;
                Ok(false)
            }
        },
        "policy.evaluate" => match serde_json::from_value::<PolicyEvaluationRequest>(req.params) {
            Ok(eval_req) => {
                let resp = match handler.on_policy_evaluate(ctx, &eval_req) {
                    Ok(verdict) => match serde_json::to_value(verdict) {
                        Ok(val) => RpcResponse::ok(req.id, val),
                        Err(e) => RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string())),
                    },
                    Err(err) => RpcResponse::err(req.id, err),
                };
                transport.send_response(resp)?;
                Ok(false)
            }
            Err(e) => {
                transport.send_response(RpcResponse::err(
                    req.id,
                    RpcErrorObject::invalid_params(format!("invalid policy.evaluate params: {e}")),
                ))?;
                Ok(false)
            }
        },
        METHOD_EXECUTION_EVALUATE | "execution.evaluate" => {
            match serde_json::from_value::<ExecutionEvaluateParams>(req.params) {
                Ok(eval_params) => {
                    let resp = match handler.on_execution_evaluate(ctx, &eval_params) {
                        Ok(verdict) => match serde_json::to_value(verdict) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(e) => {
                                RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string()))
                            }
                        },
                        Err(err) => RpcResponse::err(req.id, err),
                    };
                    transport.send_response(resp)?;
                    Ok(false)
                }
                Err(e) => {
                    transport.send_response(RpcResponse::err(
                        req.id,
                        RpcErrorObject::invalid_params(format!(
                            "invalid execution/evaluate params: {e}"
                        )),
                    ))?;
                    Ok(false)
                }
            }
        }
        METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
            match serde_json::from_value::<ExecutionCoverageParams>(req.params) {
                Ok(cov_params) => {
                    let resp = match handler.on_execution_coverage(ctx, &cov_params) {
                        Ok(cov) => match serde_json::to_value(cov) {
                            Ok(val) => RpcResponse::ok(req.id, val),
                            Err(e) => {
                                RpcResponse::err(req.id, RpcErrorObject::internal(e.to_string()))
                            }
                        },
                        Err(err) => RpcResponse::err(req.id, err),
                    };
                    transport.send_response(resp)?;
                    Ok(false)
                }
                Err(e) => {
                    transport.send_response(RpcResponse::err(
                        req.id,
                        RpcErrorObject::invalid_params(format!(
                            "invalid execution/coverage params: {e}"
                        )),
                    ))?;
                    Ok(false)
                }
            }
        }
        "shutdown" => {
            handler.on_shutdown(ctx);
            transport.send_response(RpcResponse::ok(req.id, serde_json::json!({ "ok": true })))?;
            Ok(true)
        }
        other => {
            transport.send_response(RpcResponse::err(
                req.id,
                RpcErrorObject::method_not_found(other),
            ))?;
            Ok(false)
        }
    }
}

fn dispatch_notification<H: PluginHandler>(
    ctx: &PluginContext,
    handler: &mut H,
    notif: RpcNotification,
) {
    match notif.method.as_str() {
        "initialized" => handler.on_initialized(ctx),
        "event.emit" => {
            if let Ok(event) = serde_json::from_value::<DispatchedEvent>(notif.params) {
                handler.on_event(ctx, &event);
            }
        }
        "$/cancelRequest" => {
            if let Ok(cancel) = serde_json::from_value::<CancelRequestParams>(notif.params) {
                handler.on_cancel(&cancel.id);
            }
        }
        _ => {}
    }
}
