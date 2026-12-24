use super::*;

impl SharedControlServer {
    fn dispatch_to_window(
        request: ControlRequest,
        peer_pid: Option<u32>,
        peer_identity: Option<edda_security_core::identity::ExecutionIdentity>,
        origin: edda_security_core::execution::ExecutionOrigin,
        metadata: ControlExecutionMetadata,
        tx: &async_channel::Sender<PendingControlRequest>,
    ) -> ControlResponse {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if tx
            .send_blocking(PendingControlRequest {
                request,
                peer_pid,
                peer_identity,
                origin,
                metadata,
                reply: reply_tx,
            })
            .is_err()
        {
            ControlResponse::err("edda window closed")
        } else {
            reply_rx
                .recv_timeout(CLIENT_TIMEOUT)
                .unwrap_or_else(|_| ControlResponse::err("request timed out"))
        }
    }

    fn ordered_candidates(
        &self,
        pane_id: Option<u64>,
    ) -> Vec<(u64, async_channel::Sender<PendingControlRequest>)> {
        let mut windows = self.window_senders();
        if windows.len() > 1
            && let Some(pid) = pane_id
            && let Some(preferred_wid) = self.cached_window_for_pane(pid)
            && let Some(pos) = windows.iter().position(|(wid, _)| *wid == preferred_wid)
            && pos > 0
        {
            windows.swap(0, pos);
        }
        windows
    }

    pub(super) fn dispatch_single(
        &self,
        request: ControlRequest,
        peer_pid: Option<u32>,
        peer_identity: Option<edda_security_core::identity::ExecutionIdentity>,
        origin: edda_security_core::execution::ExecutionOrigin,
        metadata: ControlExecutionMetadata,
    ) -> ControlResponse {
        let windows = self.window_senders();
        if windows.is_empty() {
            return ControlResponse::err("edda window closed");
        }
        if windows.len() == 1 {
            return Self::dispatch_to_window(
                request,
                peer_pid,
                peer_identity,
                origin,
                metadata,
                &windows[0].1,
            );
        }

        match &request {
            ControlRequest::Whoami => {
                let mut first_ok: Option<ControlResponse> = None;
                let mut last_err: Option<ControlResponse> = None;
                for (_wid, tx) in &windows {
                    let resp = Self::dispatch_to_window(
                        ControlRequest::Whoami,
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        tx,
                    );
                    match &resp {
                        ControlResponse::Ok { data, .. } => {
                            if !data["caller_pane_id"].is_null() {
                                return resp;
                            }
                            if first_ok.is_none() {
                                first_ok = Some(resp);
                            }
                        }
                        ControlResponse::Error { error, .. } if error == "edda window closed" => {
                            continue;
                        }
                        ControlResponse::Error { .. } => {
                            if last_err.is_none() {
                                last_err = Some(resp);
                            }
                        }
                    }
                }
                first_ok
                    .or(last_err)
                    .unwrap_or_else(|| ControlResponse::err("edda window closed"))
            }
            ControlRequest::List => {
                let mut all_panes = Vec::new();
                let mut total_private = 0u64;
                let mut any_ok = false;
                let mut fallback_ok: Option<ControlResponse> = None;

                for (_wid, tx) in &windows {
                    let resp = Self::dispatch_to_window(
                        ControlRequest::List,
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        tx,
                    );
                    if let ControlResponse::Ok { data, .. } = resp {
                        any_ok = true;
                        if let Some(panes) = data.get("panes").and_then(Value::as_array) {
                            all_panes.extend(panes.iter().cloned());
                            total_private += data
                                .get("private_panes")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                        } else if fallback_ok.is_none() {
                            fallback_ok = Some(ControlResponse::Ok { ok: true, data });
                        }
                    }
                }
                if !any_ok {
                    return ControlResponse::err("edda window closed");
                }
                if all_panes.is_empty()
                    && total_private == 0
                    && let Some(fb) = fallback_ok
                {
                    return fb;
                }
                ControlResponse::ok(json!({
                    "panes": all_panes,
                    "private_panes": total_private,
                }))
            }
            ControlRequest::Read {
                pane_id: Some(id), ..
            }
            | ControlRequest::Status { pane_id: Some(id) }
            | ControlRequest::Send { pane_id: id, .. }
            | ControlRequest::ProposeSend { pane_id: id, .. }
            | ControlRequest::SpawnSplit {
                pane_id: Some(id), ..
            } => {
                let target_id = *id;
                let candidates = self.ordered_candidates(Some(target_id));
                let not_found_msg = format!("pane {target_id} not found");
                for (wid, tx) in candidates {
                    let resp = Self::dispatch_to_window(
                        request.clone(),
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        &tx,
                    );
                    match &resp {
                        ControlResponse::Error { error, .. }
                            if error == &not_found_msg || error == "edda window closed" =>
                        {
                            continue;
                        }
                        _ => {
                            self.cache_pane_window(target_id, wid);
                            return resp;
                        }
                    }
                }
                ControlResponse::err(not_found_msg)
            }
            ControlRequest::Notify {
                pane_id: Some(id), ..
            } => {
                let target_id = *id;
                let candidates = self.ordered_candidates(Some(target_id));
                let not_found_msg = format!("pane {target_id} not found");
                let mut owner_tx = None;
                let mut first_live = None;
                for (wid, tx) in &candidates {
                    if first_live.is_none() {
                        first_live = Some(tx);
                    }
                    let probe = Self::dispatch_to_window(
                        ControlRequest::Status {
                            pane_id: Some(target_id),
                        },
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        ControlRequest::Status {
                            pane_id: Some(target_id),
                        }
                        .default_metadata(),
                        tx,
                    );
                    match &probe {
                        ControlResponse::Error { error, .. }
                            if error == &not_found_msg || error == "edda window closed" =>
                        {
                            continue;
                        }
                        _ => {
                            self.cache_pane_window(target_id, *wid);
                            owner_tx = Some(tx);
                            break;
                        }
                    }
                }
                if let Some(tx) = owner_tx.or(first_live) {
                    Self::dispatch_to_window(request, peer_pid, peer_identity, origin, metadata, tx)
                } else {
                    ControlResponse::err("edda window closed")
                }
            }
            ControlRequest::Read { pane_id: None, .. }
            | ControlRequest::Status { pane_id: None } => {
                let preferred_pane = metadata.target_panes.first().copied();
                let candidates = self.ordered_candidates(preferred_pane);
                let mut last_not_found: Option<ControlResponse> = None;
                for (wid, tx) in candidates {
                    let resp = Self::dispatch_to_window(
                        request.clone(),
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        &tx,
                    );
                    match &resp {
                        ControlResponse::Error { error, .. }
                            if error == "no active pane" || error == "edda window closed" =>
                        {
                            continue;
                        }
                        ControlResponse::Error { error, .. }
                            if error.starts_with("pane ") && error.ends_with(" not found") =>
                        {
                            last_not_found = Some(resp);
                            continue;
                        }
                        _ => {
                            if let Some(pid) = preferred_pane {
                                self.cache_pane_window(pid, wid);
                            }
                            return resp;
                        }
                    }
                }
                last_not_found.unwrap_or_else(|| ControlResponse::err("no active pane"))
            }
            _ => {
                for (_wid, tx) in &windows {
                    let resp = Self::dispatch_to_window(
                        request.clone(),
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        tx,
                    );
                    match &resp {
                        ControlResponse::Error { error, .. } if error == "edda window closed" => {
                            continue;
                        }
                        _ => return resp,
                    }
                }
                ControlResponse::err("edda window closed")
            }
        }
    }
}
