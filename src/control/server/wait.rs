use super::*;

struct PendingConfirmEntry {
    pending_id: String,
    status: PendingConfirmStatus,
    summary: String,
    detail: Option<String>,
    expires_at: Instant,
    updated_at: Instant,
}

#[derive(Default)]
pub(super) struct PendingConfirmRegistry {
    entries: HashMap<String, PendingConfirmEntry>,
    next_seq: u64,
}

impl PendingConfirmRegistry {
    fn prune(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            if entry.status == PendingConfirmStatus::Pending && now > entry.expires_at {
                entry.status = PendingConfirmStatus::Expired;
                entry.updated_at = now;
            }
        }
        self.entries.retain(|_, entry| {
            entry.status == PendingConfirmStatus::Pending
                || now.saturating_duration_since(entry.updated_at)
                    < PENDING_CONFIRM_RESOLVED_RETENTION
        });
        while self.entries.len() >= PENDING_CONFIRM_CAP {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| (e.status == PendingConfirmStatus::Pending, e.updated_at))
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }
    }

    pub(super) fn register(&mut self, summary: &str, ttl: Duration, now: Instant) -> String {
        self.prune(now);
        self.next_seq = self.next_seq.saturating_add(1);
        let pending_id = format!("pending-ctrl-{}", self.next_seq);
        self.entries.insert(
            pending_id.clone(),
            PendingConfirmEntry {
                pending_id: pending_id.clone(),
                status: PendingConfirmStatus::Pending,
                summary: summary.to_owned(),
                detail: None,
                expires_at: now + ttl,
                updated_at: now,
            },
        );
        pending_id
    }

    pub(super) fn resolve(
        &mut self,
        pending_id: &str,
        status: PendingConfirmStatus,
        detail: Option<String>,
        now: Instant,
    ) -> bool {
        self.prune(now);
        let Some(entry) = self.entries.get_mut(pending_id) else {
            return false;
        };
        entry.status = status;
        entry.detail = detail;
        entry.updated_at = now;
        true
    }

    pub(super) fn cancel_all_pending(&mut self, reason: &str, now: Instant) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if entry.status == PendingConfirmStatus::Pending {
                entry.status = PendingConfirmStatus::Cancelled;
                entry.detail = Some(reason.to_owned());
                entry.updated_at = now;
                changed = true;
            }
        }
        changed
    }

    pub(super) fn snapshot(
        &mut self,
        pending_id: &str,
        now: Instant,
    ) -> Option<PendingConfirmSnapshot> {
        self.prune(now);
        let entry = self.entries.get(pending_id)?;
        Some(PendingConfirmSnapshot {
            pending_id: entry.pending_id.clone(),
            status: entry.status,
            summary: entry.summary.clone(),
            detail: entry.detail.clone(),
        })
    }
}

fn park_wait(
    wait: &mut tieline::WaitContext<'_>,
    lock: &Mutex<u64>,
    changed: &Condvar,
    seen: u64,
    started: Instant,
    mut progress: Value,
) -> Result<(), ControlResponse> {
    let guard = lock
        .lock()
        .map_err(|_| ControlResponse::err("wait signal unavailable"))?;
    if *guard != seen {
        return Ok(());
    }
    // Preserve periodic progress for older clients and let WaitContext
    // suppress unchanged frames between ticks.
    let tick = WAIT_PROGRESS_INTERVAL.as_secs();
    progress["elapsed_secs"] = (started.elapsed().as_secs() / tick * tick).into();
    match wait.park(
        lock,
        changed,
        guard,
        Duration::from_millis(200),
        Some(tieline::Event::new("progress", progress)),
    ) {
        Ok(_) => Ok(()),
        // Recheck the condition and return Edda's legacy timed_out payload.
        Err(resp)
            if resp
                .error
                .as_ref()
                .is_some_and(|e| e.code == tieline::ErrorCode::Timeout) =>
        {
            Ok(())
        }
        Err(_) => Err(ControlResponse::err_with_code(
            ControlErrorCode::Cancelled,
            "wait cancelled",
        )),
    }
}

fn execute_confirmed_wait_loop(
    pending_id: &str,
    timeout_secs: u64,
    router: &SharedControlServer,
    events: &tieline::EventSender,
) -> ControlResponse {
    let pid = pending_id.trim();
    if pid.is_empty() {
        return ControlResponse::err_with_code(
            ControlErrorCode::InvalidRequest,
            "confirmed:<pending_id> requires a non-empty pending_id",
        );
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs);
    let (lock, cvar) = &*router.wait_signal;
    let mut wait = tieline::WaitContext::new(events, "wait", Duration::from_secs(timeout_secs))
        .with_heartbeat(WAIT_PROGRESS_INTERVAL);

    loop {
        if wait.check_cancelled().is_err() {
            return ControlResponse::err_with_code(ControlErrorCode::Cancelled, "wait cancelled");
        }
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let Some(snap) = router.pending_confirmation_status(pid) else {
            return ControlResponse::err_with_code(
                ControlErrorCode::NotFound,
                format!("pending confirmation '{pid}' not found"),
            );
        };
        match snap.status {
            PendingConfirmStatus::Approved => {
                return ControlResponse::ok(json!({
                    "pending_id": snap.pending_id,
                    "matched": true,
                    "status": "confirmed",
                    "outcome": "approved",
                    "detail": snap.detail,
                }));
            }
            PendingConfirmStatus::Denied => {
                return ControlResponse::protected_denied(
                    snap.detail
                        .unwrap_or_else(|| format!("pending confirmation '{pid}' denied")),
                );
            }
            PendingConfirmStatus::Cancelled | PendingConfirmStatus::Invalidated => {
                return ControlResponse::err_with_code(
                    ControlErrorCode::Cancelled,
                    snap.detail
                        .unwrap_or_else(|| format!("pending confirmation '{pid}' cancelled")),
                );
            }
            PendingConfirmStatus::Expired => {
                return ControlResponse::err_with_code(
                    ControlErrorCode::Timeout,
                    snap.detail
                        .unwrap_or_else(|| format!("pending confirmation '{pid}' expired")),
                );
            }
            PendingConfirmStatus::Pending => {}
        }

        let now = Instant::now();
        if now >= deadline {
            return ControlResponse::ok(json!({
                "pending_id": snap.pending_id,
                "matched": false,
                "timed_out": true,
                "status": "pending_confirmation",
            }));
        }

        let progress = json!({
            "pending_id": snap.pending_id, "status": "pending_confirmation",
            "message": snap.summary,
        });
        if let Err(resp) = park_wait(&mut wait, lock, cvar, seen_seq, started, progress) {
            return resp;
        }
    }
}

pub(super) fn execute_wait_loop(
    pane_id: Option<u64>,
    until: &str,
    timeout_secs: u64,
    peer: (
        Option<u32>,
        Option<edda::identity::ExecutionIdentity>,
        edda::execution::ExecutionOrigin,
        ControlExecutionMetadata,
    ),
    router: &SharedControlServer,
    events: &tieline::EventSender,
) -> ControlResponse {
    if let Some(pending_id) = until.strip_prefix("confirmed:") {
        return execute_confirmed_wait_loop(pending_id, timeout_secs, router, events);
    }
    let (peer_pid, peer_identity, origin, metadata) = peer;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs);
    let agent_state = until.strip_prefix("agent:");
    if let Some(state) = agent_state
        && serde_json::from_value::<edda::plugin_host::AgentTurnState>(json!(state)).is_err()
    {
        return ControlResponse::err_with_code(
            ControlErrorCode::InvalidRequest,
            "unknown agent state",
        );
    }
    let match_pat = until.strip_prefix("match:").map(str::to_ascii_lowercase);
    let (lock, cvar) = &*router.wait_signal;

    let mut wait = tieline::WaitContext::new(events, "wait", Duration::from_secs(timeout_secs))
        .with_heartbeat(WAIT_PROGRESS_INTERVAL);

    loop {
        if wait.check_cancelled().is_err() {
            return ControlResponse::err_with_code(ControlErrorCode::Cancelled, "wait cancelled");
        }
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let status_req = ControlRequest::Status { pane_id };
        let mut status_meta = status_req.default_metadata();
        if pane_id.is_none() {
            status_meta.target_panes = metadata.target_panes.clone();
            status_meta.target_groups = metadata.target_groups.clone();
            status_meta.target_profile = metadata.target_profile.clone();
            status_meta.target_tab = metadata.target_tab;
        }
        let resp = router.dispatch_single(
            status_req,
            peer_pid,
            peer_identity.clone(),
            origin,
            status_meta,
        );
        match resp {
            ControlResponse::Error { error, .. } => return ControlResponse::err(error),
            ControlResponse::Ok { data, .. } => {
                let status = data.get("status").and_then(Value::as_str).unwrap_or("idle");
                let tail = data.get("tail").and_then(Value::as_str).unwrap_or("");
                let matched = if let Some(expected) = agent_state {
                    data["agent_state"].as_str() == Some(expected)
                } else if let Some(ref pat) = match_pat {
                    tail.to_ascii_lowercase().contains(pat)
                } else if until.eq_ignore_ascii_case("needs_input") {
                    status == "needs_input"
                } else {
                    status != "working"
                };
                if matched {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": true,
                        "status": status, "agent_state": data.get("agent_state"),
                        "tail": tail,
                    }));
                }

                let now = Instant::now();
                if now >= deadline {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": false,
                        "timed_out": true,
                        "status": status, "agent_state": data.get("agent_state"),
                        "tail": tail,
                    }));
                }

                let progress = json!({
                    "pane_id": data.get("pane_id"), "status": status, "agent_state": data.get("agent_state"), "tail": tail,
                });
                if let Err(resp) = park_wait(&mut wait, lock, cvar, seen_seq, started, progress) {
                    return resp;
                }
            }
        }
    }
}
