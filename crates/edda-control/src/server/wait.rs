use super::*;

struct PendingConfirmEntry {
    pending_id: String,
    resolution: Option<ControlConfirmResolution>,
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
            if entry.resolution.is_none() && now > entry.expires_at {
                entry.resolution = Some(ControlConfirmResolution::Expired);
                entry.updated_at = now;
            }
        }
        self.entries.retain(|_, entry| {
            entry.resolution.is_none()
                || now.saturating_duration_since(entry.updated_at)
                    < PENDING_CONFIRM_RESOLVED_RETENTION
        });
        while self.entries.len() >= PENDING_CONFIRM_CAP {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| (e.resolution.is_none(), e.updated_at))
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
                resolution: None,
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
        resolution: ControlConfirmResolution,
        detail: Option<String>,
        now: Instant,
    ) -> bool {
        self.prune(now);
        let Some(entry) = self.entries.get_mut(pending_id) else {
            return false;
        };
        if entry.resolution.is_some() {
            return false;
        }
        entry.resolution = Some(resolution);
        entry.detail = detail;
        entry.updated_at = now;
        true
    }

    pub(super) fn cancel_all_pending(&mut self, reason: &str, now: Instant) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if entry.resolution.is_none() {
                entry.resolution = Some(ControlConfirmResolution::Cancelled);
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
            resolution: entry.resolution,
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
    // Tieline wakes at least every 100 ms to check cancellation. Keep those
    // ticks on the worker. Re-authorize through the window on change or heartbeat.
    let mut guard = guard;
    let parked = Instant::now();
    // Pending confirmations have independent expiry times with no UI signal.
    let refresh = refresh_interval(&progress);
    let mut frame = Some(tieline::Event::new("progress", progress));
    loop {
        match wait.park(
            lock,
            changed,
            guard,
            Duration::from_millis(200),
            frame.take(),
        ) {
            Ok(next) if *next == seen && parked.elapsed() < refresh => guard = next,
            Ok(_) => return Ok(()),
            // Recheck the condition and return Edda's legacy timed_out payload.
            Err(resp)
                if resp
                    .error
                    .as_ref()
                    .is_some_and(|e| e.code == tieline::ErrorCode::Timeout) =>
            {
                return Ok(());
            }
            Err(_) => {
                return Err(ControlResponse::err_with_code(
                    ControlErrorCode::Cancelled,
                    "wait cancelled",
                ));
            }
        }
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
    let (lock, cvar) = &router.wait_signal;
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
        if let Some(response) = confirmed_response(&snap) {
            return response;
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
    after_turn: Option<u64>,
    timeout_secs: u64,
    peer: (
        Option<u32>,
        Option<edda_security_core::identity::ExecutionIdentity>,
        edda_security_core::execution::ExecutionOrigin,
        ControlExecutionMetadata,
    ),
    router: &SharedControlServer,
    events: &tieline::EventSender,
) -> ControlResponse {
    let agent_state = until.strip_prefix("agent:");
    if let Err(resp) = validate_agent_wait(agent_state, pane_id, after_turn) {
        return resp;
    }
    if let Some(pending_id) = until.strip_prefix("confirmed:") {
        return execute_confirmed_wait_loop(pending_id, timeout_secs, router, events);
    }
    let (peer_pid, peer_identity, origin, metadata) = peer;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs);
    let match_pat = until.strip_prefix("match:").map(str::to_ascii_lowercase);
    let (lock, cvar) = wait_signal(router, pane_id, agent_state);

    let mut wait = tieline::WaitContext::new(events, "wait", Duration::from_secs(timeout_secs))
        .with_heartbeat(WAIT_PROGRESS_INTERVAL);

    loop {
        if wait.check_cancelled().is_err() {
            return ControlResponse::err_with_code(ControlErrorCode::Cancelled, "wait cancelled");
        }
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let (status_req, status_meta) = wait_status_request(pane_id, after_turn, &metadata);
        let resp = router.dispatch_single(
            status_req,
            peer_pid,
            peer_identity.clone(),
            origin,
            status_meta,
        );
        match resp {
            err @ ControlResponse::Error { .. } => return err,
            ControlResponse::Ok { data, .. } => {
                let (matched, mut progress) =
                    wait_progress(&data, agent_state, after_turn, match_pat.as_deref(), until);
                if matched || Instant::now() >= deadline {
                    progress["matched"] = matched.into();
                    if !matched {
                        progress["timed_out"] = true.into();
                    }
                    return ControlResponse::ok(progress);
                }
                if let Err(resp) = park_wait(&mut wait, lock, cvar, seen_seq, started, progress) {
                    return resp;
                }
            }
        }
    }
}

fn refresh_interval(progress: &Value) -> Duration {
    if progress.get("pending_id").is_some() {
        Duration::from_millis(100)
    } else {
        WAIT_PROGRESS_INTERVAL
    }
}

fn confirmed_response(snap: &PendingConfirmSnapshot) -> Option<ControlResponse> {
    let pid = &snap.pending_id;
    Some(match snap.resolution? {
        ControlConfirmResolution::Approved => ControlResponse::ok(json!({
            "pending_id": snap.pending_id,
            "matched": true,
            "status": "confirmed",
            "outcome": "approved",
            "detail": snap.detail,
        })),
        ControlConfirmResolution::Denied => ControlResponse::protected_denied(
            snap.detail
                .clone()
                .unwrap_or_else(|| format!("pending confirmation '{pid}' denied")),
        ),
        ControlConfirmResolution::Cancelled | ControlConfirmResolution::Invalidated => {
            ControlResponse::err_with_code(
                ControlErrorCode::Cancelled,
                snap.detail
                    .clone()
                    .unwrap_or_else(|| format!("pending confirmation '{pid}' cancelled")),
            )
        }
        ControlConfirmResolution::Expired => ControlResponse::err_with_code(
            ControlErrorCode::Timeout,
            snap.detail
                .clone()
                .unwrap_or_else(|| format!("pending confirmation '{pid}' expired")),
        ),
    })
}

fn wait_status_request(
    pane_id: Option<u64>,
    after_turn: Option<u64>,
    metadata: &ControlExecutionMetadata,
) -> (ControlRequest, ControlExecutionMetadata) {
    let status_req = ControlRequest::Status { pane_id };
    let mut status_meta = status_req.default_metadata();
    // The opt-in turn checkpoint is a state-only operation. A silent
    // completion notification never needs to collect terminal contents.
    if after_turn.is_some() {
        status_meta.fields = Some(
            ["pane_id", "status", "agent_state", "turn_id"]
                .map(String::from)
                .into(),
        );
    }
    if pane_id.is_none() {
        status_meta.target_panes = metadata.target_panes.clone();
        status_meta.target_groups = metadata.target_groups.clone();
        status_meta.target_profile = metadata.target_profile.clone();
        status_meta.target_tab = metadata.target_tab;
    }
    (status_req, status_meta)
}

fn wait_progress(
    data: &Value,
    agent_state: Option<&str>,
    after_turn: Option<u64>,
    match_pat: Option<&str>,
    until: &str,
) -> (bool, Value) {
    let status = data.get("status").and_then(Value::as_str).unwrap_or("idle");
    let tail = data.get("tail").and_then(Value::as_str).unwrap_or("");
    let matched = if let Some(expected) = agent_state {
        data["agent_state"].as_str() == Some(expected)
            && after_turn.is_none_or(|id| data["turn_id"].as_u64().is_some_and(|now| now > id))
    } else if let Some(pat) = match_pat {
        tail.to_ascii_lowercase().contains(pat)
    } else if until.eq_ignore_ascii_case("needs_input") {
        status == "needs_input"
    } else {
        status != "working"
    };
    let progress = json!({
        "pane_id": data.get("pane_id"),
        "status": status,
        "agent_state": data.get("agent_state"),
        "turn_id": data.get("turn_id"),
        "tail": tail,
    });
    (matched, progress)
}

fn validate_agent_wait(
    state: Option<&str>,
    pane: Option<u64>,
    after: Option<u64>,
) -> Result<(), ControlResponse> {
    let invalid = |msg| ControlResponse::err_with_code(ControlErrorCode::InvalidRequest, msg);
    if after.is_some() && (pane.is_none() || state.is_none()) {
        return Err(invalid("after_turn requires a pane and agent state"));
    }
    if let Some(name) = state
        && serde_json::from_value::<edda_plugin_host::adapters::bridge::AgentTurnState>(json!(name))
            .is_err()
    {
        return Err(invalid("unknown agent state"));
    }
    Ok(())
}

fn wait_signal<'a>(
    router: &'a SharedControlServer,
    pane_id: Option<u64>,
    agent_state: Option<&str>,
) -> &'a (Mutex<u64>, Condvar) {
    // Only explicit agent-state waits can ignore ordinary terminal redraws.
    if pane_id.is_some() && agent_state.is_some() {
        &router.wait_signal
    } else {
        &router.output_signal
    }
}
