use super::*;

type PaneRestrictions = HashMap<
    u64,
    (
        bool,
        Option<edda_security_core::identity::ProcessFingerprint>,
    ),
>;

// A grant change invalidates only that pane's retained events. The window
// identity also prevents collisions across independent pane namespaces.
pub(super) struct EventAccess {
    scope: crate::ControlScope,
    grants: tieline::GrantTable,
    generations: HashMap<u64, u64>,
    restricted: PaneRestrictions,
}

pub(super) type EventWindows = Arc<Mutex<HashMap<u64, EventAccess>>>;

pub(super) fn visible_event(
    windows: &EventWindows,
    pid: Option<u32>,
    event: &tieline::Event,
) -> bool {
    let (Some(window), Some(pane), Some(generation)) = (
        event.data["window_id"].as_u64(),
        event.data["pane_id"].as_u64(),
        event.data["grant_generation"].as_u64(),
    ) else {
        return false;
    };
    let Ok(access) = windows.lock() else {
        return false;
    };
    let Some(state) = access.get(&window) else {
        return false;
    };
    if state.generations.get(&pane) != Some(&generation) {
        return false;
    }
    use crate::ControlScope;
    let restriction = state.restricted.get(&pane);
    if let Some((false, _)) = restriction {
        return false;
    }
    if let Some((_, Some(fp))) = restriction
        && (pid.map(grant_owner) != Some(fp.pid)
            || edda_exec_runtime::process_supervision::ProcessSupervisor::read_fingerprint(fp.pid)
                != Some(*fp))
    {
        return false;
    }
    match state.scope {
        ControlScope::None => false,
        ControlScope::All if restriction.is_none() => true,
        ControlScope::All | ControlScope::Shared => {
            let resource = pane.to_string();
            let now = tieline::unix_now_secs();
            state
                .grants
                .scope_for_full(&resource, now, None, None)
                .allows_read()
                || pid.is_some_and(|p| {
                    state
                        .grants
                        .scope_for_full(&resource, now, None, Some(grant_owner(p)))
                        .allows_read()
                })
        }
    }
}

impl ControlServer {
    #[cfg(test)]
    pub fn sync_event_access(
        &self,
        scope: crate::ControlScope,
        grants: &tieline::GrantTable,
        changed: Option<u64>,
    ) {
        self.sync_restricted_access(scope, grants, changed, HashMap::new());
    }

    pub fn sync_restricted_access(
        &self,
        scope: crate::ControlScope,
        grants: &tieline::GrantTable,
        changed: Option<u64>,
        restricted: PaneRestrictions,
    ) {
        let Ok(mut windows) = self.shared.access.lock() else {
            return;
        };
        let state = windows
            .entry(self.window_id)
            .or_insert_with(|| EventAccess {
                scope,
                grants: Default::default(),
                generations: Default::default(),
                restricted: Default::default(),
            });
        let retired = if state.scope != scope {
            std::mem::take(&mut state.generations)
        } else {
            if let Some(pane) = changed {
                state.generations.remove(&pane);
            }
            HashMap::new()
        };
        state.scope = scope;
        state.grants = grants.clone();
        state.restricted = restricted;
        // Revoke replay first. Release access before touching the publisher
        // since its synchronous filter takes this same lock.
        drop(windows);
        for pane in retired.keys().copied().chain(changed) {
            self.statuses.forget(&pane);
        }
    }

    #[cfg(test)]
    pub fn publish_status(
        &self,
        pane: u64,
        status: &'static str,
        title: impl FnOnce() -> String,
    ) -> Option<usize> {
        self.publish_pane_state(pane, status, None, 0, title)
    }

    pub fn publish_pane_state(
        &self,
        pane: u64,
        status: &'static str,
        agent_state: Option<edda_plugin_host::adapters::bridge::AgentTurnState>,
        turn_id: u64,
        title: impl FnOnce() -> String,
    ) -> Option<usize> {
        self.statuses.publish_if_changed(pane, (status, agent_state, turn_id), || {
            self.pane_event(
                format!("pane.{status}"),
                pane,
                json!({
                    "pane_id": pane, "status": status, "agent_state": agent_state,
                    "turn_id": turn_id, "title": title(),
                    "published_at_ms": std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
                }),
            )
        })
    }

    pub fn publish_event(&self, topic: &str, data: Value) -> usize {
        let Some(pane) = data["pane_id"].as_u64() else {
            return 0;
        };
        self.shared
            .event_bus
            .publish_event(self.pane_event(topic.to_owned(), pane, data))
    }

    fn pane_event(&self, topic: String, pane: u64, mut data: Value) -> tieline::Event {
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        // Missing access state must never produce a visible frame.
        if let Ok(mut windows) = self.shared.access.lock()
            && let Some(state) = windows.get_mut(&self.window_id)
        {
            data["window_id"] = self.window_id.into();
            data["grant_generation"] = (*state
                .generations
                .entry(pane)
                .or_insert_with(|| NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)))
            .into();
        }
        for field in ["text", "reason", "title"] {
            if let Some(raw) = data[field].as_str() {
                data[field] = edda_security_core::redact::redact_secrets(raw).0.into();
            }
        }
        // An oversized historical frame would break every resume crossing it.
        if data.to_string().len() > MAX_REQUEST_BYTES - 256 {
            for field in ["title", "text", "reason", "agent"] {
                if let Some(raw) = data[field].as_str() {
                    data[field] = raw.chars().take(512).collect::<String>().into();
                }
            }
            data["truncated"] = true.into();
        }
        tieline::Event::new(topic, data)
    }
}
