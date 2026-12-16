//! Pane capability grants (RO/RW/TTL), command proposals, and broadcast targeting.

use gpui::Context;

use crate::control::ControlServer;
use crate::pane::PaneId;

use super::{BroadcastMode, EddaApp};

#[derive(Default)]
pub(super) struct BroadcastGuard {
    pub(super) pending: Option<(Option<BroadcastMode>, Vec<PaneId>, std::time::Instant)>,
    confirmed: Vec<PaneId>,
}

impl BroadcastGuard {
    fn check(
        &mut self,
        mode: Option<BroadcastMode>,
        mut targets: Vec<PaneId>,
        mixed: bool,
    ) -> bool {
        targets.sort_unstable_by_key(|id| id.0);
        let repeat = self.pending.take().is_some_and(|(m, ids, time)| {
            m == mode && ids == targets && time.elapsed().as_secs() < 5
        });
        if mixed && !repeat {
            self.pending = Some((mode, targets, std::time::Instant::now()));
            return false;
        }
        if mode.is_some() {
            self.confirmed = if mixed { targets } else { Vec::new() };
        }
        true
    }
}

impl EddaApp {
    pub(super) fn confirm_broadcast(
        &mut self,
        mode: Option<BroadcastMode>,
        targets: Vec<PaneId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let mut profiles = targets.iter().map(|&id| self.profile_of(id));
        let mixed = profiles
            .next()
            .is_some_and(|first| profiles.any(|p| p != first));
        if self.broadcast_guard.check(mode, targets, mixed) {
            return true;
        }
        self.show_toast(self.profile_warning(), cx);
        false
    }

    fn set_broadcast(&mut self, mode: BroadcastMode, cx: &mut Context<Self>) {
        let targets = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id))
            .collect();
        if self.confirm_broadcast(Some(mode), targets, cx) {
            self.broadcast = mode;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        let mode = if self.broadcast != BroadcastMode::Off {
            BroadcastMode::Off
        } else if let Some(group) = self
            .active_pane_id()
            .and_then(|id| self.pane_groups.get(&id))
        {
            BroadcastMode::Group(*group)
        } else {
            BroadcastMode::Tab
        };
        self.set_broadcast(mode, cx);
    }

    pub fn toggle_broadcast_all(&mut self, cx: &mut Context<Self>) {
        self.set_broadcast(
            if self.broadcast == BroadcastMode::All {
                BroadcastMode::Off
            } else {
                BroadcastMode::All
            },
            cx,
        );
    }

    pub fn disable_broadcast(&mut self, cx: &mut Context<Self>) {
        self.broadcast_guard = Default::default();
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn pane_grant_scope(&self, pane_id: PaneId) -> tieline::CapabilityScope {
        if !self.has_pane_grants && self.pane_owners.is_empty() {
            return tieline::CapabilityScope::None;
        }
        let owner_pid = self.pane_owners.get(&pane_id).map(|(pid, _)| *pid);
        self.pane_grants.scope_for_full(
            &pane_id.0.to_string(),
            tieline::unix_now_secs(),
            None,
            owner_pid,
        )
    }

    pub fn pane_owner_name(&self, pane_id: PaneId) -> Option<&str> {
        self.pane_owners
            .get(&pane_id)
            .map(|(_, name)| name.as_str())
    }

    pub fn control_subscriber_count(&self) -> usize {
        self.control_server
            .as_ref()
            .map_or(0, ControlServer::subscriber_count)
    }

    pub fn approve_pane_proposal(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(proposal) = self.pending_proposals.remove(&pane_id) else {
            return;
        };
        if let Some(session) = self.panes.get(&pane_id) {
            let mut payload = proposal.text.clone();
            if !payload.ends_with('\n') && !payload.ends_with('\r') {
                payload.push('\r');
            }
            session.write_input(payload.as_bytes());
        }
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal_approved",
                serde_json::json!({
                    "pane_id": pane_id.0,
                    "text": proposal.text,
                }),
            );
            srv.notify_state_changed();
        }
        let s = crate::i18n::strings(self.language());
        self.show_toast(
            format!("{}: {}", s.grant_executed_prefix, proposal.text.trim()),
            cx,
        );
    }

    pub fn reject_pane_proposal(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(proposal) = self.pending_proposals.remove(&pane_id) else {
            return;
        };
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal_rejected",
                serde_json::json!({
                    "pane_id": pane_id.0,
                    "text": proposal.text,
                }),
            );
            srv.notify_state_changed();
        }
        let s = crate::i18n::strings(self.language());
        self.show_toast(s.grant_proposal_rejected.to_owned(), cx);
    }

    pub fn set_pane_grant(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        ttl_secs: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let s = crate::i18n::strings(self.language());
        let key = pane_id.0.to_string();
        self.pane_owners.remove(&pane_id);
        match scope {
            tieline::CapabilityScope::None => {
                self.pane_grants.revoke(&key);
                self.show_toast(s.grant_pane_private.to_owned(), cx);
            }
            tieline::CapabilityScope::ReadOnly => {
                let grant = match ttl_secs {
                    Some(secs) => tieline::Grant::with_ttl_secs(scope, secs),
                    None => tieline::Grant::permanent(scope),
                };
                self.pane_grants.set(key, grant);
                self.has_pane_grants = true;
                let msg = match ttl_secs {
                    Some(secs) => format!("{} ({} min)", s.grant_shared_ro, secs / 60),
                    None => s.grant_shared_ro.to_owned(),
                };
                self.show_toast(msg, cx);
            }
            tieline::CapabilityScope::ReadWrite => {
                let grant = match ttl_secs {
                    Some(secs) => tieline::Grant::with_ttl_secs(scope, secs),
                    None => tieline::Grant::permanent(scope),
                };
                self.pane_grants.set(key, grant);
                self.has_pane_grants = true;
                self.show_toast(s.grant_shared_rw.to_owned(), cx);
            }
        }
    }

    pub fn set_pane_group(&mut self, pane_id: PaneId, group: Option<u8>) {
        self.terminal_keys.clear();
        match group {
            Some(g) => {
                self.pane_groups.insert(pane_id, g.clamp(1, 4));
            }
            None => {
                self.pane_groups.remove(&pane_id);
            }
        }
    }

    /// Single source of truth: returns `true` if `pane_id` will receive broadcast input right now.
    pub fn is_pane_broadcast_target(&self, pane_id: PaneId) -> bool {
        self.broadcast_matches(self.broadcast, pane_id)
            && self.active_pane_id().is_some_and(|active| {
                self.profile_of(active) == self.profile_of(pane_id)
                    || (self.broadcast_guard.confirmed.contains(&active)
                        && self.broadcast_guard.confirmed.contains(&pane_id))
            })
    }

    fn broadcast_matches(&self, mode: BroadcastMode, pane_id: PaneId) -> bool {
        match mode {
            BroadcastMode::Off => false,
            BroadcastMode::All => true,
            BroadcastMode::Tab => self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.root.contains(pane_id)),
            BroadcastMode::Group(g) => self.pane_groups.get(&pane_id) == Some(&g),
        }
    }
}

#[test]
fn cross_profile_confirmation_is_bound_to_targets_and_mode() {
    let mut guard = BroadcastGuard::default();
    let mode = Some(BroadcastMode::All);
    let ids = vec![PaneId(1), PaneId(2)];
    assert!(!guard.check(mode, ids.clone(), true));
    assert!(!guard.check(None, ids.clone(), true));
    assert!(!guard.check(mode, vec![PaneId(1), PaneId(3)], true));
    assert!(!guard.check(mode, ids.clone(), true));
    assert!(guard.check(mode, ids.clone(), true));
    assert_eq!(guard.confirmed, ids);
    assert!(guard.check(Some(BroadcastMode::Tab), ids, false));
    assert!(guard.confirmed.is_empty());
}
