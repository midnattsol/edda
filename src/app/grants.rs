//! Pane capability grants (RO/RW/TTL), command proposals, and broadcast targeting.

use gpui::Context;

use crate::control::ControlServer;
use crate::pane::PaneId;

use super::{BroadcastMode, EddaApp};

impl EddaApp {
    pub fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
            cx.notify();
            return;
        }
        if let Some(id) = self.active_pane_id()
            && let Some(&group) = self.pane_groups.get(&id)
        {
            self.broadcast = BroadcastMode::Group(group);
        } else {
            self.broadcast = BroadcastMode::Tab;
        }
        cx.notify();
    }

    pub fn toggle_broadcast_all(&mut self, cx: &mut Context<Self>) {
        self.broadcast = if self.broadcast == BroadcastMode::All {
            BroadcastMode::Off
        } else {
            BroadcastMode::All
        };
        cx.notify();
    }

    pub fn disable_broadcast(&mut self, cx: &mut Context<Self>) {
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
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
        self.pane_owners.get(&pane_id).map(|(_, name)| name.as_str())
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
        self.show_toast(format!("{}: {}", s.grant_executed_prefix, proposal.text.trim()), cx);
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
        match self.broadcast {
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
