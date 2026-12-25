//! Local terminal access. Coordinator participant labels are not credentials.
use super::EddaApp;
use crate::pane::PaneId;
use edda::identity::ProcessFingerprint;
use edda::process_supervision::ProcessSupervisor;
use gpui::Context;
use tieline::CapabilityScope;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InputAccess {
    None,
    Text,
    Full,
}

impl InputAccess {
    pub fn accepts(self, text: &str) -> bool {
        match self {
            Self::None => false,
            Self::Text => !text.contains(char::is_control),
            Self::Full => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReadAccess {
    None,
    Screen,
    History,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct PaneAccess {
    pub read: ReadAccess,
    pub input: InputAccess,
    pub split: bool,
    pub confirm: bool,
    pub agent: Option<ProcessFingerprint>,
    pub ttl: Option<u64>,
}

impl Default for PaneAccess {
    fn default() -> Self {
        Self {
            read: ReadAccess::History,
            input: InputAccess::None,
            split: false,
            confirm: false,
            agent: None,
            ttl: Some(900),
        }
    }
}

impl PaneAccess {
    pub fn scope(self) -> CapabilityScope {
        if self.input != InputAccess::None || self.split {
            CapabilityScope::ReadWrite
        } else if self.read != ReadAccess::None {
            CapabilityScope::ReadOnly
        } else {
            CapabilityScope::None
        }
    }
    pub fn grant(self, scope: CapabilityScope) -> tieline::Grant {
        let mut grant = match self.ttl {
            Some(ttl) => tieline::Grant::with_ttl_secs(scope, ttl),
            None => tieline::Grant::permanent(scope),
        };
        if let Some(fp) = self.agent {
            grant = grant.with_pid(fp.pid);
        }
        grant
    }
    pub fn matches(self, pid: Option<u32>) -> bool {
        self.agent.is_none_or(|fp| {
            Some(fp.pid) == pid && ProcessSupervisor::read_fingerprint(fp.pid) == Some(fp)
        })
    }
}

#[derive(Default)]
pub(crate) struct PanePolicy {
    pub access: PaneAccess,
    pub expires: Option<u64>,
}

// Names are display hints only. In particular, "tieline" can be the
// executable of a separate client, as well as the channel used by Edda.
fn peer_label(name: Option<&str>, edda_mcp: bool) -> String {
    if edda_mcp {
        return "Edda MCP".into();
    }
    let raw = name.unwrap_or_default().trim();
    if raw.eq_ignore_ascii_case("edda") || raw.eq_ignore_ascii_case("edda.exe") {
        return "Edda".into();
    }
    if raw.eq_ignore_ascii_case("tieline") || raw.eq_ignore_ascii_case("tieline.exe") {
        return "Tieline".into();
    }
    raw.chars().filter(|ch| !ch.is_control()).take(96).collect()
}

impl EddaApp {
    pub(super) fn remember_control_peer(
        &mut self,
        fp: ProcessFingerprint,
        name: Option<&str>,
        edda_mcp: bool,
    ) {
        // Keep active clients near the front even if many short-lived peers
        // arrive. The chooser takes its own stable snapshot before rendering.
        self.control_peers.retain(|(old, _)| old.pid != fp.pid);
        self.control_peers
            .insert(0, (fp, peer_label(name, edda_mcp)));
        self.control_peers.truncate(128);
    }

    pub(crate) fn access_options(&self, id: PaneId) -> PaneAccess {
        if let Some(policy) = self.pane_policies.get(&id) {
            if policy
                .expires
                .is_some_and(|end| end <= tieline::unix_now_secs())
            {
                return PaneAccess {
                    agent: policy.access.agent,
                    ..Default::default()
                };
            }
            return policy.access;
        }
        let mut options = PaneAccess::default();
        if !self.pane_owners.contains_key(&id)
            && self.config.control.allow_read != crate::config::ControlScope::All
        {
            options.read = ReadAccess::None;
        }
        if self.pane_grant_scope(id).allows_write() {
            options.input = InputAccess::Full;
        }
        if let Some((pid, _)) = self.pane_owners.get(&id) {
            options.agent = self
                .control_peers
                .iter()
                .find(|(peer, _)| peer.pid == *pid)
                .map(|(peer, _)| *peer)
                .or_else(|| ProcessSupervisor::read_fingerprint(*pid))
                .or(Some(ProcessFingerprint {
                    pid: *pid,
                    start_time: 0,
                }));
        }
        options
    }

    pub(crate) fn install_access(
        &mut self,
        id: PaneId,
        access: PaneAccess,
        grant: tieline::Grant,
        cx: &mut Context<Self>,
    ) {
        let state = self.pane_policies.entry(id).or_default();
        state.access = access;
        let expiry = grant.expires_at_unix;
        state.expires = expiry;
        self.pending_proposals.remove(&id);
        self.pane_owners.remove(&id);
        self.pane_grants.set(id.0.to_string(), grant);
        self.sync_event_access(Some(id));
        if let Some(end) = expiry {
            cx.spawn(async move |this, cx| {
                loop {
                    let left = end.saturating_sub(tieline::unix_now_secs());
                    cx.background_executor()
                        .timer(std::time::Duration::from_secs(left.min(60)))
                        .await;
                    let keep = this.update(cx, |app, cx| {
                        if app.pane_policies.get(&id).and_then(|p| p.expires) != Some(end) {
                            return false;
                        }
                        let expired = end <= tieline::unix_now_secs();
                        if expired {
                            app.pending_proposals.remove(&id);
                            app.sync_event_access(Some(id));
                            app.bump_protection_epoch();
                        }
                        cx.notify();
                        !expired
                    });
                    if !matches!(keep, Ok(true)) {
                        break;
                    }
                }
            })
            .detach();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_distinguish_the_edda_bridge_from_independent_clients() {
        assert_eq!(peer_label(Some("tieline"), true), "Edda MCP");
        assert_eq!(peer_label(Some("edda"), false), "Edda");
        assert_eq!(peer_label(Some("tieline"), false), "Tieline");
        assert_eq!(peer_label(Some("cynamon"), false), "cynamon");
    }

    #[test]
    fn read_and_write_are_independent() {
        let mut options = PaneAccess {
            read: ReadAccess::None,
            ..Default::default()
        };
        assert_eq!(options.scope(), CapabilityScope::None);
        options.input = InputAccess::Text;
        assert!(options.scope().allows_write());
        assert_eq!(options.read, ReadAccess::None);
        options.input = InputAccess::None;
        options.read = ReadAccess::Screen;
        assert_eq!(options.scope(), CapabilityScope::ReadOnly);
        assert_eq!(options.read, ReadAccess::Screen);
        options.split = true;
        assert!(options.scope().allows_write());
        assert!(!options.input.accepts("send"));
    }
    #[test]
    fn text_cannot_send_terminal_controls() {
        for text in ["ls\n", "\r", "\u{1b}[A", "\t", "\u{7f}", "\u{9b}"] {
            assert!(!InputAccess::Text.accepts(text));
            assert!(InputAccess::Full.accepts(text));
        }
        assert!(InputAccess::Text.accepts("hola 世界"));
        assert!(!InputAccess::None.accepts("a"));
    }
    #[test]
    fn grants_bind_to_process_and_expire() {
        let fp = ProcessSupervisor::read_fingerprint(std::process::id()).unwrap();
        let access = PaneAccess {
            agent: Some(fp),
            ttl: Some(0),
            ..Default::default()
        };
        let grant = access.grant(access.scope());
        assert!(!grant.is_active_at(tieline::unix_now_secs()));
        assert!(!grant.matches_pid(None));
        assert!(access.matches(Some(fp.pid)));
        assert!(!access.matches(None));
        let stale = PaneAccess {
            agent: Some(ProcessFingerprint {
                start_time: fp.start_time + 1,
                ..fp
            }),
            ..access
        };
        assert!(!stale.matches(Some(fp.pid)));
    }
}
