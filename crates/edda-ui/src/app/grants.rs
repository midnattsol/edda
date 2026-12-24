//! Pane capability grants (RO/RW/TTL), command proposals, and broadcast targeting.

use gpui::Context;

use crate::control::ControlServer;
use crate::pane::PaneId;

use super::pane_access::{InputAccess, PaneAccess};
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

struct BroadcastEnableCtx {
    mode: BroadcastMode,
    targets: Vec<PaneId>,
    protected_panes: Vec<PaneId>,
    skipped_protected: usize,
    is_protected_opt_in: bool,
}

mod broadcast;
mod consent;
mod proposals;

impl EddaApp {
    pub fn pane_grant_scope(&self, pane_id: PaneId) -> tieline::CapabilityScope {
        use crate::config::ControlScope;
        if self.config.control.enabled
            && !self.pane_policies.contains_key(&pane_id)
            && !self.pane_owners.contains_key(&pane_id)
        {
            if self.config.control.allow_send == ControlScope::All {
                return tieline::CapabilityScope::ReadWrite;
            }
            if self.config.control.allow_read == ControlScope::All
                && !self
                    .pane_grants
                    .scope_for(&pane_id.0.to_string())
                    .allows_write()
            {
                return tieline::CapabilityScope::ReadOnly;
            }
        }
        if !self.has_pane_grants && self.pane_owners.is_empty() {
            return tieline::CapabilityScope::None;
        }
        let owner_pid = self
            .pane_policies
            .get(&pane_id)
            .and_then(|p| p.access.agent.map(|fp| fp.pid))
            .or_else(|| self.pane_owners.get(&pane_id).map(|(pid, _)| *pid));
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

    pub fn set_pane_grant(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        ttl_secs: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let mut access = self.access_options(pane_id);
        access.ttl = ttl_secs.or(Some(900));
        access.read = super::pane_access::ReadAccess::History;
        access.input = if scope.allows_write() {
            InputAccess::Full
        } else {
            InputAccess::None
        };
        access.split = false;
        access.confirm &= scope.allows_write();
        self.set_pane_access(pane_id, scope, access, cx);
    }

    pub(crate) fn set_pane_access(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        mut access: PaneAccess,
        cx: &mut Context<Self>,
    ) {
        if !self.panes.contains_key(&pane_id) {
            return;
        }
        if scope != tieline::CapabilityScope::None && !access.matches(access.agent.map(|fp| fp.pid))
        {
            self.show_toast(
                crate::i18n::strings(self.language())
                    .access_expired
                    .to_owned(),
                cx,
            );
            return;
        }
        let allow_protected = false;
        let s = crate::i18n::strings(self.language());
        let seq = self.access_revisions.entry(pane_id).or_default();
        *seq += 1;
        let revision = *seq;
        let ttl_secs = access.ttl;
        match scope {
            tieline::CapabilityScope::None => {
                access = PaneAccess::default();
                self.install_access(pane_id, access, access.grant(scope), cx);
                self.protected_write_grants.remove(&pane_id);
                self.show_toast(s.grant_pane_private.to_owned(), cx);
            }
            tieline::CapabilityScope::ReadOnly => {
                self.install_access(pane_id, access, access.grant(scope), cx);
                self.protected_write_grants.remove(&pane_id);
                self.has_pane_grants = true;
                let msg = match ttl_secs {
                    Some(secs) => format!("{} ({} min)", s.grant_shared_ro, secs / 60),
                    None => s.grant_shared_ro.to_owned(),
                };
                self.show_toast(msg, cx);
            }
            tieline::CapabilityScope::ReadWrite => {
                if allow_protected || self.pane_protection(pane_id).protected {
                    let actor = (
                        edda::identity::ExecutionIdentity::human_user(),
                        edda::execution::ExecutionOrigin::InteractiveUi,
                    );
                    if self.execution_coordinator.is_hook_interested(
                        edda::execution::ExecutionHookKind::BeforePrivilegeChange,
                    ) {
                        self.evaluate_execution_hook_async(
                            (
                                edda::execution::ExecutionHookKind::BeforePrivilegeChange,
                                edda::execution::ExecutionAction::PrivilegeChange,
                                Some(pane_id),
                                actor,
                            ),
                            (
                                b"grant:read_write".to_vec(),
                                Some("grant read-write pane capability".to_owned()),
                            ),
                            cx,
                            move |app, exec_req, verdict, cx| match verdict.decision {
                                edda::execution::ExecutionDecision::Allow => {
                                    app.execute_confirmed_privilege_grant(
                                        pane_id,
                                        scope,
                                        access,
                                        revision,
                                        allow_protected,
                                        cx,
                                    );
                                }
                                edda::execution::ExecutionDecision::Confirm => {
                                    app.enqueue_pending_operation(
                                        exec_req,
                                        verdict,
                                        (
                                            "Confirm privilege grant change".to_owned(),
                                            "Privilege grant requires confirmation by policy"
                                                .to_owned(),
                                            format!("pane:{}:read_write", pane_id.0),
                                            vec![pane_id],
                                        ),
                                        super::PendingOperationKind::PrivilegeGrantChange {
                                            pane_id,
                                            scope,
                                            access,
                                            revision,
                                            allow_protected,
                                        },
                                        cx,
                                    );
                                }
                                edda::execution::ExecutionDecision::Deny => {
                                    app.show_toast(
                                        "Privilege grant blocked by policy".to_owned(),
                                        cx,
                                    );
                                }
                            },
                        );
                        return;
                    }
                    let (exec_req, verdict) = self.evaluate_execution_hook_full(
                        edda::execution::ExecutionHookKind::BeforePrivilegeChange,
                        edda::execution::ExecutionAction::PrivilegeChange,
                        Some(pane_id),
                        actor,
                        b"grant:read_write",
                        Some("grant read-write pane capability"),
                    );
                    match verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {}
                        edda::execution::ExecutionDecision::Confirm => {
                            self.enqueue_pending_operation(
                                exec_req,
                                verdict,
                                (
                                    "Confirm privilege grant change".to_owned(),
                                    "Privilege grant requires confirmation by policy".to_owned(),
                                    format!("pane:{}:read_write", pane_id.0),
                                    vec![pane_id],
                                ),
                                super::PendingOperationKind::PrivilegeGrantChange {
                                    pane_id,
                                    scope,
                                    access,
                                    revision,
                                    allow_protected,
                                },
                                cx,
                            );
                            return;
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            self.show_toast("Privilege grant blocked by policy".to_owned(), cx);
                            return;
                        }
                    }
                }
                self.execute_confirmed_privilege_grant(
                    pane_id,
                    scope,
                    access,
                    revision,
                    allow_protected,
                    cx,
                );
                return;
            }
        }
        self.bump_protection_epoch();
    }

    pub(crate) fn execute_confirmed_privilege_grant(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        access: crate::app::pane_access::PaneAccess,
        revision: u64,
        allow_protected: bool,
        cx: &mut Context<Self>,
    ) {
        let s = crate::i18n::strings(self.language());
        if self.access_revisions.get(&pane_id) != Some(&revision) {
            return;
        }
        let grant = access.grant(scope);
        if allow_protected {
            self.protected_write_grants.insert(pane_id, grant.clone());
        } else {
            self.protected_write_grants.remove(&pane_id);
        }
        self.install_access(pane_id, access, grant, cx);
        self.has_pane_grants = true;
        self.emit_after_action(
            edda::execution::ExecutionAction::PrivilegeChange,
            Some(pane_id),
            "grant:read_write",
        );
        self.show_toast(
            access.ttl.map_or_else(
                || s.grant_shared_rw.to_owned(),
                |ttl| format!("{} ({} min)", s.grant_shared_rw, ttl / 60),
            ),
            cx,
        );
        self.bump_protection_epoch();
    }

    pub fn pane_allows_protected_write(&self, pane_id: PaneId) -> bool {
        self.protected_write_grants
            .get(&pane_id)
            .is_some_and(|grant| grant.is_active_at(tieline::unix_now_secs()))
            && self.pane_grant_scope(pane_id).allows_write()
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
        if !self.broadcast_matches(self.broadcast, pane_id) {
            return false;
        }
        if self.config.security.exclude_protected_from_broadcast
            && self.pane_protection(pane_id).protected
        {
            let opt_in_valid = self
                .broadcast_protected_opt_in
                .as_ref()
                .is_some_and(|d| *d == self.current_broadcast_protected_digest(self.broadcast));
            if !opt_in_valid {
                return false;
            }
        }
        self.active_pane_id().is_some_and(|active| {
            self.profile_of(active) == self.profile_of(pane_id)
                || (self.broadcast_guard.confirmed.contains(&active)
                    && self.broadcast_guard.confirmed.contains(&pane_id))
        })
    }

    pub(crate) fn current_broadcast_protected_digest(
        &self,
        mode: BroadcastMode,
    ) -> edda::protection::ProtectionTargetDigest {
        let protected_panes: Vec<PaneId> = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id) && self.pane_protection(id).protected)
            .collect();
        self.current_target_digest(&protected_panes)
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

pub(crate) fn proposal_payload_hash(text: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    format!("{:016x}", h.finish())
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
