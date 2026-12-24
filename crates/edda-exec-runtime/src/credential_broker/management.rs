use super::*;

impl CredentialBroker {
    pub fn active_lease_count(&self) -> usize {
        let mut active = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active.retain(|weak| {
            weak.upgrade().is_some_and(|lease| {
                !lease.is_revoked()
                    && !lease.is_expired()
                    && !(lease.single_use && lease.is_consumed())
            })
        });
        active.len()
    }

    pub fn revoke_lease(&self, lease_id: SecretLeaseId) -> bool {
        let revoked_leases = self.revoke_matching(|lease| lease.lease_id == lease_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_revoked",
                Some("Explicit lease revocation"),
            );
        }
        !revoked_leases.is_empty()
    }

    pub fn revoke_session_leases(&self, session_id: &ExecutionSessionId) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.session_id == session_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_session_revoked",
                Some("Session closed or invalidated"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_actor_leases(&self, actor_id: &ActorId) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.actor_id == actor_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_actor_revoked",
                Some("Actor changed or invalidated"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_scope_leases(&self, scope: &ScopeRef) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.scope == scope);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_scope_revoked",
                Some("Destination/profile/scope changed or invalidated"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_ref_leases(&self, ref_id: &SecretRefId) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.ref_id == ref_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_ref_revoked",
                Some("Secret reference updated or deleted"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_all_leases(&self, reason: &str) -> usize {
        let revoked_leases = self.revoke_matching(|_| true);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_policy_revoked",
                Some(reason),
            );
        }
        revoked_leases.len()
    }

    fn revoke_matching(&self, mut pred: impl FnMut(&SecretLease) -> bool) -> Vec<Arc<SecretLease>> {
        let mut active = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_leases = Vec::new();
        active.retain(|weak| {
            if let Some(lease) = weak.upgrade() {
                if lease.is_revoked() || (lease.single_use && lease.is_consumed()) {
                    return false;
                }
                if pred(&lease) {
                    lease.revoke();
                    revoked_leases.push(lease);
                    return false;
                }
                true
            } else {
                false
            }
        });
        revoked_leases
    }

    /// Management API: checks if a [`SecretRefId`] exists in the underlying [`SecretStoreBackend`]
    /// without reading secret material.
    pub fn contains_secret_ref(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
        self.store.contains(ref_id)
    }

    /// Management API: creates or updates a [`SecretRefId`] through [`SecretStoreBackend`],
    /// revokes any stale active leases for that reference, and emits a redacted audit record
    /// (`secret_ref_created` / `secret_ref_updated`, never raw secret bytes).
    pub fn store_secret_ref(
        &self,
        ref_id: &SecretRefId,
        secret: SecretValue,
        actor: &ExecutionActor,
        scope: &ScopeRef,
    ) -> Result<(), CredentialBrokerError> {
        let existed = self.store.contains(ref_id).unwrap_or(false);
        self.store.store_secret(ref_id, secret)?;
        let _ = self.revoke_ref_leases(ref_id);
        let (kind, code) = if existed {
            ("secret_ref_updated", "secret_ref_updated")
        } else {
            ("secret_ref_created", "secret_ref_created")
        };
        self.audit_management_event(kind, ref_id, actor, scope, code);
        Ok(())
    }

    /// Management API: deletes a [`SecretRefId`] through [`SecretStoreBackend`], revokes any
    /// active leases for that reference, and emits a redacted `secret_ref_deleted` audit record.
    pub fn delete_secret_ref(
        &self,
        ref_id: &SecretRefId,
        actor: &ExecutionActor,
        scope: &ScopeRef,
    ) -> Result<(), CredentialBrokerError> {
        self.store.delete_secret(ref_id)?;
        let _ = self.revoke_ref_leases(ref_id);
        self.audit_management_event(
            "secret_ref_deleted",
            ref_id,
            actor,
            scope,
            "secret_ref_deleted",
        );
        Ok(())
    }

    /// Returns a shared handle to the underlying [`SecretStoreBackend`] for explicit
    /// settings-management transactions (never exposed to plugins/agents).
    pub fn store_backend(&self) -> Arc<dyn SecretStoreBackend> {
        Arc::clone(&self.store)
    }

    fn audit_management_event(
        &self,
        event_name: &str,
        ref_id: &SecretRefId,
        actor: &ExecutionActor,
        scope: &ScopeRef,
        code: &str,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec = AuditRecord::new(
            self.host_app_id.clone(),
            AuditEventKind::Custom(event_name.to_owned()),
        );
        rec.scope = Some(scope.clone());
        rec.actor_id = Some(actor.id.clone());
        rec.actor_kind = Some(actor.kind);
        rec.target_summary = Some(ref_id.as_str().to_owned());
        rec.outcome_code = Some(code.to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), ref_id.as_str().to_owned());
        rec.metadata
            .insert("backend".to_owned(), self.store.backend_name().to_owned());
        let _ = log.record(rec.redacted());
    }

    pub(super) fn audit_lease_event(
        &self,
        kind: AuditEventKind,
        lease: &SecretLease,
        code: &str,
        reason: Option<&str>,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec = AuditRecord::new(self.host_app_id.clone(), kind);
        rec.session_id = Some(lease.session_id.clone());
        rec.scope = Some(lease.scope.clone());
        rec.actor_id = Some(lease.actor_id.clone());
        rec.hook = Some(ExecutionHookKind::BeforeSecretAccess);
        rec.action = Some(ExecutionAction::SecretAccess);
        rec.target_summary = Some(lease.ref_id.as_str().to_owned());
        rec.reason = reason.map(str::to_owned);
        rec.outcome_code = Some(code.to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), lease.ref_id.as_str().to_owned());
        rec.metadata
            .insert("lease_id".to_owned(), lease.lease_id.to_string());
        rec.metadata.insert(
            "revocation_boundary".to_owned(),
            "pre_delivery_only_cannot_retract_injected_child_env".to_owned(),
        );
        let _ = log.record(rec.redacted());
    }

    pub(super) fn audit_issued(&self, req: &SecretLeaseRequest, lease_id: SecretLeaseId) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec = AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SecretLeaseIssued);
        rec.session_id = Some(req.session_id.clone());
        rec.scope = Some(req.scope.clone());
        rec.actor_id = Some(req.actor.id.clone());
        rec.actor_kind = Some(req.actor.kind);
        rec.hook = Some(ExecutionHookKind::BeforeSecretAccess);
        rec.action = Some(ExecutionAction::SecretAccess);
        rec.decision = Some(ExecutionDecision::Allow);
        rec.coverage = Some(req.observed_coverage);
        rec.target_summary = Some(req.ref_id.as_str().to_owned());
        rec.outcome_code = Some("secret_lease_issued".to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), req.ref_id.as_str().to_owned());
        rec.metadata
            .insert("lease_id".to_owned(), lease_id.to_string());
        rec.metadata
            .insert("single_use".to_owned(), req.single_use.to_string());
        rec.metadata.insert(
            "revocation_boundary".to_owned(),
            "pre_delivery_only_cannot_retract_injected_child_env".to_owned(),
        );
        let _ = log.record(rec.redacted());
    }

    pub(super) fn audit_denied(&self, req: &SecretLeaseRequest, code: &str, reason: &str) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec =
            AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SecretAccessDenied);
        rec.session_id = Some(req.session_id.clone());
        rec.scope = Some(req.scope.clone());
        rec.actor_id = Some(req.actor.id.clone());
        rec.actor_kind = Some(req.actor.kind);
        rec.hook = Some(ExecutionHookKind::BeforeSecretAccess);
        rec.action = Some(ExecutionAction::SecretAccess);
        rec.decision = Some(ExecutionDecision::Deny);
        rec.coverage = Some(req.observed_coverage);
        rec.target_summary = Some(req.ref_id.as_str().to_owned());
        rec.reason = Some(reason.to_owned());
        rec.outcome_code = Some(code.to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), req.ref_id.as_str().to_owned());
        let _ = log.record(rec.redacted());
    }
}
