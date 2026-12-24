use super::*;

impl CredentialBroker {
    /// Builds the reference-only [`ExecutionRequest`] passed to policy evaluators for
    /// [`ExecutionHookKind::BeforeSecretAccess`] (zero raw secret material included).
    pub fn build_execution_request(&self, req: &SecretLeaseRequest) -> ExecutionRequest {
        let ref_str = req.ref_id.as_str();
        ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeSecretAccess,
            action: ExecutionAction::SecretAccess,
            session_id: req.session_id.clone(),
            actor: req.actor.clone(),
            identity: req.identity.clone(),
            context: req.context.clone(),
            targets: vec![ExecutionTarget::SecretRef {
                ref_id: ref_str.to_owned(),
                scope: req.scope.clone(),
            }],
            resources: vec![ExecutionResource::sanitized(
                ResourceKind::SecretRef,
                ref_str,
                req.scope.clone(),
                req.sensitivity,
            )],
            required_capability: Some(ExecutionCapability::BrokerSecretRef),
            payload_hash: ExecutionRequest::hash_payload(ref_str.as_bytes()),
            payload_bytes: ref_str.len(),
            preview: Some(format!("secret_ref:{ref_str}")),
            coverage_domain: CoverageDomain::CredentialAccess,
            observed_coverage: req.observed_coverage,
            policy_hash: req.policy_hash.clone(),
            any_protected: req.any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        }
    }

    /// Evaluates [`ExecutionHookKind::BeforeSecretAccess`] without ever touching the secret store.
    pub fn evaluate_secret_access(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
    ) -> (ExecutionRequest, ExecutionEvaluationVerdict) {
        let (exec_req, verdict, _) =
            self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);
        (exec_req, verdict)
    }

    fn evaluate_secret_access_tracked(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
    ) -> (ExecutionRequest, ExecutionEvaluationVerdict, bool) {
        struct CountingEvaluator<'a> {
            inner: &'a dyn ExecutionPluginEvaluator,
            verdict_count: AtomicUsize,
        }
        impl ExecutionPluginEvaluator for CountingEvaluator<'_> {
            fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
                let verdicts = self.inner.evaluate_execution_hook(req);
                self.verdict_count
                    .fetch_add(verdicts.len(), Ordering::AcqRel);
                verdicts
            }
        }

        let exec_req = self.build_execution_request(req);
        let wrapper = evaluator.map(|inner| CountingEvaluator {
            inner,
            verdict_count: AtomicUsize::new(0),
        });
        let verdict = self.coordinator.evaluate(
            &exec_req,
            policies,
            scoped_rules,
            wrapper.as_ref().map(|w| w as &dyn ExecutionPluginEvaluator),
        );
        let returned_verdict = wrapper
            .as_ref()
            .is_some_and(|w| w.verdict_count.load(Ordering::Acquire) > 0);
        (exec_req, verdict, returned_verdict)
    }

    /// Pre-flight checks `BeforeSecretAccess`, identity trust, and any supplied
    /// [`HumanAuthorizationToken`] **without** consuming the token or fetching from
    /// [`SecretStoreBackend`]. Used by multi-secret batches so an unapproved second
    /// secret never burns an already-approved first secret's single-use token.
    pub fn preflight_secret_lease(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
        auth_token: Option<&HumanAuthorizationToken>,
    ) -> Result<(ExecutionRequest, ExecutionEvaluationVerdict), CredentialBrokerError> {
        if req.ttl.is_zero() || req.ttl > MAX_SECRET_LEASE_TTL {
            return Err(CredentialBrokerError::InvalidTtl(format!(
                "TTL must be between 1ms and {}s",
                MAX_SECRET_LEASE_TTL.as_secs()
            )));
        }
        let (exec_req, verdict, evaluator_returned_verdict) =
            self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);
        let binding = AuthorizationBinding {
            host_app_id: &exec_req.context.host_app_id,
            action: exec_req.action,
            session_id: &exec_req.session_id,
            actor_id: &exec_req.actor.id,
            scope_target_digest: &exec_req.context.scope_target_digest,
            payload_hash: &exec_req.payload_hash,
            policy_hash: &exec_req.policy_hash,
            protection_protected: exec_req.any_protected,
        };
        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "BeforeSecretAccess denied by policy".to_owned());
                self.audit_denied(req, "secret_access_denied", &reason);
                Err(CredentialBrokerError::AccessDenied(reason))
            }
            ExecutionDecision::Confirm => {
                let Some(token) = auth_token else {
                    let msg =
                        "BeforeSecretAccess verdict is Confirm; HumanAuthorizationToken required"
                            .to_owned();
                    self.audit_denied(req, "secret_authorization_missing", &msg);
                    return Err(CredentialBrokerError::AuthorizationRequired(msg));
                };
                if let Err(err) = validate_token_without_consuming(token, &binding) {
                    let msg = format!("BeforeSecretAccess token invalid: {err}");
                    self.audit_denied(req, "secret_authorization_rejected", &msg);
                    return Err(CredentialBrokerError::AuthorizationFailed(err));
                }
                Ok((exec_req, verdict))
            }
            ExecutionDecision::Allow => {
                if !req.identity.trust.is_verified() {
                    let msg = format!(
                        "Identity '{}' has trust {:?}; VerifiedOs/VerifiedChannel required for Allow",
                        req.identity.actor_id, req.identity.trust
                    );
                    self.audit_denied(req, "secret_untrusted_identity", &msg);
                    return Err(CredentialBrokerError::UntrustedIdentity(msg));
                }
                if let Some(token) = auth_token {
                    if let Err(err) = validate_token_without_consuming(token, &binding) {
                        let msg =
                            format!("BeforeSecretAccess token invalid in Allow branch: {err}");
                        self.audit_denied(req, "secret_authorization_rejected", &msg);
                        return Err(CredentialBrokerError::AuthorizationFailed(err));
                    }
                } else if scoped_rules.is_empty() && !evaluator_returned_verdict {
                    let msg =
                        "BeforeSecretAccess requires explicit Allow verdict/rule or HumanAuthorizationToken"
                            .to_owned();
                    self.audit_denied(req, "secret_authorization_missing", &msg);
                    return Err(CredentialBrokerError::AuthorizationRequired(msg));
                }
                Ok((exec_req, verdict))
            }
        }
    }

    /// Requests a time-bounded [`SecretLease`] for `req.ref_id`.
    ///
    /// Enforces verified `BeforeSecretAccess` authorization:
    /// - `Deny`: fails closed and audits `SecretAccessDenied`.
    /// - `Confirm`: requires and atomically consumes a matching single-use
    ///   [`HumanAuthorizationToken`](edda_security_core::execution::HumanAuthorizationToken).
    /// - `Allow`: requires a verified identity (`IdentityTrust::VerifiedOs` /
    ///   `VerifiedChannel`) AND either an explicit policy/plugin evaluation or a valid
    ///   `HumanAuthorizationToken`.
    pub fn request_secret_lease(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
        auth_token: Option<&edda_security_core::execution::HumanAuthorizationToken>,
    ) -> Result<Arc<SecretLease>, CredentialBrokerError> {
        if req.ttl.is_zero() || req.ttl > MAX_SECRET_LEASE_TTL {
            return Err(CredentialBrokerError::InvalidTtl(format!(
                "TTL must be between 1ms and {}s",
                MAX_SECRET_LEASE_TTL.as_secs()
            )));
        }

        let (exec_req, verdict, evaluator_returned_verdict) =
            self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);

        let build_binding = || AuthorizationBinding {
            host_app_id: &exec_req.context.host_app_id,
            action: exec_req.action,
            session_id: &exec_req.session_id,
            actor_id: &exec_req.actor.id,
            scope_target_digest: &exec_req.context.scope_target_digest,
            payload_hash: &exec_req.payload_hash,
            policy_hash: &exec_req.policy_hash,
            protection_protected: exec_req.any_protected,
        };

        let mut authorized_via_token = false;
        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "BeforeSecretAccess denied by policy".to_owned());
                self.audit_denied(req, "secret_access_denied", &reason);
                return Err(CredentialBrokerError::AccessDenied(reason));
            }
            ExecutionDecision::Confirm => {
                let Some(token) = auth_token else {
                    let msg =
                        "BeforeSecretAccess verdict is Confirm; HumanAuthorizationToken required"
                            .to_owned();
                    self.audit_denied(req, "secret_authorization_missing", &msg);
                    return Err(CredentialBrokerError::AuthorizationRequired(msg));
                };
                let binding = build_binding();
                if let Err(err) = token.consume(&binding) {
                    let msg = format!("BeforeSecretAccess token invalid: {err}");
                    self.audit_denied(req, "secret_authorization_rejected", &msg);
                    return Err(CredentialBrokerError::AuthorizationFailed(err));
                }
                authorized_via_token = true;
            }
            ExecutionDecision::Allow => {
                if !req.identity.trust.is_verified() {
                    let msg = format!(
                        "Identity '{}' has trust {:?}; VerifiedOs/VerifiedChannel required for Allow",
                        req.identity.actor_id, req.identity.trust
                    );
                    self.audit_denied(req, "secret_untrusted_identity", &msg);
                    return Err(CredentialBrokerError::UntrustedIdentity(msg));
                }
                if let Some(token) = auth_token {
                    let binding = build_binding();
                    if let Err(err) = token.consume(&binding) {
                        let msg =
                            format!("BeforeSecretAccess token invalid in Allow branch: {err}");
                        self.audit_denied(req, "secret_authorization_rejected", &msg);
                        return Err(CredentialBrokerError::AuthorizationFailed(err));
                    }
                    authorized_via_token = true;
                } else {
                    let has_explicit_allow = !scoped_rules.is_empty() || evaluator_returned_verdict;
                    if !has_explicit_allow {
                        let msg =
                            "BeforeSecretAccess requires explicit Allow verdict/rule or HumanAuthorizationToken"
                                .to_owned();
                        self.audit_denied(req, "secret_authorization_missing", &msg);
                        return Err(CredentialBrokerError::AuthorizationRequired(msg));
                    }
                }
            }
        }

        // Only now, after BeforeSecretAccess authorization succeeded, fetch the secret.
        let secret = self.store.fetch_secret(&req.ref_id)?;
        let now = Instant::now();
        let lease_id = SecretLeaseId::next();
        let lease = Arc::new(SecretLease {
            lease_id,
            ref_id: req.ref_id.clone(),
            session_id: req.session_id.clone(),
            actor_id: req.actor.id.clone(),
            issued_at: now,
            expires_at: now + req.ttl,
            single_use: req.single_use,
            host_app_id: req.context.host_app_id.clone(),
            scope: req.scope.clone(),
            policy_epoch: req.context.policy_epoch,
            policy_hash: req.policy_hash.clone(),
            scope_target_digest: req.context.scope_target_digest.clone(),
            any_protected: req.any_protected,
            authorized_via_token,
            consumed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            secret: Mutex::new(Some(secret)),
        });

        {
            let mut active = self
                .active_leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.retain(|w| w.strong_count() > 0);
            active.push(Arc::downgrade(&lease));
        }

        self.audit_issued(req, lease_id);
        Ok(lease)
    }

    /// Performs immediate pre-delivery revalidation (session liveness, context/destination/actor/
    /// policy epoch invariants, and optional live `BeforeSecretAccess` policy re-evaluation) without
    /// yet consuming the lease. Revokes the lease on any drift or escalation.
    pub fn revalidate_lease_for_delivery(
        &self,
        lease: &SecretLease,
        delivery: &SecretDeliveryContext<'_>,
        reeval: Option<SecretDeliveryReeval<'_>>,
    ) -> Result<(), CredentialBrokerError> {
        if let Err(err) = lease.validate_delivery_context(delivery) {
            self.audit_lease_event(
                AuditEventKind::SecretAccessDenied,
                lease,
                "secret_lease_invalidated",
                Some("Lease invalidated during immediate pre-delivery revalidation"),
            );
            return Err(err);
        }

        if let Some(SecretDeliveryReeval {
            request: req,
            policies,
            scoped_rules,
            evaluator,
        }) = reeval
        {
            if req.ref_id != lease.ref_id
                || req.session_id != lease.session_id
                || req.actor.id != lease.actor_id
                || req.scope != lease.scope
            {
                lease.revoke();
                self.audit_lease_event(
                    AuditEventKind::SecretAccessDenied,
                    lease,
                    "secret_lease_context_mismatch",
                    Some("Lease re-evaluation request diverged from issued binding"),
                );
                return Err(CredentialBrokerError::LeaseRevoked(lease.lease_id));
            }
            let (_exec_req, verdict, evaluator_returned_verdict) =
                self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);
            match verdict.decision {
                ExecutionDecision::Deny => {
                    let reason = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| {
                            "BeforeSecretAccess denied on pre-delivery revalidation".to_owned()
                        });
                    lease.revoke();
                    self.audit_lease_event(
                        AuditEventKind::SecretAccessDenied,
                        lease,
                        "secret_lease_policy_denied",
                        Some(&reason),
                    );
                    return Err(CredentialBrokerError::AccessDenied(reason));
                }
                ExecutionDecision::Confirm if !lease.authorized_via_token => {
                    lease.revoke();
                    self.audit_lease_event(
                        AuditEventKind::SecretAccessDenied,
                        lease,
                        "secret_lease_policy_escalated",
                        Some("Policy escalated to Confirm before lease delivery"),
                    );
                    return Err(CredentialBrokerError::AuthorizationRequired(
                        "BeforeSecretAccess escalated to Confirm before lease delivery".to_owned(),
                    ));
                }
                ExecutionDecision::Allow
                    if !lease.authorized_via_token
                        && scoped_rules.is_empty()
                        && !evaluator_returned_verdict =>
                {
                    lease.revoke();
                    self.audit_lease_event(
                        AuditEventKind::SecretAccessDenied,
                        lease,
                        "secret_lease_authorization_lost",
                        Some("Explicit Allow rule/verdict no longer present at delivery"),
                    );
                    return Err(CredentialBrokerError::AuthorizationRequired(
                        "BeforeSecretAccess explicit Allow rule/verdict missing at delivery"
                            .to_owned(),
                    ));
                }
                ExecutionDecision::Confirm | ExecutionDecision::Allow => {}
            }
        }
        Ok(())
    }

    /// Performs immediate pre-delivery revalidation and extracts/consumes the [`SecretValue`].
    pub fn consume_lease_revalidated(
        &self,
        lease: &SecretLease,
        delivery: &SecretDeliveryContext<'_>,
        reeval: Option<SecretDeliveryReeval<'_>>,
    ) -> Result<SecretValue, CredentialBrokerError> {
        self.revalidate_lease_for_delivery(lease, delivery, reeval)?;
        let val = lease.take_secret()?;
        self.audit_lease_event(
            AuditEventKind::Custom("secret_lease_consumed".to_owned()),
            lease,
            "secret_lease_consumed",
            Some("Single-use secret delivered at process boundary"),
        );
        Ok(val)
    }
}

fn validate_token_without_consuming(
    token: &HumanAuthorizationToken,
    binding: &AuthorizationBinding<'_>,
) -> Result<(), AuthorizationError> {
    if token.is_revoked() {
        return Err(AuthorizationError::Revoked);
    }
    if token.is_consumed() {
        return Err(AuthorizationError::AlreadyConsumed);
    }
    if Instant::now() > token.expires_at {
        return Err(AuthorizationError::Expired);
    }
    if &token.host_app_id != binding.host_app_id {
        return Err(AuthorizationError::HostMismatch);
    }
    if token.action != binding.action {
        return Err(AuthorizationError::ActionMismatch);
    }
    if &token.session_id != binding.session_id {
        return Err(AuthorizationError::SessionMismatch);
    }
    if &token.actor_id != binding.actor_id {
        return Err(AuthorizationError::ActorMismatch);
    }
    if &token.scope_target_digest != binding.scope_target_digest {
        return Err(AuthorizationError::TargetDigestMismatch);
    }
    if token.payload_hash != binding.payload_hash {
        return Err(AuthorizationError::PayloadMismatch);
    }
    if token.policy_hash != binding.policy_hash {
        return Err(AuthorizationError::PolicyMismatch);
    }
    if token.protection_protected != binding.protection_protected {
        return Err(AuthorizationError::ProtectionChanged);
    }
    Ok(())
}
