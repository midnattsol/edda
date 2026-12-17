use super::*;

/// Evaluates `BeforeSecretAccess` and acquires time-bounded [`SecretLease`]s off the GPUI
/// thread through `CredentialBroker`, returning structured confirmation or denial outcomes.
pub(crate) fn prepare_profile_secrets(
    input: &PrepareProfileSecretsInput,
    broker: &RwLock<CredentialBroker>,
    evaluator: Option<&dyn ExecutionPluginEvaluator>,
    auth_tokens: &[(SecretRefId, HumanAuthorizationToken)],
) -> PreparedProfileSecrets {
    prepare_profile_secrets_with_challenge(input, broker, evaluator, auth_tokens).0
}

/// Variant of [`prepare_profile_secrets`] that also yields [`PendingSecretConfirmChallenge`]
/// when `NeedsConfirmation` is returned, preserving exact `(ExecutionRequest, verdict)` for
/// `PendingOperation::SecretAccess` without re-evaluation skew.
///
/// Uses a two-phase batch protocol:
/// 1. Pre-flight validates `BeforeSecretAccess` and any supplied [`HumanAuthorizationToken`]s
///    across **all** requested profiles and secrets without consuming tokens or reading from
///    `SecretStoreBackend`.
/// 2. Only once every secret in the batch is authorized does it consume tokens and call
///    `CredentialBroker::request_secret_lease`, eliminating partial-batch store reads and
///    multi-secret confirmation loops.
pub(crate) fn prepare_profile_secrets_with_challenge(
    input: &PrepareProfileSecretsInput,
    broker: &RwLock<CredentialBroker>,
    evaluator: Option<&dyn ExecutionPluginEvaluator>,
    auth_tokens: &[(SecretRefId, HumanAuthorizationToken)],
) -> (
    PreparedProfileSecrets,
    Option<PendingSecretConfirmChallenge>,
) {
    struct StagedSecret {
        key: String,
        ref_id: SecretRefId,
        lease_req: SecretLeaseRequest,
    }
    struct StagedProfile {
        prof_id: String,
        prof: Profile,
        policies: Vec<ExecutionPolicy>,
        effective_rules: Vec<ScopedPolicyRule>,
        secrets: Vec<StagedSecret>,
    }

    let mut requested_ok = BTreeMap::new();
    let mut config_errors = BTreeMap::new();
    let mut leases: BTreeMap<String, Vec<(String, Arc<SecretLease>)>> = BTreeMap::new();
    let mut lease_requests = BTreeMap::new();
    let mut staged_profiles = Vec::new();

    let revoke_acquired = |acquired: &BTreeMap<String, Vec<(String, Arc<SecretLease>)>>| {
        for entries in acquired.values() {
            for (_, lease) in entries {
                lease.revoke();
            }
        }
    };

    let broker_guard = broker
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Phase 1: pre-flight all secrets across all requested profiles without burning tokens or
    // touching `SecretStoreBackend`.
    for (prof_id, prof) in &input.requested {
        if let Err(err) = prof.resolve_launch_config(prof_id, &input.default_shell) {
            config_errors.insert(prof_id.clone(), err);
            continue;
        }
        let refs = match prof.secret_ref_ids(prof_id) {
            Ok(r) => r,
            Err(err) => {
                config_errors.insert(prof_id.clone(), err);
                continue;
            }
        };

        let any_protected = input
            .any_protected_by_profile
            .get(prof_id)
            .copied()
            .unwrap_or(input.any_protected);
        let policies = input
            .policies_by_profile
            .get(prof_id)
            .cloned()
            .unwrap_or_default();
        let configured_rules = input
            .rules_by_profile
            .get(prof_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let effective_rules = effective_rules_for_profile(
            configured_rules,
            any_protected,
            input.allow_interactive_unprotected,
        );

        let scope = ScopeRef::custom("profile", prof_id.clone());
        let mut ctx_scopes = vec![scope.clone()];
        if let Some(ws) = input.workspace_name.as_deref() {
            ctx_scopes.push(ScopeRef::workspace(ws));
        }
        let identity = ExecutionIdentity::human_user();
        let actor = ExecutionActor::new(identity.actor_id.clone(), ExecutionActorKind::HumanUser);

        let mut prof_staged = Vec::new();
        let mut prof_failed: Option<String> = None;

        for (key, ref_id) in refs {
            let lease_req = SecretLeaseRequest {
                ref_id: ref_id.clone(),
                session_id: input.session_id.clone(),
                actor: actor.clone(),
                identity: identity.clone(),
                context: ExecutionContext {
                    host_app_id: HostApplicationId::new("edda"),
                    host_capabilities: Vec::new(),
                    origin: ExecutionOrigin::InteractiveUi,
                    scopes: ctx_scopes.clone(),
                    active_scope: Some(scope.clone()),
                    scope_target_digest: input.target_digest.clone(),
                    policy_epoch: input.protection_epoch,
                    snapshot: None,
                },
                scope: scope.clone(),
                sensitivity: SensitivityTier::Restricted,
                observed_coverage: input.observed_coverage,
                policy_hash: input.policy_hash.clone(),
                any_protected,
                ttl: Duration::from_secs(30),
                single_use: true,
            };

            let matching_token = auth_tokens
                .iter()
                .find(|(id, _)| id == &ref_id)
                .map(|(_, tok)| tok);

            match broker_guard.preflight_secret_lease(
                &lease_req,
                &policies,
                &effective_rules,
                evaluator,
                matching_token,
            ) {
                Ok(_) => {
                    prof_staged.push(StagedSecret {
                        key,
                        ref_id,
                        lease_req,
                    });
                }
                Err(CredentialBrokerError::AuthorizationRequired(reason)) => {
                    let (mut exec_req, mut verdict) = broker_guard.evaluate_secret_access(
                        &lease_req,
                        &policies,
                        &effective_rules,
                        evaluator,
                    );
                    if verdict.decision != ExecutionDecision::Confirm {
                        let mut confirm_rules = effective_rules.clone();
                        confirm_rules.push(protected_confirm_rule(prof_id, &reason));
                        let pair = broker_guard.evaluate_secret_access(
                            &lease_req,
                            &policies,
                            &confirm_rules,
                            evaluator,
                        );
                        exec_req = pair.0;
                        verdict = pair.1;
                    }
                    let launch = PendingSecretLaunchRequest {
                        profile_ids: input.requested.keys().cloned().collect(),
                        base_cwd: input.base_cwd.clone(),
                        group_id: input.group_id,
                        target_pane_id: input.target_pane_id.map(|p| p.0),
                        session_id: input.session_id.clone(),
                    };
                    let challenge = PendingSecretConfirmChallenge {
                        launch: launch.clone(),
                        ref_id,
                        request: exec_req,
                        verdict,
                        reason,
                    };
                    return (
                        PreparedProfileSecrets::NeedsConfirmation(launch),
                        Some(challenge),
                    );
                }
                Err(CredentialBrokerError::AccessDenied(reason))
                | Err(CredentialBrokerError::UntrustedIdentity(reason)) => {
                    return (PreparedProfileSecrets::Denied { reason }, None);
                }
                Err(CredentialBrokerError::AuthorizationFailed(err)) => {
                    return (
                        PreparedProfileSecrets::Denied {
                            reason: format!("Secret authorization token rejected: {err}"),
                        },
                        None,
                    );
                }
                Err(
                    CredentialBrokerError::NotFound(_)
                    | CredentialBrokerError::BackendError(_)
                    | CredentialBrokerError::InvalidSecretValue(_)
                    | CredentialBrokerError::InvalidSecretRef(_)
                    | CredentialBrokerError::InvalidTtl(_)
                    | CredentialBrokerError::LeaseExpired(_)
                    | CredentialBrokerError::LeaseRevoked(_)
                    | CredentialBrokerError::LeaseConsumed(_),
                ) => {
                    prof_failed = Some(format!("{prof_id}: missing or locked secret {key}"));
                    break;
                }
            }
        }

        if let Some(err) = prof_failed {
            config_errors.insert(prof_id.clone(), err);
        } else {
            staged_profiles.push(StagedProfile {
                prof_id: prof_id.clone(),
                prof: prof.clone(),
                policies,
                effective_rules,
                secrets: prof_staged,
            });
        }
    }

    // Phase 2: every secret across every profile passed pre-flight; now consume tokens and issue
    // all leases in one batch.
    for staged in staged_profiles {
        let mut prof_leases = Vec::new();
        let mut prof_failed: Option<String> = None;

        for StagedSecret {
            key,
            ref_id,
            lease_req,
        } in staged.secrets
        {
            let matching_token = auth_tokens
                .iter()
                .find(|(id, _)| id == &ref_id)
                .map(|(_, tok)| tok);

            match broker_guard.request_secret_lease(
                &lease_req,
                &staged.policies,
                &staged.effective_rules,
                evaluator,
                matching_token,
            ) {
                Ok(lease) => {
                    lease_requests.insert((staged.prof_id.clone(), key.clone()), lease_req);
                    prof_leases.push((key, lease));
                }
                Err(CredentialBrokerError::AuthorizationRequired(reason)) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    revoke_acquired(&leases);
                    let (mut exec_req, mut verdict) = broker_guard.evaluate_secret_access(
                        &lease_req,
                        &staged.policies,
                        &staged.effective_rules,
                        evaluator,
                    );
                    if verdict.decision != ExecutionDecision::Confirm {
                        let mut confirm_rules = staged.effective_rules.clone();
                        confirm_rules.push(protected_confirm_rule(&staged.prof_id, &reason));
                        let pair = broker_guard.evaluate_secret_access(
                            &lease_req,
                            &staged.policies,
                            &confirm_rules,
                            evaluator,
                        );
                        exec_req = pair.0;
                        verdict = pair.1;
                    }
                    let launch = PendingSecretLaunchRequest {
                        profile_ids: input.requested.keys().cloned().collect(),
                        base_cwd: input.base_cwd.clone(),
                        group_id: input.group_id,
                        target_pane_id: input.target_pane_id.map(|p| p.0),
                        session_id: input.session_id.clone(),
                    };
                    let challenge = PendingSecretConfirmChallenge {
                        launch: launch.clone(),
                        ref_id,
                        request: exec_req,
                        verdict,
                        reason,
                    };
                    return (
                        PreparedProfileSecrets::NeedsConfirmation(launch),
                        Some(challenge),
                    );
                }
                Err(CredentialBrokerError::AccessDenied(reason))
                | Err(CredentialBrokerError::UntrustedIdentity(reason)) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    revoke_acquired(&leases);
                    return (PreparedProfileSecrets::Denied { reason }, None);
                }
                Err(CredentialBrokerError::AuthorizationFailed(err)) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    revoke_acquired(&leases);
                    return (
                        PreparedProfileSecrets::Denied {
                            reason: format!("Secret authorization token rejected: {err}"),
                        },
                        None,
                    );
                }
                Err(
                    CredentialBrokerError::NotFound(_)
                    | CredentialBrokerError::BackendError(_)
                    | CredentialBrokerError::InvalidSecretValue(_)
                    | CredentialBrokerError::InvalidSecretRef(_)
                    | CredentialBrokerError::InvalidTtl(_)
                    | CredentialBrokerError::LeaseExpired(_)
                    | CredentialBrokerError::LeaseRevoked(_)
                    | CredentialBrokerError::LeaseConsumed(_),
                ) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    prof_failed = Some(format!(
                        "{}: missing or locked secret {key}",
                        staged.prof_id
                    ));
                    break;
                }
            }
        }

        if let Some(err) = prof_failed {
            config_errors.insert(staged.prof_id, err);
        } else {
            leases.insert(staged.prof_id.clone(), prof_leases);
            requested_ok.insert(staged.prof_id, staged.prof);
        }
    }

    (
        PreparedProfileSecrets::Ready(PreparedProfileLeaseBundle {
            requested: requested_ok,
            default_shell: input.default_shell.clone(),
            config_errors,
            leases,
            session_id: input.session_id.clone(),
            protection_epoch: input.protection_epoch,
            policy_hash: input.policy_hash.clone(),
            target_digest: input.target_digest.clone(),
            any_protected_by_profile: input.any_protected_by_profile.clone(),
            policies_by_profile: input.policies_by_profile.clone(),
            rules_by_profile: input.rules_by_profile.clone(),
            allow_interactive_unprotected: input.allow_interactive_unprotected,
            lease_requests,
            consumed: false,
        }),
        None,
    )
}
