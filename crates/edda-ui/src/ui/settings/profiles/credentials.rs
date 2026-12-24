//! Apply staged credential store edits only on Save, routed exclusively through
//! [`SecretStoreBackend`] / [`CredentialBroker`] off the GPUI thread, with redacted
//! [`AuditLog`] entries and rollback on failure.
use std::sync::RwLock;

use super::{Draft, ID, Language};
use crate::credential_broker::KeyringSecretStore;
use edda::audit::{AuditEventKind, AuditLog, AuditRecord};
use edda::credential_broker::{
    CredentialBroker, CredentialBrokerError, SecretRefId, SecretStoreBackend, SecretValue,
};
use edda::execution::{HostApplicationId, ScopeRef};
use edda::identity::{ExecutionActorKind, ExecutionIdentity};

struct Change {
    ref_id: SecretRefId,
    existed: bool,
    previous: Option<SecretValue>,
    next: Option<SecretValue>,
}

fn write_backend(
    store: &dyn SecretStoreBackend,
    ref_id: &SecretRefId,
    value: Option<SecretValue>,
) -> Result<(), CredentialBrokerError> {
    match value {
        Some(secret) => store.store_secret(ref_id, secret),
        None => store.delete_secret(ref_id),
    }
}

pub(super) struct SecretPlan {
    id: String,
    updates: Vec<(String, String)>,
    deletes: Vec<String>,
}

impl std::fmt::Debug for SecretPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret plan")
    }
}

impl SecretPlan {
    pub(super) fn from_draft(d: &Draft) -> Self {
        let id = d.fields[ID].text.trim().to_owned();
        let updates = d
            .secrets
            .rows
            .iter()
            .filter_map(|&i| {
                let key = d.fields[i].text.trim();
                let value = d.fields[i + 1].text.as_str();
                if key.is_empty() || (value.is_empty() && d.stored(i)) {
                    None
                } else {
                    Some((key.to_owned(), value.to_owned()))
                }
            })
            .collect();
        let deletes = d
            .effective_delete_keys()
            .into_iter()
            .map(str::to_owned)
            .collect();
        Self {
            id,
            updates,
            deletes,
        }
    }
}

pub(super) fn save_plan_with_broker(
    plan: &SecretPlan,
    lang: Language,
    broker: &RwLock<CredentialBroker>,
    audit_log: Option<&AuditLog>,
    save_config: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let store = broker
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .store_backend();
    save_plan_with_backend(
        plan,
        lang,
        store.as_ref(),
        Some(broker),
        audit_log,
        save_config,
    )
}

fn emit_ref_audit(
    audit_log: Option<&AuditLog>,
    backend_name: &str,
    profile_id: &str,
    ref_id: &SecretRefId,
    event_name: &str,
) {
    let Some(log) = audit_log else {
        return;
    };
    let identity = ExecutionIdentity::human_user();
    let mut rec = AuditRecord::new(
        HostApplicationId::new("edda"),
        AuditEventKind::Custom(event_name.to_owned()),
    );
    rec.scope = Some(ScopeRef::custom("profile", profile_id));
    rec.actor_id = Some(identity.actor_id);
    rec.actor_kind = Some(ExecutionActorKind::HumanUser);
    rec.target_summary = Some(ref_id.as_str().to_owned());
    rec.outcome_code = Some(event_name.to_owned());
    rec.metadata
        .insert("ref_id".to_owned(), ref_id.as_str().to_owned());
    rec.metadata
        .insert("backend".to_owned(), backend_name.to_owned());
    let _ = log.record(rec.redacted());
}

#[cfg(test)]
pub(super) fn save_with_backend(
    d: &Draft,
    lang: Language,
    store: &dyn SecretStoreBackend,
    broker: Option<&RwLock<CredentialBroker>>,
    audit_log: Option<&AuditLog>,
    save_config: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    save_plan_with_backend(
        &SecretPlan::from_draft(d),
        lang,
        store,
        broker,
        audit_log,
        save_config,
    )
}

fn save_plan_with_backend(
    plan: &SecretPlan,
    lang: Language,
    store: &dyn SecretStoreBackend,
    broker: Option<&RwLock<CredentialBroker>>,
    audit_log: Option<&AuditLog>,
    save_config: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let es = lang == Language::Es;
    let unavailable = if es {
        "No se pudo acceder al llavero"
    } else {
        "Credential store unavailable"
    };
    let id = plan.id.as_str();
    let mut changes = Vec::new();
    let updates = plan
        .updates
        .iter()
        .map(|(key, value)| (key.as_str(), Some(value.as_str())));
    let deletes = plan.deletes.iter().map(|key| (key.as_str(), None));

    // Validate references and stage rollbacks before mutating the backend.
    for (key, next_raw) in updates.chain(deletes) {
        let ref_id = SecretRefId::for_profile(id, key)
            .map_err(|_| "Invalid profile or variable name".to_owned())?;
        // Validate profile/key syntax via KeyringSecretStore parser regardless of active backend.
        KeyringSecretStore::parse_profile_ref(&ref_id)
            .map_err(|_| "Invalid profile or variable name".to_owned())?;

        if next_raw == Some("") {
            let exists = store
                .contains(&ref_id)
                .map_err(|_| format!("{unavailable} · {key}"))?;
            if !exists {
                return Err(if es {
                    format!("Falta el valor de {key}")
                } else {
                    format!("Missing value for {key}")
                });
            }
            continue;
        }

        let (previous, existed, force_delete) = match store.fetch_secret(&ref_id) {
            Ok(value) => (Some(value), true, false),
            Err(CredentialBrokerError::NotFound(_)) => (None, false, false),
            // Allow deleting corrupted / non-UTF-8 entries even if reading fails.
            Err(CredentialBrokerError::InvalidSecretValue(_)) if next_raw.is_none() => {
                (None, true, true)
            }
            Err(_) => return Err(format!("{unavailable} · {key}")),
        };

        let next_secret = match next_raw {
            Some(raw) => {
                Some(SecretValue::new(raw).map_err(|e| format!("{unavailable} · {key}: {e}"))?)
            }
            None => None,
        };

        let unchanged = match (previous.as_ref(), next_secret.as_ref()) {
            (Some(prev), Some(next)) => {
                prev.expose_for_injection().ok() == next.expose_for_injection().ok()
            }
            (None, None) => !force_delete,
            _ => false,
        };

        if !unchanged {
            changes.push(Change {
                ref_id,
                existed,
                previous,
                next: next_secret,
            });
        }
    }

    let mut applied = 0usize;
    let mut result: Result<(), String> = Ok(());
    for change in &changes {
        let next_dup = change.next.as_ref().map(SecretValue::duplicate_for_lease);
        if write_backend(store, &change.ref_id, next_dup).is_err() {
            result = Err(unavailable.to_owned());
            break;
        }
        applied += 1;
    }
    if result.is_ok() {
        result = save_config();
    }

    if result.is_err() {
        let mut failed = false;
        for change in changes[..applied].iter().rev() {
            let prev_dup = change
                .previous
                .as_ref()
                .map(SecretValue::duplicate_for_lease);
            if write_backend(store, &change.ref_id, prev_dup).is_err() {
                failed = true;
            } else {
                emit_ref_audit(
                    audit_log,
                    store.backend_name(),
                    id,
                    &change.ref_id,
                    "secret_ref_rollback",
                );
            }
        }
        if failed {
            return Err(if es {
                "Revisa el llavero. No se pudieron deshacer todos los cambios."
            } else {
                "Check the credential store. Some changes could not be undone."
            }
            .into());
        }
        return result;
    }

    let broker_guard = broker.map(|b| b.read().unwrap_or_else(std::sync::PoisonError::into_inner));
    for change in &changes {
        if let Some(ref b) = broker_guard {
            let _ = b.revoke_ref_leases(&change.ref_id);
        }
        let event_name = match (&change.next, change.existed) {
            (None, _) => "secret_ref_deleted",
            (Some(_), true) => "secret_ref_updated",
            (Some(_), false) => "secret_ref_created",
        };
        emit_ref_audit(
            audit_log,
            store.backend_name(),
            id,
            &change.ref_id,
            event_name,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::Profile;
    use crate::ui::settings::profiles::Kind;
    use edda::audit::{AuditConfig, AuditFilter};
    use edda::credential_broker::{InMemorySecretStore, SecretLeaseRequest};
    use edda::execution::{
        ExecutionContext, ExecutionCoordinator, ExecutionCoverage, ExecutionOrigin,
        ExecutionSessionId, SensitivityTier,
    };
    use edda::identity::ExecutionActor;
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use edda::protection::{ScopeTargetDigest, sha256_hex};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    fn temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-settings-creds-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn readded_secret_cancels_pending_delete_and_updates_store_with_audit_redaction() {
        let root = temp_dir("readd");
        let store = Arc::new(InMemorySecretStore::new());
        let ref_id = SecretRefId::for_profile("demo", "API_KEY").unwrap();
        store
            .store_secret(&ref_id, SecretValue::new("old-secret").unwrap())
            .unwrap();
        let audit = Arc::new(AuditLog::open(AuditConfig::new(root.clone(), "edda")).unwrap());
        let coord = Arc::new(ExecutionCoordinator::new());
        let broker = RwLock::new(
            CredentialBroker::new(
                "edda",
                Arc::clone(&store) as Arc<dyn SecretStoreBackend>,
                Arc::clone(&coord),
            )
            .with_audit_log(Arc::clone(&audit)),
        );

        let p = Profile {
            secrets: vec!["API_KEY".into()],
            ..Default::default()
        };
        let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
        let orig_row = d.secrets.rows[0];
        d.remove_row(Kind::Secret, orig_row, true);

        // Re-adding the key with different casing cancels the case-insensitive delete
        // (protecting case-insensitive stores like Windows Credential Manager).
        let case_row = d.add(Kind::Secret);
        d.fields[case_row].text = "api_key".into();
        d.fields[case_row + 1].text = "case-secret".into();
        assert!(d.effective_delete_keys().is_empty());

        // Re-adding the exact key updates the stored secret cleanly.
        d.remove_row(Kind::Secret, case_row, false);
        let new_row = d.add(Kind::Secret);
        d.fields[new_row].text = "API_KEY".into();
        d.fields[new_row + 1].text = "new-secret-xyz-987".into();

        assert!(d.effective_delete_keys().is_empty());
        save_with_backend(
            &d,
            Language::En,
            store.as_ref(),
            Some(&broker),
            Some(audit.as_ref()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            store
                .fetch_secret(&ref_id)
                .unwrap()
                .expose_for_injection()
                .unwrap(),
            "new-secret-xyz-987"
        );

        audit.flush().unwrap();
        let ndjson = audit
            .export_redacted_ndjson(&AuditFilter::default())
            .unwrap();
        assert!(!ndjson.contains("new-secret-xyz-987"));
        assert!(!ndjson.contains("old-secret"));
        assert!(ndjson.contains("secret_ref_updated"));
        assert!(ndjson.contains("sec:profile:demo:API_KEY"));

        audit.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deleting_corrupted_or_missing_entry_succeeds_and_revokes_leases() {
        struct CorruptAndMissingStore {
            corrupt_ref: SecretRefId,
            inner: InMemorySecretStore,
        }
        impl SecretStoreBackend for CorruptAndMissingStore {
            fn backend_name(&self) -> &'static str {
                "corrupt_test"
            }
            fn contains(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
                if ref_id == &self.corrupt_ref {
                    Ok(true)
                } else {
                    self.inner.contains(ref_id)
                }
            }
            fn fetch_secret(
                &self,
                ref_id: &SecretRefId,
            ) -> Result<SecretValue, CredentialBrokerError> {
                if ref_id == &self.corrupt_ref {
                    Err(CredentialBrokerError::InvalidSecretValue(
                        "non-UTF-8 entry".into(),
                    ))
                } else {
                    self.inner.fetch_secret(ref_id)
                }
            }
            fn store_secret(
                &self,
                ref_id: &SecretRefId,
                secret: SecretValue,
            ) -> Result<(), CredentialBrokerError> {
                self.inner.store_secret(ref_id, secret)
            }
            fn delete_secret(&self, ref_id: &SecretRefId) -> Result<(), CredentialBrokerError> {
                self.inner.delete_secret(ref_id)
            }
        }

        let root = temp_dir("delete");
        let corrupt_ref = SecretRefId::for_profile("demo", "CORRUPT").unwrap();
        let live_ref = SecretRefId::for_profile("demo", "LIVE").unwrap();
        let store = Arc::new(CorruptAndMissingStore {
            corrupt_ref: corrupt_ref.clone(),
            inner: InMemorySecretStore::new(),
        });
        store
            .inner
            .store_secret(&live_ref, SecretValue::new("live-secret-val").unwrap())
            .unwrap();
        let audit = Arc::new(AuditLog::open(AuditConfig::new(root.clone(), "edda")).unwrap());
        let coord = Arc::new(ExecutionCoordinator::new());
        let broker = RwLock::new(
            CredentialBroker::new(
                "edda",
                Arc::clone(&store) as Arc<dyn SecretStoreBackend>,
                Arc::clone(&coord),
            )
            .with_audit_log(Arc::clone(&audit)),
        );

        let scope = ScopeRef::custom("profile", "demo");
        let lease_req = SecretLeaseRequest {
            ref_id: live_ref.clone(),
            session_id: ExecutionSessionId::new("ses-del"),
            actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
            identity: ExecutionIdentity::human_user(),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new("edda"),
                host_capabilities: Vec::new(),
                origin: ExecutionOrigin::InteractiveUi,
                scopes: vec![scope.clone()],
                active_scope: Some(scope.clone()),
                scope_target_digest: ScopeTargetDigest::compute(1, &[]),
                policy_epoch: 1,
                snapshot: None,
            },
            scope,
            sensitivity: SensitivityTier::Restricted,
            observed_coverage: ExecutionCoverage::Observed,
            policy_hash: sha256_hex(b"p"),
            any_protected: false,
            ttl: Duration::from_secs(30),
            single_use: true,
        };
        let allow = vec![ScopedPolicyRule {
            rule_id: "allow".into(),
            scope_level: PolicyScopeLevel::Profile,
            scope_id: Some("demo".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: "ok".into(),
            reason_es: None,
            code: None,
        }];
        let active_lease = broker
            .read()
            .unwrap()
            .request_secret_lease(&lease_req, &[], &allow, None, None)
            .unwrap();
        assert!(!active_lease.is_revoked());

        let p = Profile {
            secrets: vec!["CORRUPT".into(), "MISSING".into(), "LIVE".into()],
            ..Default::default()
        };
        let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
        let rows = d.secrets.rows.clone();
        d.remove_row(Kind::Secret, rows[0], true);
        d.remove_row(Kind::Secret, rows[1], true);
        d.remove_row(Kind::Secret, rows[2], true);

        save_with_backend(
            &d,
            Language::En,
            store.as_ref(),
            Some(&broker),
            Some(audit.as_ref()),
            || Ok(()),
        )
        .unwrap();
        assert!(active_lease.is_revoked());
        assert!(!store.inner.contains(&live_ref).unwrap());

        audit.flush().unwrap();
        let ndjson = audit
            .export_redacted_ndjson(&AuditFilter::default())
            .unwrap();
        assert!(!ndjson.contains("live-secret-val"));
        assert!(ndjson.contains("secret_ref_deleted"));

        audit.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_save_error_rolls_back_store_writes_and_keeps_audit_redacted() {
        let root = temp_dir("rollback");
        let store = InMemorySecretStore::new();
        let ref_id = SecretRefId::for_profile("demo", "TOKEN").unwrap();
        store
            .store_secret(&ref_id, SecretValue::new("before").unwrap())
            .unwrap();
        let audit = AuditLog::open(AuditConfig::new(root.clone(), "edda")).unwrap();

        let p = Profile {
            secrets: vec!["TOKEN".into()],
            ..Default::default()
        };
        let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
        let row = d.secrets.rows[0];
        d.fields[row + 1].text = "after-secret-val".into();

        let err = save_with_backend(&d, Language::En, &store, None, Some(&audit), || {
            Err("disk full".into())
        });
        assert_eq!(err.unwrap_err(), "disk full");
        assert_eq!(
            store
                .fetch_secret(&ref_id)
                .unwrap()
                .expose_for_injection()
                .unwrap(),
            "before"
        );

        audit.flush().unwrap();
        let ndjson = audit
            .export_redacted_ndjson(&AuditFilter::default())
            .unwrap();
        assert!(!ndjson.contains("before"));
        assert!(!ndjson.contains("after-secret-val"));
        assert!(ndjson.contains("secret_ref_rollback"));

        audit.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }
}
