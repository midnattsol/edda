//! Thin re-export of [`edda_exec_runtime::credential_broker`] plus Edda's
//! [`KeyringSecretStore`] (the sole owner of `keyring_core` access in Edda).

use std::sync::{Arc, Mutex};

pub use edda_exec_runtime::credential_broker::*;

static CREDENTIAL_STORE_READY: Mutex<bool> = Mutex::new(false);

fn ensure_store_with(
    ready: &Mutex<bool>,
    init: impl FnOnce() -> keyring_core::Result<Arc<keyring_core::CredentialStore>>,
    install: impl FnOnce(Arc<keyring_core::CredentialStore>),
) -> Result<(), String> {
    let mut guard = ready.lock().unwrap_or_else(|e| e.into_inner());
    if *guard || keyring_core::get_default_store().is_some() {
        return Ok(());
    }
    let store = init().map_err(|_| "Credential store unavailable".to_owned())?;
    install(store);
    *guard = true;
    Ok(())
}

/// Initializes the platform credential store on first success, retrying on later calls if a
/// previous attempt failed (e.g. D-Bus Secret Service was temporarily unavailable).
pub fn ensure_credential_store() -> Result<(), String> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }
    ensure_store_with(
        &CREDENTIAL_STORE_READY,
        || {
            #[cfg(target_os = "macos")]
            {
                apple_native_keyring_store::keychain::Store::new()
                    .map(|s| s as Arc<keyring_core::CredentialStore>)
            }
            #[cfg(target_os = "windows")]
            {
                windows_native_keyring_store::Store::new()
                    .map(|s| s as Arc<keyring_core::CredentialStore>)
            }
            #[cfg(all(
                unix,
                not(any(target_os = "macos", target_os = "ios", target_os = "android"))
            ))]
            {
                zbus_secret_service_keyring_store::Store::new()
                    .map(|s| s as Arc<keyring_core::CredentialStore>)
            }
            #[cfg(not(any(
                target_os = "macos",
                target_os = "windows",
                all(
                    unix,
                    not(any(target_os = "macos", target_os = "ios", target_os = "android"))
                )
            )))]
            {
                Err(keyring_core::Error::NoDefaultStore)
            }
        },
        keyring_core::set_default_store,
    )
}

/// [`SecretStoreBackend`] backed by Edda's OS keyring integration.
///
/// Expected [`SecretRefId`] formats:
/// - `sec:profile:<profile_id>:<key>` (canonical via [`SecretRefId::for_profile`])
/// - `profile:<profile_id>:<key>`
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringSecretStore;

impl KeyringSecretStore {
    pub fn new() -> Self {
        Self
    }

    /// Parses `(profile_id, key)` from a profile-scoped [`SecretRefId`], validating both
    /// segments against [`crate::profiles::valid_id`] and [`crate::profiles::valid_key`].
    pub fn parse_profile_ref(ref_id: &SecretRefId) -> Result<(&str, &str), CredentialBrokerError> {
        let raw = ref_id.as_str();
        let rest = raw
            .strip_prefix("sec:profile:")
            .or_else(|| raw.strip_prefix("profile:"))
            .ok_or_else(|| {
                CredentialBrokerError::InvalidSecretRef(format!(
                    "KeyringSecretStore requires 'sec:profile:<id>:<key>' format, got '{ref_id}'"
                ))
            })?;
        let (profile_id, key) = rest.split_once(':').ok_or_else(|| {
            CredentialBrokerError::InvalidSecretRef(format!(
                "missing ':<key>' segment in secret reference '{ref_id}'"
            ))
        })?;
        if !crate::profiles::valid_id(profile_id) || !crate::profiles::valid_key(key) {
            return Err(CredentialBrokerError::InvalidSecretRef(format!(
                "invalid profile ID or variable name in secret reference '{ref_id}'"
            )));
        }
        Ok((profile_id, key))
    }

    fn entry_for(ref_id: &SecretRefId) -> Result<keyring_core::Entry, CredentialBrokerError> {
        let (profile_id, key) = Self::parse_profile_ref(ref_id)?;
        ensure_credential_store().map_err(|_| {
            CredentialBrokerError::BackendError(format!(
                "{profile_id}: credential store unavailable"
            ))
        })?;
        keyring_core::Entry::new(&format!("edda.profile.{profile_id}"), key).map_err(|_| {
            CredentialBrokerError::BackendError(format!(
                "{profile_id}: credential store unavailable"
            ))
        })
    }
}

impl SecretStoreBackend for KeyringSecretStore {
    fn backend_name(&self) -> &'static str {
        "edda_keyring"
    }

    fn contains(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
        let entry = Self::entry_for(ref_id)?;
        match entry.get_password() {
            Ok(_) | Err(keyring_core::Error::BadEncoding(_)) => Ok(true),
            Err(keyring_core::Error::NoEntry) => Ok(false),
            Err(err) => Err(CredentialBrokerError::BackendError(format!(
                "keyring lookup failed for '{ref_id}': {err}"
            ))),
        }
    }

    fn fetch_secret(&self, ref_id: &SecretRefId) -> Result<SecretValue, CredentialBrokerError> {
        let entry = Self::entry_for(ref_id)?;
        match entry.get_password() {
            Ok(secret) => SecretValue::new(secret),
            Err(keyring_core::Error::NoEntry) => {
                Err(CredentialBrokerError::NotFound(ref_id.clone()))
            }
            Err(keyring_core::Error::BadEncoding(_)) => {
                Err(CredentialBrokerError::InvalidSecretValue(format!(
                    "keyring entry for '{ref_id}' is not valid UTF-8"
                )))
            }
            Err(err) => Err(CredentialBrokerError::BackendError(format!(
                "keyring fetch failed for '{ref_id}': {err}"
            ))),
        }
    }

    fn store_secret(
        &self,
        ref_id: &SecretRefId,
        secret: SecretValue,
    ) -> Result<(), CredentialBrokerError> {
        let entry = Self::entry_for(ref_id)?;
        let raw = secret.expose_for_injection()?;
        entry.set_password(raw).map_err(|err| {
            CredentialBrokerError::BackendError(format!(
                "keyring store failed for '{ref_id}': {err}"
            ))
        })
    }

    fn delete_secret(&self, ref_id: &SecretRefId) -> Result<(), CredentialBrokerError> {
        let entry = Self::entry_for(ref_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(err) => Err(CredentialBrokerError::BackendError(format!(
                "keyring delete failed for '{ref_id}': {err}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_secret_store_parses_and_validates_profile_refs_without_touching_os_keyring() {
        let ok1 = SecretRefId::for_profile("prod-api", "OPENAI_API_KEY").unwrap();
        assert_eq!(
            KeyringSecretStore::parse_profile_ref(&ok1).unwrap(),
            ("prod-api", "OPENAI_API_KEY")
        );

        let ok2 = SecretRefId::parse("profile:staging:DB_PASS").unwrap();
        assert_eq!(
            KeyringSecretStore::parse_profile_ref(&ok2).unwrap(),
            ("staging", "DB_PASS")
        );

        for bad in [
            "sec:plain",
            "sec:profile:bad",
            "sec:profile:bad/id:KEY",
            "sec:profile:prod:EDDA_SOCKET",
            "sec:profile:prod:WSLENV",
            "sec:profile:prod:1BAD",
        ] {
            let ref_id = SecretRefId::parse(bad).unwrap();
            assert!(
                KeyringSecretStore::parse_profile_ref(&ref_id).is_err(),
                "expected invalid profile ref rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn credential_store_init_retries_after_failure() {
        let ready = Mutex::new(false);
        let mut attempts = 0usize;
        let mut installed = 0usize;

        // First attempt fails (e.g. Secret Service unreachable): must not poison state.
        let err = ensure_store_with(
            &ready,
            || {
                attempts += 1;
                Err(keyring_core::Error::NoDefaultStore)
            },
            |_| installed += 1,
        );
        assert!(err.is_err());
        assert_eq!(attempts, 1);
        assert_eq!(installed, 0);
        assert!(!*ready.lock().unwrap());

        // Second attempt succeeds and caches readiness.
        let ok1 = ensure_store_with(
            &ready,
            || {
                attempts += 1;
                keyring_core::mock::Store::new().map(|s| s as Arc<keyring_core::CredentialStore>)
            },
            |_| installed += 1,
        );
        assert!(ok1.is_ok());
        assert_eq!(attempts, 2);
        assert_eq!(installed, 1);
        assert!(*ready.lock().unwrap());

        // Third attempt uses cached readiness without re-initializing.
        let ok2 = ensure_store_with(
            &ready,
            || {
                attempts += 1;
                keyring_core::mock::Store::new().map(|s| s as Arc<keyring_core::CredentialStore>)
            },
            |_| installed += 1,
        );
        assert!(ok2.is_ok());
        assert_eq!(attempts, 2);
        assert_eq!(installed, 1);
    }
}
