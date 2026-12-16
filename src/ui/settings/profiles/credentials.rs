//! Apply staged keyring edits only on Save. Restore prior values if a write fails.
use super::{Draft, ID, Language};
use crate::profiles::credential;

struct Change<'a> {
    entry: keyring_core::Entry,
    previous: Option<String>,
    next: Option<&'a str>,
}

fn write(entry: &keyring_core::Entry, value: Option<&str>) -> keyring_core::Result<()> {
    if let Some(value) = value {
        return entry.set_password(value);
    }
    match entry.delete_credential() {
        Err(keyring_core::Error::NoEntry) => Ok(()),
        result => result,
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

pub(super) fn save_plan(
    plan: &SecretPlan,
    lang: Language,
    save_config: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    save_plan_with(plan, lang, save_config, credential)
}

#[cfg(test)]
pub(super) fn save_with(
    d: &Draft,
    lang: Language,
    save_config: impl FnOnce() -> Result<(), String>,
    open_entry: impl FnMut(&str, &str) -> Result<keyring_core::Entry, String>,
) -> Result<(), String> {
    save_plan_with(&SecretPlan::from_draft(d), lang, save_config, open_entry)
}

fn save_plan_with(
    plan: &SecretPlan,
    lang: Language,
    save_config: impl FnOnce() -> Result<(), String>,
    mut open_entry: impl FnMut(&str, &str) -> Result<keyring_core::Entry, String>,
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
    // Check access to all affected entries before modifying the first one.
    for (key, next) in updates.chain(deletes) {
        let entry = open_entry(id, key)?;
        let (previous, force_delete) = match entry.get_password() {
            Ok(value) => (Some(value), false),
            Err(keyring_core::Error::NoEntry) => (None, false),
            // Allow deleting corrupted / non-UTF-8 entries even if reading fails.
            Err(_) if next.is_none() => (None, true),
            Err(_) => return Err(format!("{unavailable} · {key}")),
        };
        if next == Some("") {
            if previous.is_none() {
                return Err(if es {
                    format!("Falta el valor de {key}")
                } else {
                    format!("Missing value for {key}")
                });
            }
            continue;
        }
        if force_delete || previous.as_deref() != next {
            changes.push(Change {
                entry,
                previous,
                next,
            });
        }
    }
    let mut applied = 0;
    let result = changes
        .iter()
        .try_for_each(|change| {
            write(&change.entry, change.next).map_err(|_| unavailable.to_string())?;
            applied += 1;
            Ok(())
        })
        .and_then(|_| save_config());
    if result.is_err() {
        let mut failed = false;
        for change in changes[..applied].iter().rev() {
            failed |= write(&change.entry, change.previous.as_deref()).is_err();
        }
        if failed {
            return Err(if es {
                "Revisa el llavero. No se pudieron deshacer todos los cambios."
            } else {
                "Check the credential store. Some changes could not be undone."
            }
            .into());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::Profile;
    use crate::ui::settings::profiles::Kind;
    use keyring_core::api::CredentialStoreApi;

    fn mock_open(
        store: &keyring_core::mock::Store,
    ) -> impl FnMut(&str, &str) -> Result<keyring_core::Entry, String> + '_ {
        move |id, key| {
            store
                .build(&format!("edda.profile.{id}"), key, None)
                .map_err(|e| e.to_string())
        }
    }

    #[test]
    fn readded_secret_cancels_pending_delete_and_updates_mock_store() {
        let store = keyring_core::mock::Store::new().unwrap();
        let entry = mock_open(&store)("demo", "API_KEY").unwrap();
        entry.set_password("old-secret").unwrap();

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
        d.fields[new_row + 1].text = "new-secret".into();

        assert!(d.effective_delete_keys().is_empty());
        save_with(&d, Language::En, || Ok(()), mock_open(&store)).unwrap();
        assert_eq!(entry.get_password().unwrap(), "new-secret");
    }

    #[test]
    fn deleting_non_utf8_or_missing_entry_succeeds() {
        let store = keyring_core::mock::Store::new().unwrap();
        let corrupt = mock_open(&store)("demo", "CORRUPT").unwrap();
        corrupt.set_secret(&[0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            corrupt.get_password(),
            Err(keyring_core::Error::BadEncoding(_))
        ));

        let p = Profile {
            secrets: vec!["CORRUPT".into(), "MISSING".into()],
            ..Default::default()
        };
        let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
        let rows = d.secrets.rows.clone();
        d.remove_row(Kind::Secret, rows[0], true);
        d.remove_row(Kind::Secret, rows[1], true);

        save_with(&d, Language::En, || Ok(()), mock_open(&store)).unwrap();
        assert!(matches!(
            corrupt.get_password(),
            Err(keyring_core::Error::NoEntry)
        ));
    }

    #[test]
    fn config_save_error_rolls_back_mock_store_writes() {
        let store = keyring_core::mock::Store::new().unwrap();
        let entry = mock_open(&store)("demo", "TOKEN").unwrap();
        entry.set_password("before").unwrap();

        let p = Profile {
            secrets: vec!["TOKEN".into()],
            ..Default::default()
        };
        let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
        let row = d.secrets.rows[0];
        d.fields[row + 1].text = "after".into();

        let err = save_with(
            &d,
            Language::En,
            || Err("disk full".into()),
            mock_open(&store),
        );
        assert_eq!(err.unwrap_err(), "disk full");
        assert_eq!(entry.get_password().unwrap(), "before");
    }
}
