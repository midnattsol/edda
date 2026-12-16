//! Apply staged keyring edits only on Save. Restore prior values if a write fails.
use super::{Draft, ID, Language};
use crate::profiles::credential;

struct Change<'a> {
    entry: keyring::Entry,
    previous: Option<String>,
    next: Option<&'a str>,
}

fn write(entry: &keyring::Entry, value: Option<&str>) -> keyring::Result<()> {
    if let Some(value) = value {
        return entry.set_password(value);
    }
    match entry.delete_credential() {
        Err(keyring::Error::NoEntry) => Ok(()),
        result => result,
    }
}

pub(super) fn save(
    d: &Draft,
    lang: Language,
    save_config: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let es = lang == Language::Es;
    let unavailable = if es {
        "No se pudo acceder al llavero"
    } else {
        "Credential store unavailable"
    };
    let id = d.fields[ID].text.trim();
    let mut changes = Vec::new();
    let updates = d.secrets.rows.iter().filter_map(|&i| {
        let key = d.fields[i].text.trim();
        let value = d.fields[i + 1].text.as_str();
        if key.is_empty() || (value.is_empty() && d.stored(i)) {
            None
        } else {
            Some((key, Some(value)))
        }
    });
    let deletes = d.delete_keys.iter().map(|key| (key.as_str(), None));
    // Check access to all affected entries before modifying the first one.
    for (key, next) in updates.chain(deletes) {
        let entry = credential(id, key)?;
        let previous = match entry.get_password() {
            Ok(value) => Some(value),
            Err(keyring::Error::NoEntry) => None,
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
        if previous.as_deref() != next {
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
