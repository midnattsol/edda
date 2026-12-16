//! Terminal profiles. Only variable names cross the config boundary for secrets.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Overrides {
    pub shell: Option<String>,
    pub cwd: Option<String>,
    pub startup: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    pub color: String,
    pub production: bool,
    pub secrets: Vec<String>,
    #[serde(flatten)]
    pub common: Overrides,
    #[serde(skip_serializing_if = "empty")]
    pub linux: Overrides,
    #[serde(skip_serializing_if = "empty")]
    pub macos: Overrides,
    #[serde(skip_serializing_if = "empty")]
    pub windows: Overrides,
    #[serde(skip_serializing_if = "empty")]
    pub wsl: Overrides,
}

fn empty(v: &Overrides) -> bool {
    v == &Overrides::default()
}
impl Default for Profile {
    fn default() -> Self {
        Self {
            name: String::new(),
            color: "blue".into(),
            production: false,
            secrets: vec![],
            common: Overrides::default(),
            linux: Overrides::default(),
            macos: Overrides::default(),
            windows: Overrides::default(),
            wsl: Overrides::default(),
        }
    }
}

pub const COLORS: [&str; 6] = ["blue", "green", "yellow", "purple", "cyan", "red"];

pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
pub fn valid_key(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !s.to_ascii_uppercase().starts_with("EDDA_")
        && !s.eq_ignore_ascii_case("WSLENV")
}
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

pub fn credential(id: &str, key: &str) -> Result<keyring_core::Entry, String> {
    if !valid_id(id) || !valid_key(key) {
        return Err("Invalid profile or variable name".into());
    }
    ensure_credential_store()
        .and_then(|()| {
            keyring_core::Entry::new(&format!("edda.profile.{id}"), key)
                .map_err(|_| format!("{id}: credential store unavailable"))
        })
        .map_err(|_| format!("{id}: credential store unavailable"))
}

impl Profile {
    pub fn label<'a>(&'a self, id: &'a str) -> &'a str {
        if self.name.trim().is_empty() {
            id
        } else {
            &self.name
        }
    }
    pub fn color_idx(&self) -> u8 {
        COLORS.iter().position(|c| *c == self.color).unwrap_or(0) as u8
    }
    pub fn rgb(&self) -> Option<u32> {
        self.color
            .strip_prefix('#')
            .filter(|s| s.len() == 6)
            .and_then(|s| u32::from_str_radix(s, 16).ok())
    }
    pub fn local_mut(&mut self, os: &str) -> &mut Overrides {
        match os {
            "windows" => &mut self.windows,
            "macos" => &mut self.macos,
            "wsl" => &mut self.wsl,
            _ => &mut self.linux,
        }
    }
    pub fn resolve(&self, id: &str, os: &str, default_shell: &str) -> Result<Overrides, String> {
        if !valid_id(id) {
            return Err("Invalid profile ID".into());
        }
        if !COLORS.contains(&self.color.as_str()) && self.rgb().is_none() {
            return Err(format!("{id}: invalid color"));
        }
        let local = match os {
            "windows" => &self.windows,
            "macos" => &self.macos,
            _ => &self.linux,
        };
        let mut result = self.common.clone();
        let shell = local
            .shell
            .as_ref()
            .or(result.shell.as_ref())
            .cloned()
            .unwrap_or_else(|| default_shell.to_owned());
        let wsl = os == "windows"
            && crate::wsl::is_wsl_executable(&crate::wsl::parse_shell_spec(&shell).0);
        result.shell = Some(shell);
        let overrides = if wsl { &self.wsl } else { local };
        if overrides.cwd.is_some() {
            result.cwd = overrides.cwd.clone()
        }
        if overrides.startup.is_some() {
            result.startup = overrides.startup.clone()
        }
        if os == "windows" {
            for section in [&self.common.env, &overrides.env] {
                let mut section_seen = BTreeSet::new();
                for key in section.keys() {
                    if !valid_key(key) || !section_seen.insert(key.to_ascii_uppercase()) {
                        return Err(format!("{id}: invalid or duplicate variable {key}"));
                    }
                }
            }
            for key in overrides.env.keys() {
                result
                    .env
                    .retain(|existing, _| !existing.eq_ignore_ascii_case(key));
            }
        }
        result.env.extend(overrides.env.clone());
        let mut seen = BTreeSet::new();
        for key in result.env.keys().chain(self.secrets.iter()) {
            if !valid_key(key)
                || !seen.insert(if os == "windows" {
                    key.to_ascii_uppercase()
                } else {
                    key.clone()
                })
            {
                return Err(format!("{id}: invalid or duplicate variable {key}"));
            }
        }
        if result.env.values().any(|v| v.contains('\0')) {
            return Err(format!("{id}: invalid environment value"));
        }
        Ok(result)
    }
    pub fn launch(&self, id: &str, default_shell: &str) -> Result<Overrides, String> {
        let mut r = self.resolve(id, std::env::consts::OS, default_shell)?;
        for k in &self.secrets {
            let value = credential(id, k)?
                .get_password()
                .map_err(|_| format!("{id}: missing or locked secret {k}"))?;
            if value.contains('\0') {
                return Err(format!("{id}: invalid secret {k}"));
            }
            r.env.insert(k.clone(), value);
        }
        r.env.insert("EDDA_PROFILE".into(), id.to_owned());
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_overrides_are_portable_and_secrets_are_references() {
        let cfg: crate::config::EddaConfig = toml::from_str(
            r##"
 [profiles.client]
 name="Client"
 color="#77aabb"
 secrets=["API_TOKEN"]
 cwd="~/code"
 [profiles.client.env]
 AWS_PROFILE="client"
 [profiles.client.windows]
 shell="pwsh.exe"
 cwd='C:\work'
 [profiles.client.macos.env]
 AWS_PROFILE="mac"
 [profiles.client.wsl]
 cwd="/src"
 "##,
        )
        .unwrap();
        let mut p = cfg.profiles["client"].clone();
        assert_eq!(p.rgb(), Some(0x77aabb));
        for (os, cwd, aws) in [
            ("linux", "~/code", "client"),
            ("macos", "~/code", "mac"),
            ("windows", "C:\\work", "client"),
        ] {
            let r = p.resolve("client", os, "bash").unwrap();
            assert_eq!(r.cwd.as_deref(), Some(cwd));
            assert_eq!(r.env["AWS_PROFILE"], aws);
            assert!(!r.env.contains_key("API_TOKEN"));
        }
        p.windows.shell = Some("wsl:Ubuntu".into());
        assert_eq!(
            p.resolve("client", "windows", "cmd")
                .unwrap()
                .cwd
                .as_deref(),
            Some("/src")
        );
        let saved = toml::to_string(&cfg).unwrap();
        assert_eq!(
            toml::from_str::<crate::config::EddaConfig>(&saved)
                .unwrap()
                .profiles,
            cfg.profiles
        );
    }
    #[test]
    fn invalid_variables_and_aliasing_fail_closed() {
        for bad in ["EDDA_SOCKET", "A=B", "WSLENV", "1X", ""] {
            assert!(!valid_key(bad))
        }
        let mut p = Profile::default();
        p.common.env.insert("Token".into(), "demo".into());
        p.secrets.push("TOKEN".into());
        assert!(p.resolve("a", "windows", "cmd").is_err());
        p.secrets.push("Token".into());
        assert!(p.resolve("a", "linux", "bash").is_err());
    }

    #[test]
    fn windows_and_wsl_env_override_common_case_insensitively() {
        let mut p = Profile::default();
        p.common.env.insert("Api_Url".into(), "common".into());
        p.windows.env.insert("API_URL".into(), "win".into());
        let resolved = p.resolve("p", "windows", "cmd.exe").unwrap();
        assert_eq!(resolved.env.len(), 1);
        assert_eq!(resolved.env.get("API_URL").map(String::as_str), Some("win"));
        assert!(!resolved.env.contains_key("Api_Url"));

        p.windows.shell = Some("wsl:Ubuntu".into());
        p.wsl.env.insert("api_url".into(), "wsl".into());
        let resolved_wsl = p.resolve("p", "windows", "cmd.exe").unwrap();
        assert_eq!(resolved_wsl.env.len(), 1);
        assert_eq!(
            resolved_wsl.env.get("api_url").map(String::as_str),
            Some("wsl")
        );

        // Collision with secrets must still fail closed.
        p.secrets.push("API_URL".into());
        assert!(p.resolve("p", "windows", "cmd.exe").is_err());

        // Duplicates within the same section must still fail even when overridden.
        let mut dup = Profile::default();
        dup.common.env.insert("Foo".into(), "1".into());
        dup.common.env.insert("FOO".into(), "2".into());
        dup.windows.env.insert("foo".into(), "3".into());
        assert!(dup.resolve("p", "windows", "cmd.exe").is_err());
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
