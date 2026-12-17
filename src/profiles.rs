//! Terminal profiles. Only variable names cross the config boundary for secrets.
//!
//! Profile configuration resolution (`resolve`, `resolve_launch_config`) is strictly
//! separated from secret material resolution (`secret_ref_ids` + `launch_with_leases`
//! backed exclusively by `CredentialBroker` leases).
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
    /// Deprecated: migrated one-time into `SecurityConfig.auto_protect_profile_ids` on config load.
    /// Retained for backward-compatible `[profiles.<id>]` deserialization without `PROD` UI badges.
    pub production: bool,
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::config::ScopedPolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<crate::config::SandboxConfig>,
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
            policy: None,
            sandbox: None,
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
    /// Resolves non-secret profile launch configuration (`shell`, `cwd`, `startup`, non-secret
    /// `env`, and `EDDA_PROFILE`) without touching any secret store.
    pub fn resolve_launch_config(
        &self,
        id: &str,
        default_shell: &str,
    ) -> Result<Overrides, String> {
        let mut r = self.resolve(id, std::env::consts::OS, default_shell)?;
        r.env.insert("EDDA_PROFILE".into(), id.to_owned());
        Ok(r)
    }

    /// Maps all declared secret variable names to canonical [`SecretRefId`] references.
    pub fn secret_ref_ids(
        &self,
        id: &str,
    ) -> Result<Vec<(String, edda::credential_broker::SecretRefId)>, String> {
        if !valid_id(id) {
            return Err("Invalid profile ID".into());
        }
        let mut refs = Vec::with_capacity(self.secrets.len());
        for key in &self.secrets {
            if !valid_key(key) {
                return Err(format!("{id}: invalid variable {key}"));
            }
            let ref_id = edda::credential_broker::SecretRefId::for_profile(id, key)
                .map_err(|e| format!("{id}: invalid secret reference {key}: {e}"))?;
            refs.push((key.clone(), ref_id));
        }
        Ok(refs)
    }

    /// Resolves profile configuration and consumes single-use [`SecretLease`]s issued by
    /// `CredentialBroker` right at launch. Never accesses `keyring_core` directly.
    pub fn launch_with_leases(
        &self,
        id: &str,
        default_shell: &str,
        leases: &[(String, Arc<edda::credential_broker::SecretLease>)],
    ) -> Result<Overrides, String> {
        let mut r = self.resolve_launch_config(id, default_shell)?;
        for key in &self.secrets {
            let expected_ref = edda::credential_broker::SecretRefId::for_profile(id, key)
                .map_err(|e| format!("{id}: invalid secret reference {key}: {e}"))?;
            let (_, lease) = leases
                .iter()
                .find(|(k, l)| k == key && l.ref_id == expected_ref)
                .ok_or_else(|| format!("{id}: missing broker lease for secret {key}"))?;
            let secret_val = lease
                .take_secret()
                .map_err(|_| format!("{id}: missing or locked secret {key}"))?;
            let raw = secret_val
                .expose_for_injection()
                .map_err(|_| format!("{id}: invalid secret {key}"))?;
            if raw.contains('\0') {
                return Err(format!("{id}: invalid secret {key}"));
            }
            r.env.insert(key.clone(), raw.to_owned());
        }
        Ok(r)
    }

    /// Launches a secret-free profile (`self.secrets.is_empty()`). Profiles declaring secrets
    /// fail closed here and must be launched via `CredentialBroker` + [`Self::launch_with_leases`].
    pub fn launch(&self, id: &str, default_shell: &str) -> Result<Overrides, String> {
        if !self.secrets.is_empty() {
            return Err(format!(
                "{id}: profile secrets must be resolved through CredentialBroker"
            ));
        }
        self.resolve_launch_config(id, default_shell)
    }

    /// Refuses plaintext secret literals in profile `env` overrides.
    pub fn validate_no_plaintext_secrets(&self, id: &str) -> Result<(), String> {
        for section in [
            &self.common.env,
            &self.linux.env,
            &self.macos.env,
            &self.windows.env,
            &self.wsl.env,
        ] {
            for (k, v) in section {
                if self.secrets.iter().any(|s| s.eq_ignore_ascii_case(k)) {
                    return Err(format!(
                        "profile '{id}' env variable '{k}' duplicates a keyring secret; \
                         remove the plaintext value from config.toml"
                    ));
                }
                if edda::llm::redact_secrets(v).1 > 0 {
                    return Err(format!(
                        "profile '{id}' env variable '{k}' contains a plaintext secret pattern; \
                         move it to [profiles.{id}.secrets]"
                    ));
                }
                let assignment = format!("{k}={v}");
                if edda::llm::redact_secrets(&assignment).1 > 0 {
                    return Err(format!(
                        "profile '{id}' env variable '{k}' looks like a plaintext credential; \
                         move it to [profiles.{id}.secrets]"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Redacts any accidental plaintext secret literals in profile `env` overrides in memory.
    pub fn redact_plaintext_secrets(&mut self) -> usize {
        let mut count = 0usize;
        for section in [
            &mut self.common.env,
            &mut self.linux.env,
            &mut self.macos.env,
            &mut self.windows.env,
            &mut self.wsl.env,
        ] {
            for (k, v) in section.iter_mut() {
                let (clean, n) = edda::llm::redact_secrets(v);
                if n > 0 {
                    *v = clean;
                    count += n;
                    continue;
                }
                let assignment = format!("{k}={v}");
                if edda::llm::redact_secrets(&assignment).1 > 0 {
                    *v = "[REDACTED]".to_owned();
                    count += 1;
                }
            }
        }
        count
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
    fn launch_without_secrets_resolves_config_and_fails_closed_when_secrets_declared() {
        let plain = Profile {
            name: "Plain".into(),
            ..Default::default()
        };
        let cfg = plain.launch("plain", "bash").unwrap();
        assert_eq!(
            cfg.env.get("EDDA_PROFILE").map(String::as_str),
            Some("plain")
        );

        let secret_prof = Profile {
            name: "Secret".into(),
            secrets: vec!["API_KEY".into()],
            ..Default::default()
        };
        let err = secret_prof.launch("sec", "bash").unwrap_err();
        assert!(err.contains("CredentialBroker"));
    }

    #[test]
    fn launch_with_leases_consumes_single_use_broker_leases_once() {
        use edda::credential_broker::{
            CredentialBroker, InMemorySecretStore, SecretLeaseRequest, SecretRefId,
        };
        use edda::execution::{
            ExecutionContext, ExecutionCoordinator, ExecutionCoverage, ExecutionOrigin,
            ExecutionSessionId, HostApplicationId, ScopeRef, SensitivityTier,
        };
        use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
        use edda::policy::{
            PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule,
        };
        use edda::protection::{ScopeTargetDigest, sha256_hex};

        let store = Arc::new(InMemorySecretStore::new());
        let ref_id = SecretRefId::for_profile("prod", "API_KEY").unwrap();
        store
            .insert_literal(ref_id.as_str(), "synthetic-profile-secret-123")
            .unwrap();
        let coord = Arc::new(ExecutionCoordinator::new());
        let broker = CredentialBroker::new("edda", store, coord);

        let prof = Profile {
            name: "Prod".into(),
            secrets: vec!["API_KEY".into()],
            ..Default::default()
        };
        let refs = prof.secret_ref_ids("prod").unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].1, ref_id);

        let scope = ScopeRef::custom("profile", "prod");
        let lease_req = SecretLeaseRequest {
            ref_id: ref_id.clone(),
            session_id: ExecutionSessionId::new("ses-prof"),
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
            ttl: std::time::Duration::from_secs(30),
            single_use: true,
        };
        let allow = vec![ScopedPolicyRule {
            rule_id: "allow".into(),
            scope_level: PolicyScopeLevel::Profile,
            scope_id: Some("prod".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: "allowed".into(),
            reason_es: None,
            code: None,
        }];
        let lease = broker
            .request_secret_lease(&lease_req, &[], &allow, None, None)
            .unwrap();
        let leases = vec![("API_KEY".to_owned(), Arc::clone(&lease))];

        let launched = prof.launch_with_leases("prod", "bash", &leases).unwrap();
        assert_eq!(
            launched.env.get("API_KEY").map(String::as_str),
            Some("synthetic-profile-secret-123")
        );
        assert_eq!(
            launched.env.get("EDDA_PROFILE").map(String::as_str),
            Some("prod")
        );
        assert!(lease.is_consumed());

        // Second launch with the same single-use lease MUST fail closed.
        assert!(prof.launch_with_leases("prod", "bash", &leases).is_err());
    }
}
