use super::*;

impl EddaConfig {
    /// Validates that no plaintext secrets (API keys, tokens, passwords, PEM keys,
    /// or credentialed URLs) are embedded in `profiles.*.env`, `snippets`, or `plugin_settings`.
    pub fn validate_no_plaintext_secrets(&self) -> Result<(), String> {
        for (id, profile) in &self.profiles {
            profile.validate_no_plaintext_secrets(id)?;
        }
        for snippet in &self.snippets {
            if redact_secrets(&snippet.text).1 > 0 {
                return Err(format!(
                    "snippet '{}' contains a plaintext secret pattern; use secret references instead",
                    snippet.name
                ));
            }
        }
        for (plugin_id, settings) in &self.plugins.plugin_settings {
            for (k, val) in settings {
                if json_contains_plaintext_secret(k, val) {
                    return Err(format!(
                        "plugin '{plugin_id}' setting '{k}' contains a plaintext secret pattern"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Redacts any accidental plaintext secret patterns in memory, returning the number
    /// of redactions performed.
    pub fn redact_plaintext_secrets(&mut self) -> usize {
        let mut count = 0usize;
        for profile in self.profiles.values_mut() {
            count += profile.redact_plaintext_secrets();
        }
        for snippet in &mut self.snippets {
            let (clean, n) = redact_secrets(&snippet.text);
            if n > 0 {
                snippet.text = clean;
                count += n;
            }
        }
        for settings in self.plugins.plugin_settings.values_mut() {
            for (k, val) in settings.iter_mut() {
                count += redact_json_secrets(k, val);
            }
        }
        count
    }

    /// Resolves policy rules across all configuration layers using `PolicyPrecedenceResolver`
    /// (`HostMandatory > Application > Global > Workspace > Profile > Group > Tab >
    /// Session > Adapter > ActorKind > Plugin`). Lower scopes may tighten (`Allow -> Confirm -> Deny`)
    /// but can never silently weaken mandatory higher-scope rules.
    pub fn resolve_scoped_policy(
        &self,
        ctx: &PolicyResolutionContext<'_>,
    ) -> ResolvedPolicyOutcome {
        let mut rules: Vec<ScopedPolicyRule> = Vec::new();
        rules.extend(ctx.host_mandatory_rules.iter().cloned());
        rules.extend(ctx.application_rules.iter().cloned());

        let push_policy_block = |out: &mut Vec<ScopedPolicyRule>,
                                 block: &ScopedPolicyConfig,
                                 level: PolicyScopeLevel,
                                 scope_id: Option<String>| {
            if block.enabled == Some(false) {
                return;
            }
            if let Some(ext_pol) = block.external_write_policy
                && matches!(
                    ctx.hook,
                    None | Some(
                        ExecutionHookKind::BeforeExternalWrite
                            | ExecutionHookKind::BeforeAgentWrite
                    )
                )
            {
                let dec = match ext_pol {
                    ExternalWritePolicy::Allow => PolicyDecisionKind::Allow,
                    ExternalWritePolicy::Confirm => PolicyDecisionKind::Confirm,
                    ExternalWritePolicy::Deny => PolicyDecisionKind::Deny,
                };
                if dec != PolicyDecisionKind::Allow {
                    out.push(ScopedPolicyRule {
                        rule_id: format!("scope_external_write_{level:?}"),
                        scope_level: level,
                        scope_id: scope_id.clone(),
                        enforcement: block.enforcement.unwrap_or(PolicyEnforcement::Mandatory),
                        decision: dec,
                        reason: "External write restricted by scope policy".to_owned(),
                        reason_es: Some(
                            "Escritura externa restringida por la política de ámbito".to_owned(),
                        ),
                        code: Some("scoped_external_write_policy".to_owned()),
                    });
                }
            }
            for r in &block.rules {
                if r.applies_to_hook(ctx.hook) {
                    out.push(r.to_scoped_rule(level, scope_id.clone()));
                }
            }
        };

        push_policy_block(
            &mut rules,
            &self.security.policy,
            PolicyScopeLevel::Global,
            None,
        );

        if let Some(ws_name) = ctx.workspace
            && let Some(ws) = self.workspaces.get(ws_name)
            && let Some(pol) = &ws.policy
        {
            push_policy_block(
                &mut rules,
                pol,
                PolicyScopeLevel::Workspace,
                Some(ws_name.to_owned()),
            );
        }

        if let Some(prof_id) = ctx.profile
            && let Some(prof) = self.profiles.get(prof_id)
            && let Some(pol) = &prof.policy
        {
            push_policy_block(
                &mut rules,
                pol,
                PolicyScopeLevel::Profile,
                Some(prof_id.to_owned()),
            );
        }

        if let Some(grp_id) = ctx.group
            && let Some(grp) = self.groups.get(grp_id)
            && let Some(pol) = &grp.policy
        {
            push_policy_block(
                &mut rules,
                pol,
                PolicyScopeLevel::Group,
                Some(grp_id.to_owned()),
            );
        }

        if let Some(tab_pol) = ctx.tab_policy {
            push_policy_block(&mut rules, tab_pol, PolicyScopeLevel::Tab, None);
        }

        rules.extend(ctx.session_rules.iter().cloned());
        rules.extend(ctx.adapter_rules.iter().cloned());
        rules.extend(ctx.actor_rules.iter().cloned());
        rules.extend(ctx.plugin_rules.iter().cloned());

        PolicyPrecedenceResolver::resolve(&rules)
    }

    /// Resolves effective [`SandboxConfig`] for a context (`Global -> Workspace -> Profile -> Group -> Tab`),
    /// monotonically tightening (`Strict > Restricted > Observe > Off`) and intersecting
    /// `BrokeredEndpoints` `allowed_hosts` so lower scopes never widen an existing restriction.
    pub fn effective_sandbox(
        &self,
        workspace: Option<&str>,
        profile: Option<&str>,
        group: Option<&str>,
        tab_sandbox: Option<&SandboxConfig>,
    ) -> SandboxConfig {
        let normalize_hosts = |hosts: &[String]| -> Vec<String> {
            let mut out = Vec::new();
            for host in hosts {
                let clean = host.trim().to_ascii_lowercase();
                if !clean.is_empty() && !out.contains(&clean) {
                    out.push(clean);
                }
            }
            out
        };

        let mut eff = self.security.sandbox.clone();
        eff.allowed_hosts = normalize_hosts(&eff.allowed_hosts);
        if eff.network == SandboxNetworkMode::Disabled {
            eff.allowed_hosts.clear();
        } else if eff.network == SandboxNetworkMode::LoopbackOnly {
            eff.allowed_hosts
                .retain(|h| matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1"));
        }

        let merge = |dst: &mut SandboxConfig, src: &SandboxConfig| {
            if src.mode > dst.mode {
                dst.mode = src.mode;
            }
            match (dst.network, src.network) {
                (SandboxNetworkMode::Disabled, _) | (_, SandboxNetworkMode::Disabled) => {
                    dst.network = SandboxNetworkMode::Disabled;
                }
                (SandboxNetworkMode::LoopbackOnly, _) | (_, SandboxNetworkMode::LoopbackOnly) => {
                    dst.network = SandboxNetworkMode::LoopbackOnly;
                }
                _ => {}
            }
            if !src.allow_workspace_writes {
                dst.allow_workspace_writes = false;
            }

            let src_hosts = normalize_hosts(&src.allowed_hosts);
            match dst.network {
                SandboxNetworkMode::Disabled => {
                    dst.allowed_hosts.clear();
                }
                SandboxNetworkMode::LoopbackOnly => {
                    dst.allowed_hosts
                        .retain(|h| matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1"));
                    if !src_hosts.is_empty() && !dst.allowed_hosts.is_empty() {
                        dst.allowed_hosts.retain(|h| src_hosts.contains(h));
                    }
                }
                SandboxNetworkMode::BrokeredEndpoints => {
                    if !dst.allowed_hosts.is_empty() {
                        if !src_hosts.is_empty() {
                            dst.allowed_hosts.retain(|h| src_hosts.contains(h));
                            if dst.allowed_hosts.is_empty() {
                                // Disjoint non-empty allowlists intersect to zero allowed hosts: fail closed.
                                dst.network = SandboxNetworkMode::Disabled;
                            }
                        }
                    } else if !src_hosts.is_empty() {
                        dst.allowed_hosts = src_hosts;
                    }
                }
            }

            if let Some(min_cov) = src.minimum_coverage {
                dst.minimum_coverage = Some(match dst.minimum_coverage {
                    Some(prev) if prev.strength_rank() >= min_cov.strength_rank() => prev,
                    _ => min_cov,
                });
            }
            let tighten_limit = |dst_lim: &mut Option<u64>, src_lim: Option<u64>| {
                if let Some(val) = src_lim.filter(|&v| v > 0) {
                    *dst_lim = Some(match *dst_lim {
                        Some(prev) => prev.min(val),
                        None => val,
                    });
                }
            };
            tighten_limit(&mut dst.max_memory_bytes, src.max_memory_bytes);
            tighten_limit(&mut dst.max_open_files, src.max_open_files);
            tighten_limit(&mut dst.max_processes, src.max_processes);
        };

        if let Some(ws) = workspace.and_then(|name| self.workspaces.get(name))
            && let Some(sb) = &ws.sandbox
        {
            merge(&mut eff, sb);
        }
        if let Some(prof) = profile.and_then(|id| self.profiles.get(id))
            && let Some(sb) = &prof.sandbox
        {
            merge(&mut eff, sb);
        }
        if let Some(grp) = group.and_then(|id| self.groups.get(id))
            && let Some(sb) = &grp.sandbox
        {
            merge(&mut eff, sb);
        }
        if let Some(sb) = tab_sandbox {
            merge(&mut eff, sb);
        }
        eff
    }
}

fn is_sensitive_setting_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "ref_id" | "secret_ref" | "secret_ref_id" | "secrets"
    ) {
        return false;
    }
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("private_key")
}

fn json_contains_plaintext_secret(key: &str, value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => {
            if redact_secrets(s).1 > 0 {
                return true;
            }
            if is_sensitive_setting_key(key)
                && !s.trim().is_empty()
                && !s.trim().starts_with("sec:")
                && !s.trim().starts_with("[REDACTED")
            {
                return true;
            }
            false
        }
        serde_json::Value::Array(items) => {
            items.iter().any(|v| json_contains_plaintext_secret(key, v))
        }
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| json_contains_plaintext_secret(k, v)),
        _ => false,
    }
}

fn redact_json_secrets(key: &str, value: &mut serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(s) => {
            let (clean, n) = redact_secrets(s);
            if n > 0 {
                *s = clean;
                return n;
            }
            if is_sensitive_setting_key(key)
                && !s.trim().is_empty()
                && !s.trim().starts_with("sec:")
                && !s.trim().starts_with("[REDACTED")
            {
                *s = "[REDACTED]".to_owned();
                return 1;
            }
            0
        }
        serde_json::Value::Array(items) => {
            items.iter_mut().map(|v| redact_json_secrets(key, v)).sum()
        }
        serde_json::Value::Object(map) => {
            map.iter_mut().map(|(k, v)| redact_json_secrets(k, v)).sum()
        }
        _ => 0,
    }
}
