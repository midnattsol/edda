use super::*;

/// Persisted consent snapshot bound to a specific plugin binary and capability set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub capability_fingerprint: String,
    pub granted_capabilities: Vec<String>,
    pub granted_events: Vec<String>,
    pub granted_policies: Vec<PolicyHookKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted_execution_hooks: Vec<ExecutionHookKind>,
    pub entrypoint_sha256: String,
    pub entrypoint_path: Option<String>,
}

impl ConsentRecord {
    /// Returns all effective `ExecutionHookKind`s granted by this consent record,
    /// bridging legacy `granted_policies` when `granted_execution_hooks` is empty.
    pub fn effective_execution_hooks(&self) -> Vec<ExecutionHookKind> {
        let mut set = BTreeSet::new();
        for &legacy in &self.granted_policies {
            set.insert(ExecutionHookKind::from(legacy));
        }
        for &hook in &self.granted_execution_hooks {
            set.insert(hook);
        }
        set.into_iter().collect()
    }
}

/// Result of verifying a plugin's current manifest + binary against persisted consent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentEvaluation {
    Valid,
    MissingConsent,
    ReconsentRequired { reasons: Vec<String> },
}

/// Maximum executable file size hashed in-memory check (256 MiB safety bound).
const MAX_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Computes the lowercase hex SHA-256 digest of a regular file on disk.
pub fn hash_file_sha256(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_HASH_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum executable size ({} bytes)",
            path.display(),
            meta.len()
        ));
    }
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(meta.len() as usize);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&buf))
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_len_prefixed_list(buf: &mut Vec<u8>, items: &[String]) {
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for item in items {
        push_len_prefixed_str(buf, item);
    }
}

/// Computes the canonical SHA-256 capability fingerprint binding:
/// - canonical resolved entrypoint path
/// - entrypoint binary SHA-256 hex digest
/// - static manifest `args`
/// - sorted granted capabilities
/// - sorted subscribed events
/// - sorted registered policy hooks
pub fn compute_capability_fingerprint(
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    args: &[String],
    capabilities: &[PluginCapability],
    events: &[String],
    policies: &[PolicyHookKind],
) -> String {
    let mut sorted_caps: Vec<String> = capabilities
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sorted_caps.sort();

    let sorted_events: Vec<String> = events
        .iter()
        .map(|e| e.trim().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let sorted_policies: Vec<String> = policies
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut buf = Vec::with_capacity(256);
    push_len_prefixed_str(&mut buf, "edda-cap-fp-v1");
    push_len_prefixed_str(&mut buf, &canonical_entrypoint.to_string_lossy());
    push_len_prefixed_str(&mut buf, entrypoint_sha256);
    push_len_prefixed_list(&mut buf, args);
    push_len_prefixed_list(&mut buf, &sorted_caps);
    push_len_prefixed_list(&mut buf, &sorted_events);
    push_len_prefixed_list(&mut buf, &sorted_policies);

    sha256_hex(&buf)
}

/// Optional v1.1 host/kind binding included in [`compute_execution_capability_fingerprint`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecutionFingerprintBinding<'a> {
    pub plugin_kind_tag: Option<&'a str>,
    pub host_app_id: Option<&'a str>,
}

/// Computes the canonical SHA-256 capability fingerprint for v1.1 manifests supporting
/// all 19 `ExecutionHookKind`s and an optional host application binding.
///
/// When `binding` has no `host_app_id` / non-default kind and all hooks map to the 7 legacy
/// `PolicyHookKind`s, delegates to [`compute_capability_fingerprint`] so v1.0 consent records remain stable.
pub fn compute_execution_capability_fingerprint(
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    args: &[String],
    capabilities: &[PluginCapability],
    events: &[String],
    execution_hooks: &[ExecutionHookKind],
    binding: ExecutionFingerprintBinding<'_>,
) -> String {
    let all_legacy = execution_hooks
        .iter()
        .all(|h| h.to_legacy_policy_hook().is_some());
    let default_kind = binding
        .plugin_kind_tag
        .is_none_or(|k| k == "utility_plugin");
    if all_legacy && default_kind && binding.host_app_id.is_none() {
        let legacy: Vec<PolicyHookKind> = execution_hooks
            .iter()
            .filter_map(|h| h.to_legacy_policy_hook())
            .collect();
        return compute_capability_fingerprint(
            canonical_entrypoint,
            entrypoint_sha256,
            args,
            capabilities,
            events,
            &legacy,
        );
    }

    let sorted_caps: Vec<String> = capabilities
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_events: Vec<String> = events
        .iter()
        .map(|e| e.trim().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_hooks: Vec<String> = execution_hooks
        .iter()
        .map(|h| h.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut buf = Vec::with_capacity(320);
    push_len_prefixed_str(&mut buf, "edda-cap-fp-v2");
    push_len_prefixed_str(&mut buf, binding.host_app_id.unwrap_or(""));
    push_len_prefixed_str(
        &mut buf,
        binding.plugin_kind_tag.unwrap_or("utility_plugin"),
    );
    push_len_prefixed_str(&mut buf, &canonical_entrypoint.to_string_lossy());
    push_len_prefixed_str(&mut buf, entrypoint_sha256);
    push_len_prefixed_list(&mut buf, args);
    push_len_prefixed_list(&mut buf, &sorted_caps);
    push_len_prefixed_list(&mut buf, &sorted_events);
    push_len_prefixed_list(&mut buf, &sorted_hooks);

    sha256_hex(&buf)
}

/// Evaluates whether a persisted `ConsentRecord` still matches the current manifest and binary.
pub fn evaluate_consent(
    record: Option<&ConsentRecord>,
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    current_fingerprint: &str,
    requested_caps: &[PluginCapability],
    requested_events: &[String],
    requested_policies: &[PolicyHookKind],
) -> ConsentEvaluation {
    let hooks: Vec<ExecutionHookKind> = requested_policies
        .iter()
        .copied()
        .map(ExecutionHookKind::from)
        .collect();
    evaluate_execution_consent(
        record,
        canonical_entrypoint,
        entrypoint_sha256,
        current_fingerprint,
        requested_caps,
        requested_events,
        &hooks,
    )
}

/// Evaluates whether a persisted `ConsentRecord` matches all requested capabilities, events,
/// and all 19 `ExecutionHookKind`s.
pub fn evaluate_execution_consent(
    record: Option<&ConsentRecord>,
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    current_fingerprint: &str,
    requested_caps: &[PluginCapability],
    requested_events: &[String],
    requested_hooks: &[ExecutionHookKind],
) -> ConsentEvaluation {
    let Some(rec) = record else {
        return ConsentEvaluation::MissingConsent;
    };

    let mut reasons = Vec::new();

    if rec.entrypoint_sha256 != entrypoint_sha256 {
        reasons.push("entrypoint binary SHA-256 changed".to_owned());
    }

    let current_path = canonical_entrypoint.to_string_lossy();
    if let Some(prev_path) = &rec.entrypoint_path
        && prev_path != current_path.as_ref()
    {
        reasons.push("resolved entrypoint path changed".to_owned());
    }

    let granted_cap_set: BTreeSet<&str> = rec
        .granted_capabilities
        .iter()
        .map(String::as_str)
        .collect();
    for cap in requested_caps {
        if !granted_cap_set.contains(cap.as_str()) {
            reasons.push(format!("new capability requested: {}", cap.as_str()));
        }
    }

    let granted_event_set: BTreeSet<&str> = rec.granted_events.iter().map(String::as_str).collect();
    for ev in requested_events {
        if !granted_event_set.contains(ev.as_str()) {
            reasons.push(format!("new event subscription requested: {ev}"));
        }
    }

    let granted_hook_set: BTreeSet<ExecutionHookKind> =
        rec.effective_execution_hooks().into_iter().collect();
    for hook in requested_hooks {
        if !granted_hook_set.contains(hook) {
            reasons.push(format!("new policy hook requested: {}", hook.as_str()));
        }
    }

    if rec.capability_fingerprint != current_fingerprint && reasons.is_empty() {
        reasons.push("capability fingerprint mismatch (args or manifest changed)".to_owned());
    } else if rec.capability_fingerprint != current_fingerprint {
        reasons.push("capability fingerprint mismatch".to_owned());
    }

    if reasons.is_empty() {
        ConsentEvaluation::Valid
    } else {
        ConsentEvaluation::ReconsentRequired { reasons }
    }
}
