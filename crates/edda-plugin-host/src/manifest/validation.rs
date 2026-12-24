use super::*;

/// Validates a plugin ID (`[a-z0-9._-]`, 3..=64 chars, no `..`, no path separators).
pub fn validate_plugin_id(id: &str) -> Result<(), ManifestError> {
    if !(3..=64).contains(&id.len()) {
        return Err(ManifestError::InvalidField(
            "id must be 3..=64 ASCII characters".to_owned(),
        ));
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(ManifestError::InvalidField(
            "id cannot start/end with '.' or contain '..'".to_owned(),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ManifestError::InvalidField(
            "id must match ASCII [a-z0-9._-]".to_owned(),
        ));
    }
    Ok(())
}

/// Validates strict SemVer `MAJOR.MINOR.PATCH` (with optional `-prerelease` / `+build`).
pub fn validate_semver(version: &str) -> Result<(), ManifestError> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return Err(ManifestError::InvalidField(
            "version cannot be empty".to_owned(),
        ));
    }
    let without_build = trimmed.split_once('+').map_or(trimmed, |(left, _)| left);
    let core = without_build
        .split_once('-')
        .map_or(without_build, |(left, _)| left);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(ManifestError::InvalidField(format!(
            "version '{version}' must be MAJOR.MINOR.PATCH"
        )));
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ManifestError::InvalidField(format!(
                "version '{version}' contains non-numeric SemVer component"
            )));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(ManifestError::InvalidField(format!(
                "version '{version}' has leading zero in SemVer component"
            )));
        }
    }
    Ok(())
}

fn parse_protocol_version(raw: &str) -> Result<(u32, u32), ManifestError> {
    let trimmed = raw.trim();
    let Some((maj, min)) = trimmed.split_once('.') else {
        return Err(ManifestError::InvalidField(format!(
            "protocol version '{raw}' must be MAJOR.MINOR"
        )));
    };
    let major: u32 = maj
        .parse()
        .map_err(|_| ManifestError::InvalidField(format!("invalid protocol major '{raw}'")))?;
    let minor: u32 = min
        .parse()
        .map_err(|_| ManifestError::InvalidField(format!("invalid protocol minor '{raw}'")))?;
    Ok((major, minor))
}

/// Negotiates the highest overlapping protocol version between a plugin's `[min_proto..=max_proto]`
/// and `[HOST_MIN_PROTOCOL..=HOST_MAX_PROTOCOL]`.
pub fn negotiate_protocol_range(
    min_proto: (u32, u32),
    max_proto: (u32, u32),
) -> Option<(u32, u32)> {
    let low = min_proto.max(HOST_MIN_PROTOCOL);
    let high = max_proto.min(HOST_MAX_PROTOCOL);
    if low <= high { Some(high) } else { None }
}

/// Checks whether a declared relative entrypoint string is syntactically safe (no URLs, no `..`,
/// no absolute or drive-prefixed path).
pub fn validate_relative_entrypoint_str(raw: &str) -> Result<(), ManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ManifestError::UnsafeEntrypointPath(
            "entrypoint path is empty".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.contains("://")
    {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "remote URLs are forbidden in entrypoints: '{trimmed}'"
        )));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "absolute path forbidden: '{trimmed}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "drive-prefixed path forbidden: '{trimmed}'"
        )));
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "absolute path forbidden: '{trimmed}'"
        )));
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ManifestError::UnsafeEntrypointPath(format!(
                "path traversal forbidden: '{trimmed}'"
            )));
        }
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "path traversal '..' forbidden: '{trimmed}'"
        )));
    }
    Ok(())
}

impl ManifestEntrypoints {
    pub fn select_for_platform(&self, platform_key: &str) -> Option<&str> {
        let specific = match platform_key {
            "linux-x86_64" => self.linux_x86_64.as_deref(),
            "linux-aarch64" => self.linux_aarch64.as_deref(),
            "macos-aarch64" => self.macos_aarch64.as_deref(),
            "macos-x86_64" => self.macos_x86_64.as_deref(),
            "windows-x86_64" => self.windows_x86_64.as_deref(),
            _ => None,
        };
        specific.or(self.entrypoint.as_deref())
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "exe" | "cmd" | "bat"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

/// Parses and validates a `plugin.toml` manifest inside `plugin_dir`.
pub fn load_and_validate_manifest(plugin_dir: &Path) -> Result<ValidatedManifest, ManifestError> {
    let manifest_path = plugin_dir.join("plugin.toml");
    let raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| ManifestError::Io(format!("read {}: {e}", manifest_path.display())))?;
    parse_and_validate_manifest(&raw, plugin_dir, &manifest_path)
}

/// Parses and validates raw TOML manifest text against `plugin_dir`.
pub fn parse_and_validate_manifest(
    raw_toml: &str,
    plugin_dir: &Path,
    manifest_path: &Path,
) -> Result<ValidatedManifest, ManifestError> {
    let manifest: PluginManifest =
        toml::from_str(raw_toml).map_err(|e| ManifestError::Parse(e.to_string()))?;

    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ManifestError::UnsupportedSchemaVersion(
            manifest.schema_version,
        ));
    }

    validate_plugin_id(&manifest.id)?;
    if manifest.name.trim().is_empty() || manifest.name.len() > 128 {
        return Err(ManifestError::InvalidField(
            "name must be non-empty and <= 128 bytes".to_owned(),
        ));
    }
    validate_semver(&manifest.version)?;
    if manifest.author.trim().is_empty() {
        return Err(ManifestError::InvalidField(
            "author cannot be empty".to_owned(),
        ));
    }
    if manifest.description.trim().is_empty() {
        return Err(ManifestError::InvalidField(
            "description cannot be empty".to_owned(),
        ));
    }

    let min_proto = parse_protocol_version(&manifest.min_edda_protocol)?;
    let max_proto = parse_protocol_version(&manifest.max_edda_protocol)?;
    if min_proto > max_proto {
        return Err(ManifestError::InvalidField(format!(
            "min_edda_protocol ({}) > max_edda_protocol ({})",
            manifest.min_edda_protocol, manifest.max_edda_protocol
        )));
    }
    let negotiated_protocol = negotiate_protocol_range(min_proto, max_proto).ok_or_else(|| {
        ManifestError::IncompatibleProtocol {
            min: manifest.min_edda_protocol.clone(),
            max: manifest.max_edda_protocol.clone(),
        }
    })?;
    let negotiated_protocol_str = format!("{}.{}", negotiated_protocol.0, negotiated_protocol.1);

    // Validate capabilities, events, policies (all 19 hooks), and activation triggers.
    let mut capabilities = Vec::with_capacity(manifest.capabilities.requested.len());
    let mut cap_set = BTreeSet::new();
    for raw_cap in &manifest.capabilities.requested {
        let cap = PluginCapability::from_str_name(raw_cap)
            .ok_or_else(|| ManifestError::UnknownCapability(raw_cap.clone()))?;
        if cap_set.insert(cap) {
            capabilities.push(cap);
        }
    }

    let mut events = Vec::with_capacity(manifest.capabilities.events.len());
    let mut ev_set = BTreeSet::new();
    for raw_ev in &manifest.capabilities.events {
        let ev = PluginEventKind::from_topic(raw_ev)
            .ok_or_else(|| ManifestError::UnknownEvent(raw_ev.clone()))?;
        if !ev.is_authorized_by(&capabilities) {
            return Err(ManifestError::InvalidField(format!(
                "event '{}' requires capability '{}'",
                ev.as_topic(),
                ev.required_capability().as_str()
            )));
        }
        if ev_set.insert(ev) {
            events.push(ev);
        }
    }

    let mut policies = Vec::new();
    let mut execution_policies = Vec::with_capacity(manifest.capabilities.policies.len());
    let mut pol_set = BTreeSet::new();
    for raw_pol in &manifest.capabilities.policies {
        let hook = ExecutionHookKind::from_str_name(raw_pol)
            .ok_or_else(|| ManifestError::UnknownPolicyHook(raw_pol.clone()))?;
        if pol_set.insert(hook) {
            execution_policies.push(hook);
            if let Some(legacy) = hook.to_legacy_policy_hook() {
                policies.push(legacy);
            }
        }
    }
    if !execution_policies.is_empty()
        && !capabilities.contains(&PluginCapability::PolicyHook)
        && !capabilities.contains(&PluginCapability::ExecutionEvaluate)
    {
        return Err(ManifestError::InvalidField(format!(
            "declared policy hooks require capability '{}' or '{}'",
            PluginCapability::PolicyHook.as_str(),
            PluginCapability::ExecutionEvaluate.as_str(),
        )));
    }

    let mut activation_events = Vec::with_capacity(manifest.activation.on_event.len());
    for raw_ev in &manifest.activation.on_event {
        let ev = PluginEventKind::from_topic(raw_ev)
            .ok_or_else(|| ManifestError::UnknownEvent(raw_ev.clone()))?;
        if !ev.is_authorized_by(&capabilities) {
            return Err(ManifestError::InvalidField(format!(
                "activation.on_event '{}' requires capability '{}'",
                ev.as_topic(),
                ev.required_capability().as_str()
            )));
        }
        if !activation_events.contains(&ev) {
            activation_events.push(ev);
        }
    }

    validate_contributions(&manifest.contributions)?;

    // Resolve and strictly contain the platform entrypoint inside canonical `plugin_root`.
    let platform_key = current_platform_key();
    let rel_entrypoint = manifest
        .entrypoints
        .select_for_platform(platform_key)
        .ok_or_else(|| ManifestError::MissingEntrypointForPlatform(platform_key.to_owned()))?;
    validate_relative_entrypoint_str(rel_entrypoint)?;

    let canonical_root = std::fs::canonicalize(plugin_dir).map_err(|e| {
        ManifestError::Io(format!(
            "canonicalize plugin root {}: {e}",
            plugin_dir.display()
        ))
    })?;
    let joined = canonical_root.join(rel_entrypoint);
    let resolved_entrypoint = std::fs::canonicalize(&joined).map_err(|e| {
        ManifestError::NonExecutableEntrypoint(format!("{} ({e})", joined.display()))
    })?;
    if !resolved_entrypoint.starts_with(&canonical_root) {
        return Err(ManifestError::UnsafeEntrypointPath(format!(
            "entrypoint '{}' escapes plugin root via symlink",
            rel_entrypoint
        )));
    }
    if !is_executable_file(&resolved_entrypoint) {
        return Err(ManifestError::NonExecutableEntrypoint(
            resolved_entrypoint.display().to_string(),
        ));
    }

    let entrypoint_sha256 = hash_file_sha256(&resolved_entrypoint).map_err(ManifestError::Io)?;

    Ok(ValidatedManifest {
        manifest,
        plugin_root: canonical_root,
        manifest_path: manifest_path.to_path_buf(),
        resolved_entrypoint,
        entrypoint_sha256,
        negotiated_protocol,
        negotiated_protocol_str,
        capabilities,
        events,
        policies,
        execution_policies,
        activation_events,
    })
}

fn validate_contributions(contrib: &ManifestContributions) -> Result<(), ManifestError> {
    let mut cmd_ids = BTreeSet::new();
    for cmd in &contrib.commands {
        if cmd.id.trim().is_empty()
            || cmd.title_en.trim().is_empty()
            || cmd.title_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "contribution command requires non-empty id, title_en, title_es".to_owned(),
            ));
        }
        if !cmd_ids.insert(cmd.id.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "duplicate contribution command id '{}'",
                cmd.id
            )));
        }
    }

    for item in &contrib.context_menu {
        if item.command_id.trim().is_empty()
            || item.title_en.trim().is_empty()
            || item.title_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "context_menu item requires command_id, title_en, title_es".to_owned(),
            ));
        }
        if !cmd_ids.contains(item.command_id.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "context_menu references undeclared command_id '{}'",
                item.command_id
            )));
        }
    }

    for item in &contrib.actions {
        if item.id.trim().is_empty()
            || item.command_id.trim().is_empty()
            || item.label_en.trim().is_empty()
            || item.label_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "action contribution requires id, command_id, label_en, label_es".to_owned(),
            ));
        }
        if !cmd_ids.contains(item.command_id.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "action '{}' references undeclared command_id '{}'",
                item.id, item.command_id
            )));
        }
    }

    for notif in &contrib.notifications {
        if notif.id.trim().is_empty()
            || notif.title_en.trim().is_empty()
            || notif.title_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "notification contribution requires id, title_en, title_es".to_owned(),
            ));
        }
    }

    for pol in &contrib.policy_confirmations {
        if ExecutionHookKind::from_str_name(&pol.hook).is_none() {
            return Err(ManifestError::UnknownPolicyHook(pol.hook.clone()));
        }
        if pol.title_en.trim().is_empty()
            || pol.title_es.trim().is_empty()
            || pol.detail_en.trim().is_empty()
            || pol.detail_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "policy_confirmations requires non-empty EN/ES title and detail".to_owned(),
            ));
        }
    }

    let mut setting_keys = BTreeSet::new();
    for setting in &contrib.settings {
        if setting.key.trim().is_empty()
            || setting.label_en.trim().is_empty()
            || setting.label_es.trim().is_empty()
        {
            return Err(ManifestError::InvalidField(
                "setting contribution requires key, label_en, label_es".to_owned(),
            ));
        }
        if !setting_keys.insert(setting.key.as_str()) {
            return Err(ManifestError::InvalidField(format!(
                "duplicate setting key '{}'",
                setting.key
            )));
        }
        let type_ok = match setting.kind {
            SettingKind::Bool => setting.default.is_boolean(),
            SettingKind::String => setting.default.is_string(),
            SettingKind::Int => setting.default.as_i64().is_some(),
            SettingKind::Enum => setting.default.as_str().is_some_and(|val| {
                setting.options.is_empty() || setting.options.iter().any(|opt| opt == val)
            }),
        };
        if !type_ok {
            return Err(ManifestError::InvalidField(format!(
                "setting '{}' default does not match kind {:?}",
                setting.key, setting.kind
            )));
        }
    }

    Ok(())
}
