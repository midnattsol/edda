//! External plugin discovery & CLI management (`edda plugins` + legacy `~/.config/edda/plugins/`
//! and `edda-<name>` on `$PATH`).
//!
//! Legacy executable plugins are launched in ephemeral local tabs (without daemon persistence)
//! and receive zero implicit host RPC capabilities.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::config::EddaConfig;
use crate::plugin_host::{
    ConsentRecord, DiscoveredManifestEntry, PluginCapability, PluginHost, PluginHostConfig,
    PluginPolicyOverride, discover_manifests_in_dirs, load_and_validate_manifest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEntry {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyPluginSource {
    PluginsDir,
    PathEnv,
}

/// Metadata exposed to `Settings → Plugins` and `edda plugins list` for legacy executable plugins.
/// Legacy executables receive zero implicit elevated host capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPluginInfo {
    pub name: String,
    pub path: PathBuf,
    pub source: LegacyPluginSource,
    pub granted_capabilities: Vec<PluginCapability>,
}

/// Returns the user plugins directory (`~/.config/edda/plugins` or `%APPDATA%\edda\plugins`).
pub fn plugins_dir() -> Option<PathBuf> {
    EddaConfig::config_path().map(|p| p.with_file_name("plugins"))
}

/// Returns the per-plugin data directory root (`~/.config/edda/plugin-data` or cache fallback).
pub fn plugin_data_root() -> Option<PathBuf> {
    EddaConfig::config_path().map(|p| p.with_file_name("plugin-data"))
}

/// Returns ordered manifest search directories (user `plugins_dir()` plus configured `search_paths`).
pub fn plugin_search_dirs(config: &EddaConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(default_dir) = plugins_dir()
        && seen.insert(default_dir.clone())
    {
        dirs.push(default_dir);
    }
    for raw in &config.plugins.search_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = PathBuf::from(trimmed);
        if seen.insert(path.clone()) {
            dirs.push(path);
        }
    }
    dirs
}

/// Normalizes short adapter names and crate/binary aliases to their canonical
/// reverse-DNS adapter IDs.
pub fn canonical_adapter_id(raw: &str) -> &str {
    match raw.trim() {
        "claude" | "claude-code" | "edda-adapter-claude-code" | "com.edda.adapter.claude-code" => {
            "com.edda.adapter.claude-code"
        }
        "agy" | "antigravity" | "edda-adapter-antigravity" => "com.edda.adapter.antigravity",
        "codex" | "edda-adapter-codex" | "com.edda.adapter.codex" => "com.edda.adapter.codex",
        "gemini" | "gemini-cli" | "edda-adapter-gemini-cli" | "com.edda.adapter.gemini-cli" => {
            "com.edda.adapter.gemini-cli"
        }
        "reference-harness"
        | "edda-adapter-harness"
        | "edda-adapter-reference-harness"
        | "com.edda.adapter.reference-harness" => "com.edda.adapter.reference-harness",
        other => other,
    }
}

fn adapter_aliases_for_canonical(canonical: &str) -> &'static [&'static str] {
    match canonical {
        "com.edda.adapter.claude-code" => &[
            "com.edda.adapter.claude-code",
            "claude-code",
            "claude",
            "edda-adapter-claude-code",
        ],
        "com.edda.adapter.antigravity" => &[
            "com.edda.adapter.antigravity",
            "agy",
            "antigravity",
            "edda-adapter-antigravity",
        ],
        "com.edda.adapter.codex" => &["com.edda.adapter.codex", "codex", "edda-adapter-codex"],
        "com.edda.adapter.gemini-cli" => &[
            "com.edda.adapter.gemini-cli",
            "gemini-cli",
            "gemini",
            "edda-adapter-gemini-cli",
        ],
        "com.edda.adapter.reference-harness" => &[
            "com.edda.adapter.reference-harness",
            "reference-harness",
            "edda-adapter-harness",
            "edda-adapter-reference-harness",
        ],
        _ => &[],
    }
}

/// Returns `true` when `adapter_id` (canonical or short alias) has been explicitly consented
/// in `config.plugins.consented_adapters`.
pub fn is_adapter_consented(config: &EddaConfig, adapter_id: &str) -> bool {
    let target = canonical_adapter_id(adapter_id);
    !target.is_empty()
        && config
            .plugins
            .consented_adapters
            .iter()
            .any(|entry| canonical_adapter_id(entry) == target)
}

/// Synchronizes consented agent adapter IDs (including canonical and short aliases) from
/// [`EddaConfig`] into [`edda::security_runtime::ProductionSecurityRuntime`]'s bridge context.
pub fn sync_adapter_runtime_from_config(
    runtime: &edda::security_runtime::ProductionSecurityRuntime,
    config: &EddaConfig,
) {
    let mut expanded = BTreeSet::new();
    for raw in &config.plugins.consented_adapters {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        expanded.insert(trimmed.to_owned());
        let canonical = canonical_adapter_id(trimmed);
        expanded.insert(canonical.to_owned());
        for alias in adapter_aliases_for_canonical(canonical) {
            expanded.insert((*alias).to_owned());
        }
    }
    crate::plugin_host::sync_consented_adapters_for_runtime(runtime, expanded);
}

/// Synchronizes consent state from `config` and mints scoped `EDDA_ADAPTER_*` environment
/// variables only when `target` is [`edda::sandbox::LaunchTarget::AgentAdapter`] and
/// `adapter_id` is consented.
pub fn mint_scoped_adapter_env_for_config(
    runtime: &edda::security_runtime::ProductionSecurityRuntime,
    config: &EddaConfig,
    adapter_id: &str,
    session_id: &edda::execution::ExecutionSessionId,
    target: &edda::sandbox::LaunchTarget,
    monitor: &std::sync::Arc<edda::plugin_host::adapter_bridge::TurnMonitor>,
) -> Result<Vec<(String, String)>, String> {
    sync_adapter_runtime_from_config(runtime, config);
    crate::plugin_host::adapter_bridge::mint_monitored_adapter_env(
        runtime,
        adapter_id,
        session_id,
        target,
        Some(monitor),
    )
}

/// Converts persisted `EddaConfig` plugin & security fields into a [`PluginHostConfig`].
pub fn build_plugin_host_config(config: &EddaConfig) -> PluginHostConfig {
    let consented_plugins: BTreeMap<String, ConsentRecord> = config
        .plugins
        .consented_plugins
        .iter()
        .map(|(id, rec)| {
            let mut granted_execution_hooks = rec.granted_execution_hooks.clone();
            for legacy in rec
                .granted_policies
                .iter()
                .copied()
                .map(edda::execution::ExecutionHookKind::from)
            {
                if !granted_execution_hooks.contains(&legacy) {
                    granted_execution_hooks.push(legacy);
                }
            }
            (
                id.clone(),
                ConsentRecord {
                    capability_fingerprint: rec.capability_fingerprint.clone(),
                    granted_capabilities: rec.granted_capabilities.clone(),
                    granted_events: rec.granted_events.clone(),
                    granted_policies: rec.granted_policies.clone(),
                    granted_execution_hooks,
                    entrypoint_sha256: rec.entrypoint_sha256.clone(),
                    entrypoint_path: rec.entrypoint_path.clone(),
                },
            )
        })
        .collect();

    let policy_overrides: BTreeMap<String, PluginPolicyOverride> = config
        .security
        .policy_overrides
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                PluginPolicyOverride {
                    enabled: v.enabled,
                    enforcement: v.enforcement,
                },
            )
        })
        .collect();

    PluginHostConfig {
        search_dirs: plugin_search_dirs(config),
        data_root: plugin_data_root(),
        locale: match config.language {
            crate::i18n::Language::Es => "es".to_owned(),
            crate::i18n::Language::En => "en".to_owned(),
        },
        enabled_plugins: config.plugins.enabled_plugins.clone(),
        consented_plugins,
        plugin_settings: config.plugins.plugin_settings.clone(),
        policy_overrides,
    }
}

/// Discovers legacy executable plugins inside `plugins_dir()`, sorted alphabetically by name.
pub fn discover_plugins() -> Vec<PluginEntry> {
    plugins_dir()
        .map(|dir| discover_plugins_in(&dir))
        .unwrap_or_default()
}

/// Discovers legacy executable plugins with zero implicit elevated capabilities for UI/CLI listing.
pub fn discover_legacy_plugins() -> Vec<LegacyPluginInfo> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in discover_plugins() {
        let key = entry.name.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(LegacyPluginInfo {
                name: entry.name,
                path: entry.path,
                source: LegacyPluginSource::PluginsDir,
                granted_capabilities: Vec::new(),
            });
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !file_name.starts_with("edda-") || !is_executable_file(&path) {
                    continue;
                }
                if let Some(name) = plugin_name_from_path(&path) {
                    let key = name.to_ascii_lowercase();
                    if seen.insert(key) {
                        out.push(LegacyPluginInfo {
                            name,
                            path,
                            source: LegacyPluginSource::PathEnv,
                            granted_capabilities: Vec::new(),
                        });
                    }
                }
            }
        }
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out
}

/// Resolves a legacy plugin executable by short `name` (e.g. `"arcade"` -> `edda-arcade`),
/// checking `plugins_dir()` first and then `edda-<name>` on `$PATH`.
pub fn find_plugin(name: &str) -> Option<PathBuf> {
    let clean = name.trim();
    if clean.is_empty()
        || clean.contains(['/', '\\'])
        || clean.starts_with('-')
        || clean.contains("..")
    {
        return None;
    }
    if let Some(hit) = discover_plugins()
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(clean))
    {
        return Some(hit.path);
    }
    find_in_path(&format!("edda-{clean}"))
}

/// Executes `edda plugins [list|validate]` CLI subcommands.
pub fn run_plugins_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "-h" | "--help" | "help" => {
            println!(
                "Usage:\n  \
                 edda plugins [list]             List manifest v1 and legacy plugins\n  \
                 edda plugins validate [PATH]    Validate a plugin directory/plugin.toml or all discovered plugins"
            );
            0
        }
        "list" => {
            let cfg = EddaConfig::load_existing();
            let host_cfg = build_plugin_host_config(&cfg);
            let host = PluginHost::new();
            host.reload(host_cfg);
            let manifests = host.list_plugins();
            println!("Manifest Plugins (schema_version = 1):");
            if manifests.is_empty() {
                println!("  (none)");
            } else {
                for item in manifests {
                    println!(
                        "  - {} v{} by {} [enabled={}, state={:?}] ({})",
                        item.id,
                        item.version,
                        item.author,
                        item.enabled,
                        item.state.kind(),
                        item.plugin_root.display()
                    );
                }
            }
            host.shutdown_all();

            let legacy = discover_legacy_plugins();
            println!("\nLegacy Executable Plugins (0 implicit capabilities):");
            if legacy.is_empty() {
                println!("  (none)");
            } else {
                for item in legacy {
                    println!(
                        "  - {} [source={:?}, caps={}] ({})",
                        item.name,
                        item.source,
                        item.granted_capabilities.len(),
                        item.path.display()
                    );
                }
            }
            0
        }
        "validate" => {
            if let Some(target_arg) = args.get(1) {
                let raw_path = Path::new(target_arg);
                let plugin_dir =
                    if raw_path.file_name().and_then(|s| s.to_str()) == Some("plugin.toml") {
                        raw_path.parent().unwrap_or(raw_path)
                    } else {
                        raw_path
                    };
                match load_and_validate_manifest(plugin_dir) {
                    Ok(v) => {
                        println!(
                            "VALID: {} v{} (entrypoint: {}, sha256: {})",
                            v.manifest.id,
                            v.manifest.version,
                            v.resolved_entrypoint.display(),
                            v.entrypoint_sha256
                        );
                        0
                    }
                    Err(err) => {
                        eprintln!("INVALID ({}): {err}", plugin_dir.display());
                        1
                    }
                }
            } else {
                let cfg = EddaConfig::load_existing();
                let search_dirs = plugin_search_dirs(&cfg);
                let manifests = discover_manifests_in_dirs(&search_dirs);
                let mut had_error = false;
                if manifests.is_empty() {
                    println!("No manifest plugins discovered.");
                    return 0;
                }
                for entry in manifests {
                    match entry {
                        DiscoveredManifestEntry::Valid(v) => {
                            println!(
                                "VALID: {} v{} ({})",
                                v.manifest.id,
                                v.manifest.version,
                                v.plugin_root.display()
                            );
                        }
                        DiscoveredManifestEntry::Invalid(invalid) => {
                            had_error = true;
                            eprintln!(
                                "INVALID: {} ({}): {}",
                                invalid.id_hint.as_deref().unwrap_or("<unknown>"),
                                invalid.plugin_dir.display(),
                                invalid.error
                            );
                        }
                    }
                }
                if had_error { 1 } else { 0 }
            }
        }
        other => {
            eprintln!("edda plugins: unknown subcommand '{other}' (try `edda plugins --help`)");
            2
        }
    }
}

fn discover_plugins_in(dir: &Path) -> Vec<PluginEntry> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !is_executable_file(&path) {
            continue;
        }
        let Some(name) = plugin_name_from_path(&path) else {
            continue;
        };
        out.push(PluginEntry { name, path });
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
    out
}

fn plugin_name_from_path(path: &Path) -> Option<String> {
    let raw = path.file_name()?.to_str()?;
    if raw.starts_with('.') {
        return None;
    }
    let without_ext = strip_exec_ext(raw);
    let clean = without_ext
        .strip_prefix("edda-")
        .unwrap_or(without_ext)
        .trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

fn strip_exec_ext(name: &str) -> &str {
    for ext in [".exe", ".cmd", ".bat", ".sh"] {
        if let Some(stem) = name.strip_suffix(ext) {
            return stem;
        }
    }
    name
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

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{bin}.{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_executable_plugins_and_strips_edda_prefix() {
        let tmp = std::env::temp_dir().join(format!("edda-plugins-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let p1 = tmp.join("edda-arcade");
        let p2 = tmp.join("notes.txt");
        std::fs::write(&p1, "#!/bin/sh\n").unwrap();
        std::fs::write(&p2, "readme").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p1, std::fs::Permissions::from_mode(0o755)).unwrap();
            let found = discover_plugins_in(&tmp);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].name, "arcade");
            assert_eq!(found[0].path, p1);
        }

        assert_eq!(
            plugin_name_from_path(Path::new("/x/edda-arcade.exe")),
            Some("arcade".to_owned())
        );
        assert_eq!(
            plugin_name_from_path(Path::new("/x/edda-mame")),
            Some("mame".to_owned())
        );
        assert_eq!(plugin_name_from_path(Path::new("/x/.hidden")), None);
        assert_eq!(find_plugin(""), None);
        assert_eq!(find_plugin("../escape"), None);
        assert_eq!(find_plugin("-flag"), None);
        assert_eq!(find_plugin("sub/dir"), None);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn plugins_cli_validates_target_directory() {
        let tmp = std::env::temp_dir().join(format!("edda-plugins-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("bin")).unwrap();

        let bin_rel = if cfg!(windows) { "bin/p.bat" } else { "bin/p" };
        let bin_path = tmp.join(bin_rel);
        std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            tmp.join("plugin.toml"),
            format!(
                r#"
schema_version = 1
id = "com.example.cli"
name = "CLI Test"
version = "0.1.0"
author = "Test"
description = "Valid manifest"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "{bin_rel}"
"#
            ),
        )
        .unwrap();

        assert_eq!(
            run_plugins_cli(&["validate".to_owned(), tmp.display().to_string()]),
            0
        );
        assert_eq!(
            run_plugins_cli(&["validate".to_owned(), "/nonexistent/path".to_owned()]),
            1
        );
        assert_eq!(run_plugins_cli(&["unknown-sub".to_owned()]), 2);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn build_plugin_host_config_merges_v11_execution_hooks_and_legacy_policies() {
        use crate::config::ConsentedPluginRecord;
        use crate::policy::PolicyHookKind;
        use edda::execution::ExecutionHookKind;

        let mut cfg = EddaConfig::default();
        cfg.plugins.consented_plugins.insert(
            "com.example.v11".to_owned(),
            ConsentedPluginRecord {
                capability_fingerprint: "fp".to_owned(),
                granted_capabilities: vec![PluginCapability::ExecutionEvaluate.as_str().to_owned()],
                granted_events: vec![],
                granted_policies: vec![PolicyHookKind::BeforeCommand],
                granted_execution_hooks: vec![
                    ExecutionHookKind::BeforeCommand,
                    ExecutionHookKind::BeforeToolCall,
                    ExecutionHookKind::BeforeAgentAction,
                ],
                entrypoint_sha256: "sha".to_owned(),
                entrypoint_path: None,
            },
        );

        let host_cfg = build_plugin_host_config(&cfg);
        let rec = host_cfg
            .consented_plugins
            .get("com.example.v11")
            .expect("consented plugin record present");
        assert_eq!(
            rec.granted_execution_hooks,
            vec![
                ExecutionHookKind::BeforeCommand,
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeAgentAction,
            ]
        );
    }

    #[test]
    fn adapter_consent_check_matches_persisted_consented_adapters() {
        let mut cfg = EddaConfig::default();
        assert!(!is_adapter_consented(&cfg, "claude-code"));
        assert!(!is_adapter_consented(&cfg, ""));

        assert_eq!(
            canonical_adapter_id("claude-code"),
            "com.edda.adapter.claude-code"
        );
        assert_eq!(
            canonical_adapter_id("gemini"),
            "com.edda.adapter.gemini-cli"
        );
        assert_eq!(
            canonical_adapter_id("edda-adapter-codex"),
            "com.edda.adapter.codex"
        );
        assert_eq!(
            canonical_adapter_id("reference-harness"),
            "com.edda.adapter.reference-harness"
        );

        cfg.plugins
            .consented_adapters
            .insert("claude-code".to_owned());
        assert!(is_adapter_consented(&cfg, "claude-code"));
        assert!(is_adapter_consented(&cfg, " claude-code "));
        assert!(is_adapter_consented(&cfg, "com.edda.adapter.claude-code"));
        assert!(is_adapter_consented(&cfg, "claude"));
        assert!(!is_adapter_consented(&cfg, "codex"));
        assert!(!is_adapter_consented(&cfg, "com.edda.adapter.codex"));
    }
}
