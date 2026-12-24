//! Baseline protections also apply to workspace-local files and standalone
//! consumers with no application profile. Active paths come from the host.
use super::*;

const SECRET_DIRECTORIES: &[&str] = &[".ssh", ".aws", ".gnupg"];
const CONTROL_DIRECTORIES: &[&str] = &[".claude", ".codex", ".gemini"];
const CONTROL_FILES: &[&str] = &[
    "settings.json",
    "settings.local.json",
    "hooks.json",
    "config.toml",
];

impl FsMediator {
    pub(super) fn classify_protected_rule(&self, canonical: &Path) -> Option<String> {
        let ci = self.config.case_insensitive;

        // 1. Check specific secret directories, VCS/agent control files, and secret/host
        //    config filenames BEFORE general directory rules so reading `consents.toml`,
        //    `config.toml`, or secret files inside a host config dir is always `HostMandatory` denied.
        let components: Vec<String> = canonical
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
                _ => None,
            })
            .collect();

        for (idx, lower) in components.iter().enumerate() {
            if SECRET_DIRECTORIES.contains(&lower.as_str()) {
                return Some(format!("secret_dir:{lower}"));
            }
            if lower == ".git"
                && let Some(next) = components.get(idx + 1)
                && (next == "hooks" || next == "config")
            {
                return Some(format!("git_control:{next}"));
            }
            if CONTROL_DIRECTORIES.contains(&lower.as_str())
                && let Some(next) = components.get(idx + 1)
                && CONTROL_FILES.contains(&next.as_str())
            {
                return Some(format!("agent_config_file:{lower}/{next}"));
            }
        }

        if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
            let lower = file_name.to_ascii_lowercase();
            if lower == ".env"
                || lower.starts_with(".env.")
                || lower.ends_with(".pem")
                || lower.ends_with(".key")
                || lower.ends_with(".p12")
                || lower.ends_with(".pfx")
                || matches!(
                    lower.as_str(),
                    "id_rsa"
                        | "id_ed25519"
                        | "id_ecdsa"
                        | "consents.toml"
                        | "policy_overrides.toml"
                        | "plugin_settings.toml"
                        | "credentials"
                        | ".netrc"
                        | ".npmrc"
                )
            {
                return Some(format!("secret_or_host_file:{lower}"));
            }
        }

        // 2. Host config directory files (`config.toml`, etc.) and general host/agent dirs.
        for dir in &self.canonical_host_config_dirs {
            if path_starts_with(canonical, dir, ci) {
                if let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) {
                    let lower = file_name.to_ascii_lowercase();
                    if lower == "config.toml"
                        || lower.ends_with(".toml")
                        || lower.ends_with(".json")
                    {
                        return Some(format!("secret_or_host_file:{lower}"));
                    }
                }
                return Some("host_config_dir".to_owned());
            }
        }
        for dir in &self.canonical_host_data_dirs {
            if path_starts_with(canonical, dir, ci) {
                return Some("host_data_dir".to_owned());
            }
        }
        for dir in &self.canonical_agent_config_dirs {
            if path_starts_with(canonical, dir, ci) {
                return Some("agent_config_dir".to_owned());
            }
        }

        None
    }
}
