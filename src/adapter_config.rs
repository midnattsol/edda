//! Agent hook definitions shared by Settings and the adapters CLI.
use edda::plugin_host;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Adapter {
    pub key: &'static str,
    pub label: &'static str,
    pub adapter_id: &'static str,
    pub hook_event: &'static str,
    config: &'static str,
    binary: &'static str,
    // A globally installed guard must abstain outside managed sessions.
    managed_guard: bool,
}

pub(crate) const ADAPTERS: [Adapter; 4] = [
    Adapter {
        key: "antigravity",
        label: "Antigravity CLI",
        adapter_id: "com.edda.adapter.antigravity",
        hook_event: "PreInvocation",
        config: ".gemini/config/hooks.json",
        binary: "edda-adapter-antigravity",
        managed_guard: false,
    },
    Adapter {
        key: "claude",
        label: "Claude Code",
        adapter_id: "edda-adapter-claude",
        hook_event: "PreToolUse",
        config: ".claude/settings.json",
        binary: "edda-adapter-claude-code",
        managed_guard: true,
    },
    Adapter {
        key: "gemini",
        label: "Gemini CLI",
        adapter_id: "edda-adapter-gemini",
        hook_event: "BeforeTool",
        config: ".gemini/settings.json",
        binary: "edda-adapter-gemini-cli",
        managed_guard: false,
    },
    Adapter {
        key: "codex",
        label: "OpenAI Codex CLI",
        adapter_id: "edda-adapter-codex",
        hook_event: "PreToolUse",
        config: ".codex/hooks.json",
        binary: "edda-adapter-codex",
        managed_guard: false,
    },
];

impl Adapter {
    pub fn find(name: &str) -> Option<Self> {
        let key = match name {
            "agy" => "antigravity",
            "claude-code" => "claude",
            "gemini-cli" => "gemini",
            other => other,
        };
        ADAPTERS.into_iter().find(|adapter| adapter.key == key)
    }

    pub fn config_path(self) -> Option<PathBuf> {
        Some(crate::platform::home_dir()?.join(self.config))
    }

    pub fn required_guard(id: &str) -> Option<Self> {
        ADAPTERS
            .into_iter()
            .find(|a| a.managed_guard && crate::plugins::canonical_adapter_id(a.key) == id)
    }

    fn executable(self) -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let name = format!("{}{}", self.binary, std::env::consts::EXE_SUFFIX);
        find_executable(&name, exe.parent().into_iter().map(PathBuf::from))
    }

    pub fn hook_entry(self) -> Result<serde_json::Value, plugin_host::InstallError> {
        let path = self.executable().ok_or_else(|| {
            plugin_host::InstallError::Io(format!(
                "Install {} first and make it executable on PATH",
                self.binary
            ))
        })?;
        self.hook_entry_for(&path)
    }

    pub(crate) fn hook_entry_for(
        self,
        path: &std::path::Path,
    ) -> Result<serde_json::Value, plugin_host::InstallError> {
        let args = if self.managed_guard {
            "managed-hook"
        } else {
            "hook"
        };
        let path = path
            .to_str()
            .ok_or_else(|| plugin_host::InstallError::Io("Non-UTF8 hook path".into()))?;
        let mut hook =
            serde_json::json!({"type":"command","command": format!("{} {args}",quote_path(path))});
        if self.managed_guard {
            hook["onFailure"] = "block".into();
        }
        Ok(serde_json::json!({"matcher":"*", "hooks":[hook]}))
    }

    fn antigravity_group(self) -> Result<serde_json::Value, plugin_host::InstallError> {
        let commands = self.turn_entry()?["hooks"].clone();
        Ok(serde_json::json!({"SessionStart":commands, "PreInvocation":commands, "Stop":commands}))
    }

    fn turn_events(self) -> &'static [&'static str] {
        match self.key {
            "claude" => &[
                "SessionStart",
                "UserPromptSubmit",
                "PermissionRequest",
                "Notification",
                "PostToolUse",
                "Stop",
                "SessionEnd",
            ],
            "gemini" => &[
                "SessionStart",
                "BeforeAgent",
                "Notification",
                "AfterTool",
                "AfterAgent",
                "SessionEnd",
            ],
            "codex" => &["SessionStart", "UserPromptSubmit", "PostToolUse", "Stop"],
            _ => &[],
        }
    }

    fn turn_entry(self) -> Result<serde_json::Value, plugin_host::InstallError> {
        let path = self
            .executable()
            .ok_or_else(|| plugin_host::InstallError::Io(format!("Missing {}", self.binary)))?;
        let path = path
            .to_str()
            .ok_or_else(|| plugin_host::InstallError::Io("Non-UTF8 hook path".into()))?;
        Ok(
            serde_json::json!({"hooks":[{"type":"command","command":format!("{} turn-hook",quote_path(path))}]}),
        )
    }

    pub fn update_hooks(
        self,
        path: &std::path::Path,
        install: bool,
        consent: &plugin_host::InstallConsent,
    ) -> Result<plugin_host::adapters::AtomicInstallResult, plugin_host::InstallError> {
        use plugin_host::adapters::install::{install_json_hooks, uninstall_json_hooks};
        if self.key == "antigravity" {
            return plugin_host::adapters::install::update_named_hook_group(
                path,
                self.adapter_id,
                install.then(|| self.antigravity_group()).transpose()?,
                consent,
            );
        }
        if install {
            let turn = self.turn_entry()?;
            let entries = std::iter::once((self.hook_event, self.hook_entry()?)).chain(
                self.turn_events()
                    .iter()
                    .map(|event| (*event, turn.clone())),
            );
            install_json_hooks(path, self.adapter_id, entries, consent)
        } else {
            let events = std::iter::once(self.hook_event).chain(self.turn_events().iter().copied());
            uninstall_json_hooks(path, self.adapter_id, events, consent)
        }
    }

    pub fn hook_status(self, path: &std::path::Path) -> HookStatus {
        self.check_hooks(path, true)
    }

    // Existing managed guards remain valid before the user upgrades passive hooks.
    pub fn guard_status(self, path: &std::path::Path) -> HookStatus {
        self.check_hooks(path, false)
    }

    fn check_hooks(self, path: &std::path::Path, include_turn: bool) -> HookStatus {
        let Some(root) = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        else {
            return HookStatus::Missing;
        };
        if self.key == "antigravity" {
            return match root.get(self.adapter_id) {
                None => HookStatus::Missing,
                Some(group)
                    if self
                        .antigravity_group()
                        .is_ok_and(|wanted| wanted == *group) =>
                {
                    HookStatus::Configured
                }
                _ => HookStatus::Stale,
            };
        }
        let mut entries = root["hooks"][self.hook_event]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| entry["edda_adapter_id"] == self.adapter_id);
        let Some(entry) = entries.next() else {
            return HookStatus::Missing;
        };
        if entries.next().is_none()
            && self.hook_entry().is_ok_and(|expected| {
                entry["matcher"] == expected["matcher"] && entry["hooks"] == expected["hooks"]
            })
        {
            if include_turn
                && !self.turn_entry().is_ok_and(|turn| {
                    self.turn_events().iter().all(|event| {
                        let mut entries = root["hooks"][*event]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|entry| entry["edda_adapter_id"] == self.adapter_id);
                        entries.next().is_some_and(|entry| {
                            entry["hooks"] == turn["hooks"] && entry.get("matcher").is_none()
                        }) && entries.next().is_none()
                    })
                })
            {
                return HookStatus::Stale;
            }
            HookStatus::Configured
        } else {
            HookStatus::Stale
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookStatus {
    Missing,
    Stale,
    Configured,
}

fn quote_path(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

pub(crate) fn find_executable(
    name: &str,
    preferred: impl Iterator<Item = PathBuf>,
) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    preferred
        .chain(std::env::split_paths(&path))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|file| {
            let Ok(meta) = file.metadata() else {
                return false;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 == 0 {
                    return false;
                }
            }
            meta.is_file()
        })
}

pub(crate) fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let rest = args.get(1..).unwrap_or(&[]);
    if matches!(sub, "help" | "-h" | "--help") {
        println!(
            "edda adapters — inspect and manage external agent adapter integrations\n\
             \n\
             Usage:\n\
             \x20 edda adapters list [--json]\n\
             \x20 edda adapters install <claude|gemini|codex|agy> [--path <file>] --yes\n\
             \x20 edda adapters uninstall <claude|gemini|codex|agy> [--path <file>] --yes"
        );
        return 0;
    }

    match sub {
        // Compatibility with hooks installed before the adapter became optional.
        // Never resolve an executable from a project-controlled PATH here.
        "claude-hook" => {
            let scoped = edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .into_iter()
                .chain(["EDDA_ADAPTER_ENDPOINT", "EDDA_ADAPTER_SOCKET"])
                .any(|key| std::env::var_os(key).is_some());
            if !scoped
                && !std::env::var("EDDA_PROTECTED_SCOPE").is_ok_and(|v| v == "1" || v == "true")
            {
                return 0;
            }
            let Ok(exe) = std::env::current_exe() else {
                return 2;
            };
            let adapter = exe.with_file_name(format!(
                "edda-adapter-claude-code{}",
                std::env::consts::EXE_SUFFIX
            ));
            match std::process::Command::new(adapter)
                .arg("managed-hook")
                .args(rest)
                .status()
            {
                Ok(status) => status.code().unwrap_or(2),
                Err(err) => {
                    eprintln!(
                        "Edda: install edda-adapter-claude-code and repair the hook in Settings → Plugins ({err})"
                    );
                    2
                }
            }
        }
        "list" => {
            let json_out = rest.iter().any(|a| a == "--json");
            let mut entries = Vec::new();
            for adapter in ADAPTERS {
                if let Some(path) = adapter.config_path() {
                    let Adapter {
                        key: name,
                        adapter_id,
                        hook_event,
                        ..
                    } = adapter;
                    entries.push(serde_json::json!({
                        "agent": name,
                        "executable": adapter.executable(),
                        "adapter_id": adapter_id,
                        "hook_event": hook_event,
                        "config_path": path,
                        "config_exists": path.exists(),
                        "hook_status": match adapter.hook_status(&path) {
                            HookStatus::Missing => "missing",
                            HookStatus::Stale => "stale",
                            HookStatus::Configured => "configured",
                        },
                    }));
                }
            }
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "adapters": entries }))
                        .unwrap_or_default()
                );
            } else {
                for item in &entries {
                    println!(
                        "{:<8} id={:<22} event={:<12} exists={} hook={} path={}",
                        item["agent"].as_str().unwrap_or(""),
                        item["adapter_id"].as_str().unwrap_or(""),
                        item["hook_event"].as_str().unwrap_or(""),
                        item["config_exists"].as_bool().unwrap_or(false),
                        item["hook_status"].as_str().unwrap_or(""),
                        item["config_path"].as_str().unwrap_or(""),
                    );
                }
            }
            0
        }
        "install" | "uninstall" => {
            let Some(target) = rest.first().map(String::as_str) else {
                eprintln!("edda adapters {sub}: specify <claude|gemini|codex|agy>");
                return 2;
            };
            let Some((adapter, default_path)) =
                Adapter::find(target).and_then(|a| Some((a, a.config_path()?)))
            else {
                eprintln!("edda adapters {sub}: unknown adapter '{target}'");
                return 2;
            };
            let Adapter {
                adapter_id,
                hook_event,
                ..
            } = adapter;
            let mut path = default_path;
            let mut yes = false;
            let mut i = 1usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--path" => {
                        let Some(val) = rest.get(i + 1) else {
                            eprintln!("edda adapters {sub}: --path requires a file path");
                            return 2;
                        };
                        path = PathBuf::from(val);
                        i += 2;
                    }
                    "--yes" => {
                        yes = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("edda adapters {sub}: unknown flag '{other}'");
                        return 2;
                    }
                }
            }
            if !yes {
                eprintln!("edda adapters {sub}: pass --yes to modify the agent configuration");
                return 2;
            }
            let consent = plugin_host::InstallConsent::allow_update();
            let installing = sub == "install";
            let result = adapter.update_hooks(&path, installing, &consent);
            match result {
                Ok(res) => {
                    let action = if installing {
                        format!("Installed {adapter_id} ({hook_event}) at")
                    } else {
                        format!("Uninstalled {adapter_id} from")
                    };
                    println!(
                        "{action} {} (modified={})",
                        res.target_path.display(),
                        res.modified
                    );
                    0
                }
                Err(err) => {
                    eprintln!("edda adapters {sub} failed: {err}");
                    1
                }
            }
        }
        other => {
            eprintln!("edda adapters: unknown subcommand '{other}' (try 'edda adapters --help')");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_antigravity_hooks_preserve_other_groups() {
        let mut adapter = Adapter::find("agy").unwrap();
        let exe = std::env::current_exe().unwrap();
        static BIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        adapter.binary = BIN.get_or_init(|| exe.file_stem().unwrap().to_str().unwrap().to_owned());
        let dir = std::env::temp_dir().join(format!("edda-agy-hooks-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("hooks.json");
        let user = serde_json::json!({"lint":{"enabled":false}});
        std::fs::write(&path, user.to_string()).unwrap();
        let consent = plugin_host::InstallConsent::allow_update();
        adapter.update_hooks(&path, true, &consent).unwrap();
        assert_eq!(adapter.hook_status(&path), HookStatus::Configured);
        let read =
            || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();
        assert!(
            read()[adapter.adapter_id]["Stop"][0]["command"]
                .as_str()
                .unwrap()
                .ends_with(" turn-hook")
        );
        assert!(
            !adapter
                .update_hooks(&path, true, &consent)
                .unwrap()
                .modified
        );
        adapter.update_hooks(&path, false, &consent).unwrap();
        assert_eq!(read(), user);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn repair_updates_only_managed_claude_hooks() {
        let mut adapter = Adapter::find("claude").unwrap();
        // Exercise the real path resolver without requiring a system adapter.
        let exe = std::env::current_exe().unwrap();
        static BIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        adapter.binary = BIN.get_or_init(|| exe.file_stem().unwrap().to_str().unwrap().to_owned());
        let dir = std::env::temp_dir().join(format!("edda-repair-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("settings.json");
        let stale = serde_json::json!({"edda_adapter_id":adapter.adapter_id,"hooks":[{"command":"edda-adapter-claude-code hook"}]});
        let user = serde_json::json!({"hooks":[{"command":"echo edda-adapter-claude"}]});
        std::fs::write(
            &path,
            serde_json::json!({"hooks":{"PreToolUse":[user]}}).to_string(),
        )
        .unwrap();
        assert_eq!(adapter.hook_status(&path), HookStatus::Missing);
        std::fs::write(
            &path,
            serde_json::json!({"hooks":{"PreToolUse":[user,stale,stale]}}).to_string(),
        )
        .unwrap();
        assert_eq!(adapter.hook_status(&path), HookStatus::Stale);
        let consent = plugin_host::InstallConsent::allow_update();
        let result = adapter.update_hooks(&path, true, &consent).unwrap();
        assert!(
            !adapter
                .update_hooks(&path, true, &consent)
                .unwrap()
                .modified
        );
        assert_eq!(adapter.hook_status(&path), HookStatus::Configured);
        let root: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(root["hooks"]["PreToolUse"][0], user);
        assert!(
            root["hooks"]["Stop"][0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .ends_with(" turn-hook")
        );
        let removed = adapter.update_hooks(&path, false, &consent).unwrap();
        let root: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(root["hooks"]["PreToolUse"], serde_json::json!([user]));
        assert_eq!(root["hooks"]["Stop"], serde_json::json!([]));
        if let Some(backup) = removed.backup_path {
            std::fs::remove_file(backup).unwrap();
        }
        std::fs::remove_file(path).unwrap();
        if let Some(backup) = result.backup_path {
            std::fs::remove_file(backup).unwrap();
        }
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn shell_receives_a_single_literal_executable_path() {
        let path = "/Applications/Daniel's Edda $HOME.app/Contents/MacOS/edda";
        let result = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("printf '%s' {}", quote_path(path))])
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout, path.as_bytes());
    }

    #[test]
    fn cli_aliases_select_the_same_hooks_as_settings() {
        for (alias, key) in [
            ("agy", "antigravity"),
            ("claude-code", "claude"),
            ("gemini-cli", "gemini"),
            ("codex", "codex"),
        ] {
            let from_settings = ADAPTERS.iter().find(|a| a.key == key).unwrap();
            let from_cli = Adapter::find(alias).unwrap();
            assert_eq!(from_cli, *from_settings);
            assert_eq!(from_cli.hook_entry().ok(), from_settings.hook_entry().ok());
        }
        assert!(Adapter::find("unknown").is_none());
    }
}
