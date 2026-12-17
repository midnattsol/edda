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
}

pub(crate) const ADAPTERS: [Adapter; 3] = [
    Adapter {
        key: "claude",
        label: "Claude Code",
        adapter_id: "edda-adapter-claude",
        hook_event: "PreToolUse",
        config: ".claude/settings.json",
        binary: "edda-adapter-claude-code",
    },
    Adapter {
        key: "gemini",
        label: "Gemini CLI",
        adapter_id: "edda-adapter-gemini",
        hook_event: "BeforeTool",
        config: ".gemini/settings.json",
        binary: "edda-adapter-gemini-cli",
    },
    Adapter {
        key: "codex",
        label: "OpenAI Codex CLI",
        adapter_id: "edda-adapter-codex",
        hook_event: "PreToolUse",
        config: ".codex/hooks.json",
        binary: "edda-adapter-codex",
    },
];

impl Adapter {
    pub fn find(name: &str) -> Option<Self> {
        let key = match name {
            "claude-code" => "claude",
            "gemini-cli" => "gemini",
            other => other,
        };
        ADAPTERS.into_iter().find(|adapter| adapter.key == key)
    }

    pub fn config_path(self) -> Option<PathBuf> {
        Some(crate::platform::home_dir()?.join(self.config))
    }

    pub fn hook_entry(self) -> Result<serde_json::Value, plugin_host::InstallError> {
        let exe =
            std::env::current_exe().map_err(|e| plugin_host::InstallError::Io(e.to_string()))?;
        let (path, args) = if self.key == "claude" {
            (exe, "adapters claude-hook")
        } else {
            let name = format!("{}{}", self.binary, std::env::consts::EXE_SUFFIX);
            let path = find_executable(&name, exe.parent().into_iter().map(PathBuf::from))
                .ok_or_else(|| {
                    plugin_host::InstallError::Io(format!("{name} missing or not executable"))
                })?;
            (path, "hook")
        };
        let path = path
            .to_str()
            .ok_or_else(|| plugin_host::InstallError::Io("Non-UTF8 hook path".into()))?;
        let mut hook =
            serde_json::json!({"type":"command","command": format!("{} {args}",quote_path(path))});
        if self.key == "claude" {
            hook["onFailure"] = "block".into();
        }
        Ok(serde_json::json!({"matcher":"*", "hooks":[hook]}))
    }

    pub fn hook_status(self, path: &std::path::Path) -> HookStatus {
        let Some(root) = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        else {
            return HookStatus::Missing;
        };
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
             \x20 edda adapters install <claude|gemini|codex> [--path <file>] --yes\n\
             \x20 edda adapters uninstall <claude|gemini|codex> [--path <file>] --yes"
        );
        return 0;
    }

    match sub {
        "claude-hook" => {
            // Claude installs this hook globally. TERM_PROGRAM identifies the terminal,
            // not an adapter session. Ordinary shells have all scoped keys scrubbed.
            // Any remaining key indicates a possibly broken session: fail closed.
            let scoped = edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .into_iter()
                .chain(["EDDA_ADAPTER_ENDPOINT", "EDDA_ADAPTER_SOCKET"])
                .any(|key| std::env::var_os(key).is_some());
            if !scoped && !edda_adapter_claude_code::protected_scope_from_env() {
                return 0;
            }
            if std::env::var_os("EDDA_ADAPTER_TOKEN").is_none_or(|token| token.is_empty()) {
                eprintln!(
                    "Edda: missing Claude Code adapter token. Reopen the Claude Code profile."
                );
                return 2;
            }
            edda_adapter_claude_code::run_hook(rest, edda_adapter_claude_code::HookMode::Bundled)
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
                eprintln!("edda adapters {sub}: specify <claude|gemini|codex>");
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
            let result = if installing {
                adapter.hook_entry().and_then(|entry| {
                    plugin_host::install_json_hook_entry(
                        &path, adapter_id, hook_event, entry, &consent,
                    )
                })
            } else {
                plugin_host::uninstall_json_hook_entry(&path, adapter_id, hook_event, &consent)
            };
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
    fn repair_updates_only_managed_claude_hooks() {
        let adapter = Adapter::find("claude").unwrap();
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
        let result = plugin_host::install_json_hook_entry(
            &path,
            adapter.adapter_id,
            adapter.hook_event,
            adapter.hook_entry().unwrap(),
            &plugin_host::InstallConsent::allow_update(),
        )
        .unwrap();
        assert_eq!(adapter.hook_status(&path), HookStatus::Configured);
        let root: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(root["hooks"]["PreToolUse"][0], user);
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
