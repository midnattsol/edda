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

    pub fn hook_command(self) -> String {
        let bin = self.binary;
        let resolved = std::env::current_exe()
            .ok()
            .and_then(|exe| {
                exe.parent()
                    .map(|dir| dir.join(format!("{bin}{}", std::env::consts::EXE_SUFFIX)))
            })
            .filter(|path| path.is_file())
            .map_or_else(
                || bin.to_owned(),
                |path| path.to_string_lossy().into_owned(),
            );
        format!("{resolved} hook")
    }

    pub fn hook_entry(self) -> serde_json::Value {
        let hook_command = self.hook_command();
        serde_json::json!({
            "matcher": "*",
            "hooks": [{
                "type": "command",
                "command": hook_command
            }]
        })
    }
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
                        "{:<8} id={:<22} event={:<12} exists={} path={}",
                        item["agent"].as_str().unwrap_or(""),
                        item["adapter_id"].as_str().unwrap_or(""),
                        item["hook_event"].as_str().unwrap_or(""),
                        item["config_exists"].as_bool().unwrap_or(false),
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
            let consent = if yes {
                plugin_host::InstallConsent::allow_update()
            } else {
                plugin_host::InstallConsent::denied()
            };
            let installing = sub == "install";
            let result = if installing {
                plugin_host::install_json_hook_entry(
                    &path,
                    adapter_id,
                    hook_event,
                    adapter.hook_entry(),
                    &consent,
                )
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
                    if installing && matches!(err, plugin_host::InstallError::ConsentRequired) {
                        2
                    } else {
                        1
                    }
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
    fn cli_aliases_select_the_same_hooks_as_settings() {
        for (alias, key) in [
            ("claude-code", "claude"),
            ("gemini-cli", "gemini"),
            ("codex", "codex"),
        ] {
            let from_settings = ADAPTERS.iter().find(|a| a.key == key).unwrap();
            let from_cli = Adapter::find(alias).unwrap();
            assert_eq!(from_cli, *from_settings);
            assert_eq!(from_cli.hook_entry(), from_settings.hook_entry());
        }
        assert!(Adapter::find("unknown").is_none());
    }
}
