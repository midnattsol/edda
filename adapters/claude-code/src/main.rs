use std::path::PathBuf;

use edda_adapter_claude_code::{
    ClaudeCodePlugin, InstallConsent, honest_limitations, install_claude_settings,
    uninstall_claude_settings,
};
use edda_plugin_sdk::PluginClient;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("--plugin-rpc");

    match mode {
        "turn-hook" => edda_plugin_sdk::turn::run_turn_hook(edda_adapter_claude_code::ADAPTER_ID),
        "--plugin-rpc" | "--stdio" => {
            let mut plugin = ClaudeCodePlugin::new();
            if let Err(err) = PluginClient::run_stdio(&mut plugin) {
                eprintln!("[edda-adapter-claude-code] RPC error: {err}");
                std::process::exit(1);
            }
        }
        "managed-hook" => {
            // Global hook installed by Edda. Manual shells keep Claude's own
            // permission checks. Any partial bridge session must fail closed.
            let scoped = [
                "EDDA_ADAPTER_BRIDGE",
                "EDDA_ADAPTER_TOKEN",
                "EDDA_EXECUTION_SESSION_ID",
                "EDDA_HOST_APP_ID",
                "EDDA_ADAPTER_ENDPOINT",
                "EDDA_ADAPTER_SOCKET",
            ]
            .iter()
            .any(|key| std::env::var_os(key).is_some());
            if !scoped && !edda_adapter_claude_code::protected_scope_from_env() {
                return;
            }
            if std::env::var_os("EDDA_ADAPTER_TOKEN").is_none_or(|token| token.is_empty()) {
                let mut stdin_raw = String::new();
                if std::io::Read::read_to_string(&mut std::io::stdin(), &mut stdin_raw).is_ok()
                    && let Some(out) =
                        edda_adapter_claude_code::unbridged_session_start_output(&stdin_raw)
                {
                    if let Ok(json_line) = serde_json::to_string(&out) {
                        println!("{json_line}");
                    }
                    return;
                }
                eprintln!("Missing Claude Code adapter token. Reopen the Claude Code profile.");
                std::process::exit(2);
            }
            std::process::exit(edda_adapter_claude_code::run_hook(
                &args,
                edda_adapter_claude_code::HookMode::Managed,
            ));
        }
        "hook" => {
            std::process::exit(edda_adapter_claude_code::run_hook(
                &args,
                edda_adapter_claude_code::HookMode::Standalone,
            ));
        }
        "install" => {
            let Some(config_path) = find_flag_value(&args, "--config") else {
                eprintln!(
                    "Usage: edda-adapter-claude-code install --config <path> --yes [--overwrite] [--command <bin>]"
                );
                std::process::exit(2);
            };
            let approved = args.iter().any(|a| a == "--yes");
            let overwrite = args.iter().any(|a| a == "--overwrite");
            let command = find_flag_value(&args, "--command")
                .unwrap_or_else(|| "edda-adapter-claude-code".to_owned());
            let consent = InstallConsent {
                approved,
                allow_overwrite: overwrite,
            };
            match install_claude_settings(&PathBuf::from(config_path), &command, &consent) {
                Ok(res) => {
                    if let Ok(out) = serde_json::to_string_pretty(&serde_json::json!({
                        "target_path": res.target_path,
                        "backup_path": res.backup_path,
                        "modified": res.modified,
                    })) {
                        println!("{out}");
                    }
                }
                Err(err) => {
                    eprintln!("[edda-adapter-claude-code] install failed: {err}");
                    std::process::exit(2);
                }
            }
        }
        "uninstall" => {
            let Some(config_path) = find_flag_value(&args, "--config") else {
                eprintln!("Usage: edda-adapter-claude-code uninstall --config <path> --yes");
                std::process::exit(2);
            };
            let approved = args.iter().any(|a| a == "--yes");
            let consent = InstallConsent {
                approved,
                allow_overwrite: false,
            };
            match uninstall_claude_settings(&PathBuf::from(config_path), &consent) {
                Ok(res) => {
                    if let Ok(out) = serde_json::to_string_pretty(&serde_json::json!({
                        "target_path": res.target_path,
                        "backup_path": res.backup_path,
                        "modified": res.modified,
                    })) {
                        println!("{out}");
                    }
                }
                Err(err) => {
                    eprintln!("[edda-adapter-claude-code] uninstall failed: {err}");
                    std::process::exit(2);
                }
            }
        }
        "limitations" => {
            if let Ok(out) = serde_json::to_string_pretty(&honest_limitations()) {
                println!("{out}");
            }
        }
        other => {
            eprintln!(
                "Unknown mode '{other}'. Expected --plugin-rpc, hook, managed-hook, install, uninstall, or limitations."
            );
            std::process::exit(2);
        }
    }
}

fn find_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}
