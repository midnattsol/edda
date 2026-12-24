use std::io::Read;
use std::path::PathBuf;

use edda_adapter_codex::{
    CodexApprovalPolicy, CodexBridgeOptions, CodexHookInput, CodexPlugin, InstallConsent,
    client_from_env, honest_limitations, install_codex_config_toml_snippet,
    install_codex_hooks_json, process_codex_hook, run_app_server_bridge_io,
    unbridged_session_start_output, uninstall_codex_config_toml_snippet,
    uninstall_codex_hooks_json,
};
use edda_plugin_sdk::PluginClient;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("--plugin-rpc");

    match mode {
        "turn-hook" => edda_plugin_sdk::turn::run_turn_hook(edda_adapter_codex::ADAPTER_ID),
        "--plugin-rpc" | "--stdio" => {
            let mut plugin = CodexPlugin::new();
            if let Err(err) = PluginClient::run_stdio(&mut plugin) {
                eprintln!("[edda-adapter-codex] RPC error: {err}");
                std::process::exit(1);
            }
        }
        "app-server-bridge" => {
            let mut client = match client_from_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("[edda-adapter-codex] bridge unavailable: {err}");
                    std::process::exit(2);
                }
            };
            let opts = CodexBridgeOptions {
                protected_scope: std::env::var("EDDA_PROTECTED_SCOPE")
                    .is_ok_and(|v| v == "1" || v == "true"),
                approval_policy: match std::env::var("EDDA_CODEX_APPROVAL_POLICY").as_deref() {
                    Ok("never") => CodexApprovalPolicy::Never,
                    Ok("granular") => CodexApprovalPolicy::Granular,
                    _ => CodexApprovalPolicy::OnRequest,
                },
                ..Default::default()
            };
            if let Err(err) =
                run_app_server_bridge_io(std::io::stdin(), std::io::stdout(), &mut client, &opts)
            {
                eprintln!("[edda-adapter-codex] app-server bridge error: {err}");
                std::process::exit(1);
            }
        }
        "hook" => {
            let mut stdin_raw = String::new();
            if let Err(err) = std::io::stdin().read_to_string(&mut stdin_raw) {
                eprintln!("[edda-adapter-codex] failed to read hook stdin: {err}");
                std::process::exit(2);
            }
            let input: CodexHookInput = match serde_json::from_str(&stdin_raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    eprintln!("[edda-adapter-codex] invalid hook JSON on stdin: {err}");
                    std::process::exit(2);
                }
            };
            let mut client = match client_from_env() {
                Ok(c) => c,
                Err(err) => {
                    let bridge_env_absent = [
                        "EDDA_ADAPTER_BRIDGE",
                        "EDDA_ADAPTER_ENDPOINT",
                        "EDDA_ADAPTER_SOCKET",
                        "EDDA_ADAPTER_TOKEN",
                    ]
                    .iter()
                    .all(|key| std::env::var_os(key).is_none_or(|v| v.is_empty()));
                    if bridge_env_absent && let Some(out) = unbridged_session_start_output(&input) {
                        if let Ok(json_line) = serde_json::to_string(&out) {
                            println!("{json_line}");
                        }
                        std::process::exit(0);
                    }
                    eprintln!("[edda-adapter-codex] bridge unavailable (failing closed): {err}");
                    std::process::exit(2);
                }
            };
            let opts = CodexBridgeOptions {
                protected_scope: std::env::var("EDDA_PROTECTED_SCOPE")
                    .is_ok_and(|v| v == "1" || v == "true"),
                ..Default::default()
            };
            edda_plugin_sdk::turn::report_hook(
                edda_adapter_codex::ADAPTER_ID,
                &input.hook_event_name,
                None,
            );
            let outcome = process_codex_hook(&mut client, &input, &opts);
            if let Some(msg) = &outcome.stderr_message {
                eprintln!("{msg}");
            }
            if let Ok(json_line) = serde_json::to_string(&outcome.stdout_json) {
                println!("{json_line}");
            }
            std::process::exit(outcome.exit_code);
        }
        "install" => {
            let approved = args.iter().any(|a| a == "--yes");
            let overwrite = args.iter().any(|a| a == "--overwrite");
            let command = find_flag_value(&args, "--command")
                .unwrap_or_else(|| "edda-adapter-codex".to_owned());
            let consent = InstallConsent {
                approved,
                allow_overwrite: overwrite,
            };
            let hooks_path = find_flag_value(&args, "--hooks-json");
            let toml_path = find_flag_value(&args, "--config-toml");
            if hooks_path.is_none() && toml_path.is_none() {
                eprintln!(
                    "Usage: edda-adapter-codex install (--hooks-json <path> | --config-toml <path>) --yes [--overwrite] [--command <bin>]"
                );
                std::process::exit(2);
            }
            if let Some(hp) = hooks_path
                && let Err(err) = install_codex_hooks_json(&PathBuf::from(hp), &command, &consent)
            {
                eprintln!("[edda-adapter-codex] hooks.json install failed: {err}");
                std::process::exit(2);
            }
            if let Some(tp) = toml_path
                && let Err(err) =
                    install_codex_config_toml_snippet(&PathBuf::from(tp), &command, &consent)
            {
                eprintln!("[edda-adapter-codex] config.toml install failed: {err}");
                std::process::exit(2);
            }
        }
        "uninstall" => {
            let approved = args.iter().any(|a| a == "--yes");
            let consent = InstallConsent {
                approved,
                allow_overwrite: false,
            };
            let hooks_path = find_flag_value(&args, "--hooks-json");
            let toml_path = find_flag_value(&args, "--config-toml");
            if hooks_path.is_none() && toml_path.is_none() {
                eprintln!(
                    "Usage: edda-adapter-codex uninstall (--hooks-json <path> | --config-toml <path>) --yes"
                );
                std::process::exit(2);
            }
            if let Some(hp) = hooks_path
                && let Err(err) = uninstall_codex_hooks_json(&PathBuf::from(hp), &consent)
            {
                eprintln!("[edda-adapter-codex] hooks.json uninstall failed: {err}");
                std::process::exit(2);
            }
            if let Some(tp) = toml_path
                && let Err(err) = uninstall_codex_config_toml_snippet(&PathBuf::from(tp), &consent)
            {
                eprintln!("[edda-adapter-codex] config.toml uninstall failed: {err}");
                std::process::exit(2);
            }
        }
        "limitations" => {
            if let Ok(out) = serde_json::to_string_pretty(&honest_limitations()) {
                println!("{out}");
            }
        }
        other => {
            eprintln!(
                "Unknown mode '{other}'. Expected --plugin-rpc, app-server-bridge, hook, install, uninstall, or limitations."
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
