use std::io::Read;
use std::path::PathBuf;

use edda_adapter_gemini_cli::{
    GeminiCliPlugin, GeminiHookInput, GeminiHookOptions, InstallConsent, client_from_env,
    honest_limitations, install_gemini_settings, process_gemini_hook, uninstall_gemini_settings,
};
use edda_plugin_sdk::PluginClient;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("--plugin-rpc");

    match mode {
        "turn-hook" => edda_plugin_sdk::turn::run_turn_hook(edda_adapter_gemini_cli::ADAPTER_ID),
        "--plugin-rpc" | "--stdio" => {
            let mut plugin = GeminiCliPlugin::new();
            if let Err(err) = PluginClient::run_stdio(&mut plugin) {
                eprintln!("[edda-adapter-gemini-cli] RPC error: {err}");
                std::process::exit(1);
            }
        }
        "hook" => {
            let mut stdin_raw = String::new();
            if let Err(err) = std::io::stdin().read_to_string(&mut stdin_raw) {
                eprintln!("[edda-adapter-gemini-cli] failed to read hook stdin: {err}");
                std::process::exit(2);
            }
            let input: GeminiHookInput = match serde_json::from_str(&stdin_raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    eprintln!("[edda-adapter-gemini-cli] invalid hook JSON on stdin: {err}");
                    std::process::exit(2);
                }
            };
            let mut client = match client_from_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!(
                        "[edda-adapter-gemini-cli] bridge unavailable (failing closed): {err}"
                    );
                    std::process::exit(2);
                }
            };
            let opts = GeminiHookOptions {
                protected_scope: std::env::var("EDDA_PROTECTED_SCOPE")
                    .is_ok_and(|v| v == "1" || v == "true"),
                ..Default::default()
            };
            edda_plugin_sdk::turn::report_hook(
                edda_adapter_gemini_cli::ADAPTER_ID,
                &input.hook_event_name,
                None,
            );
            let outcome = process_gemini_hook(&mut client, &input, &opts);
            if let Some(msg) = &outcome.stderr_message {
                eprintln!("{msg}");
            }
            if let Ok(json_line) = serde_json::to_string(&outcome.stdout_json) {
                println!("{json_line}");
            }
            std::process::exit(outcome.exit_code);
        }
        "install" => {
            let Some(config_path) = find_flag_value(&args, "--config") else {
                eprintln!(
                    "Usage: edda-adapter-gemini-cli install --config <path> --yes [--overwrite] [--command <bin>]"
                );
                std::process::exit(2);
            };
            let approved = args.iter().any(|a| a == "--yes");
            let overwrite = args.iter().any(|a| a == "--overwrite");
            let command = find_flag_value(&args, "--command")
                .unwrap_or_else(|| "edda-adapter-gemini-cli".to_owned());
            let consent = InstallConsent {
                approved,
                allow_overwrite: overwrite,
            };
            match install_gemini_settings(&PathBuf::from(config_path), &command, &consent) {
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
                    eprintln!("[edda-adapter-gemini-cli] install failed: {err}");
                    std::process::exit(2);
                }
            }
        }
        "uninstall" => {
            let Some(config_path) = find_flag_value(&args, "--config") else {
                eprintln!("Usage: edda-adapter-gemini-cli uninstall --config <path> --yes");
                std::process::exit(2);
            };
            let approved = args.iter().any(|a| a == "--yes");
            let consent = InstallConsent {
                approved,
                allow_overwrite: false,
            };
            match uninstall_gemini_settings(&PathBuf::from(config_path), &consent) {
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
                    eprintln!("[edda-adapter-gemini-cli] uninstall failed: {err}");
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
                "Unknown mode '{other}'. Expected --plugin-rpc, hook, install, uninstall, or limitations."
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
