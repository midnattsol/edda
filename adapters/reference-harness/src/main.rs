use std::path::PathBuf;

use edda_adapter_harness::{
    HarnessStep, HostProfile, ReferenceHarnessPlugin, SandboxPosture, client_from_env,
    honest_limitations, run_harness_plan,
};
use edda_plugin_sdk::PluginClient;
use edda_plugin_sdk::testing::FakeToolExecutor;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("--plugin-rpc");

    match mode {
        "--plugin-rpc" | "--stdio" => {
            let os_sandbox_enforced = std::env::var("EDDA_OS_SANDBOX_ENFORCED")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let posture = match std::env::var("EDDA_HARNESS_SANDBOX").as_deref() {
                Ok("strict") => SandboxPosture::StrictOsEnforced,
                Ok("degraded") => SandboxPosture::Degraded,
                _ => SandboxPosture::ObserveOrOff,
            };
            let mut plugin = ReferenceHarnessPlugin::new()
                .with_sandbox_posture(posture)
                .with_os_sandbox_enforced(os_sandbox_enforced);
            if let Err(err) = PluginClient::run_stdio(&mut plugin) {
                eprintln!("[edda-adapter-harness] RPC error: {err}");
                std::process::exit(1);
            }
        }
        "run-plan" => {
            let Some(plan_path) = find_flag_value(&args, "--plan") else {
                eprintln!(
                    "Usage: edda-adapter-harness run-plan --plan <json-path> [--sandbox strict|off] [--protected]"
                );
                std::process::exit(2);
            };
            let posture = match find_flag_value(&args, "--sandbox").as_deref() {
                Some("strict") => SandboxPosture::StrictOsEnforced,
                Some("degraded") => SandboxPosture::Degraded,
                _ => SandboxPosture::ObserveOrOff,
            };
            let protected = args.iter().any(|a| a == "--protected");
            let raw = match std::fs::read_to_string(PathBuf::from(plan_path)) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[edda-adapter-harness] failed to read plan: {err}");
                    std::process::exit(2);
                }
            };
            let steps: Vec<HarnessStep> = match serde_json::from_str(&raw) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("[edda-adapter-harness] invalid plan JSON: {err}");
                    std::process::exit(2);
                }
            };
            let mut client = match client_from_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("[edda-adapter-harness] bridge unavailable: {err}");
                    std::process::exit(2);
                }
            };
            let os_sandbox_enforced = std::env::var("EDDA_OS_SANDBOX_ENFORCED")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let profile = HostProfile::headless_workspace_preset(protected, posture)
                .with_os_sandbox_enforced(os_sandbox_enforced);
            let mut executor = FakeToolExecutor::new();
            match run_harness_plan(&mut client, &profile, &steps, &mut executor) {
                Ok(report) => {
                    if let Ok(out) = serde_json::to_string_pretty(&report) {
                        println!("{out}");
                    }
                }
                Err(err) => {
                    eprintln!("[edda-adapter-harness] plan execution error: {err}");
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
            eprintln!("Unknown mode '{other}'. Expected --plugin-rpc, run-plan, or limitations.");
            std::process::exit(2);
        }
    }
}

fn find_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}
