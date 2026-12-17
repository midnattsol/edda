use edda_offline_examples::{MinimalPolicyPlugin, run_minimal_plugin_demo};
use edda_plugin_sdk::PluginClient;

fn main() {
    let self_test = std::env::args().any(|a| a == "--self-test");
    if self_test {
        match run_minimal_plugin_demo() {
            Ok(verdicts) => {
                println!("01_minimal_plugin: verdicts={verdicts:?}");
            }
            Err(err) => {
                eprintln!("01_minimal_plugin failed: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    let mut plugin = MinimalPolicyPlugin::default();
    if let Err(err) = PluginClient::run_execution_stdio(&mut plugin) {
        eprintln!("01_minimal_plugin RPC error: {err}");
        std::process::exit(1);
    }
}
