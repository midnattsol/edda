//! Passive native hooks only. Never return decisions to the CLI.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("turn-hook") {
        edda_plugin_sdk::turn::run_turn_hook("com.edda.adapter.antigravity");
    }
}
