use edda_offline_examples::run_minimal_adapter_demo;

fn main() {
    match run_minimal_adapter_demo() {
        Ok((reg, tool_res)) => {
            println!(
                "02_minimal_adapter: registered={} adapter={} host={} tool_allowed={}",
                reg.registered, reg.adapter_id, reg.host_app_id, tool_res.allowed
            );
        }
        Err(err) => {
            eprintln!("02_minimal_adapter failed: {err}");
            std::process::exit(1);
        }
    }
}
