use edda_offline_examples::run_authorization_request_demo;

fn main() {
    match run_authorization_request_demo() {
        Ok(executor) => {
            println!(
                "04_authorization_request: executed={} blocked={} config={:?}",
                executor.executed_count(),
                executor.blocked_count(),
                executor.files.get("/workspace/config.toml")
            );
        }
        Err(err) => {
            eprintln!("04_authorization_request failed: {err}");
            std::process::exit(1);
        }
    }
}
