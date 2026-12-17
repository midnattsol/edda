use edda_offline_examples::run_independent_harness_demo;

fn main() {
    match run_independent_harness_demo() {
        Ok(executor) => {
            println!(
                "03_independent_harness: executed={} blocked={} cluster_state={:?}",
                executor.executed_count(),
                executor.blocked_count(),
                executor.cloud_resources.get("cluster:demo")
            );
        }
        Err(err) => {
            eprintln!("03_independent_harness failed: {err}");
            std::process::exit(1);
        }
    }
}
