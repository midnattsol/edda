use edda_offline_examples::run_coverage_query_demo;

fn main() {
    match run_coverage_query_demo() {
        Ok((initial, downgraded, tool_res)) => {
            println!(
                "05_coverage_query: initial={} downgraded={} tool_decision={:?} allowed={}",
                initial.aggregate_coverage,
                downgraded.aggregate_coverage,
                tool_res.decision,
                tool_res.allowed
            );
        }
        Err(err) => {
            eprintln!("05_coverage_query failed: {err}");
            std::process::exit(1);
        }
    }
}
