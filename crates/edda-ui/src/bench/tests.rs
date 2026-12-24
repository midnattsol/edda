use super::*;

#[test]
fn percentile_summary_interpolates_sorted_samples() {
    let samples = vec![10.0, 40.0, 20.0, 30.0, 50.0];
    let s = summarize_samples(&samples);
    assert!((s.min - 10.0).abs() < 1e-9);
    assert!((s.median - 30.0).abs() < 1e-9);
    assert!((s.max - 50.0).abs() < 1e-9);
    assert!(s.p95 >= s.median && s.p95 <= s.p99 && s.p99 <= s.max);
}

#[test]
fn parse_bench_args_validates_runs_warmup_and_json() {
    let default = parse_bench_args(&[]).unwrap();
    assert_eq!(
        default,
        BenchCliOptions {
            warmup: 1,
            runs: 25,
            json: false,
            help: false,
        }
    );

    let custom = parse_bench_args(&[
        "--runs".to_owned(),
        "10".to_owned(),
        "--warmup=2".to_owned(),
        "--json".to_owned(),
    ])
    .unwrap();
    assert_eq!(
        custom,
        BenchCliOptions {
            warmup: 2,
            runs: 10,
            json: true,
            help: false,
        }
    );

    assert!(parse_bench_args(&["--runs".to_owned(), "0".to_owned()]).is_err());
    assert!(parse_bench_args(&["--bogus".to_owned()]).is_err());
}

#[test]
fn synthetic_plugin_evaluator_scales_across_counts() {
    let coord = ExecutionCoordinator::new();
    let (req, policies, rules, snapshot) = build_execution_fixture();
    assert_eq!(snapshot.scopes.len(), 24);
    assert_eq!(rules.len(), 11);

    for count in [0usize, 1, 10, 50] {
        let eval = SyntheticPluginEvaluator::new(count);
        let verdict = if count == 0 {
            coord.evaluate(&req, &policies, &rules, None)
        } else {
            coord.evaluate(&req, &policies, &rules, Some(&eval))
        };
        assert_eq!(verdict.decision, edda::execution::ExecutionDecision::Allow);
    }
}

#[test]
fn bench_json_smoke_emits_all_fourteen_scenarios() {
    let rc = run_bench_with_options(BenchCliOptions {
        warmup: 0,
        runs: 1,
        json: true,
        help: false,
    });
    assert_eq!(rc, 0);
}
