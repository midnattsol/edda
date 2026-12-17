use std::process::Command;

use edda_offline_examples::{
    run_authorization_request_demo, run_coverage_query_demo, run_independent_harness_demo,
    run_minimal_adapter_demo, run_minimal_plugin_demo,
};
use edda_plugin_sdk::protocol::{ExecutionCoverage, ExecutionDecision};

#[test]
fn example_01_minimal_plugin_runs_offline_and_negotiates_capabilities() {
    let decisions = run_minimal_plugin_demo().expect("run example 01");
    assert_eq!(
        decisions,
        vec![ExecutionDecision::Allow, ExecutionDecision::Deny]
    );

    let bin = env!("CARGO_BIN_EXE_01_minimal_plugin");
    let out = Command::new(bin)
        .arg("--self-test")
        .env_clear()
        .output()
        .expect("run 01_minimal_plugin --self-test");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("01_minimal_plugin:"));
}

#[test]
fn example_02_minimal_adapter_authenticates_and_calls_bridge() {
    let (reg, tool_res) = run_minimal_adapter_demo().expect("run example 02");
    assert!(reg.registered);
    assert_eq!(reg.host_app_id, "headless-workspace-host");
    assert!(tool_res.allowed);

    let bin = env!("CARGO_BIN_EXE_02_minimal_adapter");
    let out = Command::new(bin)
        .env_clear()
        .output()
        .expect("run 02_minimal_adapter");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("registered=true"));
}

#[test]
fn example_03_independent_harness_verifies_final_fake_executor_state() {
    let executor = run_independent_harness_demo().expect("run example 03");
    assert_eq!(executor.executed_count(), 1);
    assert_eq!(executor.blocked_count(), 1);
    assert_eq!(
        executor
            .cloud_resources
            .get("cluster:demo")
            .map(String::as_str),
        Some("inspected")
    );

    let bin = env!("CARGO_BIN_EXE_03_independent_harness");
    let out = Command::new(bin)
        .env_clear()
        .output()
        .expect("run 03_independent_harness");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("executed=1 blocked=1"));
}

#[test]
fn example_04_authorization_request_enforces_single_use_confirmation() {
    let executor = run_authorization_request_demo().expect("run example 04");
    assert_eq!(executor.executed_count(), 1);
    assert_eq!(executor.blocked_count(), 2);
    assert_eq!(
        executor
            .files
            .get("/workspace/config.toml")
            .map(String::as_str),
        Some("v2")
    );

    let bin = env!("CARGO_BIN_EXE_04_authorization_request");
    let out = Command::new(bin)
        .env_clear()
        .output()
        .expect("run 04_authorization_request");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("executed=1 blocked=2"));
}

#[test]
fn example_05_coverage_query_detects_downgrade_and_fails_closed() {
    let (initial, downgraded, tool_res) = run_coverage_query_demo().expect("run example 05");
    assert_eq!(initial.aggregate_coverage, ExecutionCoverage::Enforced);
    assert_eq!(downgraded.aggregate_coverage, ExecutionCoverage::Observed);
    assert_eq!(tool_res.decision, ExecutionDecision::Confirm);
    assert!(!tool_res.allowed);

    let bin = env!("CARGO_BIN_EXE_05_coverage_query");
    let out = Command::new(bin)
        .env_clear()
        .output()
        .expect("run 05_coverage_query");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("initial=enforced downgraded=observed"));
}
