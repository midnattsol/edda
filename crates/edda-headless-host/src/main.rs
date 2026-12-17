use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use edda_exec_runtime::credential_broker::SecretRefId;
use edda_headless_host::{
    HeadlessActionSpec, HeadlessSubmissionOutcome, HeadlessToolExecutor, HeadlessWorkspaceHost,
};
use edda_security_core::execution::{
    ExecutionCoverage, ExecutionSessionId, SessionCoverageSnapshot,
};

fn temp_host_dir() -> std::path::PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "edda-headless-host-bin-{}-{id}",
        std::process::id()
    ))
}

fn main() {
    let root = temp_host_dir();
    let ws_dir = root.join("workspace");
    if let Err(err) = std::fs::create_dir_all(&ws_dir) {
        eprintln!("failed to create workspace dir: {err}");
        std::process::exit(1);
    }

    let host = match HeadlessWorkspaceHost::new(&root, "ws-demo", "Demo Space", ws_dir.clone()) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("failed to initialize headless host: {err}");
            let _ = std::fs::remove_dir_all(&root);
            std::process::exit(1);
        }
    };

    host.register_agent("agent-codex", "Codex Worker", true);
    let ses_id = ExecutionSessionId::new("ses-demo-1");
    if let Err(err) = host.start_session(
        ses_id.clone(),
        "agent-codex",
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
    ) {
        eprintln!("failed to start session: {err}");
        let _ = std::fs::remove_dir_all(&root);
        std::process::exit(1);
    }

    if let Err(err) = host
        .secret_store()
        .insert_literal("sec:demo:api_key", "dummy-offline-secret-token")
    {
        eprintln!("failed to seed secret ref: {err}");
        let _ = std::fs::remove_dir_all(&root);
        std::process::exit(1);
    }

    let mut executor = HeadlessToolExecutor::new();
    let safe_file = ws_dir.join("notes.txt");
    match host.submit_action(
        &ses_id,
        HeadlessActionSpec::FileWrite {
            path: safe_file.clone(),
            content: "hello from headless workspace".to_owned(),
        },
        &mut executor,
    ) {
        Ok(HeadlessSubmissionOutcome::Executed { .. }) => {}
        other => {
            eprintln!("unexpected file write outcome: {other:?}");
            let _ = std::fs::remove_dir_all(&root);
            std::process::exit(1);
        }
    }

    let Ok(secret_ref) = SecretRefId::parse("sec:demo:api_key") else {
        eprintln!("invalid secret ref");
        let _ = std::fs::remove_dir_all(&root);
        std::process::exit(1);
    };
    if let Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(pending)) = host.submit_action(
        &ses_id,
        HeadlessActionSpec::SecretAccess {
            ref_id: secret_ref,
            ttl: Duration::from_secs(30),
            single_use: true,
        },
        &mut executor,
    ) {
        let _ = host.approve_and_execute(&pending, &mut executor);
    }

    let snap = host.host_snapshot();
    println!(
        "headless-host app_id={} scopes={} executed={}",
        snap.host_app_id,
        snap.scopes.len(),
        executor.executed_request_ids.len()
    );

    host.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
