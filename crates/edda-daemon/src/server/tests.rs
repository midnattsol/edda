use super::*;

#[test]
fn closing_rejects_spawns_and_never_acknowledges_unconfirmed_shutdown() {
    let (_read, write) = create_wake_pipe().unwrap();
    let state = ServerState::new(write, DaemonSecurityRuntime::ephemeral_for_test());
    let permit = state.enter_spawn().unwrap();
    assert!(!state.retire_if_empty(0));
    state.shutdown.store(true, Ordering::Release);
    assert!(state.spawn_gate.try_write().is_err());
    drop(permit);
    assert!(state.enter_spawn().is_err());
    assert!(state.wait_shutdown_done(Duration::ZERO).is_err());
    state.signal_shutdown_done(Err("unlink failed".to_owned()));
    assert_eq!(
        state.wait_shutdown_done(Duration::ZERO).unwrap_err(),
        "unlink failed"
    );
}
