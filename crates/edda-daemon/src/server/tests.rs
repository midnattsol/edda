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

#[test]
fn outbox_drop_closes_worker_thread_and_socket_fd() {
    use std::io::Read;

    let (srv, mut peer) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();

    let mut outbox = Outbox::new(srv);
    outbox.start().unwrap();
    outbox
        .send(Outgoing::Response(Box::new(DaemonResp::Ok)))
        .unwrap();

    // Dropping Outbox without explicit flush_and_close must wake and join
    // `edda-daemon-output` and close its cloned UnixStream FD so peer sees EOF.
    drop(outbox);

    let Frame::Json(raw) = read_frame(&mut peer).unwrap() else {
        panic!("expected Ok frame");
    };
    assert!(matches!(
        serde_json::from_slice::<DaemonResp>(&raw),
        Ok(DaemonResp::Ok)
    ));
    let mut buf = [0u8; 8];
    assert_eq!(
        peer.read(&mut buf).unwrap(),
        0,
        "expected EOF after Outbox drop"
    );
}
