use super::*;

fn spawn_offline_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
            }
        }
    });
    (addr, handle)
}

#[test]
fn offline_broker_allows_loopback_and_blocks_disabled_or_disallowed() {
    let (echo_addr, echo_handle) = spawn_offline_echo_server();

    // 1. LoopbackOnly allows loopback mock server and denies external host without touching network.
    let loop_med = NetMediator::new(NetworkMode::LoopbackOnly);
    assert!(
        loop_med
            .evaluate_connect("127.0.0.1", echo_addr.port(), None)
            .is_allowed()
    );
    assert!(
        !loop_med
            .evaluate_connect("example.com", 443, Some("https"))
            .is_allowed()
    );
    assert!(
        loop_med
            .connect_tcp("example.com", 443, Duration::from_millis(200))
            .is_err()
    );

    let mut proxy = LocalBrokerProxy::start(loop_med).unwrap();
    let mut conn = LocalBrokerProxy::connect_via_broker(
        proxy.addr(),
        "127.0.0.1",
        echo_addr.port(),
        Duration::from_secs(2),
    )
    .unwrap();
    conn.write_all(b"ping").unwrap();
    conn.flush().unwrap();
    let mut reply = [0u8; 4];
    conn.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ping");
    drop(conn);

    let denied = LocalBrokerProxy::connect_via_broker(
        proxy.addr(),
        "198.51.100.1",
        443,
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(matches!(denied, NetMediationError::Denied { .. }));
    proxy.shutdown();
    let _ = echo_handle.join();

    // 2. Disabled blocks even 127.0.0.1 offline.
    let disabled = NetMediator::new(NetworkMode::Disabled);
    assert!(
        disabled
            .connect_tcp("127.0.0.1", 80, Duration::from_millis(100))
            .is_err()
    );

    // 3. BrokeredEndpoints enforces exact host/port/scheme and wildcard rules (rejects bare `*`).
    let brokered = NetMediator::new(NetworkMode::BrokeredEndpoints {
        allow_loopback: false,
        allowed_endpoints: vec![
            AllowedEndpoint::new("*.internal.local", Some(8443), Some("https")),
            AllowedEndpoint::new("*", Some(443), Option::<String>::None),
        ],
    });
    assert!(
        brokered
            .evaluate_connect("api.internal.local", 8443, Some("https"))
            .is_allowed()
    );
    assert!(
        !brokered
            .evaluate_connect("api.internal.local", 8080, Some("https"))
            .is_allowed()
    );
    assert!(
        !brokered
            .evaluate_connect("evil.com", 443, Some("https"))
            .is_allowed()
    );
    assert!(
        !brokered
            .evaluate_connect("127.0.0.1", 8443, Some("https"))
            .is_allowed()
    );

    // 4. End-to-end LocalBrokerProxy scheme forwarding (`AllowedEndpoint` with `Some("https")`).
    let (echo_addr2, echo_handle2) = spawn_offline_echo_server();
    let scheme_brokered = NetMediator::new(NetworkMode::BrokeredEndpoints {
        allow_loopback: false,
        allowed_endpoints: vec![AllowedEndpoint::new(
            "127.0.0.1",
            Some(echo_addr2.port()),
            Some("https"),
        )],
    });
    let mut scheme_proxy = LocalBrokerProxy::start(scheme_brokered).unwrap();

    // Missing or wrong scheme is denied by proxy.
    assert!(matches!(
        LocalBrokerProxy::connect_via_broker(
            scheme_proxy.addr(),
            "127.0.0.1",
            echo_addr2.port(),
            Duration::from_secs(1),
        ),
        Err(NetMediationError::Denied { .. })
    ));
    assert!(matches!(
        LocalBrokerProxy::connect_via_broker_with_scheme(
            scheme_proxy.addr(),
            "127.0.0.1",
            echo_addr2.port(),
            Some("http"),
            Duration::from_secs(1),
        ),
        Err(NetMediationError::Denied { .. })
    ));

    // Matching scheme ("https") succeeds offline through proxy.
    let mut ok_scheme_conn = LocalBrokerProxy::connect_via_broker_with_scheme(
        scheme_proxy.addr(),
        "127.0.0.1",
        echo_addr2.port(),
        Some("https"),
        Duration::from_secs(2),
    )
    .unwrap();
    ok_scheme_conn.write_all(b"tls!").unwrap();
    ok_scheme_conn.flush().unwrap();
    let mut buf2 = [0u8; 4];
    ok_scheme_conn.read_exact(&mut buf2).unwrap();
    assert_eq!(&buf2, b"tls!");
    drop(ok_scheme_conn);

    scheme_proxy.shutdown();
    let _ = echo_handle2.join();
}
