use super::*;

#[test]
fn adapter_client_rejects_http_and_enforces_token_over_bridge() {
    let http_err = AdapterEndpoint::parse("http://127.0.0.1:8080/hook").unwrap_err();
    assert!(matches!(http_err, ClientError::InvalidConfig(_)));

    let https_err = AdapterEndpoint::parse("https://localhost/hook").unwrap_err();
    assert!(matches!(https_err, ClientError::InvalidConfig(_)));

    let empty_tok =
        AdapterClientConfig::new(AdapterEndpoint::UnixSocket("/tmp/test.sock".into()), "  ")
            .unwrap_err();
    assert!(matches!(empty_tok, ClientError::InvalidConfig(_)));

    // Authenticated stream bridge roundtrip (valid token vs bad token)
    let mut host = FakeHost::headless_workspace_preset();
    let adapter = FakeAdapter::reference_harness();
    let valid_token = "a".repeat(64);
    let client_ok = AdapterClient::new(
        AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket("/tmp/unused-in-call-io.sock".into()),
            valid_token.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let client_bad = AdapterClient::new(
        AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket("/tmp/unused-in-call-io.sock".into()),
            "wrong-token",
        )
        .unwrap(),
    )
    .unwrap();

    // Bad token fails closed with ERR_CAPABILITY_DENIED
    let (c2h_r, c2h_w) = std::io::pipe().unwrap();
    let (h2c_r, h2c_w) = std::io::pipe().unwrap();
    let bad_err = thread::scope(|scope| {
        let srv = scope.spawn(|| host.serve_bridge_once(&valid_token, c2h_r, h2c_w));
        let res = client_bad.call_io(
            h2c_r,
            c2h_w,
            "agent/register",
            serde_json::to_value(adapter.register_params()).unwrap(),
        );
        srv.join().unwrap().unwrap();
        res.unwrap_err()
    });
    match bad_err {
        ClientError::Remote(err) => assert_eq!(err.code, ERR_CAPABILITY_DENIED),
        other => panic!("expected Remote capability denied error, got {other:?}"),
    }

    // Valid token succeeds
    let (c2h_r, c2h_w) = std::io::pipe().unwrap();
    let (h2c_r, h2c_w) = std::io::pipe().unwrap();
    let reg_raw = thread::scope(|scope| {
        let srv = scope.spawn(|| host.serve_bridge_once(&valid_token, c2h_r, h2c_w));
        let res = client_ok.call_io(
            h2c_r,
            c2h_w,
            "agent/register",
            serde_json::to_value(adapter.register_params()).unwrap(),
        );
        srv.join().unwrap().unwrap();
        res.unwrap()
    });
    let reg_res: AgentRegisterResult = serde_json::from_value(reg_raw).unwrap();
    assert!(reg_res.registered);
    assert_eq!(reg_res.host_app_id, "headless-workspace-host");
    assert_eq!(reg_res.coverage, ExecutionCoverage::Enforced);
    assert!(host.registered_adapters.contains_key("reference-harness"));
}

#[cfg(unix)]
#[test]
fn adapter_client_connects_over_real_unix_domain_socket() {
    use std::os::unix::net::UnixListener;

    let unique = format!(
        "edda-sdk-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let sock_dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&sock_dir).unwrap();
    let sock_path = sock_dir.join("bridge.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let token = "f".repeat(64);
    let mut host = FakeHost::edda_preset();
    let adapter = FakeAdapter::codex();
    let client = AdapterClient::new(
        AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket(sock_path.clone()),
            token.clone(),
        )
        .unwrap(),
    )
    .unwrap();

    let res = thread::scope(|scope| {
        let srv = scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            let reader = stream.try_clone().unwrap();
            host.serve_bridge_once(&token, reader, stream).unwrap();
        });
        let reg = client.register(&adapter.register_params()).unwrap();
        srv.join().unwrap();
        reg
    });

    assert!(res.registered);
    assert_eq!(res.adapter_id, "codex");
    assert_eq!(res.host_app_id, "edda");

    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn execution_evaluate_method_constant_matches_wire() {
    assert_eq!(METHOD_EXECUTION_EVALUATE, "execution/evaluate");
}
