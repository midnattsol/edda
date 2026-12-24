use super::*;

#[test]
fn adapter_client_config_from_env_prefers_edda_adapter_bridge() {
    let cfg = AdapterClientConfig::from_env_with(|key| match key {
        EDDA_ADAPTER_BRIDGE_ENV => Some("/tmp/bridge-preferred.sock".to_owned()),
        EDDA_ADAPTER_ENDPOINT_ENV => Some("/tmp/endpoint-fallback.sock".to_owned()),
        EDDA_ADAPTER_SOCKET_ENV => Some("/tmp/socket-fallback.sock".to_owned()),
        EDDA_ADAPTER_TOKEN_ENV => Some("tok-test-value".to_owned()),
        _ => None,
    })
    .expect("from_env_with succeeds");
    assert_eq!(
        cfg.endpoint,
        AdapterEndpoint::UnixSocket(PathBuf::from("/tmp/bridge-preferred.sock"))
    );
    assert_eq!(cfg.token, "tok-test-value");

    let fallback_cfg = AdapterClientConfig::from_env_with(|key| match key {
        EDDA_ADAPTER_BRIDGE_ENV => Some("   ".to_owned()),
        EDDA_ADAPTER_ENDPOINT_ENV => Some("/tmp/endpoint-fallback.sock".to_owned()),
        EDDA_ADAPTER_TOKEN_ENV => Some("tok-test-value".to_owned()),
        _ => None,
    })
    .expect("fallback to EDDA_ADAPTER_ENDPOINT succeeds");
    assert_eq!(
        fallback_cfg.endpoint,
        AdapterEndpoint::UnixSocket(PathBuf::from("/tmp/endpoint-fallback.sock"))
    );
}
