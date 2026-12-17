//! Exercise the wire format across the two independent protocol implementations.
use edda_plugin_host::rpc as host;
use edda_plugin_sdk::protocol as sdk;
use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, ExecutionSessionId};

#[test]
fn sdk_coverage_request_and_host_response_round_trip() {
    let params = sdk::ExecutionCoverageParams {
        session_id: Some(sdk::ExecutionSessionId::new("session-1")),
        adapter_id: Some("example".to_owned()),
        domain: Some(sdk::CoverageDomain::ToolCall),
        coverage: Some(sdk::ExecutionCoverage::Observed),
        reason: None,
    };
    let request = sdk::RpcRequest {
        jsonrpc: sdk::JSONRPC_VERSION.into(),
        id: sdk::RpcId::Number(12),
        method: sdk::METHOD_EXECUTION_COVERAGE.into(),
        params: serde_json::to_value(&params).unwrap(),
    };
    let frame = sdk::encode_ndjson_frame(&request).unwrap();
    let host::IncomingRpcMessage::Request(received) =
        host::parse_incoming_rpc_line(&frame).unwrap()
    else {
        panic!("host expected a request");
    };
    assert_eq!(received.method, host::METHOD_EXECUTION_COVERAGE);
    let parsed: host::ExecutionCoverageParams = serde_json::from_value(received.params).unwrap();
    assert_eq!(
        parsed.session_id,
        Some(ExecutionSessionId::new("session-1"))
    );
    assert_eq!(parsed.adapter_id.as_deref(), Some("example"));
    assert_eq!(parsed.domain, Some(CoverageDomain::ToolCall));
    assert_eq!(parsed.coverage, Some(ExecutionCoverage::Observed));

    let result = host::ExecutionCoverageResult {
        session_id: parsed.session_id,
        snapshot: None,
        aggregate_coverage: ExecutionCoverage::Degraded,
    };
    let reply = host::RpcResponse::ok(received.id, serde_json::to_value(result).unwrap());
    let frame = host::encode_ndjson_frame(&reply).unwrap();
    let sdk::IncomingRpcMessage::Response(response) = sdk::parse_incoming_rpc_line(&frame).unwrap()
    else {
        panic!("SDK expected a response");
    };
    assert_eq!(response.id, request.id);
    let decoded: sdk::ExecutionCoverageResult =
        serde_json::from_value(response.result.unwrap()).unwrap();
    assert_eq!(decoded.session_id, params.session_id);
    assert_eq!(decoded.aggregate_coverage, sdk::ExecutionCoverage::Degraded);
}
