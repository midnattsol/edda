//! Standalone Rust SDK for Edda external plugins and agent adapters (`edda-plugin-rpc/1`).
//!
//! Provides strongly-typed JSON-RPC 2.0 NDJSON wire types (`"1.0"` & `"1.1"`),
//! bounded framing, host capability negotiation, authenticated local UDS/Named Pipe
//! adapter bridge clients, and deterministic offline testing utilities (`testing`)
//! without requiring `tokio` or non-core dependencies.

pub mod client;
pub mod protocol;
pub mod testing;
pub mod turn;

pub use client::{
    AdapterClient, AdapterClientConfig, AdapterEndpoint, ClientError, ExecutionPluginAdapter,
    ExecutionPluginHandler, NegotiatedHostCapabilities, PluginClient, PluginContext, PluginHandler,
};
pub use protocol::{
    ActorId, AdapterLifecyclePhase, AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams,
    AgentObserveResult, AgentRegisterParams, AgentRegisterResult, AgentSessionAction,
    AgentSessionParams, AgentSessionResult, AgentToolCallParams, AgentToolCallResult,
    AuthorizationId, BridgeRequestFrame, BridgeResponseFrame, CURRENT_PROTOCOL_VERSION_STR,
    CancelRequestParams, CapabilityRiskTier, CommandExecuteParams, CommandLifecyclePhase,
    ContextGroupSnapshotV1, ContextPaneSnapshotV1, ContextSnapshotV1, ContextTabSnapshotV1,
    ContextWindowSnapshotV1, CoverageChangeEvent, CoverageDomain, CoverageTransition,
    DispatchedEvent, EDDA_ADAPTER_ENDPOINT_ENV, EDDA_ADAPTER_SOCKET_ENV, EDDA_ADAPTER_TOKEN_ENV,
    ERR_CAPABILITY_DENIED, ERR_CONSENT_REQUIRED, ERR_FRAME_TOO_LARGE, ERR_INTERNAL,
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE,
    ERR_PROTECTED_REJECTED, ERR_TIMEOUT, EffectiveProtection, EnforcementLevel, ExecutionAction,
    ExecutionActor, ExecutionActorKind, ExecutionCapability, ExecutionContext, ExecutionCoverage,
    ExecutionCoverageParams, ExecutionCoverageResult, ExecutionDecision, ExecutionEvaluateParams,
    ExecutionHookKind, ExecutionIdentity, ExecutionOrigin, ExecutionRequest, ExecutionRequestId,
    ExecutionResource, ExecutionResult, ExecutionScope, ExecutionSessionId, ExecutionTarget,
    ExecutionVerdictResult, FrameReadError, GroupProtectionSummary, HostApplicationId,
    HostCapability, HostContextSnapshot, HostScopeNode, IdentityTrust, IncomingRpcMessage,
    InitializeParams, InitializeParamsV11, InitializeResult, JSONRPC_VERSION, MAX_FRAME_BYTES,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_CONTEXT_GET_HOST_SNAPSHOT, METHOD_EXECUTION_COVERAGE,
    METHOD_EXECUTION_EVALUATE, NotificationLevel, PasteScanResult, PluginCapability,
    PluginEventKind, PluginEventPayload, PluginKind, PolicyDecisionKind, PolicyEvaluationRequest,
    PolicyHookKind, PolicyId, PolicyVerdictResult, ProcessFingerprint, ProtectionChangeContext,
    ProtectionOrigin, ProtectionOverride, ProtectionTarget, ProtectionTargetDigest,
    RPC_PROTOCOL_ID, RPC_PROTOCOL_VERSION, RPC_PROTOCOL_VERSION_1_1, ReadBufferResult,
    ResourceKind, RpcErrorObject, RpcId, RpcNotification, RpcRequest, RpcResponse, ScopeKind,
    ScopeRef, ScopeTargetDigest, SensitivityTier, SessionCoverageSnapshot,
    ShellTelemetryCapability, TerminalWriteOutcome, TerminalWriteResult, WriteSource,
    encode_ndjson_frame, is_supported_protocol_version, parse_bridge_response_line,
    parse_incoming_rpc_line, read_ndjson_line_bounded, sha256_bytes, sha256_hex,
};
