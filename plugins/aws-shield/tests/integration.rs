use std::collections::BTreeMap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use edda_plugin_sdk::PolicyEvaluationRequest;
use edda_plugin_sdk::protocol::{
    CoverageDomain, EffectiveProtection, ExecutionAction, ExecutionContext, ExecutionCoverage,
    ExecutionDecision, ExecutionEvaluateParams, ExecutionHookKind, ExecutionOrigin,
    ExecutionRequest, ExecutionRequestId, ExecutionSessionId, ExecutionTarget,
    ExecutionVerdictResult, HostApplicationId, HostCapability, IncomingRpcMessage,
    InitializeParamsV11, InitializeResult, JSONRPC_VERSION, METHOD_EXECUTION_EVALUATE,
    PasteScanResult, PolicyDecisionKind, PolicyHookKind, PolicyVerdictResult, ProtectionOrigin,
    ProtectionOverride, ProtectionTarget, ProtectionTargetDigest, RPC_PROTOCOL_VERSION_1_1, RpcId,
    RpcRequest, RpcResponse, ScopeRef, ScopeTargetDigest, WriteSource, encode_ndjson_frame,
    parse_incoming_rpc_line, read_ndjson_line_bounded, sha256_hex,
};
use edda_plugin_sdk::testing::FakeToolExecutor;
use edda_plugin_sdk::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};

struct ShieldSession {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
    host_app_id: String,
    host_capabilities: Vec<String>,
    init_result: InitializeResult,
}

impl ShieldSession {
    fn spawn(
        host_app_id: &str,
        host_capabilities: Vec<String>,
        locale: &str,
        settings: BTreeMap<String, serde_json::Value>,
    ) -> Self {
        let bin = env!("CARGO_BIN_EXE_aws-shield");
        let mut child = Command::new(bin)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn aws-shield binary");

        let mut stdin = BufWriter::new(child.stdin.take().expect("child stdin"));
        let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));

        let init_params = InitializeParamsV11 {
            protocol_version: RPC_PROTOCOL_VERSION_1_1.to_owned(),
            edda_version: "0.2.0-test".to_owned(),
            plugin_id: "com.edda.aws-shield".to_owned(),
            granted_capabilities: vec![
                "context.read".to_owned(),
                "policy.evaluate".to_owned(),
                "policy.observe".to_owned(),
                "execution.evaluate".to_owned(),
                "execution.observe".to_owned(),
                "execution.coverage".to_owned(),
                "ui.notify".to_owned(),
                "commands.register".to_owned(),
            ],
            subscribed_events: vec![
                "tab.protection_changed".to_owned(),
                "execution.coverage_changed".to_owned(),
            ],
            settings,
            locale: locale.to_owned(),
            host_app_id: Some(host_app_id.to_owned()),
            host_capabilities: host_capabilities.clone(),
        };

        write_msg(
            &mut stdin,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(1),
                method: "initialize".to_owned(),
                params: serde_json::to_value(&init_params).expect("serialize init"),
            },
        );

        let init_result: InitializeResult = match read_msg(&mut stdout) {
            IncomingRpcMessage::Response(resp) => {
                assert_eq!(resp.id, RpcId::Number(1));
                assert!(
                    resp.error.is_none(),
                    "unexpected init error: {:?}",
                    resp.error
                );
                serde_json::from_value(resp.result.expect("init result")).expect("decode init")
            }
            other => panic!("unexpected init message: {other:?}"),
        };

        write_msg(
            &mut stdin,
            &serde_json::json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
        );

        Self {
            child,
            stdin,
            stdout,
            next_id: 2,
            host_app_id: host_app_id.to_owned(),
            host_capabilities,
            init_result,
        }
    }

    fn evaluate_execution(&mut self, req: &ExecutionRequest) -> ExecutionVerdictResult {
        let id = self.next_id;
        self.next_id += 1;
        write_msg(
            &mut self.stdin,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(id),
                method: METHOD_EXECUTION_EVALUATE.to_owned(),
                params: serde_json::to_value(ExecutionEvaluateParams {
                    request: req.clone(),
                    timeout_ms: Some(1_500),
                })
                .expect("serialize execution evaluate"),
            },
        );
        match read_msg(&mut self.stdout) {
            IncomingRpcMessage::Response(resp) => {
                assert_eq!(resp.id, RpcId::Number(id));
                assert!(resp.error.is_none(), "rpc error: {:?}", resp.error);
                serde_json::from_value(resp.result.expect("verdict result"))
                    .expect("decode verdict")
            }
            other => panic!("expected verdict response, got {other:?}"),
        }
    }

    fn evaluate_legacy(&mut self, req: &PolicyEvaluationRequest) -> PolicyVerdictResult {
        let id = self.next_id;
        self.next_id += 1;
        write_msg(
            &mut self.stdin,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(id),
                method: "policy.evaluate".to_owned(),
                params: serde_json::to_value(req).expect("serialize legacy req"),
            },
        );
        match read_msg(&mut self.stdout) {
            IncomingRpcMessage::Response(resp) => {
                assert_eq!(resp.id, RpcId::Number(id));
                serde_json::from_value(resp.result.expect("legacy verdict"))
                    .expect("decode legacy verdict")
            }
            other => panic!("expected legacy verdict response, got {other:?}"),
        }
    }

    fn execute_command(&mut self, command_id: &str) -> serde_json::Value {
        let id = self.next_id;
        self.next_id += 1;
        write_msg(
            &mut self.stdin,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(id),
                method: "command.execute".to_owned(),
                params: serde_json::json!({ "command_id": command_id, "args": {} }),
            },
        );
        loop {
            match read_msg(&mut self.stdout) {
                IncomingRpcMessage::Request(req) => {
                    assert_eq!(req.method, "ui.notify");
                    write_msg(
                        &mut self.stdin,
                        &RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
                    );
                }
                IncomingRpcMessage::Response(resp) => {
                    assert_eq!(resp.id, RpcId::Number(id));
                    assert!(resp.error.is_none(), "command error: {:?}", resp.error);
                    return resp.result.expect("command result");
                }
                other => panic!("unexpected message during command.execute: {other:?}"),
            }
        }
    }

    fn shutdown(mut self) {
        let id = self.next_id;
        write_msg(
            &mut self.stdin,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(id),
                method: "shutdown".to_owned(),
                params: serde_json::json!({}),
            },
        );
        match read_msg(&mut self.stdout) {
            IncomingRpcMessage::Response(resp) => assert_eq!(resp.id, RpcId::Number(id)),
            other => panic!("expected shutdown response, got {other:?}"),
        }
        drop(self.stdin);
        let status = self.child.wait().expect("wait aws-shield");
        assert!(status.success());
    }
}

fn write_msg<T: serde::Serialize>(w: &mut BufWriter<impl Write>, msg: &T) {
    let frame = encode_ndjson_frame(msg).expect("encode ndjson frame");
    w.write_all(&frame).expect("write frame");
    w.flush().expect("flush frame");
}

fn read_msg(r: &mut BufReader<impl Read>) -> IncomingRpcMessage {
    let line = read_ndjson_line_bounded(r)
        .expect("read ndjson")
        .expect("unexpected EOF");
    parse_incoming_rpc_line(&line).expect("parse incoming rpc")
}

fn edda_caps() -> Vec<String> {
    vec![
        HostCapability::WORKSPACE.to_owned(),
        HostCapability::SESSION.to_owned(),
        HostCapability::TERMINAL.to_owned(),
        HostCapability::TAB.to_owned(),
        HostCapability::GROUP.to_owned(),
        HostCapability::PROCESS.to_owned(),
    ]
}

fn headless_caps() -> Vec<String> {
    vec![
        HostCapability::WORKSPACE.to_owned(),
        HostCapability::AGENT.to_owned(),
        HostCapability::PROCESS.to_owned(),
        "execution".to_owned(),
    ]
}

fn protected_status(protected: bool) -> EffectiveProtection {
    EffectiveProtection {
        protected,
        origin: if protected {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if protected {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    }
}

fn make_exec_req(
    session: &ShieldSession,
    id: u64,
    hook: ExecutionHookKind,
    action: ExecutionAction,
    protected: bool,
    coverage: ExecutionCoverage,
    preview: Option<&str>,
) -> ExecutionRequest {
    let prot = protected_status(protected);
    let primary_scope = if session.host_capabilities.iter().any(|c| c == "tab") {
        ScopeRef::tab("win:1:tab:1")
    } else {
        ScopeRef::workspace("ws-prod")
    };
    let digest = ScopeTargetDigest::compute(1, &[(primary_scope.clone(), prot)]);
    let preview_owned = preview.map(str::to_owned);
    let payload_bytes = preview_owned.as_deref().map_or(0, str::len);
    let payload_hash = sha256_hex(preview_owned.as_deref().unwrap_or("").as_bytes());
    ExecutionRequest {
        request_id: ExecutionRequestId(id),
        hook,
        action,
        session_id: ExecutionSessionId::new("ses-test"),
        actor: ExecutionActor::new("agent:worker-1", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("agent:worker-1", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(&session.host_app_id),
            host_capabilities: session.host_capabilities.clone(),
            origin: ExecutionOrigin::HeadlessHost,
            scopes: vec![primary_scope.clone()],
            active_scope: Some(primary_scope),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash,
        payload_bytes,
        preview: preview_owned,
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: coverage,
        policy_hash: "ab".repeat(32),
        any_protected: protected,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

fn with_targets(mut req: ExecutionRequest, targets: Vec<ExecutionTarget>) -> ExecutionRequest {
    req.targets = targets;
    req
}

fn default_v2_settings() -> BTreeMap<String, serde_json::Value> {
    let mut s = BTreeMap::new();
    s.insert(
        "strict_destructive_block".to_owned(),
        serde_json::json!(true),
    );
    s.insert("monitor_aws_cli".to_owned(), serde_json::json!(true));
    s.insert("monitor_terraform".to_owned(), serde_json::json!(true));
    s.insert("monitor_kubectl".to_owned(), serde_json::json!(false));
    s.insert("monitor_network".to_owned(), serde_json::json!(true));
    s.insert("monitor_secrets".to_owned(), serde_json::json!(true));
    s.insert("monitor_filesystem".to_owned(), serde_json::json!(true));
    s.insert("coverage_strict_mode".to_owned(), serde_json::json!(false));
    s
}

#[path = "integration/commands.rs"]
mod commands;
#[path = "integration/coverage.rs"]
mod coverage;
#[path = "integration/resources.rs"]
mod resources;
