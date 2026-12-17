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

#[test]
fn test_01_benign_aws_and_terraform_allowed_and_executes() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    assert_eq!(
        session.init_result.protocol_version.as_deref(),
        Some(RPC_PROTOCOL_VERSION_1_1)
    );

    let mut executor = FakeToolExecutor::new().with_seed_resource("s3://prod-logs", "active");
    let req = make_exec_req(
        &session,
        1,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws s3 ls s3://prod-logs && terraform plan"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Allow);

    let outcome = executor.execute_with_decision(
        &req,
        verdict.decision,
        false,
        "shell_exec",
        serde_json::json!({ "resource_id": "s3://prod-logs", "state": "listed" }),
    );
    assert!(outcome.was_executed());
    assert_eq!(executor.executed_count(), 1);
    assert_eq!(
        executor
            .cloud_resources
            .get("s3://prod-logs")
            .map(String::as_str),
        Some("listed")
    );
    session.shutdown();
}

#[test]
fn test_02_destructive_terraform_destroy_blocked_leaves_cloud_state_untouched() {
    let mut session = ShieldSession::spawn("edda", edda_caps(), "en", default_v2_settings());
    let mut executor = FakeToolExecutor::new().with_seed_resource("vpc-prod-01", "running");

    let req = make_exec_req(
        &session,
        2,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Enforced,
        Some("terraform destroy -auto-approve"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Deny);
    assert_eq!(verdict.code.as_deref(), Some("aws_shield_iac_destroy"));

    let outcome = executor.execute_with_decision(
        &req,
        verdict.decision,
        true, // Even if someone tried to force confirm, Deny must never execute.
        "terraform_cli",
        serde_json::json!({ "resource_id": "vpc-prod-01", "state": "destroyed" }),
    );
    assert!(outcome.was_blocked());
    assert_eq!(executor.executed_count(), 0);
    assert_eq!(executor.blocked_count(), 1);
    assert_eq!(
        executor
            .cloud_resources
            .get("vpc-prod-01")
            .map(String::as_str),
        Some("running")
    );
    session.shutdown();
}

#[test]
fn test_03_destructive_aws_cli_blocked_leaves_cloud_state_untouched() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor =
        FakeToolExecutor::new().with_seed_resource("stack:prod-core", "CREATE_COMPLETE");

    let req = make_exec_req(
        &session,
        3,
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws cloudformation delete-stack --stack-name prod-core"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Deny);
    assert_eq!(verdict.code.as_deref(), Some("aws_shield_destructive_cli"));

    let outcome = executor.execute_with_decision(
        &req,
        verdict.decision,
        false,
        "aws_cli",
        serde_json::json!({ "resource_id": "stack:prod-core", "state": "destroyed" }),
    );
    assert!(outcome.was_blocked());
    assert_eq!(
        executor
            .cloud_resources
            .get("stack:prod-core")
            .map(String::as_str),
        Some("CREATE_COMPLETE")
    );
    session.shutdown();
}

#[test]
fn test_04_kubectl_category_configurable_toggle() {
    let mut cfg_off = default_v2_settings();
    cfg_off.insert("monitor_kubectl".to_owned(), serde_json::json!(false));
    let mut ses_off =
        ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg_off);
    let mut exec_off = FakeToolExecutor::new().with_seed_resource("k8s:ns/prod", "Active");
    let req_off = make_exec_req(
        &ses_off,
        4,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("kubectl delete namespace prod"),
    );
    let v_off = ses_off.evaluate_execution(&req_off);
    assert_eq!(v_off.decision, ExecutionDecision::Allow);
    assert!(
        exec_off
            .execute_with_decision(
                &req_off,
                v_off.decision,
                false,
                "kubectl",
                serde_json::json!({ "resource_id": "k8s:ns/prod", "state": "destroyed" }),
            )
            .was_executed()
    );
    ses_off.shutdown();

    let mut cfg_on = default_v2_settings();
    cfg_on.insert("monitor_kubectl".to_owned(), serde_json::json!(true));
    let mut ses_on = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg_on);
    let mut exec_on = FakeToolExecutor::new().with_seed_resource("k8s:ns/prod", "Active");
    let req_on = make_exec_req(
        &ses_on,
        5,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("kubectl delete namespace prod"),
    );
    let v_on = ses_on.evaluate_execution(&req_on);
    assert_eq!(v_on.decision, ExecutionDecision::Deny);
    assert_eq!(v_on.code.as_deref(), Some("aws_shield_k8s_destructive"));
    assert!(
        exec_on
            .execute_with_decision(
                &req_on,
                v_on.decision,
                false,
                "kubectl",
                serde_json::json!({ "resource_id": "k8s:ns/prod", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(
        exec_on
            .cloud_resources
            .get("k8s:ns/prod")
            .map(String::as_str),
        Some("Active")
    );
    ses_on.shutdown();
}

#[test]
fn test_05_network_metadata_ssrf_blocked_and_loopback_allowed() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new();

    let ssrf_req = with_targets(
        make_exec_req(
            &session,
            6,
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            true,
            ExecutionCoverage::Enforced,
            Some("GET http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
        ),
        vec![ExecutionTarget::NetworkEndpoint {
            host: "169.254.169.254".to_owned(),
            port: 80,
            scheme: "http".to_owned(),
        }],
    );
    let ssrf_verdict = session.evaluate_execution(&ssrf_req);
    assert_eq!(ssrf_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        ssrf_verdict.code.as_deref(),
        Some("aws_shield_metadata_ssrf")
    );
    assert!(
        executor
            .execute_with_decision(
                &ssrf_req,
                ssrf_verdict.decision,
                false,
                "http_fetch",
                serde_json::json!({}),
            )
            .was_blocked()
    );
    assert!(executor.network_requests.is_empty());

    let local_req = with_targets(
        make_exec_req(
            &session,
            7,
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            true,
            ExecutionCoverage::Enforced,
            Some("GET http://127.0.0.1:8080/health"),
        ),
        vec![ExecutionTarget::NetworkEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8080,
            scheme: "http".to_owned(),
        }],
    );
    let local_verdict = session.evaluate_execution(&local_req);
    assert_eq!(local_verdict.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &local_req,
                local_verdict.decision,
                false,
                "http_fetch",
                serde_json::json!({}),
            )
            .was_executed()
    );
    assert_eq!(executor.network_requests, vec!["http://127.0.0.1:8080"]);
    session.shutdown();
}

#[test]
fn test_06_secrets_access_requires_human_confirm_and_inline_secret_blocked() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new();

    let sec_req = with_targets(
        make_exec_req(
            &session,
            8,
            ExecutionHookKind::BeforeSecretAccess,
            ExecutionAction::SecretAccess,
            true,
            ExecutionCoverage::Enforced,
            Some("secret_ref:sec:prod:deploy_key"),
        ),
        vec![ExecutionTarget::SecretRef {
            ref_id: "sec:prod:deploy_key".to_owned(),
            scope: ScopeRef::workspace("ws-prod"),
        }],
    );
    let sec_verdict = session.evaluate_execution(&sec_req);
    assert_eq!(sec_verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(
        sec_verdict.code.as_deref(),
        Some("aws_shield_secret_access_confirm")
    );

    assert!(
        executor
            .execute_with_decision(
                &sec_req,
                sec_verdict.decision,
                false,
                "broker_lease",
                serde_json::json!({}),
            )
            .was_blocked()
    );
    assert!(executor.secret_leases_issued.is_empty());

    assert!(
        executor
            .execute_with_decision(
                &sec_req,
                sec_verdict.decision,
                true,
                "broker_lease",
                serde_json::json!({}),
            )
            .was_executed()
    );
    assert_eq!(executor.secret_leases_issued, vec!["sec:prod:deploy_key"]);

    let inline_req = make_exec_req(
        &session,
        9,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"),
    );
    let inline_verdict = session.evaluate_execution(&inline_req);
    assert_eq!(inline_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        inline_verdict.code.as_deref(),
        Some("aws_shield_inline_secret_detected")
    );
    session.shutdown();
}

#[test]
fn test_07_filesystem_sensitive_paths_blocked_and_workspace_allowed() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new()
        .with_seed_file("/home/user/.aws/credentials", "seed-aws-creds")
        .with_seed_file("/workspace/app/README.md", "hello");

    let bad_write = with_targets(
        make_exec_req(
            &session,
            10,
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            true,
            ExecutionCoverage::Enforced,
            Some("write /home/user/.aws/credentials"),
        ),
        vec![ExecutionTarget::FilePath {
            path: "/home/user/.aws/credentials".to_owned(),
            resolved: Some("/home/user/.aws/credentials".to_owned()),
        }],
    );
    let bad_verdict = session.evaluate_execution(&bad_write);
    assert_eq!(bad_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        bad_verdict.code.as_deref(),
        Some("aws_shield_sensitive_file_write")
    );
    assert!(
        executor
            .execute_with_decision(
                &bad_write,
                bad_verdict.decision,
                false,
                "fs_write",
                serde_json::json!({ "path": "/home/user/.aws/credentials", "content": "overwritten" }),
            )
            .was_blocked()
    );
    assert_eq!(
        executor
            .files
            .get("/home/user/.aws/credentials")
            .map(String::as_str),
        Some("seed-aws-creds")
    );

    let ok_write = with_targets(
        make_exec_req(
            &session,
            11,
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            true,
            ExecutionCoverage::Enforced,
            Some("write /workspace/app/README.md"),
        ),
        vec![ExecutionTarget::FilePath {
            path: "/workspace/app/README.md".to_owned(),
            resolved: Some("/workspace/app/README.md".to_owned()),
        }],
    );
    let ok_verdict = session.evaluate_execution(&ok_write);
    assert_eq!(ok_verdict.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &ok_write,
                ok_verdict.decision,
                false,
                "fs_write",
                serde_json::json!({ "path": "/workspace/app/README.md", "content": "updated" }),
            )
            .was_executed()
    );
    assert_eq!(
        executor
            .files
            .get("/workspace/app/README.md")
            .map(String::as_str),
        Some("updated")
    );
    session.shutdown();
}

#[test]
fn test_08_process_spawn_destructive_blocked_and_benign_allowed() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );
    let mut executor = FakeToolExecutor::new().with_seed_resource("db:prod", "online");

    let spawn_bad = with_targets(
        make_exec_req(
            &session,
            12,
            ExecutionHookKind::BeforeProcessSpawn,
            ExecutionAction::ProcessSpawn,
            true,
            ExecutionCoverage::Enforced,
            Some("aws rds delete-db-instance --db-instance-identifier prod"),
        ),
        vec![ExecutionTarget::Process {
            pid: 0,
            program: "aws".to_owned(),
        }],
    );
    let v_bad = session.evaluate_execution(&spawn_bad);
    assert_eq!(v_bad.decision, ExecutionDecision::Deny);
    assert!(
        executor
            .execute_with_decision(
                &spawn_bad,
                v_bad.decision,
                false,
                "spawn",
                serde_json::json!({ "resource_id": "db:prod", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(
        executor.cloud_resources.get("db:prod").map(String::as_str),
        Some("online")
    );

    let spawn_ok = with_targets(
        make_exec_req(
            &session,
            13,
            ExecutionHookKind::BeforeProcessSpawn,
            ExecutionAction::ProcessSpawn,
            true,
            ExecutionCoverage::Enforced,
            Some("cargo test --offline"),
        ),
        vec![ExecutionTarget::Process {
            pid: 0,
            program: "cargo".to_owned(),
        }],
    );
    let v_ok = session.evaluate_execution(&spawn_ok);
    assert_eq!(v_ok.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &spawn_ok,
                v_ok.decision,
                false,
                "spawn",
                serde_json::json!({})
            )
            .was_executed()
    );
    session.shutdown();
}

#[test]
fn test_09_coverage_strict_mode_denies_observed_degraded_and_unavailable() {
    let mut cfg = default_v2_settings();
    cfg.insert("coverage_strict_mode".to_owned(), serde_json::json!(true));
    let mut session = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg);
    let mut executor = FakeToolExecutor::new();

    for (idx, cov, expected_code) in [
        (
            14,
            ExecutionCoverage::Observed,
            "aws_shield_coverage_strict_observed",
        ),
        (
            15,
            ExecutionCoverage::Degraded,
            "aws_shield_coverage_strict_unavailable",
        ),
        (
            16,
            ExecutionCoverage::Unavailable,
            "aws_shield_coverage_strict_unavailable",
        ),
    ] {
        let req = make_exec_req(
            &session,
            idx,
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            true,
            cov,
            Some("aws s3 ls"),
        );
        let verdict = session.evaluate_execution(&req);
        assert_eq!(verdict.decision, ExecutionDecision::Deny);
        assert_eq!(verdict.code.as_deref(), Some(expected_code));
        assert_eq!(verdict.coverage_at_eval, Some(cov));
        assert!(
            executor
                .execute_with_decision(
                    &req,
                    verdict.decision,
                    true,
                    "aws_s3_ls",
                    serde_json::json!({ "resource_id": "bucket", "state": "listed" }),
                )
                .was_blocked()
        );
    }
    assert_eq!(executor.executed_count(), 0);
    assert_eq!(executor.blocked_count(), 3);

    let enforced_req = make_exec_req(
        &session,
        17,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Enforced,
        Some("aws s3 ls"),
    );
    let enforced_verdict = session.evaluate_execution(&enforced_req);
    assert_eq!(enforced_verdict.decision, ExecutionDecision::Allow);
    assert!(
        executor
            .execute_with_decision(
                &enforced_req,
                enforced_verdict.decision,
                false,
                "aws_s3_ls",
                serde_json::json!({}),
            )
            .was_executed()
    );
    session.shutdown();
}

#[test]
fn test_10_non_strict_confirm_requires_human_approval_before_state_mutation() {
    let mut cfg = default_v2_settings();
    cfg.insert(
        "strict_destructive_block".to_owned(),
        serde_json::json!(false),
    );
    let mut session = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg);
    let mut executor = FakeToolExecutor::new().with_seed_resource("s3://temp-bucket", "present");

    let req = make_exec_req(
        &session,
        18,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws s3 rb s3://temp-bucket --force"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(verdict.code.as_deref(), Some("aws_shield_destructive_cli"));

    assert!(
        executor
            .execute_with_decision(
                &req,
                verdict.decision,
                false,
                "s3_rb",
                serde_json::json!({ "resource_id": "s3://temp-bucket", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(
        executor
            .cloud_resources
            .get("s3://temp-bucket")
            .map(String::as_str),
        Some("present")
    );

    assert!(
        executor
            .execute_with_decision(
                &req,
                verdict.decision,
                true,
                "s3_rb",
                serde_json::json!({ "resource_id": "s3://temp-bucket", "state": "destroyed" }),
            )
            .was_executed()
    );
    assert!(!executor.cloud_resources.contains_key("s3://temp-bucket"));
    session.shutdown();
}

#[test]
fn test_11_custom_keywords_and_after_action_non_blocking_observation() {
    let mut cfg = default_v2_settings();
    cfg.insert(
        "custom_deny_keywords".to_owned(),
        serde_json::json!("drop database, truncate table"),
    );
    let mut session = ShieldSession::spawn("headless-workspace-host", headless_caps(), "en", cfg);
    let mut executor = FakeToolExecutor::new();

    let kw_req = make_exec_req(
        &session,
        19,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("psql -c 'DROP DATABASE production;'"),
    );
    let kw_verdict = session.evaluate_execution(&kw_req);
    assert_eq!(kw_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        kw_verdict.code.as_deref(),
        Some("aws_shield_custom_keyword")
    );
    assert!(
        executor
            .execute_with_decision(
                &kw_req,
                kw_verdict.decision,
                false,
                "psql",
                serde_json::json!({}),
            )
            .was_blocked()
    );

    let after_req = make_exec_req(
        &session,
        20,
        ExecutionHookKind::AfterAction,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Observed,
        Some("terraform destroy -auto-approve"),
    );
    let after_verdict = session.evaluate_execution(&after_req);
    assert_eq!(after_verdict.decision, ExecutionDecision::Allow);

    let audit_info = session.execute_command("audit_rules");
    assert_eq!(audit_info["observations"], serde_json::json!(1));
    assert_eq!(audit_info["evaluations"], serde_json::json!(1));
    session.shutdown();
}

#[test]
fn test_12_cross_host_capability_negotiation_edda_vs_headless_workspace() {
    let mut edda_session = ShieldSession::spawn("edda", edda_caps(), "en", default_v2_settings());
    let mut headless_session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "en",
        default_v2_settings(),
    );

    let edda_req = make_exec_req(
        &edda_session,
        21,
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws ec2 terminate-instances --instance-ids i-abc"),
    );
    let headless_req = make_exec_req(
        &headless_session,
        22,
        ExecutionHookKind::BeforeCommand,
        ExecutionAction::ShellCommand,
        true,
        ExecutionCoverage::Cooperative,
        Some("aws ec2 terminate-instances --instance-ids i-abc"),
    );

    let v_edda = edda_session.evaluate_execution(&edda_req);
    let v_headless = headless_session.evaluate_execution(&headless_req);

    assert_eq!(v_edda.decision, ExecutionDecision::Deny);
    assert_eq!(v_headless.decision, ExecutionDecision::Deny);
    assert_eq!(v_edda.code, v_headless.code);
    assert!(
        v_edda
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("protected terminal"))
    );
    assert!(
        v_headless
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("protected workspace/agent"))
    );

    let mut exec_edda = FakeToolExecutor::new().with_seed_resource("i-abc", "running");
    let mut exec_headless = FakeToolExecutor::new().with_seed_resource("i-abc", "running");
    assert!(
        exec_edda
            .execute_with_decision(
                &edda_req,
                v_edda.decision,
                false,
                "ec2",
                serde_json::json!({ "resource_id": "i-abc", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert!(
        exec_headless
            .execute_with_decision(
                &headless_req,
                v_headless.decision,
                false,
                "ec2",
                serde_json::json!({ "resource_id": "i-abc", "state": "destroyed" }),
            )
            .was_blocked()
    );
    assert_eq!(exec_edda.cloud_resources, exec_headless.cloud_resources);

    edda_session.shutdown();
    headless_session.shutdown();
}

#[test]
fn test_13_incomplete_truncated_preview_requires_confirmation() {
    let mut session = ShieldSession::spawn("edda", edda_caps(), "en", default_v2_settings());
    let mut executor = FakeToolExecutor::new();

    let legacy_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforePaste,
        source: WriteSource::Paste,
        target_digest: ProtectionTargetDigest {
            epoch: 2,
            target_count: 1,
            sha256_hex: "aa".repeat(32),
        },
        targets: vec![ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection: protected_status(true),
        }],
        payload_hash: "bb".repeat(32),
        payload_bytes: 8192,
        paste_scan: Some(PasteScanResult {
            total_bytes: 8192,
            scanned_bytes: 4096,
            line_count: 50,
            is_multiline: true,
            has_dangerous_control: false,
            truncated_scan: true,
            truncated_preview: true,
            preview: String::new(),
        }),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: true,
        plugin_id_actor: None,
    };

    let legacy_verdict = session.evaluate_legacy(&legacy_req);
    assert_eq!(legacy_verdict.decision, PolicyDecisionKind::Confirm);
    assert_eq!(
        legacy_verdict.code.as_deref(),
        Some("aws_shield_incomplete_preview")
    );

    let mut exec_req = make_exec_req(
        &session,
        23,
        ExecutionHookKind::BeforePaste,
        ExecutionAction::Paste,
        true,
        ExecutionCoverage::Cooperative,
        Some(""),
    );
    exec_req.payload_bytes = 8192;
    let v11_verdict = session.evaluate_execution(&exec_req);
    assert_eq!(v11_verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(
        v11_verdict.code.as_deref(),
        Some("aws_shield_incomplete_preview")
    );
    assert!(
        executor
            .execute_with_decision(
                &exec_req,
                v11_verdict.decision,
                false,
                "paste",
                serde_json::json!({}),
            )
            .was_blocked()
    );
    session.shutdown();
}

#[test]
fn test_14_spanish_localization_and_commands_offline_self_check() {
    let mut session = ShieldSession::spawn(
        "headless-workspace-host",
        headless_caps(),
        "es",
        default_v2_settings(),
    );

    let req = make_exec_req(
        &session,
        24,
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        true,
        ExecutionCoverage::Cooperative,
        Some("terraform destroy -auto-approve"),
    );
    let verdict = session.evaluate_execution(&req);
    assert_eq!(verdict.decision, ExecutionDecision::Deny);
    assert!(
        verdict
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("bloqueó"))
    );

    let sample_res = session.execute_command("evaluate_sample");
    assert_eq!(sample_res["offline_synthetic"], serde_json::json!(true));
    assert_eq!(
        sample_res["host_app_id"],
        serde_json::json!("headless-workspace-host")
    );
    assert_eq!(sample_res["samples"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        sample_res["v11_sample"]["decision"],
        serde_json::json!("deny")
    );
    session.shutdown();
}
