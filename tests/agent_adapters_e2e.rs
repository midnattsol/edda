mod support;
use support::{build_binary, exe_name, temp_dir};

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use edda::audit::{AuditConfig, AuditEventKind, AuditLog, AuditRecord};
use edda::execution::{
    CoverageRegistry, ExecutionCoordinator, ExecutionCoverage, ExecutionDecision,
    SessionCoverageSnapshot,
};
use edda::plugin_host::rpc::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentSessionParams, AgentToolCallParams, AgentToolCallResult,
};
use edda::plugin_host::{
    AdapterBridge, AdapterBridgeClient, AdapterBridgeHandler, AdapterRecord, AdapterRegistry,
    AdapterRegistryConfig, BridgePeerIdentity, ERR_INTERNAL, ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND, ExecutionCoverageParams, ExecutionCoverageResult, HostAppConfig,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE, PluginHost, PluginHostConfig, PluginKind,
    PluginState, RpcErrorObject,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn build_adapter_binary(dir_name: &str, bin_name: &str) -> PathBuf {
    let crate_dir = repo_root().join("adapters").join(dir_name);
    build_binary(&crate_dir, bin_name)
}

fn fixture_path(adapter_dir: &str, name: &str) -> PathBuf {
    repo_root()
        .join("adapters")
        .join(adapter_dir)
        .join("fixtures")
        .join(name)
}

fn fixture_str(adapter_dir: &str, name: &str) -> String {
    std::fs::read_to_string(fixture_path(adapter_dir, name)).expect("read adapter fixture")
}

struct LiveAdapterBridgeBackend {
    host_app_id: String,
    coordinator: ExecutionCoordinator,
    registry: AdapterRegistry,
    coverage_registry: CoverageRegistry,
    audit_log: AuditLog,
    deny_substrings: Mutex<Vec<String>>,
    observed_calls: Mutex<Vec<AgentObserveParams>>,
}

impl LiveAdapterBridgeBackend {
    fn new(host_cfg: &HostAppConfig) -> Self {
        let audit_log = AuditLog::open(AuditConfig::new(
            host_cfg.audit_dir(),
            host_cfg.app_id.clone(),
        ))
        .expect("open adapter bridge audit log");
        Self {
            host_app_id: host_cfg.app_id.as_str().to_owned(),
            coordinator: ExecutionCoordinator::new(),
            registry: AdapterRegistry::new(
                host_cfg.app_id.clone(),
                AdapterRegistryConfig::default(),
            ),
            coverage_registry: CoverageRegistry::new(),
            audit_log,
            deny_substrings: Mutex::new(vec![
                "terminate-instances".to_owned(),
                "terraform destroy".to_owned(),
            ]),
            observed_calls: Mutex::new(Vec::new()),
        }
    }

    fn adapter_record(&self, adapter_id: &str) -> Option<AdapterRecord> {
        self.registry.get_adapter(adapter_id)
    }

    fn observed_count(&self) -> usize {
        self.observed_calls
            .lock()
            .expect("lock observed calls")
            .len()
    }
}

impl AdapterBridgeHandler for LiveAdapterBridgeBackend {
    fn handle_bridge_request(
        &self,
        peer: &BridgePeerIdentity,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        // Every Unix bridge request must carry kernel-verified OS peer identity.
        if cfg!(unix) && (peer.os_pid.is_none() || !peer.trust.is_verified()) {
            return Err(RpcErrorObject::new(
                ERR_INVALID_PARAMS,
                "missing verified OS peer credentials",
            ));
        }

        match method {
            METHOD_AGENT_REGISTER => {
                let req: AgentRegisterParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let res = self
                    .registry
                    .register_adapter(PluginKind::Adapter, &req)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
                serde_json::to_value(res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_SESSION => {
                let req: AgentSessionParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let (res, _) = self
                    .registry
                    .handle_session(&req, &self.coverage_registry)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
                serde_json::to_value(res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_OBSERVE => {
                let req: AgentObserveParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let _ = self
                    .registry
                    .record_observation(&req.adapter_id, &req.session_id);
                self.observed_calls
                    .lock()
                    .expect("lock observed")
                    .push(req.clone());
                let mut rec =
                    AuditRecord::new(self.host_app_id.clone(), AuditEventKind::ExecutionEvaluated);
                rec.session_id = Some(req.session_id);
                rec.hook = Some(req.hook);
                rec.action = Some(req.action);
                rec.coverage = Some(req.coverage);
                rec.outcome_code = Some(req.outcome_code);
                self.audit_log.record(rec);
                serde_json::to_value(AgentObserveResult { recorded: true })
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_AUTHORIZE => {
                let req: AgentAuthorizeParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let verdict = self.coordinator.evaluate(&req.request, &[], &[], None);
                let preview = req.request.preview.as_deref().unwrap_or("");
                let blocked_kw = self
                    .deny_substrings
                    .lock()
                    .expect("lock deny keywords")
                    .iter()
                    .find(|kw| preview.contains(kw.as_str()))
                    .cloned();

                let (decision, reason, code) = if let Some(kw) = blocked_kw {
                    (
                        ExecutionDecision::Deny,
                        Some(format!("blocked destructive pattern '{kw}'")),
                        Some("adapter_policy_deny".to_owned()),
                    )
                } else if req.request.any_protected {
                    (
                        ExecutionDecision::Confirm,
                        Some("protected scope requires explicit confirmation".to_owned()),
                        Some("protected_scope_confirm".to_owned()),
                    )
                } else {
                    (
                        verdict.decision,
                        verdict.reasons.first().map(|r| r.reason.clone()),
                        verdict.reasons.first().and_then(|r| r.code.clone()),
                    )
                };

                let res = AgentAuthorizeResult {
                    decision,
                    authorized: decision == ExecutionDecision::Allow,
                    authorization_id: None,
                    reason,
                    code,
                    coverage: req.request.observed_coverage,
                };
                serde_json::to_value(res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_TOOL_CALL => {
                let req: AgentToolCallParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let blocked_kw = self
                    .deny_substrings
                    .lock()
                    .expect("lock deny keywords")
                    .iter()
                    .find(|kw| req.arguments_preview.contains(kw.as_str()))
                    .cloned();
                let (decision, allowed, reason, code) = if let Some(kw) = blocked_kw {
                    (
                        ExecutionDecision::Deny,
                        false,
                        Some(format!("blocked destructive pattern '{kw}'")),
                        Some("adapter_policy_deny".to_owned()),
                    )
                } else {
                    (ExecutionDecision::Allow, true, None, None)
                };
                serde_json::to_value(AgentToolCallResult {
                    decision,
                    allowed,
                    reason,
                    code,
                    coverage: req.coverage,
                })
                .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_EXECUTION_COVERAGE => {
                let req: ExecutionCoverageParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let snapshot = req
                    .session_id
                    .as_ref()
                    .map(|sid| self.coverage_registry.snapshot(sid))
                    .unwrap_or_else(|| {
                        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative)
                    });
                let aggregate_coverage = snapshot.minimum_coverage();
                serde_json::to_value(ExecutionCoverageResult {
                    session_id: req.session_id,
                    snapshot: Some(snapshot),
                    aggregate_coverage,
                })
                .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            other => Err(RpcErrorObject::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown bridge method '{other}'"),
            )),
        }
    }
}

fn run_bin_with_stdin(
    bin: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_payload: &str,
) -> std::process::Output {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn adapter binary");
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_payload.as_bytes())
            .expect("write adapter stdin");
    }
    child.wait_with_output().expect("wait for adapter binary")
}

#[test]
fn adapters_stage_and_negotiate_v11_in_plugin_host_with_honest_coverage() {
    let adapters = [
        (
            "claude-code",
            "edda-adapter-claude-code",
            "com.edda.adapter.claude-code",
            PluginKind::Adapter,
            "cooperative",
        ),
        (
            "codex",
            "edda-adapter-codex",
            "com.edda.adapter.codex",
            PluginKind::Adapter,
            "cooperative",
        ),
        (
            "gemini-cli",
            "edda-adapter-gemini-cli",
            "com.edda.adapter.gemini-cli",
            PluginKind::Adapter,
            "cooperative",
        ),
        (
            "reference-harness",
            "edda-adapter-harness",
            "com.edda.adapter.reference-harness",
            PluginKind::SupervisedExecutionBackend,
            "cooperative",
        ),
    ];

    let tmp = temp_dir("stage-adapters");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&plugins_dir).expect("mkdir plugins");
    std::fs::create_dir_all(&data_dir).expect("mkdir data");

    for (dir_name, bin_name, _, _, _) in &adapters {
        let built = build_adapter_binary(dir_name, bin_name);
        let staged = plugins_dir.join(dir_name);
        let staged_bin_dir = staged.join("target/debug");
        std::fs::create_dir_all(&staged_bin_dir).expect("mkdir staged bin");
        std::fs::copy(
            repo_root()
                .join("adapters")
                .join(dir_name)
                .join("plugin.toml"),
            staged.join("plugin.toml"),
        )
        .expect("copy adapter plugin.toml");
        let dest_bin = staged_bin_dir.join(exe_name(bin_name));
        std::fs::copy(&built, &dest_bin).expect("copy adapter bin");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest_bin, std::fs::Permissions::from_mode(0o755))
                .expect("chmod adapter bin");
        }
    }

    let host = PluginHost::new();
    let mut cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    };
    host.reload(cfg.clone());

    for (_, _, id, expected_kind, expected_cov) in &adapters {
        let snap_before = host.plugin_snapshot(id).expect("adapter discovered");
        assert!(matches!(snap_before.state, PluginState::PendingConsent));
        assert_eq!(snap_before.kind, *expected_kind);

        let consent = host.approve_consent(id).expect("approve adapter consent");
        cfg.enabled_plugins.insert((*id).to_owned());
        cfg.consented_plugins.insert((*id).to_owned(), consent);

        let status_res = host
            .trigger_command(id, "status", serde_json::json!({}))
            .expect("trigger adapter status command");
        assert_eq!(status_res["coverage"], *expected_cov);
        assert_eq!(status_res["nominal_coverage"], *expected_cov);
        if *expected_kind == PluginKind::Adapter {
            assert_eq!(status_res["post_tool_coverage"], "observed");
        }

        let lim_res = host
            .trigger_command(id, "limitations", serde_json::json!({}))
            .expect("trigger adapter limitations command");
        assert!(lim_res["limitations"].is_array());
    }

    // `sandbox_strict = true` alone (without OS sandbox attestation) MUST still report `cooperative`.
    let mut strict_only_settings = BTreeMap::new();
    strict_only_settings.insert(
        "com.edda.adapter.reference-harness".to_owned(),
        BTreeMap::from([("sandbox_strict".to_owned(), serde_json::json!(true))]),
    );
    cfg.plugin_settings = strict_only_settings;
    host.reload(cfg.clone());
    let harness_unattested_status = host
        .trigger_command(
            "com.edda.adapter.reference-harness",
            "status",
            serde_json::json!({}),
        )
        .expect("harness status with sandbox_strict=true without OS attestation");
    assert_eq!(harness_unattested_status["os_sandbox_enforced"], false);
    assert_eq!(harness_unattested_status["coverage"], "cooperative");

    // Only when BOTH `sandbox_strict = true` AND `os_sandbox_enforced = true` does coverage flip to `enforced`.
    let mut attested_settings = BTreeMap::new();
    attested_settings.insert(
        "com.edda.adapter.reference-harness".to_owned(),
        BTreeMap::from([
            ("sandbox_strict".to_owned(), serde_json::json!(true)),
            ("os_sandbox_enforced".to_owned(), serde_json::json!(true)),
        ]),
    );
    cfg.plugin_settings = attested_settings;
    host.reload(cfg);
    let harness_status = host
        .trigger_command(
            "com.edda.adapter.reference-harness",
            "status",
            serde_json::json!({}),
        )
        .expect("harness status with sandbox_strict=true and os_sandbox_enforced=true");
    assert_eq!(harness_status["os_sandbox_enforced"], true);
    assert_eq!(harness_status["coverage"], "enforced");

    host.shutdown_all();
}

#[path = "agent_adapters_e2e/installation.rs"]
mod installation;
