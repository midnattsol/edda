use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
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
    AdapterRegistryConfig, BridgeEndpoint, BridgePeerIdentity, ERR_INTERNAL, ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND, ExecutionCoverageParams, ExecutionCoverageResult, HostAppConfig,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE, PluginHost, PluginHostConfig, PluginKind,
    PluginState, RpcErrorObject,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-adapters-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create isolated adapters test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

fn build_adapter_binary(dir_name: &str, bin_name: &str) -> PathBuf {
    let crate_dir = repo_root().join("adapters").join(dir_name);
    let manifest_path = crate_dir.join("Cargo.toml");
    let status = Command::new("cargo")
        .args(["build", "--locked", "--offline", "--manifest-path"])
        .arg(&manifest_path)
        .status()
        .expect("run cargo build for adapter");
    assert!(
        status.success(),
        "cargo build --locked --offline failed for adapter {dir_name}"
    );
    let bin = crate_dir
        .join("target")
        .join("debug")
        .join(exe_name(bin_name));
    assert!(bin.is_file(), "missing adapter binary at {}", bin.display());
    bin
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
        #[cfg(unix)]
        if peer.os_pid.is_none() || !peer.trust.is_verified() {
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
fn real_adapter_binaries_over_authenticated_uds_bridge_and_config_installers() {
    let claude_bin = build_adapter_binary("claude-code", "edda-adapter-claude-code");
    let codex_bin = build_adapter_binary("codex", "edda-adapter-codex");
    let gemini_bin = build_adapter_binary("gemini-cli", "edda-adapter-gemini-cli");
    let harness_bin = build_adapter_binary("reference-harness", "edda-adapter-harness");

    let tmp = TempTestDir::new("live-bridge");
    let host_cfg = HostAppConfig::isolated_in(
        tmp.path(),
        "edda",
        "Edda",
        vec![
            "workspace".to_owned(),
            "agent".to_owned(),
            "terminal".to_owned(),
            "tab".to_owned(),
            "group".to_owned(),
        ],
    );
    host_cfg.ensure_dirs().expect("ensure isolated host dirs");

    let backend = Arc::new(LiveAdapterBridgeBackend::new(&host_cfg));
    let bridge = AdapterBridge::start(
        &host_cfg,
        Arc::clone(&backend) as Arc<dyn AdapterBridgeHandler>,
    )
    .expect("start authenticated AdapterBridge");

    let endpoint_str = bridge.endpoint().to_string();
    let token_str = bridge.token().to_owned();

    // 1. Verify Unix socket 0600 permissions + bad bearer token rejection.
    #[cfg(unix)]
    if let BridgeEndpoint::UnixSocket(sock_path) = bridge.endpoint() {
        use std::os::unix::fs::PermissionsExt;
        let sock_mode = std::fs::metadata(sock_path)
            .expect("stat adapter socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);
        let dir_mode = std::fs::metadata(&host_cfg.runtime_dir)
            .expect("stat runtime dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    let bad_tok_err = AdapterBridgeClient::call(
        bridge.endpoint(),
        "forged-invalid-token",
        METHOD_EXECUTION_COVERAGE,
        serde_json::json!({}),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(
        bad_tok_err
            .to_string()
            .contains("invalid adapter bearer token"),
        "unexpected error for bad token: {bad_tok_err}"
    );

    // Real adapter binary invoked with wrong token must fail closed with exit 2.
    let bad_cli = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", "wrong-token"),
        ],
        &fixture_str("claude-code", "pre_tool_use_bash_allow.json"),
    );
    assert_eq!(bad_cli.status.code(), Some(2));

    // 2. Claude Code binary E2E (allow / deny / ask / defer / PermissionRequest / PostToolUse / install / limitations).
    let allow_out = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("claude-code", "pre_tool_use_bash_allow.json"),
    );
    assert_eq!(allow_out.status.code(), Some(0));
    let allow_json: serde_json::Value =
        serde_json::from_slice(&allow_out.stdout).expect("parse claude allow json");
    assert_eq!(
        allow_json["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );

    let deny_out = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("claude-code", "pre_tool_use_bash_deny.json"),
    );
    assert_eq!(deny_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&deny_out.stderr).contains("terminate-instances"),
        "expected deny reason on stderr"
    );

    let ask_out = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
            ("EDDA_PROTECTED_SCOPE", "1"),
        ],
        &fixture_str("claude-code", "pre_tool_use_write_protected.json"),
    );
    assert_eq!(ask_out.status.code(), Some(0));
    let ask_json: serde_json::Value =
        serde_json::from_slice(&ask_out.stdout).expect("parse claude ask json");
    assert_eq!(ask_json["hookSpecificOutput"]["permissionDecision"], "ask");

    let defer_out = run_bin_with_stdin(
        &claude_bin,
        &["hook", "--defer"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
            ("EDDA_PROTECTED_SCOPE", "1"),
        ],
        &fixture_str("claude-code", "pre_tool_use_write_protected.json"),
    );
    assert_eq!(defer_out.status.code(), Some(0));
    let defer_json: serde_json::Value =
        serde_json::from_slice(&defer_out.stdout).expect("parse claude defer json");
    assert_eq!(
        defer_json["hookSpecificOutput"]["permissionDecision"],
        "defer"
    );

    // PermissionRequest with destructive fixture -> exit 2 + deny
    let perm_deny_out = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
            ("EDDA_PROTECTED_SCOPE", "1"),
        ],
        &fixture_str("claude-code", "permission_request_bash.json"),
    );
    assert_eq!(perm_deny_out.status.code(), Some(2));
    let perm_deny_json: serde_json::Value =
        serde_json::from_slice(&perm_deny_out.stdout).expect("parse permission request deny json");
    assert_eq!(
        perm_deny_json["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    assert_eq!(
        perm_deny_json["hookSpecificOutput"]["decision"]["behavior"],
        "deny"
    );

    // PermissionRequest with non-destructive command under protected scope -> exit 0 + ask
    let perm_ask_payload = fixture_str("claude-code", "permission_request_bash.json")
        .replace("terraform destroy -auto-approve", "git push origin main");
    let perm_out = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
            ("EDDA_PROTECTED_SCOPE", "1"),
        ],
        &perm_ask_payload,
    );
    assert_eq!(perm_out.status.code(), Some(0));
    let perm_json: serde_json::Value =
        serde_json::from_slice(&perm_out.stdout).expect("parse permission request json");
    assert_eq!(
        perm_json["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    assert_eq!(
        perm_json["hookSpecificOutput"]["decision"]["behavior"],
        "ask"
    );

    let post_out = run_bin_with_stdin(
        &claude_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("claude-code", "post_tool_use_bash.json"),
    );
    assert_eq!(post_out.status.code(), Some(0));

    let claude_lim = Command::new(&claude_bin)
        .arg("limitations")
        .output()
        .expect("run claude limitations");
    assert!(claude_lim.status.success());
    let claude_lim_json: serde_json::Value =
        serde_json::from_slice(&claude_lim.stdout).expect("parse claude limitations");
    assert_eq!(claude_lim_json["nominal_coverage"], "cooperative");
    assert_eq!(claude_lim_json["post_tool_coverage"], "observed");
    assert_eq!(claude_lim_json["unhooked_or_ssh_coverage"], "unknown");

    // Atomic consented install/uninstall for Claude Code settings.json in temp dir.
    let claude_settings = tmp.path().join("claude/settings.json");
    std::fs::create_dir_all(claude_settings.parent().expect("parent")).expect("mkdir claude");
    std::fs::write(
        &claude_settings,
        fixture_str("claude-code", "existing_settings.json"),
    )
    .expect("seed existing claude settings");
    let no_consent = Command::new(&claude_bin)
        .args(["install", "--config"])
        .arg(&claude_settings)
        .output()
        .expect("claude install without --yes");
    assert!(!no_consent.status.success());
    let yes_install = Command::new(&claude_bin)
        .args(["install", "--config"])
        .arg(&claude_settings)
        .args(["--yes", "--command"])
        .arg(&claude_bin)
        .output()
        .expect("claude install --yes");
    assert!(yes_install.status.success());
    let installed_claude: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&claude_settings).expect("read installed claude settings"),
    )
    .expect("parse installed claude settings");
    assert_eq!(
        installed_claude["hooks"]["PreToolUse"]
            .as_array()
            .expect("PreToolUse array")
            .len(),
        2
    );
    let yes_uninstall = Command::new(&claude_bin)
        .args(["uninstall", "--config"])
        .arg(&claude_settings)
        .arg("--yes")
        .output()
        .expect("claude uninstall --yes");
    assert!(yes_uninstall.status.success());
    let after_uninstall: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&claude_settings).expect("read uninstalled claude settings"),
    )
    .expect("parse uninstalled claude settings");
    assert_eq!(
        after_uninstall["hooks"]["PreToolUse"]
            .as_array()
            .expect("PreToolUse array")
            .len(),
        1
    );

    // 3. Codex CLI binary E2E (`app-server-bridge` JSON-RPC + `hooks.json` + atomic install/uninstall).
    let app_server_stream = format!(
        "{}\n{}\n",
        fixture_str("codex", "app_server_cmd_approval.jsonl").trim(),
        fixture_str("codex", "app_server_cmd_deny.jsonl").trim()
    );
    let codex_bridge_out = run_bin_with_stdin(
        &codex_bin,
        &["app-server-bridge"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &app_server_stream,
    );
    assert!(codex_bridge_out.status.success());
    let codex_lines: Vec<serde_json::Value> = String::from_utf8_lossy(&codex_bridge_out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse codex app-server line"))
        .collect();
    assert_eq!(codex_lines.len(), 2);
    assert_eq!(codex_lines[0]["result"]["decision"], "accept");
    assert_eq!(codex_lines[1]["result"]["decision"], "decline");

    let codex_start = run_bin_with_stdin(
        &codex_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("codex", "hook_session_start.json"),
    );
    assert_eq!(codex_start.status.code(), Some(0));

    let codex_deny = run_bin_with_stdin(
        &codex_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("codex", "hook_pre_tool_use_deny.json"),
    );
    assert_eq!(codex_deny.status.code(), Some(2));

    let codex_post = run_bin_with_stdin(
        &codex_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("codex", "hook_post_tool_use.json"),
    );
    assert_eq!(codex_post.status.code(), Some(0));

    let codex_hooks = tmp.path().join("codex/hooks.json");
    let codex_toml = tmp.path().join("codex/config.toml");
    std::fs::create_dir_all(codex_hooks.parent().expect("parent")).expect("mkdir codex");
    std::fs::write(&codex_hooks, fixture_str("codex", "existing_hooks.json"))
        .expect("seed codex hooks");
    std::fs::write(&codex_toml, fixture_str("codex", "existing_config.toml"))
        .expect("seed codex config");
    assert!(
        Command::new(&codex_bin)
            .args(["install", "--hooks-json"])
            .arg(&codex_hooks)
            .arg("--config-toml")
            .arg(&codex_toml)
            .args(["--yes", "--command"])
            .arg(&codex_bin)
            .output()
            .expect("codex install")
            .status
            .success()
    );
    assert!(
        std::fs::read_to_string(&codex_toml)
            .expect("read codex toml")
            .contains("[hooks.edda]")
    );
    assert!(
        Command::new(&codex_bin)
            .args(["uninstall", "--hooks-json"])
            .arg(&codex_hooks)
            .arg("--config-toml")
            .arg(&codex_toml)
            .arg("--yes")
            .output()
            .expect("codex uninstall")
            .status
            .success()
    );
    assert!(
        !std::fs::read_to_string(&codex_toml)
            .expect("read codex toml after uninstall")
            .contains("[hooks.edda]")
    );

    // 4. Gemini CLI binary E2E (`BeforeTool` allow/deny/ask + `AfterTool` + install/uninstall).
    let gem_allow = run_bin_with_stdin(
        &gemini_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("gemini-cli", "before_tool_allow.json"),
    );
    assert_eq!(gem_allow.status.code(), Some(0));
    let gem_allow_json: serde_json::Value =
        serde_json::from_slice(&gem_allow.stdout).expect("parse gemini allow");
    assert_eq!(gem_allow_json["decision"], "allow");

    let gem_deny = run_bin_with_stdin(
        &gemini_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("gemini-cli", "before_tool_deny.json"),
    );
    assert_eq!(gem_deny.status.code(), Some(2));
    let gem_deny_json: serde_json::Value =
        serde_json::from_slice(&gem_deny.stdout).expect("parse gemini deny");
    assert_eq!(gem_deny_json["decision"], "deny");

    let gem_ask = run_bin_with_stdin(
        &gemini_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
            ("EDDA_PROTECTED_SCOPE", "1"),
        ],
        &fixture_str("gemini-cli", "before_tool_ask.json"),
    );
    assert_eq!(gem_ask.status.code(), Some(0));
    let gem_ask_json: serde_json::Value =
        serde_json::from_slice(&gem_ask.stdout).expect("parse gemini ask");
    assert_eq!(gem_ask_json["decision"], "ask");

    let gem_after = run_bin_with_stdin(
        &gemini_bin,
        &["hook"],
        &[
            ("EDDA_ADAPTER_ENDPOINT", &endpoint_str),
            ("EDDA_ADAPTER_TOKEN", &token_str),
        ],
        &fixture_str("gemini-cli", "after_tool.json"),
    );
    assert_eq!(gem_after.status.code(), Some(0));

    let gem_settings = tmp.path().join("gemini/settings.json");
    std::fs::create_dir_all(gem_settings.parent().expect("parent")).expect("mkdir gemini");
    std::fs::write(
        &gem_settings,
        fixture_str("gemini-cli", "existing_settings.json"),
    )
    .expect("seed gemini settings");
    assert!(
        Command::new(&gemini_bin)
            .args(["install", "--config"])
            .arg(&gem_settings)
            .args(["--yes", "--command"])
            .arg(&gemini_bin)
            .output()
            .expect("gemini install")
            .status
            .success()
    );
    assert!(
        Command::new(&gemini_bin)
            .args(["uninstall", "--config"])
            .arg(&gem_settings)
            .arg("--yes")
            .output()
            .expect("gemini uninstall")
            .status
            .success()
    );
    let gem_after_uninst: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&gem_settings).expect("read gemini settings after uninstall"),
    )
    .expect("parse gemini after uninstall");
    assert_eq!(gem_after_uninst["general"]["vimMode"], true);
    assert_eq!(
        gem_after_uninst["hooks"]["BeforeTool"]
            .as_array()
            .expect("BeforeTool")
            .len(),
        1
    );

    // 5. Reference Harness binary E2E (`run-plan` over authenticated UDS bridge).
    // 5a. `--sandbox strict` WITHOUT `EDDA_OS_SANDBOX_ENFORCED=1` MUST honestly report `cooperative` (not `enforced`).
    let plan_path = fixture_path("reference-harness", "sample_plan.json");
    let harness_unattested_out = Command::new(&harness_bin)
        .args(["run-plan", "--plan"])
        .arg(&plan_path)
        .args(["--sandbox", "strict"])
        .env("EDDA_ADAPTER_ENDPOINT", &endpoint_str)
        .env("EDDA_ADAPTER_TOKEN", &token_str)
        .env_remove("EDDA_OS_SANDBOX_ENFORCED")
        .output()
        .expect("run unattested harness run-plan");
    assert!(
        harness_unattested_out.status.success(),
        "unattested harness stderr: {}",
        String::from_utf8_lossy(&harness_unattested_out.stderr)
    );
    let harness_unattested_json: serde_json::Value =
        serde_json::from_slice(&harness_unattested_out.stdout)
            .expect("parse unattested harness report");
    assert_eq!(harness_unattested_json["reported_coverage"], "cooperative");

    // 5b. With explicit OS sandbox attestation (`EDDA_OS_SANDBOX_ENFORCED=1`), `--sandbox strict` reports `enforced`.
    let harness_out = Command::new(&harness_bin)
        .args(["run-plan", "--plan"])
        .arg(&plan_path)
        .args(["--sandbox", "strict"])
        .env("EDDA_ADAPTER_ENDPOINT", &endpoint_str)
        .env("EDDA_ADAPTER_TOKEN", &token_str)
        .env("EDDA_OS_SANDBOX_ENFORCED", "1")
        .output()
        .expect("run harness run-plan");
    assert!(
        harness_out.status.success(),
        "harness stderr: {}",
        String::from_utf8_lossy(&harness_out.stderr)
    );
    let harness_json: serde_json::Value =
        serde_json::from_slice(&harness_out.stdout).expect("parse harness report");
    assert_eq!(harness_json["reported_coverage"], "enforced");
    assert!(harness_json["executed_count"].as_u64().unwrap_or(0) >= 6);
    assert!(
        backend
            .adapter_record("com.edda.adapter.reference-harness")
            .is_some()
    );
    assert!(backend.observed_count() >= 4);

    // 5c. JSON plan step claiming `"human_confirmed": true` MUST still fail closed when host bridge returns `authorized: false`.
    let spoofed_plan_path = tmp.path().join("spoofed_confirm_plan.json");
    std::fs::write(
        &spoofed_plan_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "step_id": "spoof-confirm-1",
                "hook": "before_tool_call",
                "tool_name": "deploy_prod",
                "preview": "deploy prod without bridge approval",
                "args": { "env": "prod" },
                "human_confirmed": true
            }
        ]))
        .expect("serialize spoofed plan"),
    )
    .expect("write spoofed plan");
    let spoof_out = Command::new(&harness_bin)
        .args(["run-plan", "--plan"])
        .arg(&spoofed_plan_path)
        .args(["--sandbox", "strict", "--protected"])
        .env("EDDA_ADAPTER_ENDPOINT", &endpoint_str)
        .env("EDDA_ADAPTER_TOKEN", &token_str)
        .env("EDDA_OS_SANDBOX_ENFORCED", "1")
        .output()
        .expect("run spoofed human_confirmed plan");
    assert!(
        spoof_out.status.success(),
        "spoofed plan stderr: {}",
        String::from_utf8_lossy(&spoof_out.stderr)
    );
    let spoof_json: serde_json::Value =
        serde_json::from_slice(&spoof_out.stdout).expect("parse spoofed plan report");
    assert_eq!(spoof_json["executed_count"], 0);
    assert_eq!(spoof_json["step_reports"][0]["decision"], "confirm");
    assert_eq!(spoof_json["step_reports"][0]["executed"], false);
    assert_eq!(
        spoof_json["step_reports"][0]["outcome_code"],
        "awaiting_confirmation"
    );

    bridge.shutdown();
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

    let tmp = TempTestDir::new("stage-adapters");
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
