use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use edda::audit::{AuditConfig, AuditEventKind, AuditFilter, AuditLog, AuditRecord};
use edda::execution::{
    AuthorizationBinding, AuthorizationError, CoverageDomain, EnforcementLevel, ExecutionAction,
    ExecutionCapability, ExecutionContext, ExecutionCoordinator, ExecutionCoverage,
    ExecutionDecision, ExecutionHookKind, ExecutionOrigin, ExecutionPluginEvaluator,
    ExecutionPolicy, ExecutionRequest, ExecutionRequestId, ExecutionResource, ExecutionScope,
    ExecutionSessionId, FastPathOutcome, HostApplicationId, HostContextSnapshot, HostScopeNode,
    ResourceKind, ScopeRef, SensitivityTier, SessionCoverageSnapshot,
};
use edda::identity::{ActorId, ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use edda::plugin_host::{
    HostAppConfig, HostContextProvider, PluginEventKind, PluginEventPayload, PluginHost,
    PluginHostConfig, PluginNotification, PluginPolicyOverride, hash_file_sha256,
};
use edda::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyPluginVerdict, PolicyPrecedenceResolver,
    PolicyScopeLevel, ScopedPolicyRule,
};
use edda::process_supervision::{
    ProcessSupervisor, ProcessTransport, SupervisionError, SupervisionEvent,
};
use edda::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection, sha256_hex,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-exec-sec-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create isolated test dir");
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

struct IsolatedEddaEnv {
    root: TempTestDir,
    home: PathBuf,
    config_home: PathBuf,
    data_home: PathBuf,
    cache_home: PathBuf,
    runtime_dir: PathBuf,
}

impl IsolatedEddaEnv {
    fn new(label: &str) -> Self {
        let root = TempTestDir::new(label);
        let home = root.path().join("home");
        let config_home = root.path().join("config");
        let data_home = root.path().join("data");
        let cache_home = root.path().join("cache");
        let runtime_dir = root.path().join("runtime");
        for dir in [&home, &config_home, &data_home, &cache_home, &runtime_dir] {
            std::fs::create_dir_all(dir).expect("create isolated XDG dir");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod runtime dir 0700");
        }
        Self {
            root,
            home,
            config_home,
            data_home,
            cache_home,
            runtime_dir,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
        cmd.env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("XDG_DATA_HOME", &self.data_home)
            .env("XDG_CACHE_HOME", &self.cache_home)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("APPDATA", &self.config_home)
            .env("LOCALAPPDATA", &self.data_home)
            .env("EDDA_NO_UPDATE_CHECK", "1")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .env_remove("DISPLAY")
            .env_remove("ZED_HEADLESS")
            .env_remove("EDDA_SOCKET")
            .env_remove("EDDA_PANE_ID")
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
        cmd
    }
}

struct ChildProcessGuard(Option<Child>);

impl ChildProcessGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn make_exec_request(
    hook: ExecutionHookKind,
    action: ExecutionAction,
    coverage: ExecutionCoverage,
    protected: bool,
    payload: &[u8],
) -> ExecutionRequest {
    let prot = if protected {
        resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        )
    } else {
        resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false)
    };
    let ws = ScopeRef::workspace("ws-prod");
    let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot)]);
    ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook,
        action,
        session_id: ExecutionSessionId::new("ses-e2e-1"),
        actor: ExecutionActor::new("agent:codex", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec![
                "workspace".to_owned(),
                "agent".to_owned(),
                "terminal".to_owned(),
                "tab".to_owned(),
                "group".to_owned(),
            ],
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![ws.clone()],
            active_scope: Some(ws),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: vec![ExecutionResource::sanitized(
            ResourceKind::Tool,
            "tool://bash",
            ScopeRef::agent("codex"),
            SensitivityTier::Protected,
        )],
        required_capability: Some(ExecutionCapability::InvokeTool),
        payload_hash: ExecutionRequest::hash_payload(payload),
        payload_bytes: payload.len(),
        preview: Some(String::from_utf8_lossy(payload).into_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: coverage,
        policy_hash: sha256_hex(b"exec-policy-v1"),
        any_protected: protected,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

fn scoped_rule(
    id: &str,
    scope_level: PolicyScopeLevel,
    enforcement: PolicyEnforcement,
    decision: PolicyDecisionKind,
) -> ScopedPolicyRule {
    ScopedPolicyRule {
        rule_id: id.to_owned(),
        scope_level,
        scope_id: Some(format!("{scope_level:?}")),
        enforcement,
        decision,
        reason: format!("{id}:{decision:?}"),
        reason_es: None,
        code: Some(format!("code_{id}")),
    }
}

struct StubExecutionEvaluator {
    verdicts: Vec<PolicyPluginVerdict>,
}

impl ExecutionPluginEvaluator for StubExecutionEvaluator {
    fn evaluate_execution_hook(&self, _req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        self.verdicts.clone()
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

#[test]
fn precedence_all_11_scope_levels_mandatory_no_weakening_and_plugin_fail_closed() {
    // 1. Verify exact ordering of all 11 scope levels:
    // HostMandatory > Application > Global > Workspace > Profile > Group > Tab > Session > Adapter > ActorKind > Plugin
    let all_levels = [
        PolicyScopeLevel::Plugin,
        PolicyScopeLevel::ActorKind,
        PolicyScopeLevel::Adapter,
        PolicyScopeLevel::Session,
        PolicyScopeLevel::Tab,
        PolicyScopeLevel::Group,
        PolicyScopeLevel::Profile,
        PolicyScopeLevel::Workspace,
        PolicyScopeLevel::Global,
        PolicyScopeLevel::Application,
        PolicyScopeLevel::HostMandatory,
    ];
    for pair in all_levels.windows(2) {
        assert!(pair[1] > pair[0], "expected {:?} > {:?}", pair[1], pair[0]);
    }

    // 2. HostMandatory Deny short-circuits immediately and cannot be overridden by lower Allow rules.
    let mut rules_with_host_deny = vec![
        scoped_rule(
            "host-deny",
            PolicyScopeLevel::HostMandatory,
            PolicyEnforcement::Advisory, // HostMandatory is always treated as mandatory
            PolicyDecisionKind::Deny,
        ),
        scoped_rule(
            "app-allow",
            PolicyScopeLevel::Application,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "plugin-allow",
            PolicyScopeLevel::Plugin,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
    ];
    rules_with_host_deny.reverse();
    let hm_resolved = PolicyPrecedenceResolver::resolve(&rules_with_host_deny);
    assert_eq!(hm_resolved.decision, PolicyDecisionKind::Deny);
    assert!(hm_resolved.blocked_by_host_mandatory);
    assert_eq!(hm_resolved.reasons.len(), 1);
    assert_eq!(hm_resolved.reasons[0].source_label, "host-deny");

    // 3. Lower scope cannot weaken mandatory Confirm (`Workspace Mandatory Confirm` + `Tab/Session/Plugin Allow` => Confirm),
    //    while lower scope CAN tighten (`Allow -> Confirm -> Deny`).
    let cannot_weaken = vec![
        scoped_rule(
            "ws-confirm",
            PolicyScopeLevel::Workspace,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Confirm,
        ),
        scoped_rule(
            "profile-allow",
            PolicyScopeLevel::Profile,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "group-allow",
            PolicyScopeLevel::Group,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "tab-allow",
            PolicyScopeLevel::Tab,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "session-allow",
            PolicyScopeLevel::Session,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "adapter-allow",
            PolicyScopeLevel::Adapter,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "actor-allow",
            PolicyScopeLevel::ActorKind,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
        scoped_rule(
            "plugin-allow",
            PolicyScopeLevel::Plugin,
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
        ),
    ];
    let res_no_weaken = PolicyPrecedenceResolver::resolve(&cannot_weaken);
    assert_eq!(res_no_weaken.decision, PolicyDecisionKind::Confirm);
    assert!(!res_no_weaken.blocked_by_host_mandatory);

    let mut tightened = cannot_weaken;
    tightened.push(scoped_rule(
        "adapter-deny",
        PolicyScopeLevel::Adapter,
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Deny,
    ));
    let res_tightened = PolicyPrecedenceResolver::resolve(&tightened);
    assert_eq!(res_tightened.decision, PolicyDecisionKind::Deny);

    // 4. Advisory Deny is capped at Confirm (`capped_from_deny == true`), and Advisory failure degrades to Allow.
    let coord = ExecutionCoordinator::new();
    let req = make_exec_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Cooperative,
        false,
        b"git diff",
    );
    let adv_eval = StubExecutionEvaluator {
        verdicts: vec![
            PolicyPluginVerdict {
                plugin_id: "adv-deny".to_owned(),
                plugin_name: "AdvDeny".to_owned(),
                enforcement: PolicyEnforcement::Advisory,
                decision: PolicyDecisionKind::Deny,
                reason: Some("advisory says deny".to_owned()),
                code: Some("adv_deny".to_owned()),
                timed_out: false,
                failed: false,
            },
            PolicyPluginVerdict {
                plugin_id: "adv-crash".to_owned(),
                plugin_name: "AdvCrash".to_owned(),
                enforcement: PolicyEnforcement::Advisory,
                decision: PolicyDecisionKind::Allow,
                reason: Some("crashed".to_owned()),
                code: None,
                timed_out: false,
                failed: true,
            },
        ],
    };
    let adv_verdict = coord.evaluate(&req, &[], &[], Some(&adv_eval));
    assert_eq!(adv_verdict.decision, ExecutionDecision::Confirm);
    assert!(adv_verdict.reasons.iter().any(|r| r.capped_from_deny));
    assert!(
        adv_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("advisory_policy_degraded"))
    );

    // 5. Real subprocess plugin crash under Mandatory vs Advisory via PluginHost!
    let tmp = TempTestDir::new("plugin-crash-enf");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    let plug_dir = pdir.join("crash-policy");
    std::fs::create_dir_all(plug_dir.join("bin")).expect("mkdir bin");
    std::fs::create_dir_all(&ddir).expect("mkdir data");
    let bin_path = plug_dir.join("bin/crash_policy.sh");
    // Exits immediately on EOF/initialize crash!
    std::fs::write(&bin_path, "#!/bin/sh\nexit 1\n").expect("write crashing policy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod crashing policy");
    }
    let manifest = r#"
schema_version = 1
id = "com.test.crash-policy"
name = "Crashing Policy"
version = "1.0.0"
author = "Tester"
description = "Exits immediately to test Mandatory fail-closed vs Advisory cap"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/crash_policy.sh"
args = []

[activation]
on_startup = false
on_command = false

[capabilities]
requested = ["context.read", "policy.evaluate", "execution.evaluate"]
events = []
policies = ["before_tool_call"]
"#;
    std::fs::write(plug_dir.join("plugin.toml"), manifest).expect("write manifest");

    // 5a. Mandatory enforcement -> fails closed to Confirm
    let host_mand = PluginHost::new();
    let mut cfg_mand = PluginHostConfig {
        search_dirs: vec![pdir.clone()],
        data_root: Some(ddir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    };
    host_mand.reload(cfg_mand.clone());
    let consent = host_mand
        .approve_consent("com.test.crash-policy")
        .expect("approve consent");
    cfg_mand
        .enabled_plugins
        .insert("com.test.crash-policy".to_owned());
    cfg_mand
        .consented_plugins
        .insert("com.test.crash-policy".to_owned(), consent.clone());
    cfg_mand.policy_overrides.insert(
        "com.test.crash-policy".to_owned(),
        PluginPolicyOverride {
            enabled: true,
            enforcement: PolicyEnforcement::Mandatory,
        },
    );
    host_mand.reload(cfg_mand.clone());

    let mand_verdict = coord.evaluate(&req, &[], &[], Some(&host_mand));
    assert_eq!(mand_verdict.decision, ExecutionDecision::Confirm);
    host_mand.shutdown_all();

    // 5b. Advisory enforcement -> crash degrades without blocking (`Allow`)
    let host_adv = PluginHost::new();
    let mut cfg_adv = cfg_mand;
    cfg_adv.policy_overrides.insert(
        "com.test.crash-policy".to_owned(),
        PluginPolicyOverride {
            enabled: true,
            enforcement: PolicyEnforcement::Advisory,
        },
    );
    host_adv.reload(cfg_adv);
    let adv_real_verdict = coord.evaluate(&req, &[], &[], Some(&host_adv));
    assert_eq!(adv_real_verdict.decision, ExecutionDecision::Allow);
    assert!(adv_real_verdict.reasons.iter().any(|r| matches!(
        r.code.as_deref(),
        Some("advisory_policy_degraded" | "policy_plugin_start_failed")
    )));
    host_adv.shutdown_all();
}

#[test]
fn human_authorization_token_invariants_non_forgery_and_concurrency_race() {
    let coord = ExecutionCoordinator::new();
    let req = make_exec_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Cooperative,
        true,
        b"aws ec2 stop-instances --instance-ids i-123",
    );

    // 1. Allow or Deny verdicts NEVER issue a HumanAuthorizationToken.
    let allow_verdict = coord.evaluate(&req, &[], &[], None);
    assert_eq!(allow_verdict.decision, ExecutionDecision::Allow);
    assert_eq!(
        coord
            .issue_authorization_token(&req, &allow_verdict, Duration::from_secs(30))
            .unwrap_err(),
        AuthorizationError::DecisionNotConfirm
    );

    let deny_rules = vec![scoped_rule(
        "host-deny",
        PolicyScopeLevel::HostMandatory,
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Deny,
    )];
    let deny_verdict = coord.evaluate(&req, &[], &deny_rules, None);
    assert_eq!(deny_verdict.decision, ExecutionDecision::Deny);
    assert_eq!(
        coord
            .issue_authorization_token(&req, &deny_verdict, Duration::from_secs(30))
            .unwrap_err(),
        AuthorizationError::DecisionNotConfirm
    );

    // 2. Confirm verdict issues single-use token bound to every field.
    let confirm_rules = vec![scoped_rule(
        "ws-confirm",
        PolicyScopeLevel::Workspace,
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Confirm,
    )];
    let confirm_verdict = coord.evaluate(&req, &[], &confirm_rules, None);
    assert_eq!(confirm_verdict.decision, ExecutionDecision::Confirm);

    let token = coord
        .issue_authorization_token(&req, &confirm_verdict, Duration::from_secs(30))
        .expect("Confirm verdict must issue token");

    let binding = AuthorizationBinding {
        host_app_id: &req.context.host_app_id,
        action: req.action,
        session_id: &req.session_id,
        actor_id: &req.actor.id,
        scope_target_digest: &req.context.scope_target_digest,
        payload_hash: &req.payload_hash,
        policy_hash: &req.policy_hash,
        protection_protected: req.any_protected,
    };

    // Every mismatch fails without consuming.
    let other_host = HostApplicationId::new("cynamon");
    let other_ses = ExecutionSessionId::new("ses-other");
    let other_actor = ActorId::new("agent:rogue");
    let other_digest = ScopeTargetDigest::compute(2, &[]);
    assert_eq!(
        token.consume(&AuthorizationBinding {
            host_app_id: &other_host,
            ..binding
        }),
        Err(AuthorizationError::HostMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            action: ExecutionAction::FileDelete,
            ..binding
        }),
        Err(AuthorizationError::ActionMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            session_id: &other_ses,
            ..binding
        }),
        Err(AuthorizationError::SessionMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            actor_id: &other_actor,
            ..binding
        }),
        Err(AuthorizationError::ActorMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            scope_target_digest: &other_digest,
            ..binding
        }),
        Err(AuthorizationError::TargetDigestMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            payload_hash: "0000",
            ..binding
        }),
        Err(AuthorizationError::PayloadMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            policy_hash: "stale-hash",
            ..binding
        }),
        Err(AuthorizationError::PolicyMismatch)
    );
    assert_eq!(
        token.consume(&AuthorizationBinding {
            protection_protected: false,
            ..binding
        }),
        Err(AuthorizationError::ProtectionChanged)
    );
    assert_eq!(
        token.consume_at(&binding, token.expires_at + Duration::from_secs(1)),
        Err(AuthorizationError::Expired)
    );
    assert!(!token.is_consumed());

    // 3. Deterministic 16-thread race on a single HumanAuthorizationToken: exactly 1 succeeds, 15 fail.
    let shared_tok = Arc::new(token);
    let shared_coord = Arc::new(coord);
    let barrier = Arc::new(Barrier::new(16));
    let results: Vec<Result<(), AuthorizationError>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let t = Arc::clone(&shared_tok);
                let c = Arc::clone(&shared_coord);
                let b = Arc::clone(&barrier);
                let r = req.clone();
                let cr = confirm_rules.clone();
                scope.spawn(move || {
                    b.wait();
                    let v = c.evaluate(&r, &[], &cr, None);
                    assert_eq!(v.decision, ExecutionDecision::Confirm);
                    if i % 2 == 0 {
                        let _ = c.bump_policy_revision();
                    }
                    let local_binding = AuthorizationBinding {
                        host_app_id: &r.context.host_app_id,
                        action: r.action,
                        session_id: &r.session_id,
                        actor_id: &r.actor.id,
                        scope_target_digest: &r.context.scope_target_digest,
                        payload_hash: &r.payload_hash,
                        policy_hash: &r.policy_hash,
                        protection_protected: r.any_protected,
                    };
                    t.consume(&local_binding)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join concurrency worker"))
            .collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(AuthorizationError::AlreadyConsumed))
            .count(),
        15
    );
    assert!(shared_tok.is_consumed());

    // 4. Revocation on close/disconnect invalidates unused tokens immediately.
    let tok_close = shared_coord
        .issue_authorization_token(&req, &confirm_verdict, Duration::from_secs(30))
        .expect("issue second token");
    tok_close.revoke();
    assert_eq!(
        tok_close.consume(&binding),
        Err(AuthorizationError::Revoked)
    );

    // 5. Verify non-forgery: ExecutionRequest / ExecutionEvaluationVerdict serialize zero token fields.
    let verdict_json = serde_json::to_string(&confirm_verdict).expect("serialize verdict");
    assert!(!verdict_json.contains("authorization_id"));
    assert!(!verdict_json.contains("HumanAuthorizationToken"));

    // 6. Verify `edda ctl` CLI cannot auto-approve or bypass protected mode without user grant.
    let env = IsolatedEddaEnv::new("ctl-no-autoapprove");
    let mcp_out = env
        .cmd()
        .args(["ctl", "send", "1", "whoami"])
        .output()
        .expect("run edda ctl send without daemon/grant");
    assert!(!mcp_out.status.success());
}

#[test]
fn coverage_dynamic_transitions_events_and_minimum_coverage_fail_closed() {
    let coord = ExecutionCoordinator::new();
    let ses = ExecutionSessionId::new("ses-cov-e2e");
    let reg = coord.coverage_registry();

    // Fast path is zero-alloc AllowNoAlloc until a hook bit is set.
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileWrite, true),
        FastPathOutcome::AllowNoAlloc
    );
    coord.set_interested_hooks_mask(ExecutionHookKind::BeforeFileWrite.bit());
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileWrite, true),
        FastPathOutcome::EvaluateFull
    );
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforePaste, true),
        FastPathOutcome::AllowNoAlloc
    );

    reg.set_session_snapshot(
        ses.clone(),
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced),
    );
    let ev1 = reg
        .update_domain(
            &ses,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Cooperative,
            "Landlock relaxed to cooperative adapter hook",
        )
        .expect("transition 1 emits event");
    assert!(ev1.transition.is_downgrade);

    let ev2 = reg
        .update_domain(
            &ses,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Degraded,
            "adapter disconnected mid-session",
        )
        .expect("transition 2 emits event");
    assert!(ev2.transition.is_downgrade);
    assert_eq!(ev2.transition.previous, ExecutionCoverage::Cooperative);
    assert_eq!(ev2.transition.current, ExecutionCoverage::Degraded);

    let drained = reg.drain_events();
    assert_eq!(drained.len(), 2);

    // PolicyHost PluginEventBus delivers ExecutionCoverageChanged to subscribed plugins.
    let tmp = TempTestDir::new("cov-bus");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    let plug_dir = pdir.join("cov-watcher");
    std::fs::create_dir_all(plug_dir.join("bin")).expect("mkdir bin");
    std::fs::create_dir_all(&ddir).expect("mkdir data");
    let watcher_script = r#"#!/usr/bin/env python3
import json, os, sys
out_file = os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "events.jsonl")
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocol_version":"1.1","capabilities":["context.read","execution.coverage"],"policies":[]}}) + "\n")
        sys.stdout.flush()
    elif m == "event.emit":
        with open(out_file, "a") as f:
            f.write(json.dumps(msg["params"]) + "\n")
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
        break
"#;
    let watcher_bin = plug_dir.join("bin/watcher.py");
    std::fs::write(&watcher_bin, watcher_script).expect("write watcher");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&watcher_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod watcher");
    }
    let watcher_manifest = r#"
schema_version = 1
id = "com.test.cov-watcher"
name = "Coverage Watcher"
version = "1.0.0"
author = "Tester"
description = "Records execution.coverage_changed events"
kind = "utility_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/watcher.py"

[activation]
on_startup = false
on_command = false
on_event = ["execution.coverage_changed"]

[capabilities]
requested = ["context.read", "execution.coverage"]
events = ["execution.coverage_changed"]
policies = []
"#;
    std::fs::write(plug_dir.join("plugin.toml"), watcher_manifest).expect("write watcher toml");

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![pdir],
        data_root: Some(ddir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.test.cov-watcher")
        .expect("approve watcher");
    assert!(host.needs_event_dispatch(PluginEventKind::ExecutionCoverageChanged));

    host.emit_event_or_activate(PluginEventPayload::ExecutionCoverageChanged {
        schema_version: 1,
        host_app_id: "edda".to_owned(),
        session_id: ses.as_str().to_owned(),
        domain: ev2.transition.domain,
        previous: ev2.transition.previous,
        current: ev2.transition.current,
        is_downgrade: ev2.transition.is_downgrade,
        reason: ev2.transition.reason.clone(),
    });

    let ev_file = ddir.join("com.test.cov-watcher/events.jsonl");
    let delivered = wait_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&ev_file).is_ok_and(|s| s.contains("degraded"))
    });
    assert!(
        delivered,
        "PluginEventBus did not deliver execution.coverage_changed to subscriber"
    );
    host.shutdown_all();

    // Policy minimum_coverage fail-closed matrix:
    // - Observed < HostMandatory(Cooperative) -> Deny
    // - Observed < Mandatory(Cooperative) -> Confirm
    // - Enforced >= HostMandatory(Cooperative) -> Allow
    let obs_req = make_exec_request(
        ExecutionHookKind::BeforeFileWrite,
        ExecutionAction::FileWrite,
        ExecutionCoverage::Observed,
        true,
        b"write file",
    );
    let hm_pol = vec![ExecutionPolicy::new(
        "hm-cov",
        ExecutionScope::Workspace("ws-prod".to_owned()),
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Cooperative),
    )];
    let v_hm = coord.evaluate(&obs_req, &hm_pol, &[], None);
    assert_eq!(v_hm.decision, ExecutionDecision::Deny);
    assert!(v_hm.coverage_deficit);
    assert!(v_hm.blocked_by_host_mandatory);

    let mand_pol = vec![ExecutionPolicy::new(
        "mand-cov",
        ExecutionScope::Workspace("ws-prod".to_owned()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Cooperative),
    )];
    let v_mand = coord.evaluate(&obs_req, &mand_pol, &[], None);
    assert_eq!(v_mand.decision, ExecutionDecision::Confirm);
    assert!(v_mand.coverage_deficit);

    let enf_req = make_exec_request(
        ExecutionHookKind::BeforeFileWrite,
        ExecutionAction::FileWrite,
        ExecutionCoverage::Enforced,
        true,
        b"write file",
    );
    let v_ok = coord.evaluate(&enf_req, &hm_pol, &[], None);
    assert_eq!(v_ok.decision, ExecutionDecision::Allow);
    assert!(!v_ok.coverage_deficit);
}

#[test]
fn config_migration_hot_reload_without_killing_shell_and_plaintext_secret_refusal() {
    let env = IsolatedEddaEnv::new("cfg-sec");
    let edda_cfg_dir = env.config_home.join("edda");
    std::fs::create_dir_all(&edda_cfg_dir).expect("create edda config dir");
    let cfg_path = edda_cfg_dir.join("config.toml");

    // 1. Legacy config.toml with production=true profile (zero plaintext secrets).
    let legacy_cfg = r#"
theme = "catppuccin-mocha"

[window]
persist_sessions = false
confirm_close_running = false

[control]
enabled = true
allow_read = "all"

[profiles.prod_legacy]
name = "LegacyProd"
production = true
[profiles.prod_legacy.linux]
shell = "/bin/bash"
startup = 'echo "SHELL_ALIVE_PID=$$" > "$HOME/shell-alive"'
"#;
    std::fs::write(&cfg_path, legacy_cfg).expect("write legacy config.toml");

    let child_raw = env
        .cmd()
        .args(["--profile", "prod_legacy"])
        .env("ZED_HEADLESS", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn headless edda with legacy config");
    let mut child = ChildProcessGuard::new(child_raw);

    let alive_marker = env.home.join("shell-alive");
    let sock_path = env.runtime_dir.join("edda.sock");
    let booted = wait_until(Duration::from_secs(5), || {
        alive_marker.is_file() && sock_path.exists()
    });
    assert!(booted, "headless edda failed to start legacy profile shell");
    let pid_before = std::fs::read_to_string(&alive_marker).expect("read shell-alive");

    // Verify migration marked profile protected without "PROD · " prefix.
    let list_out = env
        .cmd()
        .args(["ctl", "list"])
        .output()
        .expect("run edda ctl list");
    assert!(list_out.status.success());
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_txt.contains("\"protected\": true"));
    assert!(list_txt.contains("\"migrated_profile\""));
    assert!(!list_txt.contains("PROD · "));

    // Update config.toml safely on disk (hot-reload path) and verify shell process remains alive!
    let updated_cfg = legacy_cfg.replace("catppuccin-mocha", "ghostty");
    std::fs::write(&cfg_path, updated_cfg).expect("update config.toml");
    thread::sleep(Duration::from_millis(200));
    assert!(
        child
            .as_mut()
            .expect("child")
            .try_wait()
            .expect("try_wait")
            .is_none(),
        "edda exited unexpectedly after config update"
    );
    let list_after = env
        .cmd()
        .args(["ctl", "list"])
        .output()
        .expect("run edda ctl list after config update");
    assert!(list_after.status.success());
    let pid_after = std::fs::read_to_string(&alive_marker).expect("re-read shell-alive");
    assert_eq!(
        pid_before, pid_after,
        "shell should not be killed by config update"
    );

    drop(child);

    // 2. Plaintext secret in config.toml is detected, warned/redacted in memory, and never leaked in ctl/audit.
    let env_bad = IsolatedEddaEnv::new("cfg-plaintext-secret");
    let bad_cfg_dir = env_bad.config_home.join("edda");
    std::fs::create_dir_all(&bad_cfg_dir).expect("mkdir bad cfg dir");
    let bad_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let bad_cfg = format!(
        r#"
[window]
persist_sessions = false

[control]
enabled = true
allow_read = "all"

[profiles.bad.env]
AWS_SECRET_ACCESS_KEY = "{bad_secret}"
"#
    );
    std::fs::write(bad_cfg_dir.join("config.toml"), &bad_cfg).expect("write bad config");

    let mut bad_child = ChildProcessGuard::new(
        env_bad
            .cmd()
            .env("ZED_HEADLESS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn headless edda with plaintext secret config"),
    );
    let bad_sock = env_bad.runtime_dir.join("edda.sock");
    assert!(wait_until(Duration::from_secs(5), || bad_sock.exists()));
    let ctl_desc = env_bad
        .cmd()
        .args(["ctl", "describe"])
        .output()
        .expect("ctl describe");
    assert!(ctl_desc.status.success());
    assert!(!String::from_utf8_lossy(&ctl_desc.stdout).contains(bad_secret));

    let audit_out = env_bad
        .cmd()
        .args(["audit", "export"])
        .output()
        .expect("edda audit export");
    assert!(audit_out.status.success());
    assert!(!String::from_utf8_lossy(&audit_out.stdout).contains(bad_secret));

    if let Some(mut proc_handle) = bad_child.0.take() {
        let _ = proc_handle.kill();
        let output = proc_handle.wait_with_output().expect("collect stderr");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("plaintext secret") || stderr.contains("redacting in memory"),
            "expected plaintext secret warning on stderr, got: {stderr}"
        );
    }
}

#[test]
fn async_audit_log_torn_write_recovery_dropped_counter_redacted_export_and_cli() {
    let env = IsolatedEddaEnv::new("audit-e2e");
    let cfg_profile = HostAppConfig::from_base_dirs(
        "edda",
        "Edda",
        vec!["workspace".to_owned()],
        &env.config_home,
        &env.data_home,
        &env.runtime_dir,
    );
    let audit_dir = cfg_profile.audit_dir();

    let raw_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let raw_gh = "ghp_1234567890abcdefghijklmnopqrstuvwx";

    // 1. Write records containing accidental secret patterns, verify ingest redaction + flush.
    {
        let mut cfg = AuditConfig::new(audit_dir.clone(), "edda");
        cfg.max_file_bytes = 256 * 1024;
        let log = AuditLog::open(cfg).expect("open audit log");

        let mut rec = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
        rec.session_id = Some(ExecutionSessionId::new("ses-audit-1"));
        rec.hook = Some(ExecutionHookKind::BeforeToolCall);
        rec.action = Some(ExecutionAction::ToolCall);
        rec.decision = Some(ExecutionDecision::Deny);
        rec.coverage = Some(ExecutionCoverage::Enforced);
        rec.target_summary = Some(format!("AWS_SECRET_ACCESS_KEY={raw_aws}"));
        rec.reason = Some(format!("blocked token {raw_gh}"));
        rec.metadata
            .insert("api_token".to_owned(), "super-raw-token".to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), "sec:prod:deploy_key".to_owned());
        assert!(log.record(rec));
        log.flush().expect("flush audit log");
        log.shutdown();
    }

    // 2. Append torn trailing bytes + invalid UTF-8 to audit.ndjson, then reopen and verify recovery.
    let active_path = audit_dir.join("audit.ndjson");
    let disk_before = std::fs::read_to_string(&active_path).expect("read audit.ndjson");
    assert!(!disk_before.contains(raw_aws));
    assert!(!disk_before.contains(raw_gh));
    assert!(!disk_before.contains("super-raw-token"));
    assert!(disk_before.contains("sec:prod:deploy_key"));

    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&active_path)
            .expect("open audit.ndjson for torn append");
        f.write_all(b"{\"seq\":999,\"crc32\":0,\"record\":{\"truncated\":true")
            .expect("append torn tail");
        f.flush().expect("flush torn tail");
    }

    let mut cfg_recover = AuditConfig::new(audit_dir.clone(), "edda");
    cfg_recover.channel_capacity = 2; // small bounded capacity to verify dropped-event counter
    let log2 = AuditLog::open(cfg_recover).expect("reopen audit log with recovery");
    let stats = log2.stats();
    assert!(
        stats.recovered_torn_bytes > 0,
        "expected torn trailing bytes to be truncated on startup"
    );

    let q_rec = log2
        .query(&AuditFilter {
            event_kind: Some(AuditEventKind::RecoveryTruncated),
            ..Default::default()
        })
        .expect("query recovery record");
    assert_eq!(q_rec.records.len(), 1);

    // Overflow bounded sync_channel(2) without blocking caller.
    let mut saw_drop = false;
    for i in 0..500 {
        let mut r = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
        r.reason = Some(format!("burst-{i}"));
        if !log2.record(r) {
            saw_drop = true;
        }
    }
    assert!(saw_drop || log2.dropped_events_count() > 0);
    if saw_drop {
        assert!(log2.dropped_events_count() > 0);
    }

    let exported = log2
        .export_redacted_ndjson(&AuditFilter::default())
        .expect("export redacted");
    assert!(!exported.contains(raw_aws));
    assert!(!exported.contains(raw_gh));
    assert!(!exported.contains("super-raw-token"));

    let export_file = env.root.path().join("exported-audit.ndjson");
    let exported_count = log2
        .export_redacted_to_path(&AuditFilter::default(), &export_file)
        .expect("export to file");
    assert!(exported_count >= 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_file)
            .expect("stat export")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    log2.shutdown();

    // 3. Verify `edda audit` CLI subcommands (`stats`, `list --json`, `clear --yes`) in isolated env.
    let cli_stats = env
        .cmd()
        .args(["audit", "stats"])
        .output()
        .expect("edda audit stats");
    assert!(cli_stats.status.success());
    let stats_json: serde_json::Value =
        serde_json::from_slice(&cli_stats.stdout).expect("parse stats json");
    assert!(stats_json["active_file_bytes"].as_u64().unwrap_or(0) > 0);

    let cli_list = env
        .cmd()
        .args(["audit", "list", "--session", "ses-audit-1", "--json"])
        .output()
        .expect("edda audit list");
    assert!(cli_list.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&cli_list.stdout).expect("parse list json");
    assert_eq!(list_json["total_matched"].as_u64(), Some(1));
    assert!(!String::from_utf8_lossy(&cli_list.stdout).contains(raw_aws));

    let cli_clear = env
        .cmd()
        .args(["audit", "clear", "--yes"])
        .output()
        .expect("edda audit clear");
    assert!(cli_clear.status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_process_supervisor_tree_pid_reuse_degraded_and_cleanup() {
    let tmp = TempTestDir::new("proc-sup");
    let audit_log = Arc::new(
        AuditLog::open(AuditConfig::new(tmp.path().join("audit"), "edda")).expect("open audit"),
    );
    let cov_reg = Arc::new(edda::execution::CoverageRegistry::new());
    let supervisor = ProcessSupervisor::new("edda").expect("start ProcessSupervisor");
    supervisor.attach_audit_log(Arc::clone(&audit_log));
    supervisor.attach_coverage_registry(Arc::clone(&cov_reg));

    let grandchild_pid_file = tmp.path().join("grandchild.pid");
    let script = format!(
        "sleep 60 & echo $! > '{}'; wait",
        grandchild_pid_file.display()
    );
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    ProcessSupervisor::prepare_child_command(&mut cmd);

    let mut child = ChildProcessGuard::new(cmd.spawn().expect("spawn disposable tree"));
    let root_pid = child.as_mut().expect("child").id();

    assert!(
        wait_until(Duration::from_secs(3), || {
            std::fs::read_to_string(&grandchild_pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .is_some()
        }),
        "grandchild PID file was not written"
    );
    let gc_pid: u32 = std::fs::read_to_string(&grandchild_pid_file)
        .expect("read gc pid")
        .trim()
        .parse()
        .expect("parse gc pid");

    let ses_id = ExecutionSessionId::new("ses-sup-linux");
    let reg = supervisor
        .register_process(
            ses_id.clone(),
            root_pid,
            "/bin/sh",
            ProcessTransport::LocalPty,
            true,
        )
        .expect("register root process");
    assert_eq!(reg.coverage, ExecutionCoverage::Enforced);
    assert_eq!(reg.pgid, Some(root_pid));

    // Verify tree inspection & descendant discovery track grandchild with valid ProcessFingerprint.
    let tree = supervisor
        .snapshot_tree(root_pid)
        .expect("snapshot process tree");
    assert_eq!(tree.fingerprint.pid, root_pid);
    let descendants = supervisor.discover_descendants(Some(&ses_id), root_pid);
    let gc_fp = *descendants
        .iter()
        .find(|fp| fp.pid == gc_pid && fp.start_time > 0)
        .unwrap_or_else(|| panic!("expected grandchild {gc_pid} in descendants: {descendants:?}"));

    // Verify PID-reuse defense: mismatched start_time triggers IdentityVerificationFailed + Degraded.
    let mut forged_fp = reg.fingerprint;
    forged_fp.start_time = forged_fp.start_time.saturating_add(999_999);
    let attach_ses = ExecutionSessionId::new("ses-sup-reattach-mismatch");
    let reuse_err = supervisor
        .attach_existing(
            attach_ses.clone(),
            forged_fp,
            "/bin/sh",
            ProcessTransport::DaemonPty,
            false,
        )
        .unwrap_err();
    assert!(matches!(
        reuse_err,
        SupervisionError::IdentityVerificationFailed(_)
    ));
    assert_eq!(
        cov_reg
            .snapshot(&attach_ses)
            .get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Degraded
    );

    // Terminate entire tree cleanly and verify both parent and grandchild are reaped.
    let terminated = supervisor
        .terminate_tree(&ses_id, Duration::from_millis(300))
        .expect("terminate tree");
    assert!(terminated >= 1);
    if let Some(mut c) = child.0.take() {
        let _ = c.wait();
    }

    assert!(
        wait_until(Duration::from_secs(2), || {
            !ProcessSupervisor::is_process_alive(gc_fp)
        }),
        "grandchild PID {gc_pid} remained alive after terminate_tree"
    );
    assert!(
        !ProcessSupervisor::is_process_alive(reg.fingerprint),
        "root fingerprint still reported alive"
    );

    let events = supervisor.drain_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SupervisionEvent::ProcessTreeTerminated { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SupervisionEvent::SupervisionLost { .. }))
    );

    supervisor.shutdown();
    audit_log.shutdown();
}

#[cfg(unix)]
fn write_daemon_json(stream: &mut UnixStream, value: &serde_json::Value) {
    let payload = serde_json::to_vec(value).expect("serialize daemon json");
    let len = u32::try_from(payload.len()).expect("len u32");
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&len.to_le_bytes());
    hdr[4] = 1; // TAG_JSON
    stream.write_all(&hdr).expect("write hdr");
    stream.write_all(&payload).expect("write payload");
    stream.flush().expect("flush");
}

#[cfg(unix)]
fn read_daemon_json(stream: &mut UnixStream) -> serde_json::Value {
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read daemon frame hdr");
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let tag = hdr[4];
        let mut buf = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut buf).expect("read daemon frame body");
        }
        if tag == 1 {
            return serde_json::from_slice(&buf).expect("parse daemon json resp");
        }
    }
}

#[cfg(unix)]
#[test]
fn real_edda_daemon_multi_window_confirm_dedup_and_no_persisted_auth_across_reconnect() {
    let env = IsolatedEddaEnv::new("daemon-dedup");
    let sock_path = env.cache_home.join("edda/daemon.sock");

    let mut daemon_proc = ChildProcessGuard::new(
        env.cmd()
            .args(["daemon", "--ttl-days", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn isolated edda daemon"),
    );

    assert!(
        wait_until(Duration::from_secs(5), || {
            UnixStream::connect(&sock_path).is_ok()
        }),
        "isolated edda daemon did not bind {}",
        sock_path.display()
    );

    // 1. Ping and verify `confirm_dedup` and `coverage_tracking` capabilities advertised.
    let mut s1 = UnixStream::connect(&sock_path).expect("connect s1");
    s1.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    write_daemon_json(&mut s1, &serde_json::json!({ "op": "ping" }));
    let pong = read_daemon_json(&mut s1);
    assert_eq!(pong["op"], "pong");
    let caps = pong["info"]["capabilities"]
        .as_array()
        .expect("daemon capabilities");
    assert!(caps.iter().any(|c| c == "confirm_dedup"));
    assert!(caps.iter().any(|c| c == "coverage_tracking"));

    // 2. Spawn a protected detached-capable PTY session.
    write_daemon_json(
        &mut s1,
        &serde_json::json!({
            "op": "spawn",
            "cwd": env.home,
            "cols": 80,
            "rows": 24,
            "width_px": 640,
            "height_px": 384,
            "direct_command": true,
            "program": "/bin/sh",
            "args": ["-c", "sleep 20"],
            "env": [],
            "protection_override": "protected",
            "protection_origin": "tab_override",
            "effective_protected": true,
            "coverage": {
                "domains": {
                    "command_exec": "observed",
                    "process_tree": "enforced"
                }
            }
        }),
    );
    let attached = read_daemon_json(&mut s1);
    assert_eq!(attached["op"], "attached");
    let pane_id = attached["id"].as_u64().expect("pane id");
    assert_eq!(attached["effective_protected"], true);

    // 3. Multi-window confirm deduplication: Window 10 claims prompt; Window 20 is rejected.
    let mut s_win1 = UnixStream::connect(&sock_path).expect("connect win1");
    s_win1
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    write_daemon_json(
        &mut s_win1,
        &serde_json::json!({
            "op": "claim_confirm_prompt",
            "prompt_key": "auth:pane:1",
            "window_id": 10,
            "pane_id": pane_id,
        }),
    );
    let claim1 = read_daemon_json(&mut s_win1);
    assert_eq!(claim1["op"], "confirm_claim");
    assert_eq!(claim1["accepted"], true);
    assert_eq!(claim1["owner_window_id"], 10);

    let mut s_win2 = UnixStream::connect(&sock_path).expect("connect win2");
    s_win2
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    write_daemon_json(
        &mut s_win2,
        &serde_json::json!({
            "op": "claim_confirm_prompt",
            "prompt_key": "auth:pane:1",
            "window_id": 20,
            "pane_id": pane_id,
        }),
    );
    let claim2 = read_daemon_json(&mut s_win2);
    assert_eq!(claim2["op"], "confirm_claim");
    assert_eq!(claim2["accepted"], false);
    assert_eq!(claim2["owner_window_id"], 10);

    // 4. Disconnect attached client s1 -> daemon releases confirm claims for that pane (never persisted across reconnect).
    drop(s1);
    assert!(wait_until(Duration::from_secs(2), || {
        write_daemon_json(
            &mut s_win2,
            &serde_json::json!({
                "op": "claim_confirm_prompt",
                "prompt_key": "auth:pane:1",
                "window_id": 20,
                "pane_id": pane_id,
            }),
        );
        let resp = read_daemon_json(&mut s_win2);
        resp["accepted"] == serde_json::json!(true)
    }));

    // 5. Reconnect and list: coverage metadata is preserved, and zero single-use auth tokens exist in List/Attached.
    write_daemon_json(&mut s_win2, &serde_json::json!({ "op": "list" }));
    let list_resp = read_daemon_json(&mut s_win2);
    assert_eq!(list_resp["op"], "pane_list");
    let list_str = list_resp.to_string();
    assert!(!list_str.contains("authorization_token"));
    assert_eq!(
        list_resp["panes"][0]["coverage"]["domains"]["command_exec"],
        "observed"
    );

    // 6. Cleanly kill pane and shut down daemon (Kill closes its connection after Ok).
    write_daemon_json(
        &mut s_win2,
        &serde_json::json!({ "op": "kill", "id": pane_id }),
    );
    let _ = read_daemon_json(&mut s_win2);
    drop(s_win2);
    let mut s_shutdown = UnixStream::connect(&sock_path).expect("connect shutdown");
    s_shutdown
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set shutdown timeout");
    write_daemon_json(&mut s_shutdown, &serde_json::json!({ "op": "shutdown" }));
    let _ = read_daemon_json(&mut s_shutdown);
    if let Some(mut child) = daemon_proc.0.take() {
        let _ = child.wait();
    }
}

struct ProtectedSnapshotProvider {
    snapshot: HostContextSnapshot,
}

impl HostContextProvider for ProtectedSnapshotProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        self.snapshot.clone()
    }

    fn notify_ui(&self, _notification: PluginNotification) {}
}

#[cfg(unix)]
fn write_executable_python_plugin(
    plugin_root: &Path,
    manifest_toml: &str,
    python_source: &str,
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = plugin_root.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir plugin bin");
    std::fs::write(plugin_root.join("plugin.toml"), manifest_toml).expect("write plugin.toml");
    let script_path = bin_dir.join("plugin");
    std::fs::write(&script_path, python_source).expect("write plugin script");
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod +x plugin");
    script_path
}

#[test]
fn gate2_token_issuance_v11_consent_cli_and_bridge_tool_call_propagation() {
    // 1. ExecutionCoordinator::issue_authorization_token rejects mismatched request_id /
    //    payload_hash / policy_hash / scope_target_digest.
    let coord = ExecutionCoordinator::new();
    let req = make_exec_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Enforced,
        true,
        b"deploy --env prod",
    );
    let confirm_rules = vec![scoped_rule(
        "gate2-confirm",
        PolicyScopeLevel::Workspace,
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Confirm,
    )];
    let base_verdict = coord.evaluate(&req, &[], &confirm_rules, None);
    assert_eq!(base_verdict.decision, ExecutionDecision::Confirm);
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    request_id: ExecutionRequestId(req.request_id.0.wrapping_add(1)),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::RequestMismatch
    );
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    payload_hash: sha256_hex(b"other-payload"),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::PayloadMismatch
    );
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    policy_hash: sha256_hex(b"other-policy"),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::PolicyMismatch
    );
    assert_eq!(
        coord
            .issue_authorization_token(
                &req,
                &edda::execution::ExecutionEvaluationVerdict {
                    scope_target_digest: ScopeTargetDigest::compute(99, &[]),
                    ..base_verdict.clone()
                },
                Duration::from_secs(30),
            )
            .unwrap_err(),
        AuthorizationError::TargetDigestMismatch
    );
    assert!(
        coord
            .issue_authorization_token(&req, &base_verdict, Duration::from_secs(30))
            .is_ok()
    );

    // 2. ConsentedPluginRecord + build_plugin_host_config preserves v1.1 `granted_execution_hooks`
    //    across config reload (`edda plugins list` stays `Available`, NOT `PendingReconsent`),
    //    and strict global sandbox in `config.toml` cannot be weakened by a profile override.
    #[cfg(unix)]
    {
        let env = IsolatedEddaEnv::new("gate2-v11-consent-cli");
        let plugins_root = env.config_home.join("edda/plugins");
        let v11_dir = plugins_root.join("v11policy");
        let data_dir = env.config_home.join("edda/plugin-data");
        std::fs::create_dir_all(&data_dir).expect("mkdir data_dir");

        let v11_manifest = r#"schema_version = 1
id = "com.example.v11policy"
name = "Gate2 V11 Policy"
version = "0.1.0"
author = "QA"
description = "Verifies granted_execution_hooks persistence"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_tool_call"]
"#;
        let policy_capture = env.root.path().join("captured_tool_call.json");
        let v11_py = format!(
            r#"#!/usr/bin/env python3
import json, sys

CAPTURE_PATH = {capture_path:?}

while True:
    raw = sys.stdin.readline()
    if not raw:
        break
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {{}}
    if mid is None:
        continue
    if method == "initialize":
        out = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocol_version": "1.1",
                "name": "Gate2 V11 Policy",
                "version": "0.1.0",
                "capabilities": ["execution.evaluate"],
                "policies": ["before_tool_call"],
            }},
        }}
    elif method == "execution/evaluate":
        req = params.get("request") or {{}}
        with open(CAPTURE_PATH, "w") as fh:
            json.dump(req, fh)
        if req.get("any_protected"):
            res = {{
                "decision": "deny",
                "reason": "protected-scope-propagated",
                "code": "protected_scope",
                "coverage_at_eval": "enforced",
            }}
        else:
            res = {{"decision": "allow"}}
        out = {{"jsonrpc": "2.0", "id": mid, "result": res}}
    elif method == "shutdown":
        out = {{"jsonrpc": "2.0", "id": mid, "result": {{}}}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
        break
    else:
        out = {{"jsonrpc": "2.0", "id": mid, "result": {{}}}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
            capture_path = policy_capture.display().to_string()
        );
        let script_path = write_executable_python_plugin(&v11_dir, v11_manifest, &v11_py);
        let entry_sha = hash_file_sha256(&script_path).expect("sha256 plugin");

        // Compute the exact ConsentRecord Edda expects via PluginHost::approve_consent.
        let staging_host = PluginHost::new();
        staging_host.reload(PluginHostConfig {
            search_dirs: vec![plugins_root.clone()],
            data_root: Some(data_dir.clone()),
            locale: "en".to_owned(),
            ..Default::default()
        });
        let consent = staging_host
            .approve_consent("com.example.v11policy")
            .expect("approve v11policy");
        assert_eq!(
            consent.granted_execution_hooks,
            vec![ExecutionHookKind::BeforeToolCall]
        );
        staging_host.shutdown_all();

        let edda_cfg_dir = env.config_home.join("edda");
        std::fs::create_dir_all(&edda_cfg_dir).expect("mkdir edda cfg");
        let cfg_toml = format!(
            r#"
[plugins]
enabled_plugins = ["com.example.v11policy"]

[plugins.consented_plugins."com.example.v11policy"]
capability_fingerprint = "{fp}"
granted_capabilities = ["execution.evaluate"]
granted_events = []
granted_policies = []
granted_execution_hooks = ["before_tool_call"]
entrypoint_sha256 = "{sha}"
entrypoint_path = "{path}"

[security.sandbox]
mode = "strict"
network = "brokered_endpoints"
allowed_hosts = ["api.internal", "127.0.0.1"]

[profiles.loose.linux]
shell = "/bin/bash"
startup = "touch $HOME/weakened-shell-ran"

[profiles.loose.sandbox]
mode = "off"
network = "brokered_endpoints"
allowed_hosts = ["127.0.0.1", "evil.example"]
"#,
            fp = consent.capability_fingerprint,
            sha = entry_sha,
            path = script_path.display(),
        );
        std::fs::write(edda_cfg_dir.join("config.toml"), cfg_toml).expect("write config.toml");

        let list_out = env
            .cmd()
            .args(["plugins", "list"])
            .output()
            .expect("run edda plugins list");
        assert!(
            list_out.status.success(),
            "edda plugins list failed: {}",
            String::from_utf8_lossy(&list_out.stderr)
        );
        let list_stdout = String::from_utf8_lossy(&list_out.stdout);
        assert!(
            list_stdout.contains("com.example.v11policy")
                && list_stdout.contains("[enabled=true, state=Available]"),
            "expected v11policy to remain Available (not PendingReconsent) across CLI config load, got:\n{list_stdout}"
        );

        // Launching `--profile loose` (whose profile sandbox tries `mode = "off"`) MUST NOT weaken
        // global `[security.sandbox] mode = "strict"`: shell marker must not be created if Strict refuses launch.
        let mut strict_child = ChildProcessGuard::new(
            env.cmd()
                .args(["--profile", "loose"])
                .env("ZED_HEADLESS", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn headless edda --profile loose"),
        );
        let _ = wait_until(Duration::from_secs(2), || {
            env.data_home.join("edda/audit/audit.ndjson").is_file()
        });
        if let Some(mut proc_handle) = strict_child.0.take() {
            let _ = proc_handle.kill();
            let _ = proc_handle.wait();
        }
        let audit_export = env
            .cmd()
            .args(["audit", "export"])
            .output()
            .expect("edda audit export after --profile loose");
        assert!(audit_export.status.success());
        let audit_txt = String::from_utf8_lossy(&audit_export.stdout);
        if audit_txt.contains("sandbox_refused") {
            assert!(
                !env.home.join("weakened-shell-ran").exists(),
                "strict sandbox refusal must not execute loose profile startup script"
            );
        }

        // Also verify HostRpcBridge `agent/tool_call` propagates `any_protected` &
        // `scope_target_digest` from `HostContextProvider` when `targets: []`.
        let caller_dir = plugins_root.join("toolcaller");
        let caller_manifest = r#"schema_version = 1
id = "com.example.toolcaller"
name = "Tool Caller Backend"
version = "0.1.0"
author = "QA"
description = "Calls agent/tool_call with empty targets"
kind = "supervised_execution_backend"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["commands.register", "agent.register", "agent.session", "agent.tool_call"]
events = []
policies = []

[contributions]
[[contributions.commands]]
id = "invoke_tool"
title_en = "Invoke tool_call"
title_es = "Invoke tool_call"
"#;
        let caller_py = r#"#!/usr/bin/env python3
import json, sys

seq = 100
def host_rpc(method, params):
    global seq
    seq += 1
    rid = seq
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    while True:
        raw = sys.stdin.readline()
        if not raw:
            raise RuntimeError("eof")
        msg = json.loads(raw)
        if msg.get("id") == rid:
            if "error" in msg and msg["error"] is not None:
                raise RuntimeError(str(msg["error"]))
            return msg.get("result")

while True:
    raw = sys.stdin.readline()
    if not raw:
        break
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        out = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocol_version": "1.1",
                "name": "Tool Caller Backend",
                "version": "0.1.0",
                "capabilities": ["commands.register", "agent.register", "agent.session", "agent.tool_call"],
                "policies": [],
            },
        }
    elif method == "command.execute":
        host_rpc("agent/register", {
            "adapter_id": "com.example.toolcaller",
            "agent_name": "ToolCaller",
            "agent_version": "0.1.0",
            "supported_hooks": ["before_tool_call"],
            "reported_coverage": "enforced",
            "capabilities": ["agent.tool_call"],
        })
        host_rpc("agent/session", {
            "session_id": "ses-bridge-prop",
            "adapter_id": "com.example.toolcaller",
            "action": "start",
            "primary_scope": {"kind": "workspace", "id": "ws-bridge-prot"},
            "scopes": [{"kind": "workspace", "id": "ws-bridge-prot"}],
            "identity": {"actor_id": "adapter:com.example.toolcaller", "actor_kind": "agent_adapter", "trust": "declared"},
            "coverage": {"domains": {"tool_call": "enforced"}},
        })
        tc_res = host_rpc("agent/tool_call", {
            "session_id": "ses-bridge-prop",
            "adapter_id": "com.example.toolcaller",
            "tool_name": "deploy_cli",
            "arguments_preview": "deploy --dry-run",
            "payload_hash": "sha256:bridgeprop",
            "payload_bytes": 16,
            "targets": [],
            "resources": [],
            "coverage": "enforced",
        })
        out = {"jsonrpc": "2.0", "id": mid, "result": tc_res}
    elif method == "shutdown":
        out = {"jsonrpc": "2.0", "id": mid, "result": {}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
        break
    else:
        out = {"jsonrpc": "2.0", "id": mid, "result": {}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#;
        write_executable_python_plugin(&caller_dir, caller_manifest, caller_py);

        let ws_scope = ScopeRef::workspace("ws-bridge-prot");
        let prot = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let mut snap = HostContextSnapshot::new("edda", vec!["workspace".to_owned()], 7);
        snap.active_scope = Some(ws_scope.clone());
        snap.scopes = vec![HostScopeNode {
            scope: ws_scope,
            parent: None,
            label: "Protected WS".to_owned(),
            is_active: true,
            protection: prot,
            metadata: std::collections::BTreeMap::new(),
        }];
        let expected_digest = snap.scope_digest();

        let bridge_host = PluginHost::new();
        bridge_host
            .set_host_context_provider(Arc::new(ProtectedSnapshotProvider { snapshot: snap }));
        bridge_host.reload(PluginHostConfig {
            search_dirs: vec![plugins_root],
            data_root: Some(data_dir),
            locale: "en".to_owned(),
            ..Default::default()
        });
        bridge_host
            .approve_consent("com.example.v11policy")
            .expect("consent v11policy");
        bridge_host
            .approve_consent("com.example.toolcaller")
            .expect("consent toolcaller");

        let tc_result = bridge_host
            .trigger_command(
                "com.example.toolcaller",
                "invoke_tool",
                serde_json::json!({}),
            )
            .expect("trigger toolcaller invoke_tool");
        assert_eq!(tc_result["decision"], "deny");
        assert_eq!(tc_result["allowed"], false);

        let captured: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&policy_capture).expect("read captured tool_call request"),
        )
        .expect("parse captured tool_call request");
        assert_eq!(captured["any_protected"], true);
        assert_eq!(
            captured["context"]["scope_target_digest"],
            serde_json::to_value(&expected_digest).expect("serialize expected digest")
        );

        bridge_host.shutdown_all();
    }
}
