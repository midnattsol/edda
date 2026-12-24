use super::*;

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
    let tmp = temp_dir("plugin-crash-enf");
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
