use super::*;

#[test]
fn capability_parsing_rejects_unknown_and_assigns_risk_tiers() {
    for cap in PluginCapability::ALL {
        assert_eq!(PluginCapability::from_str_name(cap.as_str()), Some(cap));
    }
    assert_eq!(PluginCapability::ALL.len(), 18);
    assert_eq!(PluginCapability::from_str_name("aws.admin"), None);
    assert_eq!(PluginCapability::from_str_name(""), None);
    assert_eq!(
        PluginCapability::ContextRead.risk_tier(),
        CapabilityRiskTier::Low
    );
    assert_eq!(
        PluginCapability::TerminalOutputMeta.risk_tier(),
        CapabilityRiskTier::Medium
    );
    assert_eq!(
        PluginCapability::TerminalReadBuffer.risk_tier(),
        CapabilityRiskTier::High
    );
    assert_eq!(
        PluginCapability::TerminalWrite.risk_tier(),
        CapabilityRiskTier::Critical
    );

    // R3 capabilities & risk tiers
    assert_eq!(
        PluginCapability::AgentRegister.risk_tier(),
        CapabilityRiskTier::Medium
    );
    assert_eq!(
        PluginCapability::AgentSession.risk_tier(),
        CapabilityRiskTier::Medium
    );
    assert_eq!(
        PluginCapability::AgentObserve.risk_tier(),
        CapabilityRiskTier::Low
    );
    assert_eq!(
        PluginCapability::AgentAuthorize.risk_tier(),
        CapabilityRiskTier::High
    );
    assert_eq!(
        PluginCapability::AgentToolCall.risk_tier(),
        CapabilityRiskTier::High
    );
    assert_eq!(
        PluginCapability::ExecutionEvaluate.risk_tier(),
        CapabilityRiskTier::Medium
    );
    assert_eq!(
        PluginCapability::ExecutionObserve.risk_tier(),
        CapabilityRiskTier::Low
    );
    assert_eq!(
        PluginCapability::ExecutionCoverage.risk_tier(),
        CapabilityRiskTier::Low
    );
    assert_eq!(
        PluginCapability::CredentialBrokerRef.risk_tier(),
        CapabilityRiskTier::High
    );
}

#[test]
fn r3_methods_require_matching_capabilities_default_deny() {
    let granted = [
        PluginCapability::AgentRegister,
        PluginCapability::ExecutionCoverage,
    ];
    assert!(authorize_host_method(&granted, "agent/register").is_ok());
    assert!(authorize_host_method(&granted, "execution/coverage").is_ok());
    assert!(authorize_host_method(&granted, "agent/authorize").is_err());
    assert!(authorize_host_method(&granted, "agent/tool_call").is_err());
    assert!(authorize_host_method(&granted, "agent/session").is_err());
    assert!(authorize_host_method(&granted, "agent/observe").is_err());
    assert!(authorize_host_method(&granted, "execution/evaluate").is_err());
    assert!(authorize_host_method(&granted, "credential/broker_ref").is_err());
}

#[test]
fn fingerprint_detects_binary_args_and_capability_changes() {
    let ep = Path::new("/tmp/plugins/demo/bin/demo");
    let fp1 = compute_capability_fingerprint(
        ep,
        "sha_a",
        &["--safe".to_owned()],
        &[PluginCapability::ContextRead],
        &["tab.focused".to_owned()],
        &[PolicyHookKind::BeforePaste],
    );
    let fp_reordered = compute_capability_fingerprint(
        ep,
        "sha_a",
        &["--safe".to_owned()],
        &[PluginCapability::ContextRead],
        &["tab.focused".to_owned()],
        &[PolicyHookKind::BeforePaste],
    );
    assert_eq!(fp1, fp_reordered);

    // Changing binary digest, args, capabilities, events, or policies invalidates fingerprint.
    assert_ne!(
        fp1,
        compute_capability_fingerprint(
            ep,
            "sha_b",
            &["--safe".to_owned()],
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[PolicyHookKind::BeforePaste],
        )
    );
    assert_ne!(
        fp1,
        compute_capability_fingerprint(
            ep,
            "sha_a",
            &["--unsafe".to_owned()],
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[PolicyHookKind::BeforePaste],
        )
    );
    assert_ne!(
        fp1,
        compute_capability_fingerprint(
            ep,
            "sha_a",
            &["--safe".to_owned()],
            &[
                PluginCapability::ContextRead,
                PluginCapability::TerminalWrite
            ],
            &["tab.focused".to_owned()],
            &[PolicyHookKind::BeforePaste],
        )
    );
}

#[test]
fn consent_evaluation_blocks_escalation_and_binary_swap() {
    let ep = Path::new("/plugins/demo/bin/demo");
    let fp = compute_capability_fingerprint(
        ep,
        "deadbeef",
        &[],
        &[PluginCapability::ContextRead],
        &["tab.focused".to_owned()],
        &[],
    );
    let record = ConsentRecord {
        capability_fingerprint: fp.clone(),
        granted_capabilities: vec!["context.read".to_owned()],
        granted_events: vec!["tab.focused".to_owned()],
        granted_policies: vec![],
        granted_execution_hooks: vec![],
        entrypoint_sha256: "deadbeef".to_owned(),
        entrypoint_path: Some(ep.to_string_lossy().into_owned()),
    };

    assert_eq!(
        evaluate_consent(
            Some(&record),
            ep,
            "deadbeef",
            &fp,
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[],
        ),
        ConsentEvaluation::Valid
    );

    // New requested capability triggers ReconsentRequired.
    let escalated_fp = compute_capability_fingerprint(
        ep,
        "deadbeef",
        &[],
        &[
            PluginCapability::ContextRead,
            PluginCapability::TerminalWrite,
        ],
        &["tab.focused".to_owned()],
        &[],
    );
    match evaluate_consent(
        Some(&record),
        ep,
        "deadbeef",
        &escalated_fp,
        &[
            PluginCapability::ContextRead,
            PluginCapability::TerminalWrite,
        ],
        &["tab.focused".to_owned()],
        &[],
    ) {
        ConsentEvaluation::ReconsentRequired { reasons } => {
            assert!(reasons.iter().any(|r| r.contains("terminal.write")));
        }
        other => panic!("expected ReconsentRequired, got {other:?}"),
    }

    // Binary swap with identical capabilities triggers ReconsentRequired.
    let swapped_fp = compute_capability_fingerprint(
        ep,
        "cafebabe",
        &[],
        &[PluginCapability::ContextRead],
        &["tab.focused".to_owned()],
        &[],
    );
    match evaluate_consent(
        Some(&record),
        ep,
        "cafebabe",
        &swapped_fp,
        &[PluginCapability::ContextRead],
        &["tab.focused".to_owned()],
        &[],
    ) {
        ConsentEvaluation::ReconsentRequired { reasons } => {
            assert!(reasons.iter().any(|r| r.contains("SHA-256")));
        }
        other => panic!("expected ReconsentRequired, got {other:?}"),
    }
}

#[test]
fn default_deny_and_secret_shield_redaction() {
    let granted = [PluginCapability::ContextRead];
    assert!(authorize_host_method(&granted, "context.get_active").is_ok());
    assert!(authorize_host_method(&granted, "terminal.read_buffer").is_err());
    assert!(authorize_host_method(&granted, "terminal.send").is_err());
    assert!(authorize_host_method(&granted, "ui.notify").is_err());

    let redacted = redact_terminal_buffer_for_plugin(
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nok\n",
    );
    assert_eq!(redacted.redaction_count, 1);
    assert!(!redacted.text.contains("wJalrXUtnFEMI"));
    assert!(redacted.text.contains("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
}
