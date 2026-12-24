use super::*;

/// Hierarchical scope precedence levels (`HostMandatory > Application > Global > Workspace >
/// Profile > Group > Tab > Session > Adapter > ActorKind > Plugin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeLevel {
    Plugin = 0,
    ActorKind = 1,
    Adapter = 2,
    Session = 3,
    Tab = 4,
    Group = 5,
    Profile = 6,
    Workspace = 7,
    Global = 8,
    Application = 9,
    HostMandatory = 10,
}

/// Policy rule bound to a specific precedence level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPolicyRule {
    pub rule_id: String,
    pub scope_level: PolicyScopeLevel,
    #[serde(default)]
    pub scope_id: Option<String>,
    pub enforcement: PolicyEnforcement,
    pub decision: PolicyDecisionKind,
    pub reason: String,
    #[serde(default)]
    pub reason_es: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

/// Result of resolving multi-scope rules with `PolicyPrecedenceResolver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPolicyOutcome {
    pub decision: PolicyDecisionKind,
    pub blocked_by_host_mandatory: bool,
    pub reasons: Vec<PolicyVerdictReason>,
}

/// Deterministic multi-scope policy precedence resolver.
///
/// Enforces:
/// - `HostMandatory > Application > Global > Workspace > Profile > Group > Tab > Session > Adapter > ActorKind > Plugin`
/// - `HostMandatory` `Deny` is unoverridable and short-circuits immediately.
/// - Lower scopes can tighten (`Allow -> Confirm -> Deny`), never weaken mandatory rules.
/// - `Advisory` `Deny` is capped at `Confirm`.
pub struct PolicyPrecedenceResolver;

impl PolicyPrecedenceResolver {
    pub fn resolve(rules: &[ScopedPolicyRule]) -> ResolvedPolicyOutcome {
        if rules.is_empty() {
            return ResolvedPolicyOutcome {
                decision: PolicyDecisionKind::Allow,
                blocked_by_host_mandatory: false,
                reasons: Vec::new(),
            };
        }

        let mut ordered: Vec<&ScopedPolicyRule> = rules.iter().collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.scope_level));

        let mut decision = PolicyDecisionKind::Allow;
        let mut blocked_by_host_mandatory = false;
        let mut reasons = Vec::new();

        for rule in ordered {
            if rule.scope_level == PolicyScopeLevel::HostMandatory {
                // HostMandatory rules are always treated as mandatory regardless of field value.
                if rule.decision == PolicyDecisionKind::Deny {
                    blocked_by_host_mandatory = true;
                    decision = PolicyDecisionKind::Deny;
                    reasons.push(PolicyVerdictReason {
                        source_label: rule.rule_id.clone(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Deny,
                        reason: rule.reason.clone(),
                        reason_es: rule.reason_es.clone(),
                        code: rule.code.clone(),
                        capped_from_deny: false,
                    });
                    return ResolvedPolicyOutcome {
                        decision,
                        blocked_by_host_mandatory,
                        reasons,
                    };
                }
                if rule.decision != PolicyDecisionKind::Allow || !rule.reason.is_empty() {
                    decision = decision.max(rule.decision);
                    reasons.push(PolicyVerdictReason {
                        source_label: rule.rule_id.clone(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: rule.decision,
                        reason: rule.reason.clone(),
                        reason_es: rule.reason_es.clone(),
                        code: rule.code.clone(),
                        capped_from_deny: false,
                    });
                }
                continue;
            }

            let (effective_decision, capped_from_deny) = match rule.enforcement {
                PolicyEnforcement::Mandatory => (rule.decision, false),
                PolicyEnforcement::Advisory => {
                    if rule.decision == PolicyDecisionKind::Deny {
                        (PolicyDecisionKind::Confirm, true)
                    } else {
                        (rule.decision, false)
                    }
                }
            };

            // Lower scopes can only tighten (`max`), never weaken a higher-scope rule.
            decision = decision.max(effective_decision);
            if effective_decision != PolicyDecisionKind::Allow || !rule.reason.is_empty() {
                reasons.push(PolicyVerdictReason {
                    source_label: rule.rule_id.clone(),
                    enforcement: rule.enforcement,
                    decision: effective_decision,
                    reason: rule.reason.clone(),
                    reason_es: rule.reason_es.clone(),
                    code: rule.code.clone(),
                    capped_from_deny,
                });
            }
        }

        ResolvedPolicyOutcome {
            decision,
            blocked_by_host_mandatory,
            reasons,
        }
    }
}

/// Lock-free atomic interest mask and policy revision counter for zero-allocation hot-path checks.
#[derive(Debug, Default)]
pub struct PolicyFastPathMask {
    hook_mask: AtomicUsize,
    policy_revision: AtomicU64,
}

impl PolicyFastPathMask {
    pub const fn new() -> Self {
        Self {
            hook_mask: AtomicUsize::new(0),
            policy_revision: AtomicU64::new(1),
        }
    }

    /// Zero-allocation, lock-free check whether any plugin/rule has registered interest in `hook`.
    #[inline]
    pub fn is_hook_interested(&self, hook: PolicyHookKind) -> bool {
        (self.hook_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    #[inline]
    pub fn hook_mask(&self) -> usize {
        self.hook_mask.load(Ordering::Acquire)
    }

    #[inline]
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision.load(Ordering::Acquire)
    }

    pub fn set_hook_mask(&self, mask: usize) -> u64 {
        self.hook_mask.store(mask, Ordering::Release);
        self.policy_revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn bump_revision(&self) -> u64 {
        self.policy_revision.fetch_add(1, Ordering::AcqRel) + 1
    }
}
