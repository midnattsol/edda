//! Host-agnostic Execution Security API: 19 execution hooks, honest `ExecutionCoverage`
//! and `CoverageRegistry`, `ExecutionCoordinator` with zero-allocation atomic fast paths,
//! and single-use, non-deserializable `HumanAuthorizationToken`.

mod authorization;
mod coverage;
mod model;
mod requests;

pub use authorization::*;
pub use coverage::*;
pub use model::*;
pub use requests::*;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::identity::{ActorId, ExecutionActor, ExecutionIdentity};
use crate::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyEvaluationRequest, PolicyHookKind,
    PolicyPluginVerdict, PolicyPrecedenceResolver, PolicyScopeLevel, PolicyVerdictReason,
    ScopedPolicyRule,
};
use crate::protection::{EffectiveProtection, ScopeTargetDigest, sha256_hex};
use crate::redact::redact_secrets;
use crate::scopes::{HostApplicationId, HostContextSnapshot, ScopeRef};

/// Trait implemented by M2's `edda-plugin-host` to evaluate any of the 19 execution hooks
/// across connected policy plugins and adapters.
pub trait ExecutionPluginEvaluator: Send + Sync {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict>;
}

/// Outcome of the zero-allocation atomic hot-path check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathOutcome {
    AllowNoAlloc,
    EvaluateFull,
}

/// Full verdict produced by `ExecutionCoordinator::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvaluationVerdict {
    pub request_id: ExecutionRequestId,
    pub decision: ExecutionDecision,
    pub host_decision: ExecutionDecision,
    pub blocked_by_host_mandatory: bool,
    pub coverage_at_eval: ExecutionCoverage,
    pub coverage_deficit: bool,
    pub reasons: Vec<PolicyVerdictReason>,
    pub scope_target_digest: ScopeTargetDigest,
    pub payload_hash: String,
    pub policy_hash: String,
}

/// Centralized, host-agnostic execution coordinator combining atomic hot-path bitmasks,
/// coverage enforcement, multi-scope precedence resolution, plugin verdict folding, and
/// `HumanAuthorizationToken` issuance.
#[derive(Debug, Default)]
pub struct ExecutionCoordinator {
    interested_hooks_mask: AtomicUsize,
    interested_events_mask: AtomicUsize,
    policy_revision: AtomicU64,
    coverage_registry: Arc<CoverageRegistry>,
}

impl ExecutionCoordinator {
    pub fn new() -> Self {
        Self {
            interested_hooks_mask: AtomicUsize::new(0),
            interested_events_mask: AtomicUsize::new(0),
            policy_revision: AtomicU64::new(1),
            coverage_registry: Arc::new(CoverageRegistry::new()),
        }
    }

    pub fn coverage_registry(&self) -> &CoverageRegistry {
        &self.coverage_registry
    }

    pub fn shared_coverage_registry(&self) -> Arc<CoverageRegistry> {
        Arc::clone(&self.coverage_registry)
    }

    #[inline]
    pub fn interested_hooks_mask(&self) -> usize {
        self.interested_hooks_mask.load(Ordering::Acquire)
    }

    #[inline]
    pub fn interested_events_mask(&self) -> usize {
        self.interested_events_mask.load(Ordering::Acquire)
    }

    #[inline]
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision.load(Ordering::Acquire)
    }

    pub fn set_interested_hooks_mask(&self, mask: usize) -> u64 {
        self.interested_hooks_mask.store(mask, Ordering::Release);
        self.bump_policy_revision()
    }

    pub fn set_interested_events_mask(&self, mask: usize) -> u64 {
        self.interested_events_mask.store(mask, Ordering::Release);
        self.bump_policy_revision()
    }

    pub fn bump_policy_revision(&self) -> u64 {
        self.policy_revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn is_hook_interested(&self, hook: ExecutionHookKind) -> bool {
        (self.interested_hooks_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    /// Lock-free, zero-allocation fast path for hot paths (e.g. interactive typing or GPUI render).
    ///
    /// Returns `FastPathOutcome::AllowNoAlloc` iff `(interested_hooks_mask & hook.bit()) == 0`
    /// and `native_host_allows` is `true`, performing zero heap allocations, zero JSON serialization,
    /// zero IPC, and zero mutex locks.
    #[inline]
    pub fn evaluate_fast_or_skip(
        &self,
        hook: ExecutionHookKind,
        native_host_allows: bool,
    ) -> FastPathOutcome {
        if native_host_allows
            && (self.interested_hooks_mask.load(Ordering::Acquire) & hook.bit()) == 0
        {
            FastPathOutcome::AllowNoAlloc
        } else {
            FastPathOutcome::EvaluateFull
        }
    }

    /// Evaluates coverage requirements, multi-scope precedence rules, and interested plugins.
    pub fn evaluate(
        &self,
        req: &ExecutionRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
    ) -> ExecutionEvaluationVerdict {
        // Post-hoc `AfterAction` is strictly for audit/observability and can never block.
        if req.hook.is_post_hoc() {
            if let Some(eval) = evaluator {
                let _ = eval.evaluate_execution_hook(&req.sanitized_for_external());
            }
            return ExecutionEvaluationVerdict {
                request_id: req.request_id,
                decision: ExecutionDecision::Allow,
                host_decision: ExecutionDecision::Allow,
                blocked_by_host_mandatory: false,
                coverage_at_eval: req.observed_coverage,
                coverage_deficit: false,
                reasons: Vec::new(),
                scope_target_digest: req.context.scope_target_digest.clone(),
                payload_hash: req.payload_hash.clone(),
                policy_hash: req.policy_hash.clone(),
            };
        }

        let mut reasons = Vec::new();
        let mut coverage_decision = ExecutionDecision::Allow;
        let mut coverage_deficit = false;
        let mut blocked_by_host_mandatory = false;

        // 1. Minimum coverage enforcement (fail-closed for HostMandatory & Mandatory).
        for policy in policies {
            if let Some(min_cov) = policy.minimum_coverage
                && !req.observed_coverage.satisfies(min_cov)
            {
                coverage_deficit = true;
                match policy.enforcement {
                    EnforcementLevel::HostMandatory => {
                        reasons.push(PolicyVerdictReason {
                            source_label: policy.policy_id.to_string(),
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Deny,
                            reason: format!(
                                "Coverage '{}' is below HostMandatory minimum '{}'",
                                req.observed_coverage, min_cov
                            ),
                            reason_es: Some(format!(
                                "La cobertura '{}' es inferior al mínimo obligatorio '{}'",
                                req.observed_coverage, min_cov
                            )),
                            code: Some("coverage_below_host_mandatory".to_owned()),
                            capped_from_deny: false,
                        });
                        return ExecutionEvaluationVerdict {
                            request_id: req.request_id,
                            decision: ExecutionDecision::Deny,
                            host_decision: ExecutionDecision::Deny,
                            blocked_by_host_mandatory: true,
                            coverage_at_eval: req.observed_coverage,
                            coverage_deficit: true,
                            reasons,
                            scope_target_digest: req.context.scope_target_digest.clone(),
                            payload_hash: req.payload_hash.clone(),
                            policy_hash: req.policy_hash.clone(),
                        };
                    }
                    EnforcementLevel::Mandatory => {
                        coverage_decision = coverage_decision.max(ExecutionDecision::Confirm);
                        reasons.push(PolicyVerdictReason {
                            source_label: policy.policy_id.to_string(),
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason: format!(
                                "Coverage '{}' is below mandatory minimum '{}' (fail-closed)",
                                req.observed_coverage, min_cov
                            ),
                            reason_es: Some(format!(
                                "La cobertura '{}' es inferior al mínimo obligatorio '{}' (bloqueo seguro)",
                                req.observed_coverage, min_cov
                            )),
                            code: Some("coverage_below_minimum".to_owned()),
                            capped_from_deny: false,
                        });
                    }
                    EnforcementLevel::Advisory => {
                        reasons.push(PolicyVerdictReason {
                            source_label: policy.policy_id.to_string(),
                            enforcement: PolicyEnforcement::Advisory,
                            decision: PolicyDecisionKind::Allow,
                            reason: format!(
                                "Coverage '{}' is below advisory minimum '{}'",
                                req.observed_coverage, min_cov
                            ),
                            reason_es: Some(format!(
                                "La cobertura '{}' es inferior al mínimo informativo '{}'",
                                req.observed_coverage, min_cov
                            )),
                            code: Some("coverage_advisory_gap".to_owned()),
                            capped_from_deny: false,
                        });
                    }
                }
            }
        }

        // 2. Multi-scope precedence rules.
        let resolved = PolicyPrecedenceResolver::resolve(scoped_rules);
        let resolved_decision: ExecutionDecision = resolved.decision.into();
        let host_decision = coverage_decision.max(resolved_decision);
        blocked_by_host_mandatory |= resolved.blocked_by_host_mandatory;
        reasons.extend(resolved.reasons);

        if blocked_by_host_mandatory && host_decision == ExecutionDecision::Deny {
            return ExecutionEvaluationVerdict {
                request_id: req.request_id,
                decision: ExecutionDecision::Deny,
                host_decision,
                blocked_by_host_mandatory: true,
                coverage_at_eval: req.observed_coverage,
                coverage_deficit,
                reasons,
                scope_target_digest: req.context.scope_target_digest.clone(),
                payload_hash: req.payload_hash.clone(),
                policy_hash: req.policy_hash.clone(),
            };
        }

        // Protection upgrades (false -> true) cannot be blocked by external plugins.
        if req.hook == ExecutionHookKind::BeforeProtectionChange && !req.is_protection_downgrade {
            return ExecutionEvaluationVerdict {
                request_id: req.request_id,
                decision: host_decision,
                host_decision,
                blocked_by_host_mandatory,
                coverage_at_eval: req.observed_coverage,
                coverage_deficit,
                reasons,
                scope_target_digest: req.context.scope_target_digest.clone(),
                payload_hash: req.payload_hash.clone(),
                policy_hash: req.policy_hash.clone(),
            };
        }

        // 3. Interested policy plugins (only when evaluator is provided and hook bit is interested,
        // or evaluator is explicitly invoked).
        let mut combined = host_decision;
        if let Some(eval) = evaluator {
            let plugin_verdicts = eval.evaluate_execution_hook(&req.sanitized_for_external());
            for pv in plugin_verdicts {
                let label = if pv.plugin_name.trim().is_empty() {
                    pv.plugin_id.clone()
                } else {
                    pv.plugin_name.clone()
                };

                match pv.enforcement {
                    PolicyEnforcement::Mandatory => {
                        if pv.timed_out || pv.failed {
                            let code = if pv.timed_out {
                                "mandatory_policy_timeout"
                            } else {
                                "mandatory_policy_failed"
                            };
                            combined = combined.max(ExecutionDecision::Confirm);
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: PolicyDecisionKind::Confirm,
                                reason: pv.reason.unwrap_or_else(|| {
                                    "Mandatory policy plugin failed or timed out (fail-closed)"
                                        .to_owned()
                                }),
                                reason_es: None,
                                code: pv.code.or_else(|| Some(code.to_owned())),
                                capped_from_deny: false,
                            });
                            continue;
                        }

                        if req.hook == ExecutionHookKind::BeforeCommand
                            && !req.shell_capable_preexec
                            && pv.decision == PolicyDecisionKind::Allow
                        {
                            combined = combined.max(ExecutionDecision::Confirm);
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: PolicyDecisionKind::Confirm,
                                reason: "Shell does not support pre-execution command blocking for mandatory policy".to_owned(),
                                reason_es: Some(
                                    "La shell no admite bloqueo previo a la ejecución para una política obligatoria".to_owned(),
                                ),
                                code: Some("shell_preexec_unsupported".to_owned()),
                                capped_from_deny: false,
                            });
                            continue;
                        }

                        let dec: ExecutionDecision = pv.decision.into();
                        combined = combined.max(dec);
                        if pv.decision != PolicyDecisionKind::Allow || pv.reason.is_some() {
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: pv.decision,
                                reason: pv
                                    .reason
                                    .unwrap_or_else(|| "Policy decision from plugin".to_owned()),
                                reason_es: None,
                                code: pv.code,
                                capped_from_deny: false,
                            });
                        }
                    }
                    PolicyEnforcement::Advisory => {
                        if pv.timed_out || pv.failed {
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Advisory,
                                decision: PolicyDecisionKind::Allow,
                                reason: pv.reason.unwrap_or_else(|| {
                                    "Advisory policy plugin degraded (non-blocking)".to_owned()
                                }),
                                reason_es: None,
                                code: pv
                                    .code
                                    .or_else(|| Some("advisory_policy_degraded".to_owned())),
                                capped_from_deny: false,
                            });
                            continue;
                        }

                        let capped_from_deny = pv.decision == PolicyDecisionKind::Deny;
                        let effective = if capped_from_deny {
                            PolicyDecisionKind::Confirm
                        } else {
                            pv.decision
                        };
                        combined = combined.max(effective.into());
                        if effective != PolicyDecisionKind::Allow || pv.reason.is_some() {
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Advisory,
                                decision: effective,
                                reason: pv
                                    .reason
                                    .unwrap_or_else(|| "Advisory warning from plugin".to_owned()),
                                reason_es: None,
                                code: pv.code,
                                capped_from_deny,
                            });
                        }
                    }
                }
            }
        }

        ExecutionEvaluationVerdict {
            request_id: req.request_id,
            decision: combined,
            host_decision,
            blocked_by_host_mandatory,
            coverage_at_eval: req.observed_coverage,
            coverage_deficit,
            reasons,
            scope_target_digest: req.context.scope_target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            policy_hash: req.policy_hash.clone(),
        }
    }

    /// Issues a single-use `HumanAuthorizationToken` only when the verdict is `Confirm`
    /// and all binding invariants match `req`.
    pub fn issue_authorization_token(
        &self,
        req: &ExecutionRequest,
        verdict: &ExecutionEvaluationVerdict,
        ttl: Duration,
    ) -> Result<HumanAuthorizationToken, AuthorizationError> {
        if verdict.decision != ExecutionDecision::Confirm {
            return Err(AuthorizationError::DecisionNotConfirm);
        }
        if verdict.request_id != req.request_id {
            return Err(AuthorizationError::RequestMismatch);
        }
        if verdict.scope_target_digest != req.context.scope_target_digest {
            return Err(AuthorizationError::TargetDigestMismatch);
        }
        if verdict.payload_hash != req.payload_hash {
            return Err(AuthorizationError::PayloadMismatch);
        }
        if verdict.policy_hash != req.policy_hash {
            return Err(AuthorizationError::PolicyMismatch);
        }
        Ok(HumanAuthorizationToken::from_request(req, ttl))
    }
}

#[cfg(test)]
mod tests;
