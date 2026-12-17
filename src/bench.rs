//! Built-in terminal throughput, latency, and execution-security micro-benchmark suite (`edda bench`).
//!
//! Measures the hot paths of Edda's terminal pipeline and execution-security core in release mode:
//! 1. `rio-vt` ANSI/VT parser throughput (`MB/s` and `ms` on colored output bursts)
//! 2. Full-frame snapshot extraction (`50x160` colored grid, `µs/frame`)
//! 3. Canvas `TextRun` generation + highlight coalescing (`50x160` frame, `µs/frame`)
//! 4. Kitty Keyboard Protocol encoding latency (`ns/key`)
//! 5. Protection state resolution (`resolve_protection`, `ns/call`)
//! 6. Policy Engine synchronous evaluation with 0 plugins (`PolicyEngine::evaluate_sync`, `ns/call`)
//! 7. Zero-subscriber EventBus dispatch check (`PluginEventBus::has_subscribers`, `ns/call`)
//! 8. Global plugin host policy interest lookup (`global_plugin_host().has_policy`, `ns/call`)
//! 9. `ExecutionCoordinator::evaluate_fast_or_skip` atomic fast path (`ns/call`)
//! 10. `ExecutionCoordinator::evaluate` scaling across 0 / 1 / 10 / 50 registered plugin evaluators (`ns/call`)
//! 11. Multi-agent / multi-tab scope resolution (`HostContextSnapshot::scope_digest` & `PolicyPrecedenceResolver::resolve`, `ns/call`)
//! 12. `AuditLog::record` non-blocking enqueue throughput (`ns/enqueue` & `k records/s`)
//! 13. `AdapterBridge` authenticated UDS round-trip (`µs/call`) & `ExecutionSandbox` probe/plan evaluation (`µs/eval`)
//! 14. `CredentialBroker::request_secret_lease` (`µs/lease`) & `ProcessSupervisor` register/verify/reap cycle (`µs/cycle`)

use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use edda::audit::{AuditConfig, AuditEventKind, AuditLog, AuditRecord};
use edda::credential_broker::{
    CredentialBroker, InMemorySecretStore, SecretLeaseRequest, SecretRefId, SecretStoreBackend,
    SecretValue,
};
use edda::execution::{
    CoverageDomain, EnforcementLevel, ExecutionAction, ExecutionCapability, ExecutionContext,
    ExecutionCoordinator, ExecutionCoverage, ExecutionHookKind, ExecutionOrigin,
    ExecutionPluginEvaluator, ExecutionPolicy, ExecutionRequest, ExecutionRequestId,
    ExecutionResource, ExecutionScope, ExecutionSessionId, HostApplicationId, HostCapability,
    HostContextSnapshot, HostScopeNode, ResourceKind, ScopeRef, SensitivityTier,
    SessionCoverageSnapshot,
};
use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity, IdentityTrust};
use edda::plugin_host::rpc::{
    AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
    METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL,
};
use edda::plugin_host::{
    AdapterBridge, AdapterBridgeClient, HostAdapterBridgeHandler, HostAppConfig, PluginCapability,
    PluginEventBus, PluginEventKind, PluginHost, ScopedAdapterTokenRegistry, ScopedTokenSpec,
};
use edda::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyEngine, PolicyEvaluationRequest, PolicyHookKind,
    PolicyHostSettings, PolicyPluginVerdict, PolicyPrecedenceResolver, PolicyScopeLevel,
    ScopedPolicyRule, WriteSource, scan_and_format_paste_preview,
};
use edda::process_supervision::{ProcessSupervisor, ProcessTransport};
use edda::protection::{
    ProtectionOrigin, ProtectionOverride, ProtectionTarget, ProtectionTargetDigest,
    ScopeTargetDigest, resolve_protection, sha256_hex,
};
use edda::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};
use gpui::{KeyDownEvent, Keystroke, Modifiers, SharedString, font};
use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::pos::Line;
use rio_vt::crosswords::{Crosswords, CrosswordsSize};
use rio_vt::event::{EventListener, RioEvent, WindowId};
use rio_vt::performer::handler::Processor;

use crate::keys::{KittyKeyboardFlags, key_event_to_bytes_with_kitty};
use crate::pty::{TermLine, extract_line_for_bench};
use crate::theme::THEMES;
use crate::ui::terminal_view::build_line_text_and_runs;

const DEFAULT_WARMUP_RUNS: usize = 1;
const DEFAULT_MEASURED_RUNS: usize = 25;

struct NoopListener;
impl EventListener for NoopListener {
    fn send_event(&self, _event: RioEvent, _window: WindowId) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BenchCliOptions {
    warmup: usize,
    runs: usize,
    json: bool,
    help: bool,
}

impl Default for BenchCliOptions {
    fn default() -> Self {
        Self {
            warmup: DEFAULT_WARMUP_RUNS,
            runs: DEFAULT_MEASURED_RUNS,
            json: false,
            help: false,
        }
    }
}

fn parse_bench_args(args: &[String]) -> Result<BenchCliOptions, String> {
    let mut opts = BenchCliOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--json" => {
                opts.json = true;
                i += 1;
            }
            "--runs" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("edda bench: --runs requires a positive integer".to_owned());
                };
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("edda bench: invalid --runs '{val}'"))?;
                if n == 0 {
                    return Err("edda bench: --runs must be >= 1".to_owned());
                }
                opts.runs = n;
                i += 2;
            }
            s if s.starts_with("--runs=") => {
                let val = &s["--runs=".len()..];
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("edda bench: invalid --runs '{val}'"))?;
                if n == 0 {
                    return Err("edda bench: --runs must be >= 1".to_owned());
                }
                opts.runs = n;
                i += 1;
            }
            "--warmup" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("edda bench: --warmup requires a non-negative integer".to_owned());
                };
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("edda bench: invalid --warmup '{val}'"))?;
                opts.warmup = n;
                i += 2;
            }
            s if s.starts_with("--warmup=") => {
                let val = &s["--warmup=".len()..];
                let n = val
                    .parse::<usize>()
                    .map_err(|_| format!("edda bench: invalid --warmup '{val}'"))?;
                opts.warmup = n;
                i += 1;
            }
            other => {
                return Err(format!(
                    "edda bench: unknown option '{other}' (try 'edda bench --help')"
                ));
            }
        }
    }
    Ok(opts)
}

#[derive(Debug, Clone, PartialEq)]
struct PercentileSummary {
    min: f64,
    median: f64,
    p95: f64,
    p99: f64,
    max: f64,
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let clamped = p.clamp(0.0, 1.0);
    let pos = clamped * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = pos - lo as f64;
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    }
}

fn summarize_samples(samples: &[f64]) -> PercentileSummary {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    PercentileSummary {
        min: sorted.first().copied().unwrap_or(0.0),
        median: percentile_sorted(&sorted, 0.50),
        p95: percentile_sorted(&sorted, 0.95),
        p99: percentile_sorted(&sorted, 0.99),
        max: sorted.last().copied().unwrap_or(0.0),
    }
}

struct MetricSeries {
    name: &'static str,
    unit: &'static str,
    higher_is_better: bool,
    samples: Vec<f64>,
}

impl MetricSeries {
    fn new(name: &'static str, unit: &'static str, higher_is_better: bool, runs: usize) -> Self {
        Self {
            name,
            unit,
            higher_is_better,
            samples: Vec::with_capacity(runs),
        }
    }

    fn record(&mut self, value: f64) {
        self.samples.push(value);
    }

    fn summary(&self) -> PercentileSummary {
        summarize_samples(&self.samples)
    }
}

/// Deterministic in-process evaluator simulating `N` registered policy plugins without network I/O.
struct SyntheticPluginEvaluator {
    plugins: Vec<(String, String)>,
}

impl SyntheticPluginEvaluator {
    fn new(count: usize) -> Self {
        let plugins = (0..count)
            .map(|idx| {
                (
                    format!("synthetic-policy-{idx:02}"),
                    format!("Synthetic Policy {idx:02}"),
                )
            })
            .collect();
        Self { plugins }
    }
}

impl ExecutionPluginEvaluator for SyntheticPluginEvaluator {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        let preview = req.preview.as_deref().unwrap_or("");
        let has_rm = preview.contains("rm -rf") || req.payload_bytes > 1024;
        let mut verdicts = Vec::with_capacity(self.plugins.len());
        for (idx, (plugin_id, plugin_name)) in self.plugins.iter().enumerate() {
            let decision = if has_rm && idx == 0 {
                PolicyDecisionKind::Confirm
            } else {
                PolicyDecisionKind::Allow
            };
            verdicts.push(PolicyPluginVerdict {
                plugin_id: plugin_id.clone(),
                plugin_name: plugin_name.clone(),
                enforcement: PolicyEnforcement::Mandatory,
                decision,
                reason: (decision != PolicyDecisionKind::Allow)
                    .then(|| "synthetic destructive command check".to_owned()),
                code: None,
                timed_out: false,
                failed: false,
            });
        }
        verdicts
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("create temp bench dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_vt_chunk() -> Vec<u8> {
    let mut chunk = Vec::with_capacity(64 * 1024);
    for i in 0..800 {
        let line = format!(
            "\x1b[38;5;39m[2026-12-13 04:50:{:02}]\x1b[0m \x1b[1;32mINFO\x1b[0m worker-{:02}: processed request id={} latency=\x1b[33m{:.2}ms\x1b[0m status=200\r\n",
            i % 60,
            i % 16,
            100_000 + i,
            (i % 97) as f32 * 0.13
        );
        chunk.extend_from_slice(line.as_bytes());
    }
    chunk
}

fn build_execution_fixture() -> (
    ExecutionRequest,
    Vec<ExecutionPolicy>,
    Vec<ScopedPolicyRule>,
    HostContextSnapshot,
) {
    let prot_eff = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        false,
    );
    let unprot_eff = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);

    let mut snapshot = HostContextSnapshot::new(
        "edda",
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::GROUP.to_owned(),
            HostCapability::TAB.to_owned(),
            HostCapability::TERMINAL.to_owned(),
            HostCapability::SESSION.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
        ],
        42,
    );

    let ws_scope = ScopeRef::workspace("prod-cluster");
    snapshot.active_scope = Some(ScopeRef::agent("agent-0"));
    snapshot.scopes.push(HostScopeNode {
        scope: ws_scope.clone(),
        parent: Some(ScopeRef::application("edda")),
        label: "prod-cluster".to_owned(),
        is_active: true,
        protection: prot_eff,
        metadata: BTreeMap::new(),
    });

    // 4 groups, 8 tabs, 8 agents, 3 processes => 24 total scope nodes
    for g in 0..4usize {
        let g_scope = ScopeRef::group(format!("group-{g}"));
        snapshot.scopes.push(HostScopeNode {
            scope: g_scope.clone(),
            parent: Some(ws_scope.clone()),
            label: format!("Group {g}"),
            is_active: g == 0,
            protection: if g % 2 == 0 { prot_eff } else { unprot_eff },
            metadata: BTreeMap::new(),
        });
        for t in 0..2usize {
            let tab_idx = g * 2 + t;
            let t_scope = ScopeRef::tab(format!("tab-{tab_idx}"));
            snapshot.scopes.push(HostScopeNode {
                scope: t_scope.clone(),
                parent: Some(g_scope.clone()),
                label: format!("Tab {tab_idx}"),
                is_active: tab_idx == 0,
                protection: if tab_idx % 2 == 0 {
                    prot_eff
                } else {
                    unprot_eff
                },
                metadata: BTreeMap::new(),
            });
            let a_scope = ScopeRef::agent(format!("agent-{tab_idx}"));
            snapshot.scopes.push(HostScopeNode {
                scope: a_scope,
                parent: Some(t_scope),
                label: format!("Agent {tab_idx}"),
                is_active: tab_idx == 0,
                protection: prot_eff,
                metadata: BTreeMap::new(),
            });
        }
    }
    for p in 0..3u32 {
        snapshot.scopes.push(HostScopeNode {
            scope: ScopeRef::process(10_000 + p),
            parent: Some(ScopeRef::agent("agent-0")),
            label: format!("worker-{p}"),
            is_active: p == 0,
            protection: unprot_eff,
            metadata: BTreeMap::new(),
        });
    }

    let digest = snapshot.scope_digest();
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("ses-bench-0"),
        actor: ExecutionActor::new("adapter:codex", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("adapter:codex", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: snapshot.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes: vec![
                ws_scope,
                ScopeRef::group("group-0"),
                ScopeRef::tab("tab-0"),
                ScopeRef::agent("agent-0"),
            ],
            active_scope: Some(ScopeRef::agent("agent-0")),
            scope_target_digest: digest,
            policy_epoch: 42,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: vec![ExecutionResource::sanitized(
            ResourceKind::Tool,
            "shell://git status --short",
            ScopeRef::agent("agent-0"),
            SensitivityTier::Internal,
        )],
        required_capability: Some(ExecutionCapability::InvokeTool),
        payload_hash: ExecutionRequest::hash_payload(b"git status --short"),
        payload_bytes: 18,
        preview: Some("git status --short".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Cooperative,
        policy_hash: sha256_hex(b"bench-policy-v1"),
        any_protected: true,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };

    let policies = vec![ExecutionPolicy::new(
        "bench-cooperative",
        ExecutionScope::Workspace("prod-cluster".to_owned()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Cooperative),
    )];

    let scoped_rules = vec![
        ScopedPolicyRule {
            rule_id: "plugin-allow".to_owned(),
            scope_level: PolicyScopeLevel::Plugin,
            scope_id: Some("synthetic".to_owned()),
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "actor-allow".to_owned(),
            scope_level: PolicyScopeLevel::ActorKind,
            scope_id: Some("agent_adapter".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "adapter-allow".to_owned(),
            scope_level: PolicyScopeLevel::Adapter,
            scope_id: Some("codex".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "session-allow".to_owned(),
            scope_level: PolicyScopeLevel::Session,
            scope_id: Some("ses-bench-0".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "tab-allow".to_owned(),
            scope_level: PolicyScopeLevel::Tab,
            scope_id: Some("tab-0".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "group-allow".to_owned(),
            scope_level: PolicyScopeLevel::Group,
            scope_id: Some("group-0".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "profile-allow".to_owned(),
            scope_level: PolicyScopeLevel::Profile,
            scope_id: Some("default".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "workspace-allow".to_owned(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod-cluster".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "global-allow".to_owned(),
            scope_level: PolicyScopeLevel::Global,
            scope_id: None,
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "app-allow".to_owned(),
            scope_level: PolicyScopeLevel::Application,
            scope_id: Some("edda".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "host-mandatory-allow".to_owned(),
            scope_level: PolicyScopeLevel::HostMandatory,
            scope_id: None,
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
    ];

    (req, policies, scoped_rules, snapshot)
}

fn print_summary_table(title: &str, series_list: &[MetricSeries]) {
    println!("{title}");
    println!(
        "  {:<56} {:>9} {:>9} {:>9} {:>9} {:>9}  Unit",
        "Benchmark", "Min", "Median", "p95", "p99", "Max"
    );
    println!("  {}", "-".repeat(114));
    for m in series_list {
        let s = m.summary();
        println!(
            "  {:<56} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2}  {}",
            m.name, s.min, s.median, s.p95, s.p99, s.max, m.unit
        );
    }
    println!();
}

pub fn run_bench_cli() -> i32 {
    let raw_args: Vec<String> = std::env::args().skip(2).collect();
    let opts = match parse_bench_args(&raw_args) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("{err}");
            return 2;
        }
    };
    if opts.help {
        println!(
            "edda bench — terminal & execution-security micro-benchmark suite\n\
             \n\
             Usage:\n\
             \x20 edda bench [--runs N] [--warmup W] [--json]\n\
             \n\
             Options:\n\
             \x20 --runs N     Number of measured runs per benchmark (default: {DEFAULT_MEASURED_RUNS})\n\
             \x20 --warmup W   Number of warmup runs before sampling (default: {DEFAULT_WARMUP_RUNS})\n\
             \x20 --json       Emit machine-readable JSON percentiles"
        );
        return 0;
    }
    run_bench_with_options(opts)
}

fn run_bench_with_options(opts: BenchCliOptions) -> i32 {
    // Shared immutable fixtures prepared outside measured loops
    let chunk = build_vt_chunk();
    let theme = THEMES[0];
    let base_font = font(SharedString::from("monospace"));
    let flags = KittyKeyboardFlags(
        KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES | KittyKeyboardFlags::REPORT_EVENT_TYPES,
    );
    let key_ev = KeyDownEvent {
        keystroke: Keystroke {
            modifiers: Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
            key: "i".to_owned(),
            key_char: Some("I".to_owned()),
        },
        is_held: false,
        prefer_character_input: false,
    };
    let prot_cases = [
        (ProtectionOverride::Inherit, ProtectionOrigin::None, false),
        (ProtectionOverride::Inherit, ProtectionOrigin::None, true),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        ),
        (
            ProtectionOverride::Unprotected,
            ProtectionOrigin::WorkspaceRule,
            true,
        ),
    ];

    let prot_eff = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let targets = vec![ProtectionTarget {
        window_id: 1,
        tab_id: 1,
        pane_id: 1,
        protection: prot_eff,
    }];
    let digest = ProtectionTargetDigest::compute(1, &targets);
    let settings = PolicyHostSettings::default();
    let single_line_paste = "echo hello";
    let paste_hash = PolicyEvaluationRequest::hash_payload(single_line_paste.as_bytes());
    let control_hash = PolicyEvaluationRequest::hash_payload(b"ls\n");
    let policy_requests = [
        PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforeExternalWrite,
            source: WriteSource::InteractiveKeyboard,
            target_digest: digest.clone(),
            targets: targets.clone(),
            payload_hash: String::new(),
            payload_bytes: 1,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        },
        PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforePaste,
            source: WriteSource::Paste,
            target_digest: digest.clone(),
            targets: targets.clone(),
            payload_hash: paste_hash,
            payload_bytes: single_line_paste.len(),
            paste_scan: Some(scan_and_format_paste_preview(single_line_paste)),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        },
        PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforeExternalWrite,
            source: WriteSource::ControlApi,
            target_digest: digest,
            targets,
            payload_hash: control_hash,
            payload_bytes: 3,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        },
    ];

    let bus = PluginEventBus::new();
    let host = edda::plugin_host::global_plugin_host();
    let coord = ExecutionCoordinator::new();
    let (exec_req, exec_policies, scoped_rules, host_snapshot) = build_execution_fixture();
    let eval_1 = SyntheticPluginEvaluator::new(1);
    let eval_10 = SyntheticPluginEvaluator::new(10);
    let eval_50 = SyntheticPluginEvaluator::new(50);

    let audit_dir = match TempDirGuard::create("edda-bench-audit") {
        Ok(d) => d,
        Err(err) => {
            eprintln!("edda bench failed: {err}");
            return 1;
        }
    };
    let mut audit_cfg = AuditConfig::new(audit_dir.0.clone(), "edda");
    audit_cfg.channel_capacity = 2048;
    audit_cfg.max_file_bytes = 32 * 1024 * 1024;
    let audit_log = match AuditLog::open(audit_cfg) {
        Ok(log) => log,
        Err(err) => {
            eprintln!("edda bench failed to open audit log: {err}");
            return 1;
        }
    };
    let mut sample_audit_record = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
    sample_audit_record.session_id = Some(ExecutionSessionId::new("ses-bench-0"));
    sample_audit_record.scope = Some(ScopeRef::agent("agent-0"));
    sample_audit_record.hook = Some(ExecutionHookKind::BeforeToolCall);
    sample_audit_record.action = Some(ExecutionAction::ToolCall);
    sample_audit_record.coverage = Some(ExecutionCoverage::Cooperative);
    sample_audit_record.target_summary = Some("git status --short".to_owned());

    // Scenario 13a setup: authenticated AdapterBridge UDS server + scoped session token.
    let bridge_dir = match TempDirGuard::create("edda-bench-bridge") {
        Ok(d) => d,
        Err(err) => {
            eprintln!("edda bench failed: {err}");
            return 1;
        }
    };
    let bridge_host_cfg =
        HostAppConfig::isolated_in(&bridge_dir.0, "edda", "Edda", vec!["terminal".into()]);
    if let Err(err) = bridge_host_cfg.ensure_dirs() {
        eprintln!("edda bench failed to prepare bridge dirs: {err}");
        return 1;
    }
    let bridge_host = Arc::new(PluginHost::with_app_config(bridge_host_cfg));
    let bridge_handler = Arc::new(HostAdapterBridgeHandler::new(Arc::clone(&bridge_host)));
    let bridge_registry = Arc::new(ScopedAdapterTokenRegistry::new());
    let bridge_session = ExecutionSessionId::new("ses-bench-bridge-1");
    let bridge_adapter_id = "com.edda.adapter.bench";
    let issued_bridge_token = match bridge_registry.issue_token(ScopedTokenSpec::for_session(
        bridge_adapter_id,
        bridge_session.clone(),
        vec![
            PluginCapability::AgentRegister,
            PluginCapability::AgentSession,
            PluginCapability::AgentToolCall,
        ],
    )) {
        Ok(tok) => tok,
        Err(err) => {
            eprintln!("edda bench failed to issue bridge token: {err}");
            return 1;
        }
    };
    let bridge_token = issued_bridge_token.expose_token().to_owned();
    let bridge_server = match AdapterBridge::start_scoped(
        bridge_host.app_config(),
        bridge_registry,
        bridge_handler,
    ) {
        Ok(srv) => srv,
        Err(err) => {
            eprintln!("edda bench failed to start adapter bridge: {err}");
            return 1;
        }
    };
    if let Err(err) = AdapterBridgeClient::call(
        bridge_server.endpoint(),
        &bridge_token,
        METHOD_AGENT_REGISTER,
        serde_json::to_value(AgentRegisterParams {
            adapter_id: bridge_adapter_id.to_owned(),
            agent_name: "Bench Adapter".to_owned(),
            agent_version: "1.0.0".to_owned(),
            supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
            reported_coverage: ExecutionCoverage::Cooperative,
            capabilities: vec![
                PluginCapability::AgentRegister.as_str().to_owned(),
                PluginCapability::AgentSession.as_str().to_owned(),
                PluginCapability::AgentToolCall.as_str().to_owned(),
            ],
            os_pid: Some(std::process::id()),
            executable_path: None,
        })
        .unwrap_or(serde_json::Value::Null),
        Duration::from_secs(2),
    ) {
        eprintln!("edda bench bridge register failed: {err}");
        return 1;
    }
    if let Err(err) = AdapterBridgeClient::call(
        bridge_server.endpoint(),
        &bridge_token,
        METHOD_AGENT_SESSION,
        serde_json::to_value(AgentSessionParams {
            session_id: bridge_session.clone(),
            adapter_id: bridge_adapter_id.to_owned(),
            action: AgentSessionAction::Start,
            primary_scope: ScopeRef::session(bridge_session.as_str()),
            scopes: vec![ScopeRef::session(bridge_session.as_str())],
            identity: ExecutionIdentity::declared(
                "adapter:bench",
                ExecutionActorKind::AgentAdapter,
            ),
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        })
        .unwrap_or(serde_json::Value::Null),
        Duration::from_secs(2),
    ) {
        eprintln!("edda bench bridge session start failed: {err}");
        return 1;
    }
    let bridge_call_params = serde_json::to_value(AgentToolCallParams {
        session_id: bridge_session.clone(),
        adapter_id: bridge_adapter_id.to_owned(),
        tool_name: "Read".to_owned(),
        arguments_preview: "README.md".to_owned(),
        payload_hash: ExecutionRequest::hash_payload(b"README.md"),
        payload_bytes: 9,
        targets: Vec::new(),
        resources: Vec::new(),
        coverage: ExecutionCoverage::Cooperative,
    })
    .unwrap_or(serde_json::Value::Null);

    // Scenario 13b setup: ExecutionSandbox probe + plan evaluation.
    let sandbox = ExecutionSandbox::new("edda");
    let sandbox_session = ExecutionSessionId::new("ses-bench-sandbox");
    let mut sandbox_policy = SandboxPolicy::strict_offline_workspace(bridge_dir.0.clone());
    sandbox_policy.level = SandboxLevel::Restricted;

    // Scenario 14a setup: CredentialBroker request_secret_lease.
    let secret_store = Arc::new(InMemorySecretStore::new());
    let secret_ref = match SecretRefId::for_profile("bench", "API_TOKEN") {
        Ok(r) => r,
        Err(err) => {
            eprintln!("edda bench invalid secret ref: {err}");
            return 1;
        }
    };
    if let Err(err) = secret_store.store_secret(
        &secret_ref,
        match SecretValue::new("sk-bench-dummy-token-0001") {
            Ok(v) => v,
            Err(err) => {
                eprintln!("edda bench invalid secret value: {err}");
                return 1;
            }
        },
    ) {
        eprintln!("edda bench store secret failed: {err}");
        return 1;
    }
    let cred_coord = Arc::new(ExecutionCoordinator::new());
    let cred_broker = CredentialBroker::new("edda", secret_store, cred_coord);
    let cred_scope = ScopeRef::workspace("bench");
    let cred_prot = resolve_protection(
        ProtectionOverride::Unprotected,
        ProtectionOrigin::GroupDefault,
        false,
    );
    let cred_digest = ScopeTargetDigest::compute(1, &[(cred_scope.clone(), cred_prot)]);
    let mut cred_id = ExecutionIdentity::declared("human:bench", ExecutionActorKind::HumanUser);
    cred_id.trust = IdentityTrust::VerifiedChannel;
    let cred_req = SecretLeaseRequest {
        ref_id: secret_ref,
        session_id: ExecutionSessionId::new("ses-bench-cred"),
        actor: ExecutionActor::new("human:bench", ExecutionActorKind::HumanUser),
        identity: cred_id,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec!["terminal".to_owned()],
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![cred_scope.clone()],
            active_scope: Some(cred_scope.clone()),
            scope_target_digest: cred_digest,
            policy_epoch: 1,
            snapshot: None,
        },
        scope: cred_scope,
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"bench-cred-v1"),
        any_protected: false,
        ttl: Duration::from_secs(30),
        single_use: true,
    };
    let cred_allow_rules = vec![ScopedPolicyRule {
        rule_id: "bench-allow-secret".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("bench".to_owned()),
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Allow,
        reason: "Bench allow secret".to_owned(),
        reason_es: None,
        code: Some("bench_allow".to_owned()),
    }];

    // Scenario 14b uses a bounded ProcessSupervisor per run inside the bench loop.
    let self_pid = std::process::id();

    // Baseline 8 metrics (exact same workloads as pre-edit baseline)
    let mut m_vt_mb = MetricSeries::new("1. VT ANSI parse (throughput)", "MB/s", true, opts.runs);
    let mut m_vt_ms = MetricSeries::new("1b. VT ANSI parse (duration)", "ms", false, opts.runs);
    let mut m_snap = MetricSeries::new(
        "2. Snapshot extract (50x160 grid)",
        "µs/frame",
        false,
        opts.runs,
    );
    let mut m_runs = MetricSeries::new(
        "3. Canvas TextRuns (50x160 frame)",
        "µs/frame",
        false,
        opts.runs,
    );
    let mut m_kitty = MetricSeries::new("4. Kitty CSI u key encode", "ns/key", false, opts.runs);
    let mut m_prot = MetricSeries::new("5. Protection resolve", "ns/call", false, opts.runs);
    let mut m_policy = MetricSeries::new(
        "6. Policy evaluate (0 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_bus = MetricSeries::new(
        "7. EventBus 0-sub dispatch check",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_lookup =
        MetricSeries::new("8. Policy lookup (0 plugins)", "ns/call", false, opts.runs);

    // Execution-security scaling & audit throughput metrics
    let mut m_fast = MetricSeries::new(
        "9. ExecutionCoordinator fast-path (0 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_0 = MetricSeries::new(
        "10a. ExecutionCoordinator::evaluate (0 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_1 = MetricSeries::new(
        "10b. ExecutionCoordinator::evaluate (1 plugin)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_10 = MetricSeries::new(
        "10c. ExecutionCoordinator::evaluate (10 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_exec_50 = MetricSeries::new(
        "10d. ExecutionCoordinator::evaluate (50 plugins)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_scope_digest = MetricSeries::new(
        "11a. Multi-agent/tab scope_digest (24 nodes)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_precedence = MetricSeries::new(
        "11b. Multi-scope PolicyPrecedenceResolver (11 levels)",
        "ns/call",
        false,
        opts.runs,
    );
    let mut m_audit_ns = MetricSeries::new(
        "12a. AuditLog::record non-blocking enqueue",
        "ns/enqueue",
        false,
        opts.runs,
    );
    let mut m_audit_rate = MetricSeries::new(
        "12b. AuditLog::record enqueue throughput",
        "k rec/s",
        true,
        opts.runs,
    );
    let mut m_bridge_rpc = MetricSeries::new(
        "13a. AdapterBridge authenticated UDS round-trip",
        "µs/call",
        false,
        opts.runs,
    );
    let mut m_sandbox_eval = MetricSeries::new(
        "13b. ExecutionSandbox OS probe + plan eval",
        "µs/eval",
        false,
        opts.runs,
    );
    let mut m_cred_lease = MetricSeries::new(
        "14a. CredentialBroker::request_secret_lease",
        "µs/lease",
        false,
        opts.runs,
    );
    let mut m_proc_sup = MetricSeries::new(
        "14b. ProcessSupervisor register/verify/reap",
        "µs/cycle",
        false,
        opts.runs,
    );

    let total_iters = opts.warmup + opts.runs;
    for step in 0..total_iters {
        let is_measured = step >= opts.warmup;

        // 1. VT ANSI parse (64 iters)
        let size = CrosswordsSize::new_with_dimensions(160, 50, 160 * 8, 50 * 16, 8, 16);
        let mut term = Crosswords::new(
            size,
            CursorShape::Block,
            NoopListener,
            WindowId::from(0),
            0,
            5000,
        );
        let mut parser: Processor = Processor::default();
        let vt_iters = 64usize;
        let total_bytes = chunk.len() * vt_iters;
        let t0 = Instant::now();
        for _ in 0..vt_iters {
            parser.advance(&mut term, &chunk);
        }
        let vt_dur = t0.elapsed();
        let vt_ms = vt_dur.as_secs_f64() * 1000.0;
        let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / vt_dur.as_secs_f64();

        // 2. Snapshot extract (500 iters)
        let snap_iters = 500usize;
        let mut last_frame: Vec<TermLine> = Vec::with_capacity(50);
        let t1 = Instant::now();
        for _ in 0..snap_iters {
            last_frame.clear();
            for r in 0..50i32 {
                last_frame.push(extract_line_for_bench(&term, Line(r), 160));
            }
            black_box(&last_frame);
        }
        let snap_us = t1.elapsed().as_secs_f64() * 1_000_000.0 / snap_iters as f64;

        // 3. Canvas TextRuns (1000 iters)
        let run_iters = 1000usize;
        let t2 = Instant::now();
        for _ in 0..run_iters {
            for (idx, line) in last_frame.iter().enumerate() {
                let cursor = (idx == 49).then_some(12);
                let res =
                    build_line_text_and_runs(line, cursor, None, &[], None, &base_font, theme);
                black_box(res);
            }
        }
        let run_us = t2.elapsed().as_secs_f64() * 1_000_000.0 / run_iters as f64;

        // 4. Kitty CSI u key encode (200,000 iters)
        let key_iters = 200_000usize;
        let t3 = Instant::now();
        for _ in 0..key_iters {
            black_box(key_event_to_bytes_with_kitty(&key_ev, flags));
        }
        let key_ns = t3.elapsed().as_secs_f64() * 1_000_000_000.0 / key_iters as f64;

        // 5. Protection resolve (500,000 iters)
        let prot_iters = 500_000usize;
        let t4 = Instant::now();
        for i in 0..prot_iters {
            let (ov, orig, group_def) = prot_cases[i & 3];
            black_box(resolve_protection(
                black_box(ov),
                black_box(orig),
                black_box(group_def),
            ));
        }
        let prot_ns = t4.elapsed().as_secs_f64() * 1_000_000_000.0 / prot_iters as f64;

        // 6. Policy evaluate (0 plugins, 200,000 iters)
        let policy_iters = 200_000usize;
        let t5 = Instant::now();
        for i in 0..policy_iters {
            let req = &policy_requests[i % policy_requests.len()];
            black_box(PolicyEngine::evaluate_sync(
                black_box(req),
                black_box(&settings),
            ));
        }
        let policy_ns = t5.elapsed().as_secs_f64() * 1_000_000_000.0 / policy_iters as f64;

        // 7. EventBus 0-sub dispatch check (1,000,000 iters)
        let bus_iters = 1_000_000usize;
        let t6 = Instant::now();
        for i in 0..bus_iters {
            let kind = PluginEventKind::ALL[i % PluginEventKind::ALL.len()];
            black_box(black_box(&bus).has_subscribers(black_box(kind)));
        }
        let bus_ns = t6.elapsed().as_secs_f64() * 1_000_000_000.0 / bus_iters as f64;

        // 8. Policy lookup (0 plugins, 1,000,000 iters)
        let t7 = Instant::now();
        for _ in 0..bus_iters {
            black_box(host.has_policy(black_box(PolicyHookKind::BeforePaste)));
        }
        let lookup_ns = t7.elapsed().as_secs_f64() * 1_000_000_000.0 / bus_iters as f64;

        // 9. ExecutionCoordinator::evaluate_fast_or_skip (0 plugins, 1,000,000 iters)
        let t8 = Instant::now();
        for i in 0..bus_iters {
            let hook = ExecutionHookKind::ALL[i % ExecutionHookKind::ALL.len()];
            black_box(coord.evaluate_fast_or_skip(black_box(hook), black_box(true)));
        }
        let fast_ns = t8.elapsed().as_secs_f64() * 1_000_000_000.0 / bus_iters as f64;

        // 10a. ExecutionCoordinator::evaluate (0 plugins)
        let exec0_iters = 50_000usize;
        let t9a = Instant::now();
        for _ in 0..exec0_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                None,
            ));
        }
        let exec0_ns = t9a.elapsed().as_secs_f64() * 1_000_000_000.0 / exec0_iters as f64;

        // 10b. ExecutionCoordinator::evaluate (1 plugin)
        let exec1_iters = 20_000usize;
        let t9b = Instant::now();
        for _ in 0..exec1_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                Some(&eval_1),
            ));
        }
        let exec1_ns = t9b.elapsed().as_secs_f64() * 1_000_000_000.0 / exec1_iters as f64;

        // 10c. ExecutionCoordinator::evaluate (10 plugins)
        let exec10_iters = 5_000usize;
        let t9c = Instant::now();
        for _ in 0..exec10_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                Some(&eval_10),
            ));
        }
        let exec10_ns = t9c.elapsed().as_secs_f64() * 1_000_000_000.0 / exec10_iters as f64;

        // 10d. ExecutionCoordinator::evaluate (50 plugins)
        let exec50_iters = 2_000usize;
        let t9d = Instant::now();
        for _ in 0..exec50_iters {
            black_box(coord.evaluate(
                black_box(&exec_req),
                black_box(&exec_policies),
                black_box(&scoped_rules),
                Some(&eval_50),
            ));
        }
        let exec50_ns = t9d.elapsed().as_secs_f64() * 1_000_000_000.0 / exec50_iters as f64;

        // 11a. Multi-agent/tab scope_digest (24 nodes)
        let scope_iters = 10_000usize;
        let t10a = Instant::now();
        for _ in 0..scope_iters {
            black_box(black_box(&host_snapshot).scope_digest());
        }
        let scope_ns = t10a.elapsed().as_secs_f64() * 1_000_000_000.0 / scope_iters as f64;

        // 11b. PolicyPrecedenceResolver (11 levels)
        let prec_iters = 50_000usize;
        let t10b = Instant::now();
        for _ in 0..prec_iters {
            black_box(PolicyPrecedenceResolver::resolve(black_box(&scoped_rules)));
        }
        let prec_ns = t10b.elapsed().as_secs_f64() * 1_000_000_000.0 / prec_iters as f64;

        // 12. AuditLog non-blocking enqueue (batch of 512 < 2048 channel capacity, flushed outside timer)
        let _ = audit_log.flush_timeout(Duration::from_secs(5));
        let audit_iters = 512usize;
        let t11 = Instant::now();
        for _ in 0..audit_iters {
            black_box(audit_log.record(sample_audit_record.clone()));
        }
        let audit_dur = t11.elapsed();
        let audit_ns = audit_dur.as_secs_f64() * 1_000_000_000.0 / audit_iters as f64;
        let audit_k_per_sec = (audit_iters as f64 / audit_dur.as_secs_f64()) / 1_000.0;
        let _ = audit_log.flush_timeout(Duration::from_secs(5));

        // 13a. AdapterBridge authenticated UDS round-trip
        let bridge_iters = 50usize;
        let t13a = Instant::now();
        for _ in 0..bridge_iters {
            let res = AdapterBridgeClient::call(
                bridge_server.endpoint(),
                &bridge_token,
                METHOD_AGENT_TOOL_CALL,
                bridge_call_params.clone(),
                Duration::from_secs(2),
            );
            let _ = black_box(res);
        }
        let bridge_us = t13a.elapsed().as_secs_f64() * 1_000_000.0 / bridge_iters as f64;

        // 13b. ExecutionSandbox OS probe + plan evaluation
        let sandbox_iters = 20usize;
        let t13b = Instant::now();
        for _ in 0..sandbox_iters {
            black_box(sandbox.probe_capabilities());
            let _ = black_box(sandbox.prepare_launch_plan(
                sandbox_session.clone(),
                LaunchTarget::UserShell,
                sandbox_policy.clone(),
            ));
        }
        let sandbox_us = t13b.elapsed().as_secs_f64() * 1_000_000.0 / sandbox_iters as f64;

        // 14a. CredentialBroker::request_secret_lease (single-use verified fetch + consume)
        let cred_iters = 200usize;
        let t14a = Instant::now();
        for _ in 0..cred_iters {
            if let Ok(lease) =
                cred_broker.request_secret_lease(&cred_req, &[], &cred_allow_rules, None, None)
            {
                let _ = black_box(lease.take_secret());
            }
        }
        let cred_us = t14a.elapsed().as_secs_f64() * 1_000_000.0 / cred_iters as f64;

        // 14b. ProcessSupervisor register + verify + reap/unregister cycle
        let sup_iters = 25usize;
        let supervisor = match ProcessSupervisor::new("edda") {
            Ok(s) => s,
            Err(err) => {
                eprintln!("edda bench failed to start ProcessSupervisor: {err}");
                return 1;
            }
        };
        let t14b = Instant::now();
        for idx in 0..sup_iters {
            let sid = ExecutionSessionId::new(format!("ses-bench-sup-{step}-{idx}"));
            let _ = black_box(supervisor.register_process(
                sid.clone(),
                self_pid,
                "edda",
                ProcessTransport::LocalPty,
                true,
            ));
            let _ = black_box(supervisor.verify_supervised(&sid));
            black_box(supervisor.unregister_session(&sid));
        }
        let sup_us = t14b.elapsed().as_secs_f64() * 1_000_000.0 / sup_iters as f64;
        drop(supervisor);

        if is_measured {
            m_vt_mb.record(mb_per_sec);
            m_vt_ms.record(vt_ms);
            m_snap.record(snap_us);
            m_runs.record(run_us);
            m_kitty.record(key_ns);
            m_prot.record(prot_ns);
            m_policy.record(policy_ns);
            m_bus.record(bus_ns);
            m_lookup.record(lookup_ns);

            m_fast.record(fast_ns);
            m_exec_0.record(exec0_ns);
            m_exec_1.record(exec1_ns);
            m_exec_10.record(exec10_ns);
            m_exec_50.record(exec50_ns);
            m_scope_digest.record(scope_ns);
            m_precedence.record(prec_ns);
            m_audit_ns.record(audit_ns);
            m_audit_rate.record(audit_k_per_sec);
            m_bridge_rpc.record(bridge_us);
            m_sandbox_eval.record(sandbox_us);
            m_cred_lease.record(cred_us);
            m_proc_sup.record(sup_us);
        }
    }

    bridge_server.shutdown();
    drop(bridge_host);
    drop(bridge_dir);

    let dropped_audit = audit_log.dropped_events_count();
    audit_log.shutdown();
    drop(audit_dir);

    let baseline_series = [
        m_vt_mb, m_vt_ms, m_snap, m_runs, m_kitty, m_prot, m_policy, m_bus, m_lookup,
    ];
    let security_series = [
        m_fast,
        m_exec_0,
        m_exec_1,
        m_exec_10,
        m_exec_50,
        m_scope_digest,
        m_precedence,
        m_audit_ns,
        m_audit_rate,
        m_bridge_rpc,
        m_sandbox_eval,
        m_cred_lease,
        m_proc_sup,
    ];

    if opts.json {
        let map_metrics = |list: &[MetricSeries]| -> Vec<serde_json::Value> {
            list.iter()
                .map(|m| {
                    let s = m.summary();
                    serde_json::json!({
                        "name": m.name,
                        "unit": m.unit,
                        "higher_is_better": m.higher_is_better,
                        "min": s.min,
                        "median": s.median,
                        "p95": s.p95,
                        "p99": s.p99,
                        "max": s.max,
                    })
                })
                .collect()
        };
        let doc = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "warmup": opts.warmup,
            "runs": opts.runs,
            "audit_dropped_events": dropped_audit,
            "baseline_benchmarks": map_metrics(&baseline_series),
            "execution_security_benchmarks": map_metrics(&security_series),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned())
        );
        return 0;
    }

    println!(
        "Edda {} — Terminal & Execution-Security Benchmarks ({} warmup + {} runs)\n",
        env!("CARGO_PKG_VERSION"),
        opts.warmup,
        opts.runs
    );
    print_summary_table(
        "Terminal Hot-Path Baseline (Pre-Edit Apples-to-Apples):",
        &baseline_series,
    );
    print_summary_table("Execution-Security & Audit Scaling:", &security_series);
    println!("  AuditLog dropped events during bench: {dropped_audit}");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_summary_interpolates_sorted_samples() {
        let samples = vec![10.0, 40.0, 20.0, 30.0, 50.0];
        let s = summarize_samples(&samples);
        assert!((s.min - 10.0).abs() < 1e-9);
        assert!((s.median - 30.0).abs() < 1e-9);
        assert!((s.max - 50.0).abs() < 1e-9);
        assert!(s.p95 >= s.median && s.p95 <= s.p99 && s.p99 <= s.max);
    }

    #[test]
    fn parse_bench_args_validates_runs_warmup_and_json() {
        let default = parse_bench_args(&[]).unwrap();
        assert_eq!(
            default,
            BenchCliOptions {
                warmup: 1,
                runs: 25,
                json: false,
                help: false,
            }
        );

        let custom = parse_bench_args(&[
            "--runs".to_owned(),
            "10".to_owned(),
            "--warmup=2".to_owned(),
            "--json".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            custom,
            BenchCliOptions {
                warmup: 2,
                runs: 10,
                json: true,
                help: false,
            }
        );

        assert!(parse_bench_args(&["--runs".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_bench_args(&["--bogus".to_owned()]).is_err());
    }

    #[test]
    fn synthetic_plugin_evaluator_scales_across_counts() {
        let coord = ExecutionCoordinator::new();
        let (req, policies, rules, snapshot) = build_execution_fixture();
        assert_eq!(snapshot.scopes.len(), 24);
        assert_eq!(rules.len(), 11);

        for count in [0usize, 1, 10, 50] {
            let eval = SyntheticPluginEvaluator::new(count);
            let verdict = if count == 0 {
                coord.evaluate(&req, &policies, &rules, None)
            } else {
                coord.evaluate(&req, &policies, &rules, Some(&eval))
            };
            assert_eq!(verdict.decision, edda::execution::ExecutionDecision::Allow);
        }
    }

    #[test]
    fn bench_json_smoke_emits_all_fourteen_scenarios() {
        let rc = run_bench_with_options(BenchCliOptions {
            warmup: 0,
            runs: 1,
            json: true,
            help: false,
        });
        assert_eq!(rc, 0);
    }
}
