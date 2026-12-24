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

mod execution;
mod runtime;
mod suite;
use execution::{SyntheticPluginEvaluator, build_execution_fixture};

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
    match suite::run(opts) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}

#[cfg(test)]
mod tests;
