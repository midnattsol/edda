# Execution Security, Agent Supervision & Multiplatform Sandbox — Progress Log

**Plan Scope:** Fase 0, P0, P1, and P2 + Cross-Host Reusable Architecture (`crates/*` + `edda-headless-host` + Cynamon `Space`/`Workspace` compatibility)\
**Repository Base:** `main` @ `fee7b6b` (plus existing pre-Milestone-M0 uncommitted extensibility & Protected Mode changes preserved intact)\
**Current Phase:** Milestone M9 — Cross-Cutting E2E Suites, Benchmarks & Progress Report (`DONE`; Final Gate 1 & Gate 2 re-verification runs next on the final tree)

---

## Stage 1 — Reproducible Pre-Edit Baseline (`BASELINE_REPORT.md`)

Recorded verbatim from the read-only isolated pre-edit baseline verification run against `/home/midnattsol/code/oss/edda` (`HEAD` `fee7b6b` + pre-existing working tree):

- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `go version go1.24.4 linux/amd64`
- **Isolation:** Temporary `mktemp -d` sandboxes for `HOME`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `GOCACHE`, `DBUS_SESSION_BUS_ADDRESS="unix:path=$ISO/runtime/disabled-dbus"`, `EDDA_NO_UPDATE_CHECK=1`, with display/session variables unset. Zero modifications to `~/.config/edda` or active daemons.

### Pre-Edit Build, Lint, Test & Smoke Baseline

| Check / Target | Outcome | Exact Baseline Counts / Details |
|---|---|---|
| `cargo check --all-targets` | **PASS** (`exit 0`) | `1m 58s`, **0 warnings** (`edda` dev profile + `patches/gpui-pre-linux` + all test/bin targets) |
| `cargo clippy --all-targets` | **PASS** (`exit 0`) | `15.43s`, **0 warnings** |
| `cargo test` (root workspace) | **PASS** (`exit 0`) | **424 passed, 0 failed, 3 ignored** (`44` lib tests in `0.13s`; `365` bin tests + `3` ignored in `2.33s`; `5` `tests/plugin_ipc_security_regressions.rs` in `0.36s`; `5` `tests/plugin_platform_e2e.rs` in `5.24s`; `5` `tests/protection_security_e2e.rs` in `0.30s`; `0` doc-tests) |
| `cargo test` (`#[ignore]` load/bench tests) | **PASS** (`exit 0`) | **3 passed, 0 failed** (`pty::load_tests::history_scans`, `pty::load_tests::paste_to_slow_readers` in `5.23s`; `ui::terminal_view::lines::tests::filter_viewport_cost` in `0.02s`) |
| `sdk/edda-plugin-sdk` (`cargo test`) | **PASS** (`exit 0`) | **2 passed, 0 failed** (`0.08s` — `full_bidirectional_rpc_roundtrip`, `rejects_oversized_frames_at_1mib_boundary`) |
| `plugins/aws-shield` (`cargo test`) | **PASS** (`exit 0`) | **1 passed, 0 failed** (`0.00s` — `aws_shield_evaluates_synthetic_destructive_and_benign_fixtures_offline`) |
| `plugins/hello-edda` (`cargo test`) | **PASS** (`exit 0`) | **1 passed, 0 failed** (`0.01s` — `hello_edda_binary_executes_greet_and_protection_event`) |
| `plugins/protected-context-inspector` (`cargo test`) | **PASS** (`exit 0`) | **1 passed, 0 failed** (`0.01s` — `inspector_audits_protected_context_redacted_buffer_and_telemetry`) |
| `examples/go-plugin` (`go test -v ./...`) | **PASS** (`exit 0`) | **2 passed, 0 failed** (`0.010s` — `TestOversizedFrameDrainedAndNextLineReadable`, `TestGoPluginRPCRoundtrip`) |
| `scripts/ui-smoke.sh` | **BLOCKED / FAIL** (`exit 1`) | Missing host dependency: **`weston`** (`xvfb-run`, `xdotool`, `import`, `wl-copy` present; `./target/release/edda` `60,367,072` bytes present). Fallback `ZED_HEADLESS=1` / `weston` capability handling added in M8. |

### Pre-Edit Benchmark Baseline (`./target/release/edda bench`, 1 Warmup + 25 Measured Runs)

| Benchmark | Min | Median | p95 | p99 | Max | Unit |
|---|---:|---:|---:|---:|---:|---|
| 1. VT ANSI parse (throughput, higher is better) | 95.00 | **112.50** | 165.04 | 211.95 | 222.80 | MB/s |
| 1b. VT ANSI parse (duration, lower is better) | 27.87 | **55.23** | 59.60 | 64.05 | 65.40 | ms |
| 2. Snapshot extract (`50x160` grid) | 69.20 | **126.70** | 131.04 | 132.48 | 132.70 | µs/frame |
| 3. Canvas `TextRuns` (`50x160` frame) | 25.50 | **43.40** | 44.08 | 44.63 | 44.80 | µs/frame |
| 4. Kitty CSI u key encode | 78.70 | **136.60** | 155.78 | 170.52 | 174.50 | ns/key |
| 5. Protection resolve | 1.50 | **3.40** | 3.68 | 3.70 | 3.70 | ns/call |
| 6. Policy evaluate (`0` plugins) | 59.70 | **112.00** | 116.70 | 118.85 | 119.40 | ns/call |
| 7. EventBus `0`-sub dispatch check | 1.40 | **2.90** | 2.90 | 3.51 | 3.70 | ns/call |
| 8. Policy lookup (`0` plugins) | 1.60 | **2.10** | 2.20 | 2.35 | 2.40 | ns/call |

---

## Stage 2 — Milestone Tracking (M0–M9)

| Milestone | Scope | Key Deliverables | Status |
|---|---|---|---|
| **M0 (Fase 0)** | Architecture Docs, Threat Model & Baseline | `docs/architecture/{execution-security,agent-adapters,execution-sandbox,execution-threat-model}.md` + `docs/implementation/execution-security-progress.md` with complete Mermaid diagrams, cross-host crate contracts, verified agent capabilities, and baseline metrics. | **`DONE`** |
| **M1 (P0)** | `crates/edda-security-core` + Edda Core Facades | Generalized scopes (`Application`, `Workspace`, `Session`, `Agent`, `Terminal`, `Tab`, `Group`, `Process`), `ScopeTargetDigest`, 19 `ExecutionHookKind`s, `ExecutionCoverage`, `ExecutionIdentity`, non-deserializable single-use `HumanAuthorizationToken`, `DENY > CONFIRM > ALLOW`, zero-alloc atomic fast path; zero GPUI/Edda deps (`34` unit tests passing). | **`DONE`** |
| **M2 (P0)** | `crates/edda-plugin-host` (RPC v1.1 + Adapter Framework) | `HostAppConfig` per-host store isolation, `"1.0"`/`"1.1"` range-overlap negotiation, `PluginKind`, R3 capabilities, 19 manifest hooks, `HostContextProvider` + `EddaContextProviderBridge`, authenticated UDS (`0600` + `SO_PEERCRED`/`LOCAL_PEERCRED` + 256-bit token) / Windows pipe bridge, atomic config installer (`31` unit tests passing). | **`DONE`** |
| **M2b (P0/P2)** | `sdk/edda-plugin-sdk` v1.1 & Testing Utilities | v1.1 protocol types, `HostCapability` negotiation, `FakeHost`, `FakeAdapter`, `FakeToolExecutor`, fixtures (`--locked --offline`, `7` tests passing). | **`DONE`** |
| **M3 (P0)** | 4 Executable Agent Adapters & Docs | `adapters/{claude-code,codex,gemini-cli,reference-harness}` + `docs/plugins/adapter-development.md` (offline protocol & hook fixtures, atomic consent install/uninstall, honest coverage reporting; `22` tests passing across all 4 packages). | **`DONE`** |
| **M4 (P1)** | `crates/edda-exec-runtime` Part 1 + Edda Config | Bounded async `AuditLog` (CRC32 + torn-write recovery + rotation + redacted export), cross-platform `ProcessSupervisor`, `config.toml` migrations + hot-reload + precedence (`9` unit tests in `audit` + `process_supervision`). | **`DONE`** |
| **M5 (P2)** | `crates/edda-exec-runtime` Part 2 (Sandbox, FS/Net, Broker) | `ExecutionSandbox` (`Off`, `Observe`, `Restricted`, `Strict` launch refusal), Linux unprivileged Landlock/userns/seccomp/cgroup/pgrp/pidfd, macOS/Windows backends, `FsMediator`, `NetworkMode`, `CredentialBroker` (`InMemorySecretStore` + `KeyringSecretStore`; `12` unit tests in `sandbox`/`fs_mediation`/`credential_broker`). | **`DONE`** |
| **M6 (P0/P1/P2)** | Edda App, PTY, Control/MCP, Daemon & CLI | Wired all 19 hooks, `EddaContextProviderBridge`, daemon decision ownership + multi-window prompt deduplication + zero persisted tokens, `edda {audit,adapters,sandbox}` CLI, M6->M8 UI contract (`387` bin tests + `3` lib tests passing). | **`DONE`** |
| **M7 (P2)** | AWS Shield v2, 6 Offline Examples & `edda-headless-host` | `crates/edda-headless-host` (zero Edda/GPUI/PTY/daemon) proving **exact same `aws-shield` binary** works in both Edda and headless Workspace host (`3` cross-host proof tests); `14` offline `aws-shield` tests; `5` Rust offline-suite examples + `2` Go plugin tests. | **`DONE`** |
| **M8 (P2)** | GPUI UI/UX, 8 Themes, ES/EN i18n, Modals & `ui-smoke.sh` | Shield variants, coverage tooltip, Settings Security/Plugins, Secure Authorization Modal (Cancel default, Escape cancels, held-key & 300ms cooldown, anti-spoof), Audit History view, `ui-smoke.sh` `ZED_HEADLESS=1` fallback. | **`DONE`** |
| **M9 (Verify)** | Cross-Cutting E2E Suites, Benchmarks & Final Report | All 7 E2E suites (`tests/{protection_security_e2e,plugin_platform_e2e,plugin_ipc_security_regressions,execution_security_e2e,agent_adapters_e2e,sandbox_mediation_e2e,cross_host_reusability_e2e}.rs` — `35` E2E tests; workspace total `525 passed, 0 failed, 3 ignored`, plus all Gate 2 regression repairs verified cleanly), `src/bench.rs` percentiles + `ExecutionCoordinator` 0/1/10/50 scaling + multi-agent/tab scope + `AuditLog` enqueue benchmarks (`<= 5%` regression verified), and final `docs/implementation/execution-security-progress.md`. | **`DONE`** |

---

## Stage 3 — Post-Implementation Benchmarks & Regression Analysis (`<= 5%` Gate)

All post-implementation measurements ran on release binary `./target/release/edda bench` (`cargo build --release --locked`, `0` compiler warnings) in an isolated temp `HOME`/`XDG_*` sandbox (`1` warmup + `25` measured runs).

### 3.1 Terminal Hot-Path Regression Check vs `BASELINE_REPORT.md`

| Benchmark | Pre-Edit Median | Post-Edit Min | Post-Edit **Median** | Post-Edit p95 | Post-Edit p99 | Post-Edit Max | Unit | Median Delta | `<= 5%` Regression Gate |
|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| 1. VT ANSI parse (throughput, higher better) | 112.50 | 116.85 | **121.55** | 203.93 | 224.47 | 224.53 | MB/s | **+8.04%** *(faster)* | **PASS** |
| 1b. VT ANSI parse (duration, lower better) | 55.23 | 27.66 | **51.10** | 52.80 | 53.08 | 53.15 | ms | **-7.48%** *(faster)* | **PASS** |
| 2. Snapshot extract (`50x160` grid) | 126.70 | 71.06 | **125.18** | 130.18 | 131.17 | 131.35 | µs/frame | **-1.20%** *(faster)* | **PASS** |
| 3. Canvas `TextRuns` (`50x160` frame) | 43.40 | 25.07 | **42.97** | 43.21 | 43.91 | 44.13 | µs/frame | **-0.99%** *(faster)* | **PASS** |
| 4. Kitty CSI u key encode | 136.60 | 75.66 | **134.54** | 140.14 | 162.30 | 169.17 | ns/key | **-1.51%** *(faster)* | **PASS** |
| 5. Protection resolve | 3.40 | 1.55 | **3.44** | 3.71 | 3.83 | 3.87 | ns/call | **+1.18%** | **PASS** |
| 6. Policy evaluate (`0` plugins) | 112.00 | 58.90 | **109.76** | 125.06 | 131.80 | 133.00 | ns/call | **-2.00%** *(faster)* | **PASS** |
| 7. EventBus `0`-sub dispatch check | 2.90 | 1.26 | **2.49** | 2.51 | 2.51 | 2.52 | ns/call | **-14.14%** *(faster)* | **PASS** |
| 8. Policy lookup (`0` plugins) | 2.10 | 2.05 | **2.12** | 2.44 | 2.44 | 2.44 | ns/call | **+0.95%** | **PASS** |

Result: **Zero** terminal hot-path regressions exceed `5%` (maximum positive median delta is `+1.18%` / `+0.04 ns` on `Protection resolve`, and 6 of 8 benchmarks are faster post-implementation).

### 3.2 New Execution-Security, Plugin Scaling & Audit Throughput Benchmarks (`./target/release/edda bench`)

| Benchmark | Min | **Median** | p95 | p99 | Max | Unit | Notes |
|---|---:|---:|---:|---:|---:|---|---|
| 9. `ExecutionCoordinator::evaluate_fast_or_skip` (`0` plugins) | 1.41 | **2.86** | 2.87 | 2.93 | 2.94 | ns/call | Zero-alloc atomic bitmask fast path across all 19 hooks |
| 10a. `ExecutionCoordinator::evaluate` (`0` plugins) | 140.94 | **243.95** | 248.97 | 254.82 | 256.65 | ns/call | Coverage gate + 11-level `PolicyPrecedenceResolver` |
| 10b. `ExecutionCoordinator::evaluate` (`1` plugin) | 2852.28 | **4718.93** | 5051.42 | 5507.98 | 5630.75 | ns/call | Includes `sanitized_for_external()` Secret Shield pass + verdict folding |
| 10c. `ExecutionCoordinator::evaluate` (`10` plugins) | 4660.57 | **7407.50** | 8684.17 | 9131.58 | 9269.87 | ns/call | In-process `SyntheticPluginEvaluator` (`10` plugins) |
| 10d. `ExecutionCoordinator::evaluate` (`50` plugins) | 10719.95 | **17812.77** | 18915.83 | 19173.46 | 19250.39 | ns/call | Sublinear scaling (`~17.8 µs` at 50 plugins) |
| 11a. Multi-agent/tab `HostContextSnapshot::scope_digest` (`24` nodes) | 8364.83 | **12477.58** | 12638.79 | 12662.11 | 12665.58 | ns/call | 1 workspace + 4 groups + 8 tabs + 8 agents + 3 processes (SHA-256) |
| 11b. Multi-scope `PolicyPrecedenceResolver::resolve` (`11` levels) | 78.66 | **134.82** | 142.06 | 148.35 | 150.05 | ns/call | Full `HostMandatory > ... > Plugin` precedence chain |
| 12a. `AuditLog::record` non-blocking enqueue | 276.79 | **388.79** | 433.63 | 667.80 | 740.79 | ns/enqueue | Bounded `sync_channel` (`0` dropped events) |
| 12b. `AuditLog::record` enqueue throughput (higher better) | 1349.91 | **2572.11** | 3410.56 | 3602.69 | 3612.83 | k rec/s | Non-blocking producer rate before background NDJSON+CRC32 flush |

### 3.3 Post-Implementation `#[ignore]` Load & Viewport Microbenchmark Tests

- **`cargo test --locked --bin edda pty::load_tests -- --ignored --nocapture --test-threads=1`** (`exit 0`, `5.20s`):
  - `history_scans` (`5,000` lines): `search 7.214ms` (vs `8.019ms` baseline, **-10.0%**), `filter 7.053ms` (vs `7.584ms`, **-7.0%**), `incremental filter per update: 89.957µs` (vs `90.885µs`, **-1.0%**), `38 lock samples, p95 62.766µs, max 559.919µs` (vs `p95 80.601µs`).
  - `history_scans` (`100,000` lines): `search 149.569ms` (vs `160.624ms`, **-6.9%**), `filter 147.791ms` (vs `151.352ms`, **-2.4%**), `incremental filter per update: 96.248µs` (vs `92.468µs`, **+4.09%** <= 5%), `784 lock samples, p95 43.003µs, max 83.59µs` (vs `p95 56.126µs`).
  - `paste_to_slow_readers`:
    - `1` PTY: `queued 97.515µs`, `completed 1.014s`
    - `10` PTYs: `queued 108.708µs`, `completed 1.019s`
    - `25` PTYs: `queued 195.436µs`, `completed 1.009s`
    - `50` PTYs: `queued 249.629µs`, `completed 1.010s`
- **`cargo test --locked --bin edda ui::terminal_view::lines::tests::filter_viewport_cost -- --ignored --nocapture`** (`exit 0`, `0.02s`):
  - `50 filtered rows: 22.525µs per frame` (vs `23.484µs` baseline, **-4.1%** faster).

---

## Stage 4 — Post-Implementation Build, Lint, Test & Platform Verification Boundaries

### 4.1 Verified Checks (Linux Host + Cross-Compile Static Checks)

| Package / Check | Command | Outcome | Observed Counts / Notes |
|---|---|---|---|
| `src/bench.rs` format | `rustfmt --edition 2024 --check src/bench.rs` | **PASS** | Clean |
| Workspace clippy (Linux) | `cargo clippy --workspace --locked --all-targets -- -D warnings` | **PASS** | **0 warnings** (`src/bench.rs` + all 4 `crates/*` + `edda`) |
| Windows GNU clippy (4 core crates) | `cargo clippy --locked --all-targets --target x86_64-pc-windows-gnu -p edda-security-core -p edda-plugin-host -p edda-exec-runtime -p edda-headless-host -- -D warnings` | **PASS** | **0 warnings** |
| Release build | `cargo build --release --locked` | **PASS** | `42.94s`, **0 warnings** |
| `crates/edda-security-core` | `cargo test --locked -p edda-security-core` | **PASS** | **34 passed, 0 failed** |
| `crates/edda-plugin-host` | `cargo test --locked -p edda-plugin-host` | **PASS** | **31 passed, 0 failed** |
| `crates/edda-exec-runtime` | `cargo test --locked -p edda-exec-runtime` | **PASS** | **21 passed, 0 failed** |
| `crates/edda-headless-host` | `cargo test --locked -p edda-headless-host` | **PASS** | **3 passed, 0 failed** (proves exact same `aws-shield` binary works in Edda & headless Workspace host) |
| `edda` (`--lib` + `--bin edda`) | `cargo test --locked -p edda --lib --bin edda -- --test-threads=1` | **PASS** | **3 lib + 387 bin = 390 passed, 0 failed, 3 ignored** (3 ignored load tests also ran & passed separately) |
| `patches/gpui-pre-linux` | `cargo clippy --locked -p gpui-pre-linux --all-targets -- -D warnings && cargo test --locked -p gpui-pre-linux` | **PASS** | **0 warnings**, **47 passed, 0 failed** |
| `sdk/edda-plugin-sdk` | `cargo clippy --locked --offline ... -D warnings && cargo test --locked --offline ...` | **PASS** | **0 warnings**, **7 passed, 0 failed** |
| `plugins/aws-shield` | `cargo test --locked --offline --manifest-path plugins/aws-shield/Cargo.toml` | **PASS** | **14 passed, 0 failed** |
| `plugins/hello-edda` | `cargo test --locked --offline --manifest-path plugins/hello-edda/Cargo.toml` | **PASS** | **1 passed, 0 failed** |
| `plugins/protected-context-inspector` | `cargo test --locked --offline --manifest-path plugins/protected-context-inspector/Cargo.toml` | **PASS** | **1 passed, 0 failed** |
| `plugins/edda-arcade` | `cargo test --locked --offline --manifest-path plugins/edda-arcade/Cargo.toml` | **PASS** | **11 passed, 0 failed** |
| `adapters/claude-code` | `cargo test --locked --offline --manifest-path adapters/claude-code/Cargo.toml` | **PASS** | **7 passed, 0 failed** |
| `adapters/codex` | `cargo test --locked --offline --manifest-path adapters/codex/Cargo.toml` | **PASS** | **6 passed, 0 failed** |
| `adapters/gemini-cli` | `cargo test --locked --offline --manifest-path adapters/gemini-cli/Cargo.toml` | **PASS** | **5 passed, 0 failed** |
| `adapters/reference-harness` | `cargo test --locked --offline --manifest-path adapters/reference-harness/Cargo.toml` | **PASS** | **4 passed, 0 failed** |
| `examples/offline-suite` | `cargo test --locked --offline --manifest-path examples/offline-suite/Cargo.toml` | **PASS** | **5 passed, 0 failed** |
| `examples/go-plugin` | `gofmt -l . && go vet ./... && go test ./...` | **PASS** | **2 passed, 0 failed** (`0.013s`) |
| `scripts/ui-smoke.sh` | `bash -n scripts/ui-smoke.sh && bash scripts/ui-smoke.sh` | **PASS (headless fallback)** | `[SKIPPED weston screenshot capture: weston not installed; headless UI/CLI smoke passed]` |
| `tests/*.rs` E2E suites | `cargo test --workspace --locked -- --test-threads=1` | **PASS** | **35/35 passed**: `tests/execution_security_e2e.rs` (`8/8`), `tests/agent_adapters_e2e.rs` (`2/2`), `tests/sandbox_mediation_e2e.rs` (`6/6`), `tests/cross_host_reusability_e2e.rs` (`3/3`), `tests/protection_security_e2e.rs` (`6/6`), `tests/plugin_platform_e2e.rs` (`5/5`), `tests/plugin_ipc_security_regressions.rs` (`5/5`). |
| Root workspace total | `cargo test --workspace --locked -- --test-threads=1` | **PASS** | **525 passed, 0 failed, 3 ignored** (plus all Gate 2 regression repairs verified cleanly; Final Gate 1 & Gate 2 re-verification runs next on the final tree). |

### 4.2 Honest Cross-Platform & Environment Verification Boundaries

1. **Linux (`x86_64`, fully verified at runtime):** Landlock ABI probing + disposable child FS/network containment, `seccomp-bpf` / `PR_SET_NO_NEW_PRIVS`, `setpgid` / `pidfd_open` process tree tracking & escape detection (`Degraded`), UDS `0600` + `SO_PEERCRED` + 256-bit CSPRNG token adapter bridge, async NDJSON+CRC32 audit recovery, and cross-host `aws-shield` binary reuse all ran and passed live on Linux without root privileges.
2. **Windows (`x86_64-pc-windows-gnu`, static clippy verified; runtime/link untested):**
   - `cargo clippy --locked --all-targets --target x86_64-pc-windows-gnu -p edda-security-core -p edda-plugin-host -p edda-exec-runtime -p edda-headless-host -- -D warnings` passed with **0 warnings**.
   - `x86_64-w64-mingw32-gcc` is **not installed** on this Linux host, so full Windows binary linking, `gpui-pre-windows` C/resource compilation, Windows Job Objects, Restricted Tokens, AppContainer (`CreateAppContainerProfile`), ConPTY ACLs, and named pipe (`GetNamedPipeClientProcessId`) runtime behaviors could not be executed here and are covered only via portable unit tests + `x86_64-pc-windows-gnu` static clippy.
3. **macOS (portable model tests verified; Darwin runtime untested):**
   - Portable macOS sandbox capability degradation models (`sandbox::macos::tests::*`) pass on Linux and honestly report `Degraded`/`Unavailable` without claiming `Enforced` from deprecated `sandbox-exec`/Seatbelt or un-entitled App Sandbox.
   - Darwin-specific `LOCAL_PEERCRED`, `kqueue EVFILT_PROC`, macOS Keychain (`apple-native-keyring-store`), and Endpoint Security system extension behavior cannot be compiled or executed without macOS hardware.
4. **GUI Compositor (`weston` absent):** `scripts/ui-smoke.sh` ran cleanly using its M8 `ZED_HEADLESS=1` / capability fallback; nested Wayland screenshot capture across themes/locales/modals remains skipped while `weston` is absent on this host.
5. **External Hosts & Cloud APIs:** `../cynamon/` is absent on this host and untouched; zero real AWS/cloud/agent accounts or `~/.config/edda` files were accessed.
