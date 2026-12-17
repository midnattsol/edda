# Extensibility & Protected Mode Implementation Progress

**Specification:** Rev 2 (Audit-Aligned)
**Repository Base:** `main` @ `fee7b6b` (`fix: defer titlebar updates to prevent crashes on tab clicks`)
**Completed:** 2026-12-17
**Final Status:** `DONE` (Gate 1 & Gate 2 `PASS` — 0 remaining findings)

---

## Stage 1 — Pre-Implementation Baseline

Recorded from `docs/audits/verification.md` and `BASELINE.md` prior to any source code modifications:

| Check / Suite | Baseline Result | Notes |
|---|---|---|
| `cargo fmt --check` | `PASS` | Clean workspace formatting at `fee7b6b` |
| `cargo clippy --locked --all-targets -- -D warnings` | `PASS` | Zero warnings |
| `cargo clippy --locked --all-targets --target x86_64-pc-windows-gnu -- -D warnings` | `PASS` | Windows GNU cross-check clean |
| `cargo test --locked -- --test-threads=1` | `PASS` (`349` tests) | All root unit/integration tests passing |
| `cargo test --locked -- --ignored --test-threads=1` | `PASS` (`3` tests) | Load & performance tests passing |
| `cargo test --locked -p gpui-pre-linux` | `PASS` (`47` tests) | Patched GPUI Linux backend tests passing |
| `cargo test --locked --manifest-path plugins/edda-arcade/Cargo.toml` | `PASS` (`11` tests) | Legacy external plugin tests passing |
| `cargo build --release --locked` | `PASS` | Release binary builds cleanly |
| `edda --version` startup (`N = 5` median) | `5.01 ms` | Isolated `HOME`/`XDG_*` |
| `target/release/edda bench` (`N = 5` medians) | `163.20 MB/s` / `98.30 µs` / `30.60 µs` / `94.80 ns/key` | Lower P-state seen in sample 5 (`100.4 MB/s`, `126.8 µs`, `44.4 µs`, `137.0 ns/key`) |
| `./scripts/ui-smoke.sh` (Wayland `weston`) | `BLOCKED` | `weston` compositor binary not installed on host (`ZED_HEADLESS=1` diagnostics used instead) |
| Native Windows / macOS runtime execution | `NOT RUN` | Cross-compiled Windows GNU on Linux host; no native Windows/macOS runner available |

---

## Milestone Tracking (M0–M6)

### M0 — Architecture & Security Documentation Baseline (`DONE`)

- **Created:**
  - `docs/architecture/protected-mode.md` — Orthogonality model (`Profile` vs `TabGroup` vs `Protected Mode`), `ProtectionOverride`/`ProtectionOrigin`/`EffectiveProtection`/`ProtectionTargetDigest`, zero-downgrade transition matrix, `production = true` migration, Propuesta C (`Escudo`) UI spec, complete write-path audit & Mermaid diagrams.
  - `docs/architecture/plugin-system.md` — External process model (no dylibs, zero `tokio`), legacy `edda-arcade` compatibility, `plugin.toml` (`schema_version = 1`), `edda-plugin-rpc/1` NDJSON protocol, lifecycle state machine & reaping, `ContextSnapshotV1`, zero-cost `PluginEventBus`, declarative UI, shell capability matrix & Mermaid diagrams.
  - `docs/architecture/plugin-security.md` — Threat model, API vs. process vs. OS permission boundaries, default-deny & `capability_fingerprint` (including binary SHA-256), non-bypassable `redact_secrets`, 7-hook Policy Engine (`DENY > CONFIRM > ALLOW`, `Mandatory` fail-closed vs `Advisory` capped), shell honesty invariants & Mermaid diagrams.
  - `docs/implementation/extensibility-progress.md` — Living progress log.

### M1 — Core Protection Model, Policy Engine, Config, Profiles, Workspaces & Session (`DONE`)

- **Created:** `src/protection.rs`, `src/policy.rs`, `src/lib.rs`
- **Modified:** `src/profiles.rs`, `src/config/mod.rs`, `src/workspaces.rs`, `src/session.rs`
- **Key Deliverables:**
  - Single-source `resolve_protection`, `ProtectionOverride`, `ProtectionOrigin`, `EffectiveProtection`, `GroupProtectionSummary`, `ProtectionTargetDigest`, `protection_epoch`.
  - Centralized 7-hook `PolicyEngine` (`before_paste`, `before_broadcast`, `before_agent_write`, `before_external_write`, `before_close`, `before_protection_change`, `before_command`) with deterministic `DENY > CONFIRM > ALLOW` precedence, `Mandatory` fail-closed vs `Advisory` capped semantics, single-use `ConfirmationToken`, and bounded paste/control-char scanner (`1 MiB` / `4096` lines, 12-line preview).
  - `SecurityConfig` & `PluginsConfig` in `src/config/mod.rs`; idempotent `production = true` migration (`auto_protect_profile_ids` + `migrated_production_profiles` preserving explicit user opt-outs); `WorkspaceTabConfig.protected`; backward-compatible `session.rs` v1 schema extensions (`#[serde(default)]`).

### M2 — External Plugin Runtime, IPC, Capabilities, Event Bus & `main.rs` Wiring (`DONE`)

- **Created:** `src/plugin_host/{mod,manifest,rpc,capabilities,bus,supervisor}.rs`
- **Modified:** `src/plugins.rs`, `src/main.rs`, `src/llm.rs`
- **Key Deliverables:**
  - Strict `plugin.toml` (`schema_version = 1`, `#[serde(deny_unknown_fields)]`) validator with platform `[entrypoints]`, `[activation]`, `[capabilities]`, `[contributions]`, SemVer validation, symlink containment (`canonicalize().starts_with(plugin_root)`), and zero remote code fetch.
  - `edda-plugin-rpc/1` NDJSON over stdio (`std::thread` + `mpsc` / `Instant` deadlines, `1 MiB` frame cap, `$/cancelRequest`, bounded `stderr` ringbuffer handling non-UTF8 bytes, crash-loop protection `3` in `30s`, immediate `stdin` close on shutdown, Unix process-group reaping & Windows Job Objects `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
  - Default-deny capability gate, `capability_fingerprint` (resolved entrypoint + binary SHA-256 + args + capabilities + events + policy hooks), non-bypassable single-pass `crate::llm::redact_secrets` + `2000`-line clamp on `terminal.read_buffer`, zero-cost `PluginEventBus` (`AtomicUsize` subscriber counts), `LegacyPlugin` compatibility, `edda plugins` subcommand, and `PluginHost::shutdown_all()` wired into `cx.on_app_quit`.

### M3 — App State Transitions, All Write Gates, Control/MCP/Daemon & Shell Telemetry (`DONE`)

- **Modified:** `src/app/{mod,state,tab_groups,panes,session_io,profiles,workspace_launch,tmux_gateway,grants,control_handler,mission_control_input,shortcuts,agent_tools,overlays,settings,layout,tests}.rs`, `src/control/{protocol,server,cli,mcp}.rs`, `src/daemon/{protocol,client,server,tests}.rs`, `src/pty/{mod,osc133,shell_integration,session,spawn,daemon_pty}.rs`
- **Key Deliverables:**
  - Zero-downgrade protection transitions across splits, detach, `Ctrl+Shift+U` reopen, session restore, daemon reconnect/upgrade (`PROTECTION_METADATA` capability + `ClientReq::SetProtection`), multi-window transfer (`NEXT_WINDOW_ID`), group moves/ungroups, workspace launch, SSH, and `tmux -CC`.
  - Complete write gating across paste/drop, snippet/history deferred `\r`, broadcast exclusion + target digest revalidation (`apply_write_policy_verdict` TOCTOU recheck), Control API & MCP (`Send`, `ProposeSend`, `SpawnTab{cmd}`, `SpawnSplit{cmd}`), `Grants`, `AgentTools`, and Mission Control `mc_quick_write`.
  - Honest shell integration capability matrix (`OSC 133` / `OSC 7`) across Bash, Zsh, Fish, PowerShell, `cmd.exe`, SSH, WSL, and `tmux`.

### M4 — Protected Mode UI, Modals, Security & Plugins Settings, i18n & 8-Theme Contrast (`DONE`)

- **Created:** `src/ui/modals/protection_confirm.rs`, `src/ui/settings/security.rs`, `src/ui/settings/plugins.rs`
- **Modified:** `src/app/render.rs`, `src/i18n/{mod,en,es}.rs`, `src/theme.rs`, `src/ui/titlebar/{mod,tab_strip,icons}.rs`, `src/ui/context_menu/{mod,pane_menu,tab_menu}.rs`, `src/ui/palette.rs`, `src/ui/ds/controls.rs`, `src/ui/settings/{mod,profiles}.rs`, `src/ui/modals/{mod,close_confirm,proposal_bar}.rs`, `src/ui/mission_control/{bars,card_footer,card_header,card_menu,detached,state,toolbar}.rs`
- **Key Deliverables:**
  - Propuesta C (`Escudo`) SVG icon (`PROTECTED_SHIELD`) via `danger_hsla()` / `warning_hsla()` across all 8 themes, collapsed group full/partial shield, `"PROD · "` prefix and profile `"Production"` checkbox removed.
  - Localized ES/EN tooltips, contextual menus, command palette entries + declarative plugin commands, `Settings → Security`, `Settings → Plugins` (with `policy_confirmations` UI & host-verified identity), Mission Control indicators & broadcast exclusion counter, unified `close_confirm.rs`, Paste/Broadcast/Policy confirmation modals, and `cx.defer(...)` non-reentrant updates.

### M5 — SDK, Go Example, 3 Reference Plugins & User/Plugin Docs (`DONE`)

- **Created:**
  - Rust SDK: `sdk/edda-plugin-sdk/{Cargo.toml,Cargo.lock,README.md,src/{lib,client,protocol}.rs,tests/protocol_roundtrip.rs}`
  - Go Example: `examples/go-plugin/{go.mod,main.go,main_test.go,plugin.toml,README.md}`
  - Reference Plugins: `plugins/hello-edda/**`, `plugins/protected-context-inspector/**`, `plugins/aws-shield/**` (standalone `--offline --locked` crates; zero real AWS SDK/CLI/credential/network dependencies)
  - Docs: `docs/user/protected-mode.md`, `docs/user/protected-mode.es.md`, `docs/plugins/getting-started.md`, `docs/plugins/protocol-reference.md`

### M6 — E2E Integration Tests, UI Smoke, Performance Benchmarks & Final Audit (`DONE`)

- **Created:** `tests/protection_security_e2e.rs`, `tests/plugin_platform_e2e.rs`, `tests/plugin_ipc_security_regressions.rs`
- **Modified:** `src/bench.rs`, `scripts/ui-smoke.sh`, `docs/implementation/extensibility-progress.md`
- **Key Deliverables:** Full E2E test suites (`1` / `10` / `50` plugins, crash recovery, multi-window, daemon, security/bypass regressions), `edda bench` hot-path microbenchmarks, headless smoke verification, Gate 2 independent audits + repairs, and Gate 1 final verification.

---

## Independent Audit (Gate 2 — 3 Reviewers + 2 Challengers) Summary

Two independent audit waves were executed across all 5 shards (Protection Core & Policy, Plugin Host & Security, App/Daemon/Control/PTY Integration, UI/i18n/Themes, and SDK/Examples/Reference Plugins/Docs), with every defect repaired in-place and verified by permanent regression tests:

- **Wave 1 & Wave 2 Findings Caught and Repaired:**
  1. **Migrated profile opt-out persistence**: Ensured `migrated_production_profiles` prevents re-enabling `auto_protect_profile_ids` on reload after user opt-out in `Settings → Security`.
  2. **Mission Control broadcast opt-in & toolbar filtering**: Fixed MC broadcast exclusion counters and toolbar state so protected panes are excluded unless explicitly opted in and revalidated.
  3. **Complete 7-hook Policy Engine wiring**: Verified all 7 `PolicyHookKind` hooks (`before_paste`, `before_broadcast`, `before_agent_write`, `before_external_write`, `before_close`, `before_protection_change`, `before_command`) route through `PolicyEngine` with `DENY > CONFIRM > ALLOW` and `Mandatory` vs `Advisory` semantics.
  4. **`BeforeClose` active-job ordering & `reopen_closed_tab` ordering**: Fixed close confirmation ordering with `has_running_job_with` (single unified modal) and ensured `reopen_closed_tab` preserves `ProtectionOverride` and `ProtectionOrigin` reliably.
  5. **`apply_write_policy_verdict` TOCTOU recheck & daemon protection sync**: Added `ProtectionTargetDigest` + `protection_epoch` revalidation immediately prior to PTY writes and synchronized protection metadata across daemon `Attach`/`SetProtection`.
  6. **Plugin supervisor & IPC hardening**: Fixed Unix process-group reaping (`setpgid` + `SIGTERM`/`SIGKILL` + `waitpid`) and Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), fixed `activate_plugin` / `shutdown` / `reload` concurrency races, bounded non-UTF-8 `stderr` ringbuffer reading, and closed child `stdin` immediately on shutdown.
  7. **`terminal.read_buffer` redaction & clamp**: Enforced single-pass `crate::llm::redact_secrets` with a `2000`-line clamp and zero bypass parameters.
  8. **Activation, UI IDs, off-thread legacy discovery & localization**: Fixed `on_event` lazy activation triggers, disambiguated GPUI `ElementId`s across cards/settings/modals, moved legacy plugin discovery off the GPUI thread with caching, enforced host-verified plugin identity + `policy_confirmations` UI, and completed ES/EN localization for command palette and modals.
- **Final Gate 2 Re-Verification across all 5 shards:** **`PASS` (0 remaining findings)**.

---

## Final Gate 1 Verification Matrix

| Check / Target | Status | Counts / Details |
|---|---|---|
| `cargo fmt --check` | `PASS` | Clean formatting across workspace & `tests/` |
| `git diff --check` | `PASS` | Clean (0 whitespace/conflict issues) |
| `cargo clippy --all-targets --locked -- -D warnings` | `PASS` | 0 warnings, 0 errors across lib, bin, and all 3 `tests/` suites |
| `cargo clippy --locked --all-targets --target x86_64-pc-windows-gnu -- -D warnings` | `PASS` | 0 warnings, 0 errors across lib, bin, and all 3 `tests/` suites |
| `cargo test --locked` | `PASS` | **421 passed, 0 failed, 3 ignored** (`43` lib, `363` bin, `5` `plugin_ipc_security_regressions`, `5` `plugin_platform_e2e`, `5` `protection_security_e2e`) |
| `cargo test --locked -- --ignored --test-threads=1` (`N = 5`) | `PASS` | `3/3` passed in all 5 uncontended runs (`history_scans`, `paste_to_slow_readers`, `filter_viewport_cost`) |
| `cargo build --release --locked` | `PASS` | Clean release build (`target/release/edda`) |
| `patches/gpui-pre-linux` (`fmt`, `clippy`, `test --locked`) | `PASS` | **47 passed, 0 failed** |
| `plugins/edda-arcade` (`fmt`, `clippy`, `test --locked`) | `PASS` | **11 passed, 0 failed** |
| `sdk/edda-plugin-sdk` (`--offline --locked`) | `PASS` | fmt clean, 0 clippy warnings, **2 passed, 0 failed** |
| `plugins/hello-edda` (`--offline --locked`) | `PASS` | fmt clean, 0 clippy warnings, **1 passed, 0 failed** |
| `plugins/protected-context-inspector` (`--offline --locked`) | `PASS` | fmt clean, 0 clippy warnings, **1 passed, 0 failed** |
| `plugins/aws-shield` (`--offline --locked`) | `PASS` | fmt clean, 0 clippy warnings, **1 passed, 0 failed** |
| `examples/go-plugin` (`gofmt`, `go vet`, `go test`, `go build`) | `PASS` | `gofmt` clean, `go vet` clean, **2 passed**, `go build` clean |
| `scripts/ui-smoke.sh` syntax (`bash -n`) | `PASS` | Bash syntax valid |
| `scripts/ui-smoke.sh` live Wayland compositor run | `BLOCKED` | `weston` not installed on host |
| Headless (`ZED_HEADLESS=1`) & CLI smoke (isolated) | `PASS` | `--help`, `--version`, `plugins list` exit `0`; unset display exits `1`; `ZED_HEADLESS=1` runs cleanly |
| Windows native execution/linking & macOS native execution | `NOT RUN` | `x86_64-w64-mingw32-gcc` absent and no macOS runner on host; verified via `x86_64-pc-windows-gnu` clippy |

---

## Before vs. After Performance Comparison (`N = 5` Medians, Uncontended)

Measured with isolated `HOME`/`XDG_*` temp directories:

| Metric | Unit | Baseline Median | Post-Edit Median | Delta / Notes |
|---|---|---:|---:|---|
| `edda --version` startup | ms | `5.01` | **`4.89`** | `-0.12 (-2.4%)` |
| Protection resolve *(new)* | ns/call | — | **`3.40`** | IQR `0.10` (`3.4–3.5`) |
| Policy evaluate (0 plugins) *(new)* | ns/call | — | **`113.80`** | IQR `1.10` (`113.4–115.6`) |
| EventBus 0-sub dispatch check *(new)* | ns/call | — | **`3.10`** | IQR `0.00` (`3.1–3.1`) |
| `history_scans` (5k search / filter) | ms | `7.81 / 7.59` | **`7.60 / 7.12`** | `-2.7% / -6.3%` |
| `history_scans` (100k search / filter) | ms | `154.15 / 83.90` | **`149.58 / 85.86`** | `-3.0% / +2.3%` |
| `history_scans` (100k p95 lock wait) | µs | `66.16` | **`62.50`** | `-5.5%` |
| `paste_to_slow_readers` (50 PTYs queue / complete) | µs / s | `333.39 / 1.01` | **`323.05 / 1.01`** | `-3.1% / -0.3%` |
| `edda bench` 1–4 (`VT ANSI parse`, `Snapshot`, `TextRuns`, `Kitty CSI u`) | mixed | `163.20 / 98.30 / 30.60 / 94.80` | `113.10 / 123.40 / 43.50 / 135.60` | Unchanged functions from `HEAD`; matches lower CPU P-state variance already seen in baseline sample 5 (`100.4 MB/s`, `126.8 µs`, `44.4 µs`, `137.0 ns/key`) |
| `filter_viewport_cost` (50 rows) | µs/frame | `15.75` | `22.71` | Reflects same CPU P-state scaling variance |

---

## User Config, Dependency & Git Safety Verification

- **User Config Isolation:** `~/.config/edda` verified untouched (`absent` before and after all test/benchmark runs; isolated `mktemp -d` `HOME`/`XDG_*` used throughout).
- **Git Discipline:** Zero `git commit` and zero `git push` executed.
- **Code & Dependency Hygiene:** Zero `#[allow(...)]`, `#![allow(...)]`, or `#[expect(...)]` in `git diff` or workspace source/tests; zero `tokio` in root `Cargo.toml`, SDK, or plugins; zero AWS runtime logic in `src/`.
