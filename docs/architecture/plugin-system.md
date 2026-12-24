# Generic External Plugin Platform Architecture

**Status:** Approved Pre-Implementation Specification (Milestone 0)\
**Target Modules:** `crates/edda-app-host/src/plugin_host/{mod,manifest,rpc,capabilities,bus,supervisor}.rs`, `crates/edda-ui/src/plugins.rs`, `crates/edda-security-core/src/policy.rs`, `crates/edda-ui/src/lib.rs`

---

## 1. Architectural Principles

1. **External Processes Only (No Dynamic Libraries)**:
   - Edda strictly prohibits loading third-party dynamic libraries (`dlopen`, `LoadLibrary`, `dylib`/`cdylib`/`libloading`) into the main process. Every v1 plugin runs as an isolated child OS process communicating over bidirectional JSON-RPC 2.0 on `stdin`/`stdout` (NDJSON).
2. **Core Domain Decoupling**:
   - Edda's core contains zero AWS, cloud, Kubernetes, or vendor-specific logic. Security/compliance extensions such as `plugins/aws-shield/` consume the exact same generic `PluginHost`, `PolicyEngine`, `ContextSnapshotV1`, and `PluginEventBus` interfaces available to any third-party plugin.
3. **Zero `tokio` & Non-Blocking GPUI Main Thread**:
   - Root `Cargo.toml` has no `tokio` runtime. `PluginHost` uses dedicated `std::thread` reader/writer/supervisor loops, `std::sync::mpsc` / `async_channel`, and `std::time::Instant` deadlines (`recv_timeout`), notifying GPUI via `cx.background_executor()` / `cx.spawn(...)` and `cx.defer(...)`.
4. **Standalone Offline-Locked Ecosystem**:
   - `sdk/edda-plugin-sdk/` and reference plugins (`plugins/hello-edda/`, `plugins/protected-context-inspector/`, `plugins/aws-shield/`) are standalone crates matching `plugins/edda-arcade/Cargo.toml`, depending strictly on `serde` and `serde_json` so `--offline --locked` builds remain fast and hermetic. Go plugins (`examples/go-plugin/`) require only the Go standard library.
5. **Zero-Cost When Unused**:
   - When 0 plugins are installed or subscribed, `PluginEventBus` performs zero heap allocations, zero JSON serialization, and zero IPC (guarded by `AtomicUsize` subscriber counters).

---

## 2. Discovery & Legacy Compatibility (`crates/edda-ui/src/plugins.rs`, `crates/edda-app-host/src/plugin_host/`)

Edda supports two plugin tiers side by side:

| Tier | Discovery Location | Invocation | Capabilities & Permissions |
|---|---|---|---|
| **Manifest Plugins (v1)** | `<config_dir>/plugins/<dir>/plugin.toml` (`~/.config/edda/plugins/` on Unix, `%APPDATA%\edda\plugins\` on Windows) + local install paths in `PluginsConfig` | Managed by `PluginHost` via `edda-plugin-rpc/1` NDJSON stdio | Default-deny granular capabilities; explicit user consent + `capability_fingerprint` binding |
| **Legacy Executable Plugins** | Executable files `<config_dir>/plugins/<name>` or `edda-<name>` on `$PATH` (including `plugins/edda-arcade/`) | Launched via `edda <plugin>` or ephemeral local tab via `LegacyPlugin` adapter | **Zero implicit elevated permissions**; no RPC host context access, no policy hooks, no EventBus subscription |

---

## 3. Versioned Manifest Schema (`plugin.toml`, `schema_version = 1`)

Manifest parsing uses `#[serde(deny_unknown_fields)]` to reject typos or unvalidated extensions:

```toml
schema_version = 1
id = "com.example.hello-edda"     # Strict ASCII [a-z0-9._-], 3..=64 chars
name = "Hello Edda"
version = "0.1.0"                 # SemVer
author = "Example Contributors"
description = "Minimal reference plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
linux-x86_64 = "bin/linux-x86_64/hello-edda"
linux-aarch64 = "bin/linux-aarch64/hello-edda"
macos-aarch64 = "bin/macos-aarch64/hello-edda"
macos-x86_64 = "bin/macos-x86_64/hello-edda"
windows-x86_64 = "bin/windows-x86_64/hello-edda.exe"
# Optional single fallback if platform-specific key is omitted:
# entrypoint = "bin/hello-edda"
args = []

[activation]
# Lazy triggers (`Available` -> `Active`); default if omitted: on_command = true
on_startup = false
on_command = true
on_workspace = []
on_protected_mode = false
on_event = ["tab.protection_changed"]

[capabilities]
requested = ["context.read", "ui.notify", "commands.register"]
events = ["tab.protection_changed"]
policies = []                     # Subset of the 7 PolicyHookKind names

[contributions]
[[contributions.commands]]
id = "greet"
title_en = "Hello Edda: Inspect Active Tab"
title_es = "Hello Edda: Inspeccionar pestaña activa"

[[contributions.context_menu]]
target = "tab"                    # "tab" | "pane" | "group"
command_id = "greet"
title_en = "Inspect with Hello Edda"
title_es = "Inspeccionar con Hello Edda"
when_protected = "any"            # "any" | "protected" | "unprotected"

[[contributions.notifications]]
id = "warn_banner"
level = "warn"                    # "info" | "warn" | "danger"
title_en = "Protection Advisory"
title_es = "Aviso de protección"

[[contributions.actions]]
id = "quick_check"
command_id = "greet"
label_en = "Quick Check"
label_es = "Comprobación rápida"
surface = "palette"               # "palette" | "command_bar"

[[contributions.policy_confirmations]]
hook = "before_paste"
title_en = "Plugin Policy Confirmation"
title_es = "Confirmación de política de plugin"
detail_en = "Confirm action requested by plugin policy."
detail_es = "Confirma la acción solicitada por la política del plugin."

[[contributions.settings]]
key = "strict_mode"
kind = "bool"                     # "bool" | "string" | "enum" | "int"
default = true
label_en = "Strict confirmation"
label_es = "Confirmación estricta"
```

### Manifest Validation Rules

1. **Unique IDs**: Duplicate `id` values across discovered directories are flagged as `Incompatible` / validation error without overwriting existing entries.
2. **Protocol Range**: `min_edda_protocol <= "1.0" <= max_edda_protocol`; mismatches enter `Incompatible`.
3. **Path Containment**: Resolved entrypoint path must be relative, contain no `..` traversal, contain no remote URLs (`http://`, `https://`, etc.), exist as a regular executable file, and satisfy `canonicalize(entrypoint).starts_with(canonicalize(plugin_root))` to block symlink escapes.
4. **Known Capabilities, Events & Hooks**: Unknown capability strings, unknown event names, or unknown `PolicyHookKind` entries fail validation cleanly.

---

## 4. Plugin Lifecycle, Multi-Window Singleton & Process Supervision

```mermaid
stateDiagram-v2
    [*] --> Incompatible : "Invalid manifest / unsupported protocol / missing binary"
    [*] --> PendingConsent : "Valid manifest, no prior consent"
    [*] --> Disabled : "User disabled plugin"
    [*] --> Available : "Consented & enabled (not yet spawned)"

    PendingConsent --> Available : "User approves capabilities (fingerprint saved)"
    PendingConsent --> Disabled : "User denies / disables"

    Available --> Active : "Activation trigger (on_startup / on_command / on_workspace / on_protected_mode / on_event / policy hook)"
    Available --> PendingReconsent : "Manifest/binary/args/capabilities changed (fingerprint mismatch)"

    Active --> PendingReconsent : "Local update changes capability_fingerprint"
    Active --> Disabled : "User disables -> shutdown RPC -> reap"
    Active --> Available : "Idle / manual restart cycle"
    Active --> Error_CrashLoop : "Crash >= 3 times within 30s"

    Error_CrashLoop --> Active : "Explicit user Restart / Reset"
    Error_CrashLoop --> Disabled : "User disables"

    PendingReconsent --> Available : "User re-approves updated fingerprint"
    PendingReconsent --> Disabled : "User revokes / disables"

    Disabled --> Available : "User enables (fingerprint valid)"
    Disabled --> PendingConsent : "User enables (no consent yet)"
```

### Supervision & Cleanup Guarantees

- **Multi-Window Singleton**: One `PluginHost` singleton per Edda process serves all open GPUI windows (`WindowId`), avoiding duplicate plugin processes and split state.
- **Lazy Activation**: Plugins with `on_startup = false` remain in `Available` with **zero child processes spawned** until a matching `[activation]` trigger fires (`on_command`, `on_workspace`, `on_protected_mode`, `on_event`, or enabled policy hook).
- **Crash-Loop Protection**: Exponential backoff (`250ms`, `1s`, `3s`) up to 3 unexpected exits within `30s`, after which the plugin transitions to `Error(CrashLoop)` with its diagnostic stderr ringbuffer preserved for inspection in `Settings → Plugins`.
- **Cross-Platform Process Reaping**:
  - **Unix (`#[cfg(unix)]`)**: Spawned in its own process group (`setpgid(0, 0)`). Clean stop sends JSON-RPC `shutdown`, waits up to `1000ms`, then sends `SIGTERM` -> grace wait -> `SIGKILL` to the process group and `waitpid` to prevent zombies.
  - **Windows (`#[cfg(windows)]`)**: Attached to a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`CreateJobObjectW`), ensuring child trees cannot outlive Edda even on abrupt termination.
- **App Exit Hook**: `PluginHost::shutdown_all()` is invoked explicitly inside GPUI's `cx.on_app_quit(...)` in `crates/edda-ui/src/lib.rs` (not solely in `Drop` on a `OnceLock`), guaranteeing ordered shutdown and process reaping before `main()` exits.

---

## 5. `edda-plugin-rpc/1` Bidirectional JSON-RPC 2.0 Protocol

```mermaid
sequenceDiagram
    participant Host as Edda Host (PluginHost / PolicyEngine)
    participant Sup as Supervisor Thread (std::thread + mpsc)
    participant Plugin as External Plugin Process (stdio NDJSON)

    Host->>Sup: Spawn on activation trigger
    Sup->>Plugin: spawn(clean env, stdin/stdout/stderr pipes)
    Sup->>Plugin: JSON-RPC Request: initialize {protocol_version: "1.0", plugin_id, locale, settings}
    Plugin-->>Sup: Result: {name, version, protocol_version: "1.0", capabilities, policies}
    Sup->>Plugin: Notification: initialized {}
    Sup->>Host: Transition Available -> Active

    Note over Sup,Plugin: Normal Event / Policy / Action Flow (1 MiB frame cap)
    Host->>Sup: evaluate_policy(hook, context, timeout=1500ms)
    Sup->>Plugin: Request id=42: policy.evaluate {hook, targets, ...}
    alt Responds before deadline
        Plugin-->>Sup: Response id=42: {decision: "confirm", reason, code}
        Sup-->>Host: PolicyVerdict (precedence DENY > CONFIRM > ALLOW)
    else Deadline expires
        Sup->>Plugin: Notification: $/cancelRequest {id: 42}
        Sup-->>Host: Mandatory -> Fail-closed Confirm/Deny; Advisory -> Degrade + Warn
    end

    Note over Plugin,Host: Host API Call (Capability-Gated)
    Plugin->>Sup: Request id=7: context.get_snapshot {}
    Sup->>Host: Check capability "context.read"
    Host-->>Sup: ContextSnapshotV1 (stable win/tab/pane/group IDs, zero secrets)
    Sup-->>Plugin: Response id=7: ContextSnapshotV1
```

### Wire Framing, Budgets & Resilience

- **Framing**: UTF-8 JSON-RPC 2.0 objects delimited by `\n` (NDJSON) over `stdin`/`stdout`. `stderr` is never parsed as protocol; it is read asynchronously into a bounded diagnostic ringbuffer (`max 256 lines / 64 KiB`).
- **Frame Size Limit**: Strict **`1 MiB` (`1_048_576` bytes)** per NDJSON line in both directions. Oversized frames are drained without unbounded memory allocation and rejected with structured error `-32600` (`FrameTooLarge`).
- **Correlation & Cancellation**: Numeric/string `id` correlation table per plugin; deadline expiration emits JSON-RPC `$/cancelRequest { "id": ... }` and removes the pending waiter cleanly.
- **Timeouts**:
  - `initialize` handshake: `3000ms` (`INITIALIZE_TIMEOUT`)
  - `policy.evaluate` hook: `1500ms` (`POLICY_EVALUATE_TIMEOUT`)
  - `command.execute` invocation: `10000ms` (`COMMAND_EXECUTE_TIMEOUT`)
  - `shutdown` request: `1000ms` (`SHUTDOWN_TIMEOUT`)
- **Backpressure & Queue Bounds**: Bounded outbound RPC queue (`64` messages, `OUTBOUND_QUEUE_CAPACITY`), bounded inbound request queue (`64` requests, `INBOUND_REQUEST_QUEUE_CAPACITY`), and bounded per-subscriber event queue (`64` events, `SUBSCRIBER_EVENT_QUEUE_CAPACITY`). Saturated queues drop non-blockingly and increment atomic overflow counters (`outbound_dropped`, `total_dropped`), preventing memory growth or blocking the host.
- **Structured Error Codes**: Standard JSON-RPC (`-32700` Parse, `-32600` InvalidRequest / FrameTooLarge, `-32601` MethodNotFound, `-32602` InvalidParams, `-32603` Internal) plus Edda domain codes (`-32002` CapabilityDenied, `-32003` ConsentRequired, `-32004` Timeout, `-32005` ProtectedRejected).

---

## 6. Stable `ContextSnapshotV1` & Zero-Cost `PluginEventBus`

### Stable Composite Identifiers

Currently `EddaApp::next_id` starts at `1` in each window (`crates/edda-ui/src/app/state.rs`). To avoid cross-window collisions in plugins, Control APIs, and events:

- Each GPUI window receives a process-wide unique `WindowId` from a global `AtomicU64` (`NEXT_WINDOW_ID`).
- `ContextSnapshotV1` exposes globally unique composite external IDs (`win:<w>:tab:<t>`, `win:<w>:pane:<p>`, `win:<w>:grp:<g>`) alongside `window_id`, `tab_id`, `pane_id`, `group_id`—**never** visual array indices, raw PTY file descriptors, environment variable maps, or keyring secret values.
- Identifiers remain consistent across tab reordering, group collapse/expand, split operations, close/reopen (`Ctrl+Shift+U` where restored pane keeps stable new ID mapping), session restore, and daemon reattach.

### `PluginEventBus` Contracts

`PluginEventBus` maintains per-topic `AtomicUsize` subscriber counts (`if !bus.has_subscribers(topic) { return; }`) so unsubscribed events incur **zero allocations, zero serialization, and zero IPC**. High-frequency `tab.focused` and `terminal.cwd_changed` events coalesce over a `50ms` window (`EVENT_COALESCE_WINDOW`), while protection and command lifecycle events deliver FIFO. Terminal buffer reads (`terminal.read_buffer`) are explicit on-demand RPCs redacted host-side by `crate::llm::redact_secrets`, never broadcast on the event bus.

| Event Topic | Schema Version | Required Capability | Emission Timing | Payload Summary (`PluginEventPayload`) |
|---|---|---|---|---|
| `tab.focused` | `1` | `context.read` | After focus change (`50ms` coalesced) | `window_id`, `tab_id`, `group_id`, `effective_protection` |
| `tab.protection_changed` | `1` | `context.read` | After `EffectiveProtection` change (FIFO) | `window_id`, `tab_id`, `old`, `new`, `origin` |
| `group.protection_changed` | `1` | `context.read` | After `TabGroup.default_protected` change (FIFO) | `window_id`, `group_id`, `default_protected`, `summary` |
| `terminal.cwd_changed` | `1` | `context.read` | On `OSC 7` update (`50ms` coalesced) | `pane_id`, `cwd`, `hostname`, `is_remote` |
| `terminal.command_lifecycle` | `1` | `terminal.output_meta` | On `OSC 133` prompt/start/pre-exec/finished (FIFO) | `pane_id`, `phase`, `shell_kind`, `command_preview`, `exit_code`, `duration_ms` |
| `tab.closed` | `1` | `context.read` | After tab close (FIFO) | `window_id`, `tab_id`, `was_protected` |
| `window.closed` | `1` | `context.read` | After window close (FIFO) | `window_id` |

---

The [protocol reference](../plugins/protocol-reference.md) lists additional app, window, workspace, group, profile, tab, pane and daemon session events. Layout notifications compare stable IDs in successive window snapshots. The bridge checks subscriber counts and lazy activation triggers before computing each event family. It dispatches after releasing the window lock.

## 7. Declarative UI Contributions (`Settings → Plugins`)

Plugins **never** inject HTML, JavaScript, or arbitrary GPUI widgets. All UI surfaces are declared in `plugin.toml` (`[contributions]`) and rendered natively by Edda using `crates/edda-ui/src/ui/ds/*`:

- **Command Palette Commands**: Localized `title_en` / `title_es`, dispatched as `command.execute`.
- **Context Menu Entries**: Scoped to `"tab" | "pane" | "group"` and filtered by `when_protected` (`"any" | "protected" | "unprotected"`).
- **Notifications**: Host-rendered toasts/banners (`info` / `warn` / `danger`) attributed with the plugin's display name.
- **Settings**: Typed schema (`bool`, `string`, `enum`, `int`) persisted in `PluginsConfig` and rendered in `Settings → Plugins`.
- **Policy Confirmations**: Host-rendered confirmation modals identifying the requesting plugin, policy mode (`Mandatory` vs `Advisory`), and reason.

---

## 8. Shell Integration & Honest Capability Matrix

Edda's `crates/edda-terminal-core/src/pty/shell_integration.rs` and `crates/edda-terminal-core/src/pty/osc133.rs` inspect `OSC 133` (`A` prompt, `B` command start, `C` pre-exec, `D` exit status) and `OSC 7` (CWD). Edda **never** fabricates `before_command` guarantees by intercepting raw `Enter` keystrokes in the terminal emulator (which breaks multi-line prompts, vi-mode, TUIs, history expansion, aliases, and subshells).

| Environment / Shell | Know Prompt / Start (`OSC 133 A/B`) | Know Pre-Exec (`OSC 133 C`) | Know Final Command Text | Can Block Before Execution (`before_command`) | Accurate CWD (`OSC 7`) | Exposed Capability Level |
|---|---|---|---|---|---|---|
| **Zsh** (with Edda integration) | Yes | Yes | Partial (shell hook / line editor) | Hook-assisted only if shell hook cooperates; **not** universal | Yes | `TelemetryAndHook` (honest boundary) |
| **Bash** (with Edda integration) | Yes | Yes (`DEBUG` trap / `PS0`) | Partial (pre-expansion or `$BASH_COMMAND`) | Limited; fragile in subshells/pipelines | Yes | `TelemetryLimited` |
| **Fish** (with Edda integration) | Yes | Yes (`fish_preexec`) | Yes (`$argv[1]` on `fish_preexec`) | No native abort from `fish_preexec` event | Yes | `ObserveCommand` |
| **PowerShell (`pwsh`)** | Yes | Yes | Partial (PSReadLine / prompt) | Only via explicit PSReadLine accept hook | Yes | `TelemetryLimited` |
| **`cmd.exe`** | No | No | No | No | No (`conhost`/fallback) | `None` |
| **SSH (remote shell)** | Only if remote shell emits `OSC 133` | Only if remote emits `OSC 133` | No (untrusted/opaque remote TTY) | **No** | Only if remote emits `OSC 7` | `OpaqueRemote` |
| **WSL** | Mirrors inner Linux shell (`zsh`/`bash`/`fish`) | Mirrors inner shell | Mirrors inner shell | Same as inner Linux shell | Yes (with path mapping) | Mirrors inner shell |
| **`tmux` / `tmux -CC`** | Passthrough dependent on `tmux` version/config | Passthrough dependent | No | **No** | Passthrough dependent | `GatewayMultiplexed` |

**Honesty Invariant**: Every `ContextSnapshotV1` pane reports its verified `ShellTelemetryCapability`. If a plugin registers a `Mandatory` `before_command` policy on a pane whose shell cannot reliably enforce pre-exec blocking (`cmd.exe`, `ssh`, `tmux`, or shell integration disabled), Edda **never** silently downgrades to `Allow`—the UI (`Settings → Security` / `Settings → Plugins`) explicitly surfaces the shell limitation and treats unverified enforcement according to fail-closed policy rules.
