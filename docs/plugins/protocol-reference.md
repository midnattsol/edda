# Edda Plugin & Execution Protocol Reference (`edda-plugin-rpc/1` v1.0 & v1.1)

This specification documents the `edda-plugin-rpc/1` protocol (`"1.0"` and `"1.1"`), `plugin.toml` (`schema_version = 1`) manifest schema, `PluginKind` role taxonomy, capabilities catalog, event bus contracts, all **19** `ExecutionHookKind` hooks, `ExecutionCoverage` semantics, `HostAppConfig` per-host isolation, authenticated local Adapter Bridge, error codes, and legacy plugin migration guide.

---

## 1. Transport, Protocol Negotiation & Framing (`edda-plugin-rpc/1`)

- **Protocol ID**: `edda-plugin-rpc/1`
- **Supported Host Range**: `HOST_MIN_PROTOCOL = (1, 0)`, `HOST_MAX_PROTOCOL = (1, 1)` (`"1.0"` and `"1.1"`).
  - Range-overlap negotiation (`negotiate_protocol_range`): a manifest declaring `[min_edda_protocol..=max_edda_protocol]` is compatible iff `max(min, (1,0)) <= min(max, (1,1))`, negotiating the highest overlapping version (`"1.0"` for legacy v1.0 plugins, `"1.1"` for v1.1 plugins/adapters).
- **Encoding**: UTF-8 JSON-RPC 2.0 objects (`"jsonrpc": "2.0"`), framed as newline-delimited JSON (**NDJSON**, `\n` separated) over `stdin` and `stdout`.
- **Stderr Separation**: `stderr` is never parsed as RPC. The host reads `stderr` asynchronously into a bounded diagnostic ringbuffer (**256 lines / 64 KiB**, max `4096` bytes per line).
- **Frame Size Limit**: Strict **`1 MiB` (`1_048_576` bytes)** per NDJSON line in both directions. Oversized lines are drained without unbounded memory allocation and flagged with `-32600` (`FrameTooLarge`).
- **Queue Bounds & Timeouts**:
  - Outbound host queue: `64` frames (`OUTBOUND_QUEUE_CAPACITY`), non-blocking with drop counter accounting.
  - Inbound host-request queue: `64` requests (`INBOUND_REQUEST_QUEUE_CAPACITY`).
  - Concurrent execution evaluations cap: `32` (`MAX_CONCURRENT_EXECUTION_EVALUATIONS`).
  - `initialize` handshake timeout: `3,000 ms` (`INITIALIZE_TIMEOUT`).
  - `execution/evaluate` & `policy.evaluate` timeout: `1,500 ms` (`POLICY_EVALUATE_TIMEOUT`).
  - `command.execute` timeout: `10,000 ms` (`COMMAND_EXECUTE_TIMEOUT`).
  - `shutdown` timeout: `1,000 ms` (`SHUTDOWN_TIMEOUT`).

### Handshake & Lifecycle RPCs

#### Host → Plugin Requests & Notifications

| Method | Protocol | Kind | Params | Response / Behavior |
|---|---|---|---|---|
| `initialize` | `1.0` & `1.1` | Request | `{ protocol_version, edda_version, plugin_id, granted_capabilities, subscribed_events, settings, locale, host_app_id?, host_capabilities? }` | `{ protocol_version?, name?, version?, capabilities?, policies? }` (`host_app_id` and `host_capabilities` are populated for `"1.1"` sessions) |
| `initialized` | `1.0` & `1.1` | Notification | `{}` | Sent after `initialize` succeeds; plugin may begin emitting host requests |
| `command.execute` | `1.0` & `1.1` | Request | `{ command_id, args }` | Arbitrary JSON result; requires `commands.register` |
| `policy.evaluate` | `1.0` (& fallback) | Request | `PolicyEvaluationRequest` | `{ decision: "allow" \| "confirm" \| "deny", reason?, code? }` |
| `execution/evaluate` | `1.1` | Request | `ExecutionEvaluateParams { request: ExecutionRequest, timeout_ms? }` | `ExecutionVerdictResult { decision, reason?, code?, coverage_at_eval? }` |
| `execution/coverage` | `1.1` | Request | `ExecutionCoverageParams` | `ExecutionCoverageResult { session_id?, snapshot?, aggregate_coverage }` |
| `event.emit` | `1.0` & `1.1` | Notification | `DispatchedEvent { seq, topic, payload }` | Delivered only to plugins subscribed to `topic` |
| `$/cancelRequest` | `1.0` & `1.1` | Notification | `{ id }` | Emitted when a host request deadline expires |
| `shutdown` | `1.0` & `1.1` | Request | `{}` | Plugin flushes/cleans up and replies before exiting |

#### Plugin / Adapter → Host Requests

| Method | Required Capability | Params | Result |
|---|---|---|---|
| `context.get_snapshot` (aliases: `context.get_active`, `context/get_snapshot`) | `context.read` | `{}` | `ContextSnapshotV1` |
| `context/get_host_snapshot` | `context.read` | `{}` | `HostContextSnapshot` (host-agnostic `ScopeRef` hierarchy + `host_app_id` + `host_capabilities`) |
| `terminal.read_buffer` | `terminal.read_buffer` | `{ pane_id, max_lines? }` (`max_lines` clamped `1..=2000`, default `200`) | `{ pane_id, text, redaction_count }` (always Secret-Shield redacted) |
| `terminal.send` | `terminal.write` | `{ pane_id, text }` (non-empty) | `{ pane_id, outcome: "sent" \| "proposal_queued" }` (subject to Policy Engine) |
| `terminal.propose_send` | `terminal.write` | `{ pane_id, text }` (non-empty) | `{ pane_id, outcome: "proposal_queued" }` |
| `ui.notify` | `ui.notify` | `{ level: "info" \| "warn" \| "danger", title, body? }` | `{ ok: true }` |
| `agent/register` | `agent.register` | `AgentRegisterParams` | `AgentRegisterResult` |
| `agent/session` | `agent.session` | `AgentSessionParams` | `AgentSessionResult` |
| `agent/observe` | `agent.observe` | `AgentObserveParams` | `AgentObserveResult` |
| `agent/authorize` | `agent.authorize` | `AgentAuthorizeParams` | `AgentAuthorizeResult` |
| `agent/tool_call` | `agent.tool_call` | `AgentToolCallParams` | `AgentToolCallResult` |
| `execution/evaluate` | `execution.evaluate` | `ExecutionEvaluateParams` | `ExecutionVerdictResult` |
| `execution/coverage` | `execution.coverage` | `ExecutionCoverageParams` | `ExecutionCoverageResult` |

---

## 2. Manifest Schema (`plugin.toml`, `schema_version = 1`) & `PluginKind`

Manifest structs use strict field validation (`deny_unknown_fields`); unknown keys fail validation.

### Four-Role `PluginKind` Taxonomy & Role Separation

`kind` defaults to `"utility_plugin"` when omitted (preserving `"1.0"` manifest compatibility). `crates/edda-plugin-host/src/adapters/mod.rs` enforces strict role separation (`validate_plugin_role`):

| `PluginKind` | Allowed Role | Prohibited Cross-Role Capabilities / Hooks |
|---|---|---|
| `utility_plugin` | UI commands, context inspection, notifications, optional legacy/execution hooks | Cannot request `agent.register`, `agent.authorize`, `agent.tool_call`, or `credential.broker_ref` |
| `policy_plugin` | Evaluates policy/execution hooks (`policy.evaluate`, `execution.evaluate`) | Cannot request `agent.register`, `agent.session`, `agent.tool_call`, `terminal.write`, or `credential.broker_ref` |
| `adapter` | External agent CLI/session bridge (`agent.*`) | Cannot request `policy.evaluate` or `credential.broker_ref`, or declare `[capabilities.policies]` hooks |
| `supervised_execution_backend` | Isolated runtime/sandbox execution harness mediating processes, tools, and coverage | Permitted to combine `agent.*`, `execution.*`, and `credential.broker_ref` inside isolated supervision |

### Manifest Example

```toml
schema_version = 1
id = "com.example.plugin"         # ASCII [a-z0-9._-], 3..=64 chars, no leading/trailing '.' or '..'
name = "Example Plugin"           # 1..=128 bytes
version = "0.2.0"                 # Strict SemVer MAJOR.MINOR.PATCH
author = "Author Name"            # Non-empty
description = "Plugin summary"    # Non-empty
kind = "policy_plugin"            # "utility_plugin" | "policy_plugin" | "adapter" | "supervised_execution_backend"
min_edda_protocol = "1.0"         # MAJOR.MINOR
max_edda_protocol = "1.1"         # MAJOR.MINOR (>= min_edda_protocol)

[entrypoints]
linux-x86_64 = "bin/linux-x86_64/plugin"
linux-aarch64 = "bin/linux-aarch64/plugin"
macos-aarch64 = "bin/macos-aarch64/plugin"
macos-x86_64 = "bin/macos-x86_64/plugin"
windows-x86_64 = "bin/windows-x86_64/plugin.exe"
entrypoint = "bin/plugin"         # Optional fallback if platform-specific key is omitted
args = []                         # Static CLI arguments passed to entrypoint

[activation]
on_startup = false
on_command = true                 # Default true if [activation] is omitted
on_workspace = []                 # Optional workspace names
on_protected_mode = false         # Activate lazily when any scope/tab is protected
on_event = []                     # Subset of valid event topics

[capabilities]
requested = ["context.read", "execution.evaluate", "ui.notify", "commands.register"]
events = ["tab.protection_changed", "execution.coverage_changed"]
policies = ["before_paste", "before_tool_call", "after_action"]

[contributions]
[[contributions.commands]]
id = "cmd_id"
title_en = "Command Title"
title_es = "Título del comando"

[[contributions.context_menu]]
target = "tab"                    # "tab" | "pane" | "group"
command_id = "cmd_id"             # Must exist in contributions.commands
title_en = "Menu Label"
title_es = "Etiqueta de menú"
when_protected = "any"            # "any" | "protected" | "unprotected"

[[contributions.notifications]]
id = "notif_id"
level = "info"                    # "info" | "warn" | "danger"
title_en = "Notification Title"
title_es = "Título de notificación"

[[contributions.actions]]
id = "action_id"
command_id = "cmd_id"             # Must exist in contributions.commands
label_en = "Action Label"
label_es = "Etiqueta de acción"
surface = "palette"               # "palette" | "command_bar"

[[contributions.policy_confirmations]]
hook = "before_tool_call"         # Any of the 19 ExecutionHookKind names
title_en = "Confirmation Title"
title_es = "Título de confirmación"
detail_en = "Detail text"
detail_es = "Texto de detalle"

[[contributions.settings]]
key = "setting_key"
kind = "bool"                     # "bool" | "string" | "enum" | "int"
default = true                    # Must match `kind` (and `options` if enum)
options = []                      # Used when kind = "enum"
label_en = "Setting Label"
label_es = "Etiqueta de ajuste"
```

### Path Containment Rules

- Entrypoints **must** be relative paths inside `plugin_root`.
- Remote URLs (`http://`, `https://`, `file://`, `://`), absolute paths, drive-prefixed paths, `..` traversal, and symlinks resolving outside `canonicalize(plugin_root)` are rejected with `UnsafeEntrypointPath`.
- The resolved entrypoint must exist as a regular executable file (Unix mode `0o111`; Windows `.exe`/`.cmd`/`.bat`).

---

## 3. Capabilities Catalog (v1.0 + v1.1)

Hosts enforce **default-deny**: every capability must be declared in `plugin.toml` and explicitly approved by the user within that host's `HostAppConfig`.

| Capability ID | Risk Tier | Grants Access To |
|---|---|---|
| `context.read` | `low` | `context.get_snapshot`, `context/get_host_snapshot`, and context events |
| `ui.notify` | `low` | `ui.notify` host toast notifications |
| `commands.register` | `low` | Declarative commands, actions, context menus, and `command.execute` |
| `policy.observe` | `low` | Observe legacy policy outcome metadata |
| `agent.observe` | `low` | Emit post-hoc `agent/observe` telemetry |
| `execution.observe` | `low` | Observe `execution/observe` / `after_action` outcomes |
| `execution.coverage` | `low` | Query or report `execution/coverage` and subscribe to `execution.coverage_changed` |
| `terminal.output_meta` | `medium` | `terminal.command_lifecycle` metadata events |
| `shell.telemetry` | `medium` | Shell telemetry & OSC 133/7 capability metadata |
| `policy.evaluate` | `medium` | Participate in `policy.evaluate` hooks |
| `execution.evaluate` | `medium` | Participate in `"1.1"` `execution/evaluate` across all 19 `ExecutionHookKind`s |
| `agent.register` | `medium` | Register external agent adapter via `agent/register` |
| `agent.session` | `medium` | Manage agent session lifecycle via `agent/session` |
| `terminal.read_buffer` | `high` | `terminal.read_buffer` (non-bypassably redacted via Secret Shield) |
| `agent.authorize` | `high` | Request pre-execution authorization via `agent/authorize` |
| `agent.tool_call` | `high` | Mediate structured tool calls via `agent/tool_call` |
| `credential.broker_ref` | `high` | Request reference-only secret leases (`SecretRefId`, zero raw secrets returned to plugins) |
| `terminal.write` | `critical` | `terminal.send` and `terminal.propose_send` (gated by Policy Engine & Protected Mode) |

---

## 4. Cross-Host Context, `HostAppConfig` & Capability Negotiation

### `HostAppConfig` Per-Host Isolation

`HostAppConfig` (`crates/edda-plugin-host/src/host_profile.rs`) guarantees strict separation between host applications (Edda, `edda-headless-host`, Cynamon, etc.):

- **`app_id` & `host_capabilities`**: Advertised in `InitializeParams` and `HostContextSnapshot`.
- **Isolated storage**: `consents.toml`, `plugin_settings.toml`, `policy_overrides.toml`, `plugins/`, `plugin-data/`, `audit/`, and adapter sockets/pipes all live under host-specific directories (`<config_dir>`, `<data_root>`, `<runtime_dir>`).
- **Fingerprint binding**: For `"1.1"` manifests, `compute_execution_capability_fingerprint` includes `host_app_id` and `plugin_kind_tag`. Approving a plugin binary in Edda never approves it in another host.

### Standard `HostCapability` Tokens & `ScopeKind`s

- `HostCapability` tokens: `"workspace"`, `"session"`, `"agent"`, `"terminal"`, `"tab"`, `"group"`, `"process"`, `"pty"` (plus custom tokens such as `"execution"`).
- `ScopeKind`: `application`, `workspace`, `session`, `agent`, `terminal`, `tab`, `group`, `process`, `custom(String)`.
- Cross-host plugins inspect `InitializeParamsV11.host_capabilities` and `ExecutionRequest.context.scopes` rather than assuming `tab` or `terminal` scopes exist.

---

## 5. Event Bus Catalog (`PluginEventKind`)

`PluginEventBus` tracks subscriber counts atomically (`AtomicUsize`). When **0 plugins** subscribe to a topic, the host skips payload construction, serialization, and IPC completely. High-frequency `tab.focused` and `terminal.cwd_changed` events coalesce over a **50 ms** window; protection, coverage, and lifecycle events deliver FIFO. Each subscriber queue holds `64` events.

All `event.emit` notifications use `DispatchedEvent { seq, topic, payload }` where `payload` is tagged with `"topic"`:

| Topic | Required Capability | Coalesced (50 ms) | `payload` Fields (`schema_version = 1`) |
|---|---|---|---|
| `tab.focused` | `context.read` | Yes | `window_id`, `tab_id`, `group_id`, `effective_protection` |
| `tab.protection_changed` | `context.read` | No | `window_id`, `tab_id`, `old`, `new`, `origin` |
| `group.protection_changed` | `context.read` | No | `window_id`, `group_id`, `default_protected`, `summary` |
| `terminal.cwd_changed` | `context.read` | Yes | `pane_id`, `cwd`, `hostname`, `is_remote` |
| `terminal.command_lifecycle` | `terminal.output_meta` | No | `pane_id`, `phase` (`prompt`\|`command_start`\|`pre_exec`\|`finished`), `shell_kind`, `command_preview`, `exit_code`, `duration_ms` |
| `tab.closed` | `context.read` | No | `window_id`, `tab_id`, `was_protected` |
| `window.closed` | `context.read` | No | `window_id` |
| `app.ready` | `context.read` | No | `schema_version` |
| `window.created` | `context.read` | No | `window_id` |
| `workspace.opened` | `context.read` | No | `window_id`, `workspace` |
| `tab.created` | `context.read` | No | `window_id`, `tab_id`, `group_id?` |
| `tab.moved` | `context.read` | No | `window_id`, `tab_id`, `old_group_id?`, `group_id?`, `index` |
| `group.created`, `group.changed`, `group.removed` | `context.read` | No | `window_id`, `group_id` |
| `profile.changed` | `context.read` | No | `window_id`, `group_id`, `profile_id?` |
| `pane.created`, `pane.closed`, `pane.focused` | `context.read` | No | `window_id`, `tab_id`, `pane_id` |
| `session.detached`, `session.reattached` | `context.read` | No | `window_id`, `daemon_pane_id` (numeric) |
| `execution.coverage_changed` | `execution.coverage` | No | `host_app_id`, `session_id`, `domain`, `previous`, `current`, `is_downgrade`, `reason` |
| `execution.decision_recorded` | `execution.observe` | No | `host_app_id`, `request_id`, `hook`, `action`, `decision`, `coverage_at_eval`, `outcome_code` |
| `adapter.lifecycle_changed` | `agent.observe` | No | `host_app_id`, `adapter_id`, `session_id?`, `phase`, `coverage`, `detail?` |

---

## 6. Execution Security Hooks (All 19 `ExecutionHookKind`s)

`crates/edda-security-core/src/execution.rs` defines **19** hooks mapped onto a lock-free `AtomicUsize` interest bitmask (`ExecutionCoordinator::evaluate_fast_or_skip()` allocates zero heap memory when no plugin is interested and native rules allow):

### 7 Preserved Legacy Policy Hooks (`PolicyHookKind`)

1. `before_paste`
2. `before_broadcast`
3. `before_agent_write`
4. `before_external_write`
5. `before_close`
6. `before_protection_change` *(plugins may only inspect/gate downgrades `true -> false`, never block enabling protection)*
7. `before_command` *(subject to `shell_capable_preexec` honesty rules)*

### 11 Pre-Execution Hooks (v1.1 Execution API)

8. `before_process_spawn`
9. `before_tool_call`
10. `before_agent_action`
11. `before_network_request`
12. `before_file_read`
13. `before_file_write`
14. `before_file_delete`
15. `before_secret_access`
16. `before_privilege_change`
17. `before_policy_change`
18. `before_adapter_activation`

### 1 Post-Hoc Observation Hook

19. `after_action` *(strictly for audit/observability; `ExecutionCoordinator` guarantees it can never veto or reverse an execution decision)*

### Evaluation Precedence, `EnforcementLevel` & `HumanAuthorizationToken`

- **Decision ordering**: `deny > confirm > allow`.
- **Scope precedence**: `HostMandatory > Application > Global > Workspace > Profile > Group > Tab > Session > Adapter > ActorKind > Plugin`. Lower scopes may tighten (`Allow -> Confirm -> Deny`), never weaken `HostMandatory` rules.
- **`Mandatory` mode**: Timeout (`1500 ms`), crash, malformed output, coverage deficit, or `before_command` without `shell_capable_preexec` **fails closed** (never `allow`).
- **`Advisory` mode**: `deny` returned by an `Advisory` plugin is capped to `confirm`; timeouts or crashes degrade cleanly with a diagnostic warning.
- **`HumanAuthorizationToken`**: Non-deserializable, single-use (`AtomicBool::compare_exchange`), host-controlled token bound to `(authorization_id, host_app_id, action, session_id, actor_id, scope_target_digest, payload_hash, policy_hash, protection_protected, ttl)`. Zero API auto-approval is permitted.

---

## 7. Honest `ExecutionCoverage` Model

`ExecutionCoverage` tracks real enforcement guarantees per session across 6 `CoverageDomain`s (`command_exec`, `tool_call`, `file_system`, `network`, `process_tree`, `credential_access`):

| Tier | Rank | Meaning | Pre-Execution Blocking? |
|---|---|---|---|
| `unknown` | 0 | No coverage telemetry established yet | No |
| `unsupported` | 1 | Underlying target/platform lacks mediation support (e.g. opaque remote SSH, WSL guest internals) | No |
| `unavailable` | 2 | Hook or sandbox mechanism exists in theory but is currently not installed/active | No |
| `degraded` | 3 | Previously stronger supervision/sandbox was lost or impaired (e.g. process supervision lost) | No |
| `observed` | 4 | Post-hoc logging/telemetry only (e.g. `PostToolUse`, `AfterTool`, OSC 133); cannot veto | No |
| `cooperative` | 5 | Synchronous pre-execution hook active (`PreToolUse`, `BeforeTool`, `codex app-server`), without OS kernel enforcement | Yes (cooperative) |
| `enforced` | 6 | Kernel/OS-enforced containment (`ExecutionSandbox::Strict` on Linux with Landlock/seccomp/namespaces) + pre-execution mediation | Yes (OS-enforced) |

Any downgrade (`Enforced -> Degraded`, `Cooperative -> Observed/Unavailable`) updates `CoverageRegistry`, emits `execution.coverage_changed`, logs `AuditEventKind::CoverageDegraded`, and fails closed when below `ExecutionPolicy::minimum_coverage`.

---

## 8. Authenticated Local Adapter Bridge (Zero Open HTTP)

External agent adapters communicate with the host over an authenticated local IPC channel (`crates/edda-plugin-host/src/adapters/bridge.rs`):
- **Unix**: Unix domain socket at `<runtime_dir>/<socket_prefix>-<pid>-<seq>.sock` (`0700` dir, `0600` socket) validating peer UID/PID (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS) plus a per-session 256-bit CSPRNG bearer token (`EDDA_ADAPTER_TOKEN`) checked in constant time.
- **Windows**: Named pipe `\\.\pipe\<socket_prefix>-<pid>-<seq>` with owner-only DACL, `GetNamedPipeClientProcessId`, plus the per-session bearer token.
- Network/HTTP URLs (`http://`, `https://`, `ws://`, `tcp://`) are rejected by `AdapterEndpoint::parse`.

---

## 9. Error Codes (`edda-plugin-host::rpc`)

| Code | Constant | Meaning |
|---|---|---|
| `-32700` | `ERR_PARSE` | Invalid UTF-8 or malformed JSON |
| `-32600` | `ERR_INVALID_REQUEST` / `ERR_FRAME_TOO_LARGE` | Missing `"jsonrpc": "2.0"`, invalid envelope, or frame > `1 MiB` (`"FrameTooLarge"`) |
| `-32601` | `ERR_METHOD_NOT_FOUND` | Unknown RPC method or command ID |
| `-32602` | `ERR_INVALID_PARAMS` | Invalid parameters or unknown target scope/pane |
| `-32603` | `ERR_INTERNAL` | Internal serialization/host error or saturated request queue |
| `-32002` | `ERR_CAPABILITY_DENIED` | Plugin/adapter lacks required capability, unknown plugin ID, or invalid adapter token |
| `-32003` | `ERR_CONSENT_REQUIRED` | Missing or invalidated user consent |
| `-32004` | `ERR_TIMEOUT` | RPC deadline exceeded |
| `-32005` | `ERR_PROTECTED_REJECTED` | Protected Mode / Policy Engine rejected write |

---

## 10. Security Model: Three-Layer Trust Boundaries

1. **Layer A — Host API Capabilities & Redaction**: Enforced by `PluginHost` and `ExecutionCoordinator` on every JSON-RPC request. `terminal.read_buffer`, `ExecutionRequest::sanitized_for_external()`, and `AuditRecord::redacted()` unconditionally run Secret Shield (`redact_secrets`).
2. **Layer B — Process-Level Isolation**:
   - External OS processes only; zero dynamic library loading.
   - `env_clear()` removes parent environment variables, preserving only minimal OS runtime/linker variables (`PATH`, `HOME`, `TMPDIR` on Unix; system/temp/profile dirs on Windows) plus `EDDA_PLUGIN_PROTOCOL`, `EDDA_PLUGIN_ID`, `EDDA_PLUGIN_DATA_DIR`, `EDDA_LOCALE`, and (for `"1.1"`) `EDDA_HOST_APP_ID`. All cloud/API secrets (`AWS_*`, `GITHUB_*`, `OPENAI_*`, `ANTHROPIC_*`, `SSH_*`) are stripped.
   - **SHA-256 `capability_fingerprint`**: Binds host app ID (in `"1.1"`), plugin kind, canonical entrypoint path, binary SHA-256 digest, static `args`, granted capabilities, subscribed events, and execution hooks.
   - Process-group (`setpgid` / `killpg` on Unix) and Windows Job Object (`KILL_ON_JOB_CLOSE`) cleanup on exit.
3. **Layer C — OS Isolation (`ExecutionSandbox`)**:
   - Native executables run under the user's OS account unless launched under `ExecutionSandbox::Restricted` / `Strict` (Linux Landlock + user/mount/net/pid namespaces + `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`). Where OS primitives are unavailable, `ExecutionCoverage` honestly reports `Cooperative`, `Observed`, `Degraded`, or `Unavailable`.

---

## 11. Legacy Plugin Migration Guide (`~/.config/edda/plugins/` & `edda-arcade`)

Edda remains **100% backward compatible** with legacy executable plugins:
- Executables placed directly in `~/.config/edda/plugins/<name>` (or `%APPDATA%\edda\plugins\<name>`) or `edda-<name>` on `$PATH` (such as `plugins/edda-arcade/`) continue to work with **zero implicit host RPC capabilities**.

### Migrating a Legacy Executable to Manifest v1 / RPC v1.1

1. **Create a subdirectory** under `<config_dir>/plugins/<your-plugin>/` with a `bin/` folder for your executable.
2. **Add `plugin.toml` (`schema_version = 1`)** declaring `id`, `version`, `author`, `kind`, `min_edda_protocol = "1.0"`, `max_edda_protocol = "1.1"`, `[entrypoints]`, `[activation]`, and `[capabilities]`.
3. **Adopt `edda-plugin-rpc/1` on `stdin`/`stdout`** (using `sdk/edda-plugin-sdk` in Rust or `examples/go-plugin/` in Go):
   - Handle `initialize` (`host_app_id`, `host_capabilities`) / `initialized` / `shutdown`.
   - Move any diagnostic `println!` / `fmt.Println` output to `stderr`.
   - Inspect `host_capabilities` / `ExecutionRequest.context.scopes` rather than assuming `tab` or `terminal` scopes always exist.
4. **Validate and approve**:
   ```sh
   edda plugins validate ~/.config/edda/plugins/<your-plugin>
   ```
   Then approve requested capabilities in **Settings → Plugins** (or via your host application's consent store).
