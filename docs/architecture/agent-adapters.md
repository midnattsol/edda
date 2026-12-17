# Agent Adapter Framework & External Agent Capabilities

**Status:** Approved Pre-Implementation Specification (Milestone M0 — Fase 0)\
**Target Crates & Modules:** `crates/edda-plugin-host/src/adapters/`, `sdk/edda-plugin-sdk/`, `adapters/{claude-code,codex,gemini-cli,reference-harness}/`, `docs/plugins/adapter-development.md`

---

## 1. Design Philosophy & Role Separation

External coding agents (Claude Code, OpenAI Codex CLI, Gemini CLI, and custom harnesses) interact with shells, files, networks, and secrets through fundamentally different mechanisms. Edda's **Agent Adapter Framework** (`crates/edda-plugin-host/src/adapters/`) avoids brittle TUI scraping, ANSI screen heuristics, or `Enter` keystroke interception by integrating exclusively through **documented, structured vendor interfaces** and a **strict four-role plugin taxonomy** (`PluginKind`):

| `PluginKind` | Responsibility | Examples | Typical Capabilities |
|---|---|---|---|
| `Adapter` | Translates an external agent's native hooks/JSON-RPC/app-server protocol into normalized `edda-plugin-rpc/1` `"1.1"` `ExecutionRequest`s and lifecycle events. | `claude-code`, `codex`, `gemini-cli` | `agent.register`, `agent.session`, `agent.observe`, `agent.authorize`, `agent.tool_call` |
| `PolicyPlugin` | Evaluates host-forwarded `ExecutionRequest`s (`policy.evaluate`) and returns `allow` / `confirm` / `deny` verdicts without holding raw credentials or executing tools. | `aws-shield` (v2) | `policy.evaluate`, `execution.evaluate`, `execution.coverage`, `ui.notify` |
| `UtilityPlugin` | Provides read-only context inspection, command palette commands, or UI notifications (`"1.0"` or `"1.1"`). | `hello-edda`, `protected-context-inspector`, `go-plugin` | `context.read`, `ui.notify`, `commands.register` |
| `SupervisedExecutionBackend` | Executes or mediates tool/process launches inside an isolated runtime/sandbox and reports real `Enforced` coverage. | `reference-harness` (`edda-adapter-harness`) | `agent.register`, `agent.session`, `agent.authorize`, `agent.tool_call`, `execution.evaluate`, `execution.coverage` |

---

## 2. Verified Official Agent Capabilities & Honest Limitations

All external agent integrations were verified against official vendor documentation and release behaviors as of **December 2026**. Every adapter reports its honest `ExecutionCoverage` tier dynamically based on how the agent was actually invoked.

| Agent | Verified Official Mechanisms & Sources | Pre-Execution Hook / Approval Support | Honest Coverage & Documented Limitations |
|---|---|---|---|
| **Claude Code** | **Hooks system** in `~/.claude/settings.json` and `.claude/settings.json`: `PreToolUse`, `PermissionRequest`, `PostToolUse`, `UserPromptSubmit`, `Notification`, `Stop` (`type: "command"` stdin/stdout JSON + exit code `2`; `type: "http"` hooks added in **v2.1.63**).<br/>**Source:** `https://code.claude.com/docs/en/hooks` | **Yes (`PreToolUse`, `PermissionRequest`):** `hookSpecificOutput.permissionDecision` supports `"allow"`, `"deny"`, `"ask"`, `"defer"`. Exit code `2` blocks tool execution and returns `stderr` feedback to Claude. | **`Cooperative`** when hooks are installed and bridged to Edda's local adapter socket.<br/>**Limitations:** `PostToolUse` is strictly **`Observed`** (cannot undo executed tools). A hook returning `"allow"` cannot override Claude's own explicit deny/ask settings. Unhooked interactive runs, subshells spawned outside tool hooks, or remote SSH sessions drop to **`Observed`** or **`Unknown`**. |
| **OpenAI Codex CLI** | **1) `codex app-server`:** Bidirectional JSON-RPC 2.0 over stdio/local socket with server-initiated pre-execution requests `item/commandExecution/requestApproval` and `item/fileChange/requestApproval`.<br/>**2) `hooks.json`:** `$CODEX_HOME/hooks.json`, `.codex/hooks.json`, and `[hooks]` in `config.toml` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop` stabilized around **v0.117.0**; exit `2` blocks `PreToolUse`, JSON decision output).<br/>**3) Native Sandbox/Approval Flags:** `sandbox_mode` (`read-only`, `workspace-write`, `danger-full-access`) & `approval_policy` (`on-request`, `never`, `granular`).<br/>**Sources:** `https://developers.openai.com/codex`, `https://github.com/openai/codex` | **Yes (structured):** `app-server` `requestApproval` provides synchronous pre-execution gating for commands & file patches over JSON-RPC; `PreToolUse` in `hooks.json` can block via exit `2` or JSON decision. | **`Cooperative`** when launched via `codex app-server` or with trusted `hooks.json`.<br/>**Limitations:** Project-local `.codex/hooks.json` and `.codex/config.toml` are **disabled in untrusted directories** unless explicitly trusted/reviewed (`/hooks`). Under `approval_policy = "never"`, unhandled approvals fail/cancel rather than prompting. Plain TUI `codex` launched without `app-server` or active hooks degrades to **`Observed`** / **`Unavailable`**. |
| **Gemini CLI** | **Hooks middleware** in `~/.gemini/settings.json` and `.gemini/settings.json`: `BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent`, `Notification` (`type: "command"`, stdin JSON with `tool_name`/`args`/`session_id`/`cwd`, stdout JSON `{"decision": "allow" \| "deny" \| "ask", "reason": "..."}` or exit code `2` + `stderr`).<br/>**Sources:** `https://geminicli.com/docs/hooks`, `https://github.com/google-gemini/gemini-cli` | **Yes (`BeforeTool`):** Synchronous middleware inside `CoreToolScheduler`. `"deny"` (or exit `2`) blocks tool execution; `"ask"` forces confirmation and overrides allowlists / `--yolo`. | **`Cooperative`** when `BeforeTool` hook is installed and active.<br/>**Limitations:** `AfterTool` is strictly **`Observed`** (telemetry/audit only). On exit `0`, hook stdout **must contain only valid JSON** (non-JSON noise breaks parsing). Unhooked or remote invocations degrade to **`Observed`** / **`Unavailable`**. |
| **Reference Harness (`edda-adapter-harness`)** | Native host-agnostic Rust binary implementing `edda-plugin-rpc/1` `"1.1"` + authenticated local UDS/pipe channel, routing every tool/process/FS/network/secret step through `ExecutionCoordinator` and `ExecutionSandbox`. | **Full native pre-execution gate** (`before_process_spawn`, `before_tool_call`, `before_file_read/write/delete`, `before_network_request`, `before_secret_access`, `after_action`). | **`Enforced`** when coupled with `ExecutionSandbox::Strict` on Linux (`FsMediator` + OS sandbox primitives verified); **`Cooperative`** when sandbox is `Off` or `Observe`. |

---

## 3. Agent Lifecycle (`register -> session -> observe/authorize/tool_call -> cleanup/degraded`)

Every adapter session transitions through an explicit state machine managed by `AdapterRegistry` (`crates/edda-plugin-host/src/adapters/registry.rs`), ensuring clean cleanup, crash-loop protection, and immediate coverage updates on unexpected disconnects.

```mermaid
stateDiagram-v2
    [*] --> Discovered : "plugin.toml validated (kind = Adapter / SupervisedExecutionBackend)"
    Discovered --> PendingConsent : "New manifest or binary"
    PendingConsent --> Available : "User approves R3 capabilities (capability_fingerprint saved)"
    Discovered --> PendingReconsent : "Binary SHA-256 / entrypoint / args / capabilities changed"
    PendingReconsent --> Available : "User re-approves"

    Available --> Registered : "agent.register (handshake + capability negotiation + coverage baseline)"
    Registered --> SessionActive : "agent.session (ExecutionSessionId bound to ScopeRef + Identity)"

    SessionActive --> Observing : "agent.observe (AfterAction / PostToolUse / AfterTool telemetry)"
    Observing --> SessionActive : "AuditLog recorded (no reversal)"

    SessionActive --> Authorizing : "agent.authorize / agent.tool_call (PreToolUse / BeforeTool / requestApproval)"
    Authorizing --> SessionActive : "Allow OR Confirm + valid HumanAuthorizationToken -> Tool Executed"
    Authorizing --> SessionActive : "Deny / Timeout / Token Rejected -> Tool Blocked"

    SessionActive --> Degraded : "Adapter disconnect / heartbeat miss / mandatory plugin crash / sandbox loss"
    Degraded --> SessionActive : "Explicit restart + re-negotiate (coverage re-verified)"
    Degraded --> CleanedUp : "Shutdown / revoke / unrecoverable crash-loop (3 crashes in 30s)"

    SessionActive --> CleanedUp : "Session end / host quit -> revoke pending tokens -> reap process tree"
    CleanedUp --> [*]
```

---

## 4. Authenticated Host-Adapter & Host-Plugin IPC

### 4.1 Host-Adapter Local Channel (Zero Open HTTP)

External agent hook commands (e.g., Claude Code `PreToolUse` command, Codex `hooks.json` hook, Gemini `BeforeTool` hook) are short-lived child processes invoked by the agent CLI. Rather than opening an unauthenticated `http://127.0.0.1:<port>` server (which exposes local privilege boundaries to arbitrary local processes or browser SSRF), Edda's `AdapterBridge` (`crates/edda-plugin-host/src/adapters/bridge.rs`) uses **kernel-authenticated local IPC**:

- **Unix (Linux / macOS)**:
  - Socket created inside a `0700`-permission runtime directory at `<runtime_dir>/<app_id>-adapters-<pid>-<seq>.sock` with `0600` file permissions.
  - On `accept()`, the host verifies kernel peer credentials: `SO_PEERCRED` (`uid == current_euid`, plus `pid` recorded for `ExecutionIdentity`) on Linux, `LOCAL_PEERCRED` / `getpeereid` on macOS.
  - Peer must also present a per-session 256-bit CSPRNG bearer token (`getrandom 0.3.4`) injected via `EDDA_ADAPTER_TOKEN` to the authorized adapter environment (never written to `config.toml` or logs).
- **Windows**:
  - Named pipe `\\.\pipe\<app_id>-adapter-<pid>-<seq>` created with an owner-only DACL, `PIPE_REJECT_REMOTE_CLIENTS`, `GetNamedPipeClientProcessId` verification, and the same 256-bit per-session bearer token.

### 4.2 Host-Plugin IPC (`edda-plugin-rpc/1` `"1.0"` & `"1.1"` Negotiation)

`PluginHost` supports both existing `"1.0"` plugins (`hello-edda`, `protected-context-inspector`, `go-plugin`) and `"1.1"` Execution API plugins/adapters (`aws-shield` v2, all 4 adapters) via **range-overlap version negotiation**:

- Host advertises `HOST_MIN_PROTOCOL = (1, 0)` and `HOST_MAX_PROTOCOL = (1, 1)`.
- A manifest declaring `[min_edda_protocol..=max_edda_protocol]` is compatible iff `max(min, (1, 0)) <= min(max, (1, 1))`, negotiating the highest overlapping version (`"1.0"` or `"1.1"`).
- `"1.0"` manifests omit `kind` and default to `PluginKind::UtilityPlugin` under `#[serde(deny_unknown_fields)]`.
- `InitializeParams` preserves all `"1.0"` fields (`protocol_version`, `edda_version`, `plugin_id`, `granted_capabilities`, `subscribed_events`, `settings`, `locale`) and adds `#[serde(default)] host_app_id: Option<String>` and `#[serde(default)] host_capabilities: Vec<String>`.

```mermaid
sequenceDiagram
    participant CLI as External Agent CLI<br/>(Claude / Codex / Gemini / Harness)
    participant Hook as Adapter Hook Bridge<br/>(Short-lived CLI or app-server)
    participant Bridge as Host AdapterBridge<br/>(UDS 0600 / Win32 Named Pipe)
    participant PH as PluginHost (edda-plugin-rpc/1)<br/>(Negotiated v1.0 / v1.1)
    participant Policy as PolicyPlugin (e.g. aws-shield v2)

    Note over Bridge: Zero open HTTP listeners.<br/>Unix: 0700 dir, 0600 sock, SO_PEERCRED/LOCAL_PEERCRED + 256-bit token.<br/>Windows: Owner-only DACL Named Pipe + Client PID + 256-bit token.

    CLI->>Hook: PreToolUse / BeforeTool / requestApproval (stdin JSON)
    Hook->>Bridge: Connect UDS/Pipe + Present EDDA_ADAPTER_TOKEN + ExecutionRequest
    Bridge->>Bridge: Verify OS Peer UID/PID + Constant-Time Token Check
    Bridge->>PH: Forward Normalized ExecutionRequest (1 MiB frame cap)

    PH->>PH: Atomic Fast-Path Check & HostMandatory Precedence
    PH->>Policy: JSON-RPC Request: policy.evaluate (1500ms deadline)
    alt Policy responds in time
        Policy-->>PH: { decision: "deny"|"confirm"|"allow", reason, code }
    else Timeout / Crash
        PH->>Policy: $/cancelRequest
        PH->>PH: Mandatory -> Fail-closed Confirm/Deny; Advisory -> Warn
    end

    alt Decision == Confirm
        PH->>PH: Host UI / Headless Gate -> Single-Use HumanAuthorizationToken
    end

    PH-->>Bridge: ExecutionDecision + Coverage Snapshot
    Bridge-->>Hook: Signed/Authorized Decision (No raw token leak)
    Hook-->>CLI: Native Agent Response (JSON decision / exit code 2 on Deny)
```

---

## 5. R3 Least-Privilege Capabilities & Atomic Adapter Installation

### 5.1 R3 Capability Catalog (`crates/edda-plugin-host/src/capabilities.rs`)

| Capability ID | Risk Tier | Purpose |
|---|---|---|
| `agent.observe` | `Low` | Emit `AfterAction` / post-tool telemetry without blocking authority. |
| `execution.observe` | `Low` | Receive sanitized execution outcome notifications. |
| `execution.coverage` | `Low` | Query and report `ExecutionCoverage` snapshots. |
| `agent.register` | `Medium` | Register an adapter instance and its runtime capabilities with `AdapterRegistry`. |
| `agent.session` | `Medium` | Open, update, and close `ExecutionSession`s bound to generalized `ScopeRef`s. |
| `execution.evaluate` | `Medium` | Submit structured `ExecutionRequest`s to `ExecutionCoordinator` / `PolicyEngine`. |
| `agent.authorize` | `High` | Request host-controlled human authorization gates (`Confirm` -> `HumanAuthorizationToken`). |
| `agent.tool_call` | `High` | Mediate and gate structured agent tool calls (`BeforeToolCall`). |
| `credential.broker_ref` | `High` | Request authorization-gated `SecretRefId` leases from `CredentialBroker` (never raw secrets to policy plugins). |

### 5.2 Safe, Consented, Atomic Config Installation (`adapters/install.rs`)

1. **Explicit Consent**: Adapter installers **never** silently mutate `~/.claude/settings.json`, `~/.codex/hooks.json`, or `~/.gemini/settings.json` without user consent or outside explicitly targeted isolated workspaces/temp dirs in tests.
2. **Atomic Write Protocol**: Target JSON/TOML settings are parsed cleanly, backed up with a deterministic rollback snapshot, merged idempotently (keyed by Edda adapter marker), written to a sibling temp file with `0600` permissions, `sync_all()`'d, and atomically renamed into place.
3. **Clean Uninstall**: Removes only Edda's registered hook entries while preserving all user-configured hooks, permissions, and formatting.
4. **Cross-Language Support**: Any language capable of speaking NDJSON UTF-8 over `stdin`/`stdout` (Rust via `edda-plugin-sdk`, Go via stdlib `encoding/json`, C, Zig, etc.) can implement both `Adapter` and `PolicyPlugin` roles—documented in detail in `docs/plugins/adapter-development.md` (Milestone M3).
