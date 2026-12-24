# Execution Security & Cross-Host Policy Architecture

**Status:** Approved Pre-Implementation Specification (Milestone M0 — Fase 0)\
**Target Crates & Modules:** `crates/edda-security-core/`, `crates/edda-plugin-host/`, `crates/edda-exec-runtime/`, `crates/edda-headless-host/`, `crates/edda-app-host/`, `crates/edda-ui/src/config/`, `crates/edda-daemon/`, `crates/edda-control/`

---

## 1. Architectural Vision & Cross-Host Reusability

Edda's execution security platform evolves the existing `PolicyEngine`, `EffectiveProtection`, Secret Shield (`redact_secrets`), and `edda-plugin-rpc/1` platform into an **application-agnostic, reusable Rust security core** organized into independent workspace crates under `crates/`.

### Non-Negotiable Cross-Host Invariants

1. **Zero GPUI / Zero Edda App Coupling in Core Crates**:
   - `crates/edda-security-core`, `crates/edda-plugin-host`, and `crates/edda-exec-runtime` have **zero dependencies** on `gpui`, `gpui-platform`, `portable-pty`, `rio-vt`, `tieline`, Edda's daemon, or Edda's `config.toml`.
   - The core **never requires** Mission Control, Titlebar, Tabs, Groups, a PTY terminal, a GUI window, Edda's daemon, or Edda's global configuration.
2. **Generalized Typed Scopes (`Space` / `Workspace` Compatibility)**:
   - Execution context and scopes support `Application`, `Workspace`, `Session`, `Agent`, `Terminal`, `Tab`, `Group`, `Process`, and `Custom(String)` via stable IDs (`ScopeRef`, `HostApplicationId`, `HostContextSnapshot`).
   - Future hosts—such as **Cynamon** integrating at the `Space` (`Workspace`) level—can embed the exact same security engine via host traits (`HostContextProvider`, `AuthorizationGate`) without modifying the security core.
3. **Single Compiled Binary Portability & Per-Host Isolation**:
   - Policy plugins and Shields (specifically the **exact same compiled `aws-shield` binary**) inspect `host_capabilities` and `ExecutionRequest.context.scopes` via `edda-plugin-rpc/1` capability negotiation rather than hardcoding tabs, groups, or PTYs.
   - `HostAppConfig` strictly isolates each host application's config directory, consent fingerprints, plugin settings, policy overrides, plugin data, audit logs, and adapter sockets under `<config_dir>/<app_id>/`. Approving a plugin in Edda **never** grants consent in Cynamon or `edda-headless-host`.
4. **Zero `tokio` & Hermetic Locked Dependencies**:
   - Core crates use `std::thread`, `mpsc`/`async-channel = 2.5.0`, and `Instant` deadlines—zero `tokio` runtime in root `Cargo.toml`, `crates/*`, or `sdk/edda-plugin-sdk/`.
   - External dependencies are restricted to crates already locked in root `Cargo.lock` (`serde 1.0.230`, `serde_json 1.0.157`, `toml 0.8.23`, `regex 1.13.2`, `sysinfo 0.35.2`, `libc 0.2.191`, `crc32fast 1.5.6`, `getrandom 0.3.4`, `windows-sys 0.61.2`).
5. **Cloud/Vendor-Agnostic Core**:
   - `crates/*` and Edda `src/` contain zero AWS, Terraform, Kubernetes, or cloud-provider business logic. All cloud-specific guardrails live strictly inside external plugins (`plugins/aws-shield/`).

```mermaid
flowchart TB
    subgraph CoreCrates["Reusable Host-Agnostic Security Crates (Zero GPUI / Zero Tokio / Zero Edda App)"]
        direction TB
        SEC["crates/edda-security-core<br/>(redact, protection, scopes, identity,<br/>execution, policy, HumanAuthorizationToken)"]
        PH["crates/edda-plugin-host<br/>(HostAppConfig, PluginHost, RPC v1.0/v1.1,<br/>Adapter Framework, UDS/Pipe Bridge)"]
        RT["crates/edda-exec-runtime<br/>(AuditLog, ProcessSupervisor, FsMediator,<br/>CredentialBroker, ExecutionSandbox)"]
        PH --> SEC
        RT --> SEC
    end

    subgraph Hosts["Independent Host Applications (Strict Per-Host Store Isolation)"]
        direction LR
        subgraph EddaHost["Edda Terminal (GPUI + PTY + Daemon + Control/MCP)"]
            EDDA_FACADE["edda-app-host<br/>(Runtime and plugin integration)"]
            EDDA_ADAPT["EddaContextProviderBridge + KeyringSecretStore<br/>+ GPUI Modals + Daemon Coordinator"]
            EDDA_FACADE --> SEC
            EDDA_FACADE --> PH
            EDDA_FACADE --> RT
            EDDA_ADAPT --> EDDA_FACADE
        end

        subgraph HeadlessHost["crates/edda-headless-host (Minimal Workspace Proof)"]
            HH_CTX["Workspace + Agents + Sessions<br/>HostContextProvider + FakeToolExecutor"]
            HH_CFG["HostAppConfig (headless-workspace-host)<br/>Isolated temp consent/config/audit/sockets"]
            HH_CTX --> SEC
            HH_CTX --> PH
            HH_CTX --> RT
            HH_CFG --> PH
        end

        subgraph FutureHost["Future Rust Host (e.g. Cynamon Space/Workspace)"]
            CYN["SpaceContextProvider + HostAppConfig (cynamon)<br/>Isolated consent/config/audit/sockets"]
            CYN -. "Future integration (no Edda/GPUI/PTY)" .-> SEC
            CYN -.-> PH
            CYN -.-> RT
        end
    end

    subgraph ExternalBoundary["External Process Boundary (Same Compiled Binary Across Hosts)"]
        AWS["plugins/aws-shield (v2 Binary)<br/>Negotiates host_capabilities at initialize"]
        ADAPT["Agent Adapters<br/>(Claude Code, Codex, Gemini, Reference Harness)"]
    end

    PH <-->|"edda-plugin-rpc/1 (stdio NDJSON <= 1 MiB) / UDS+Pipe"| AWS
    PH <-->|"Authenticated Local UDS/Pipe (0600 + PeerCred + 256-bit Token)"| ADAPT
```

---

## 2. Domain Model & Generalized Scopes (`crates/edda-security-core`)

### 2.1 Existing Symbol Compatibility

All existing public symbols in `crates/edda-security-core/src/protection.rs`, `crates/edda-security-core/src/policy.rs`, and `crates/edda-app-host/src/llm.rs` are preserved via thin re-export facades (`edda::{protection, policy, llm}`), ensuring zero regressions for existing Edda subsystems and tests.

### 2.2 Host-Agnostic Scope & Context Types

| Type | Purpose |
|---|---|
| `HostApplicationId(String)` | Stable host identifier (e.g., `"edda"`, `"cynamon"`, `"headless-workspace-host"`). |
| `HostCapability(String)` | Declared structural capability advertised by the host at `initialize` (e.g., `"workspace"`, `"agent"`, `"terminal"`, `"tab"`, `"group"`, `"process"`, `"pty"`). |
| `ScopeKind` | `Application`, `Workspace`, `Session`, `Agent`, `Terminal`, `Tab`, `Group`, `Process`, `Custom(String)`. |
| `ScopeRef { kind, id }` | Stable canonical scope identifier independent of UI window or array indices. |
| `HostScopeNode` | Tree/flat node carrying `ScopeRef`, optional `parent: Option<ScopeRef>`, display label, metadata, and `EffectiveProtection`. |
| `HostContextSnapshot` | Versioned host snapshot (`schema_version`, `host_app_id`, `host_capabilities`, `policy_epoch`, `active_scope`, `scopes`). Edda's `ContextSnapshotV1` projects cleanly to/from `HostContextSnapshot`. |
| `ScopeTargetDigest` | Canonical SHA-256 over `(policy_epoch, sorted Vec<(ScopeRef, EffectiveProtection)>)`. `ProtectionTargetDigest` projects Edda `(window_id, tab_id, pane_id)` targets cleanly without coupling core crates to UI concepts. |

### 2.3 Execution Domain Types

| Type | Definition & Security Role |
|---|---|
| Stable IDs | `ExecutionRequestId(u64)`, `ExecutionSessionId(String)`, `ActorId(String)`, `AuthorizationId(u64)`, `PolicyId(String)`. |
| `ExecutionActorKind` | `HumanUser`, `TerminalShell`, `AgentAdapter`, `McpClient`, `ControlClient`, `Plugin`, `ChildProcess`, `System`. |
| `IdentityTrust` | `VerifiedOs` (kernel `SO_PEERCRED`/`LOCAL_PEERCRED`/Win32 PID + `start_time`), `VerifiedChannel` (authenticated token/pipe), `Declared` (self-reported metadata), `Unknown`. |
| `ExecutionIdentity` | `{ actor_id, trust, os_pid, process_start_time, parent_pid, executable_path, channel_id, adapter_id }` — guards against PID reuse via `(pid, start_time)` tuple comparison. |
| `ExecutionAction` | `Paste`, `Broadcast`, `AgentWrite`, `ExternalWrite`, `CloseSession`, `ProtectionChange`, `ShellCommand`, `ProcessSpawn`, `ToolCall`, `AgentAction`, `NetworkRequest`, `FileRead`, `FileWrite`, `FileDelete`, `SecretAccess`, `PrivilegeChange`, `PolicyChange`, `AdapterActivation`. |
| `ExecutionTarget` | `Scope { scope, protection }`, `Pane { window_id, tab_id, pane_id, protection }` (compat), `FilePath { path, resolved }`, `NetworkEndpoint { host, port, scheme }`, `Process { pid, program }`, `SecretRef { ref_id, scope }`, `Adapter { adapter_id }`, `Policy { policy_id }`. |
| `ExecutionResource` | Normalized resource descriptor (`kind: ResourceKind`, `uri_or_id`, `scope`, `sensitivity: SensitivityTier`) with secret literals stripped. |
| `ExecutionOrigin` | `InteractiveUi`, `HeadlessHost`, `ControlSocket`, `McpStdio`, `PluginRpc`, `AgentHook`, `ProcessMonitor`, `Daemon`. |
| `ExecutionScope` | `Global`, `Application(String)`, `Workspace(String)`, `Profile(String)`, `Group(String)`, `Tab(String)`, `Session(ExecutionSessionId)`, `Agent(String)`, `Terminal(String)`, `Process(u32)`, `Adapter(String)`. |
| `ExecutionCapability` | Typed default-deny capability (`ReadScope`, `WriteScope`, `SpawnProcess`, `InvokeTool`, `AccessFile`, `AccessNetwork`, `BrokerSecretRef`, `ManagePolicy`, `RegisterAdapter`). |
| `ExecutionCoverage` | Honest security state: `Enforced`, `Cooperative`, `Observed`, `Degraded`, `Unavailable`, `Unsupported`, `Unknown` (Section 4). |
| `EnforcementLevel` | `HostMandatory` (unoverridable host invariant), `Mandatory` (fail-closed on timeout/crash/coverage gap), `Advisory` (capped at `Confirm`, failures warn without blocking). |
| `ExecutionPolicy` | `{ policy_id, scope, enforcement, minimum_coverage: Option<ExecutionCoverage>, policy_hash }`. |
| `ExecutionDecision` | `Allow`, `Confirm`, `Deny` (ordered `Allow < Confirm < Deny`). |
| `ExecutionResult` | Immutable outcome `{ request_id, decision, executed, outcome_code, coverage_at_eval, duration_ms }` emitted to `AfterAction` and `AuditLog`. |

---

## 3. Authorization & Policy Evaluation Flow (All 19 Hooks)

### 3.1 Complete 19-Hook Catalog (`ExecutionHookKind`)

| # | Hook (`snake_case`) | Category | Mediation Point & Honesty Rule |
|---|---|---|---|
| 1 | `before_paste` | Preserved (7) | Clipboard/drop/snippet/history pre-scan (`<= 1 MiB` / `4096` lines, 12-line escaped preview). |
| 2 | `before_broadcast` | Preserved (7) | Broadcast & Mission Control `mc-stop-all` target fan-out with `ProtectionTargetDigest` revalidation. |
| 3 | `before_agent_write` | Preserved (7) | AI proposal / agent-to-pane write (`AgentProposal`, `AgentGrant`, `send_context_to_pane`). |
| 4 | `before_external_write` | Preserved (7) | Control/MCP/Plugin/`SpawnTab{cmd}`/`SpawnSplit{cmd}`/`mc_quick_write`. |
| 5 | `before_close` | Preserved (7) | Unified Close Confirm (active child processes + protection status). |
| 6 | `before_protection_change` | Preserved (7) | Downgrade inspection only (`true -> false`); plugins can **never** block enabling protection. |
| 7 | `before_command` | Preserved (7) | Pre-exec command check; honestly flags `shell_capable_preexec == false` on `cmd.exe`/`ssh`/`tmux`/unhooked shells (`Mandatory` fails closed). |
| 8 | `before_process_spawn` | New Pre-Hook (11) | Supervised execution / harness / adapter / `PtySession` spawn gate (including `ExecutionSandbox` check). |
| 9 | `before_tool_call` | New Pre-Hook (11) | Structured agent tool invocation (`PreToolUse` / `BeforeTool` / `requestApproval` / Reference Harness). |
| 10 | `before_agent_action` | New Pre-Hook (11) | High-level agent lifecycle/delegation action before dispatch. |
| 11 | `before_network_request` | New Pre-Hook (11) | Mediated network request / brokered endpoint check (`Disabled` / `LoopbackOnly` / `BrokeredEndpoints`). |
| 12 | `before_file_read` | New Pre-Hook (11) | `FsMediator` canonical read check (protects host config & secret stores). |
| 13 | `before_file_write` | New Pre-Hook (11) | `FsMediator` canonical write check (`item/fileChange/requestApproval` / harness FS write). |
| 14 | `before_file_delete` | New Pre-Hook (11) | `FsMediator` canonical unlink/delete check. |
| 15 | `before_secret_access` | New Pre-Hook (11) | `CredentialBroker::request_secret_lease` authorization gate (reference-only lease). |
| 16 | `before_privilege_change` | New Pre-Hook (11) | Sandbox relaxation, capability escalation, or privilege transition request. |
| 17 | `before_policy_change` | New Pre-Hook (11) | Runtime policy rule mutation or `Mandatory -> Advisory` downgrade guard. |
| 18 | `before_adapter_activation` | New Pre-Hook (11) | Explicit activation / bridge startup of an external agent adapter. |
| 19 | `after_action` | Post-Hoc (1) | Asynchronous audit & observability hook **only**. Cannot reverse, undo, or override a prior `Deny` to `Allow`. |

### 3.2 Precedence, Fast Path & Evaluation Diagram

- **Deterministic Precedence**: `DENY > CONFIRM > ALLOW`.
- **Policy Scope Precedence**: `HostMandatory > Application > Global > Workspace > Profile > Group > Tab > Session > Adapter > ActorKind > Plugin`. Lower scopes may tighten (`Allow -> Confirm -> Deny`), **never** weaken a `HostMandatory` or higher-scope mandatory `Deny`.
- **Zero-Allocation Hot-Path Invariant**: `ExecutionCoordinator` / `PluginHost` maintains lock-free `AtomicUsize` hook interest bitmasks (`interested_hooks_mask`, `interested_events_mask`) and an `AtomicU64` `policy_revision`. When `(interested_hooks_mask & hook_bit) == 0` and native host rules evaluate to `Allow`, `evaluate_fast_or_skip()` executes **zero** heap allocations, **zero** JSON serialization, **zero** IPC, and **zero** mutex locks on the GPUI or PTY hot path.

```mermaid
flowchart TD
    START(["Execution Call Site (1 of 19 Hooks)"]) --> FAST{"Atomic Fast Path:<br/>(interested_hooks_mask & bit) == 0<br/>AND native host rules Allow?"}
    FAST -->|"Yes (0 alloc, 0 lock, 0 IPC)"| EXEC_ALLOW["Allow Immediately"]

    FAST -->|"No (Native Gate or Interested Plugins)"| CTX["Build ExecutionRequest + ScopeTargetDigest + PayloadHash<br/>(Secret Shield redaction on previews; strip raw secrets)"]
    CTX --> COV{"Coverage >= policy.minimum_coverage?"}
    COV -->|"Below threshold & Mandatory"| FAIL_COV["Fail Closed -> Deny or Confirm (Never Allow)"]
    COV -->|"Satisfied or Advisory"| RESOLVE["PolicyPrecedenceResolver<br/>HostMandatory > App > Global > Workspace > Profile ><br/>Group > Tab > Session > Adapter > ActorKind > Plugin"]

    RESOLVE -->|"HostMandatory Deny"| SHORT_DENY["Short-Circuit: Verdict::Deny (Unoverridable)"]
    RESOLVE -->|"Host Confirm / Allow"| PLUGINS{"Interested Policy Plugins?<br/>(1500ms Deadline per Hook)"}

    PLUGINS -->|"None"| FOLD
    PLUGINS -->|"Plugin Verdict"| ENF{"Plugin EnforcementLevel"}
    ENF -->|"Mandatory: Deny/Confirm/Allow"| M_OK["Keep Verdict (Fail-Closed Confirm/Deny on Timeout/Crash/Unsupported)"]
    ENF -->|"Advisory: Deny"| A_CAP["Cap to Confirm + Advisory Warning"]
    ENF -->|"Advisory: Timeout/Crash"| A_WARN["Log Diagnostic Warning (Do Not Block)"]

    M_OK --> FOLD["Fold All Verdicts: DENY > CONFIRM > ALLOW"]
    A_CAP --> FOLD
    A_WARN --> FOLD
    FAIL_COV --> FOLD

    FOLD -->|"Deny"| OUT_DENY["Emit AuditLog + AfterAction(Denied) -> Reject"]
    FOLD -->|"Confirm"| TOKEN["Issue Single-Use HumanAuthorizationToken<br/>-> Host Confirmation Modal"]
    FOLD -->|"Allow"| OUT_ALLOW["Execute + Emit AuditLog + AfterAction(Allowed)"]
```

---

## 4. Honest `ExecutionCoverage` Model

Edda and all reusable host crates enforce strict **security honesty**: never misrepresent observation or cooperative hooks as OS-enforced pre-execution blocking.

| `ExecutionCoverage` | Meaning | Typical Example | Allowed as `Enforced`? |
|---|---|---|---|
| `Enforced` | Host/OS kernel primitive blocks unauthorized execution **before** side effects occur. | Reference Harness inside `ExecutionSandbox::Strict` on Linux (Landlock + userns + seccomp + `FsMediator`). | Yes |
| `Cooperative` | Target agent/tool explicitly asks host before executing via structured hook/RPC, but process runs under user UID or can be bypassed outside hook path. | Claude Code (`PreToolUse`), Codex CLI (`app-server` `requestApproval` / `PreToolUse`), Gemini CLI (`BeforeTool`). | No (reported honestly as `Cooperative`) |
| `Observed` | Host receives post-hoc telemetry or stdout/OSC events only; cannot prevent action before execution. | `PostToolUse` / `AfterTool`, `fish_preexec`, `OSC 133` in Bash/Zsh, `ProcessSupervisor` tree polling. | No |
| `Degraded` | Coverage dropped from a stronger tier due to supervision loss, plugin crash-loop, detached daemon reconnect without sandbox, or capability revocation. | Child process escaped tracked tree or mandatory policy plugin crashed. | No (emits `ExecutionCoverageChanged` + `CoverageDegraded` audit) |
| `Unavailable` | Mediation mechanism exists conceptually for this target/OS, but required runtime prerequisites are absent or disabled. | Unhooked CLI agent session, `weston` absent, Landlock disabled on old kernel, `Hooks` disabled in untrusted dir. | No |
| `Unsupported` | Underlying transport/environment cannot provide pre-execution gating by design. | `cmd.exe`, opaque `ssh` remote shell, `tmux -CC` multiplexed pane, Windows WSL guest internals. | No |
| `Unknown` | Target identity or mediation capability has not been verified. | Unregistered background process or unauthenticated peer. | No |

### Anti-Silent-Downgrade Rules

1. Every `ExecutionSession` maintains a `SessionCoverageSnapshot` across six domains: `CommandExec`, `ToolCall`, `FileSystem`, `Network`, `ProcessTree`, and `CredentialAccess`.
2. Any downgrade (e.g., `Enforced -> Degraded` or `Cooperative -> Unavailable`) emits `ExecutionCoverageChanged` on `PluginEventBus`, records `AuditEventKind::CoverageDegraded` in `AuditLog`, and fails closed if the session policy specifies a `minimum_coverage` higher than the degraded state.

---

## 5. Single-Use `HumanAuthorizationToken` Confirmation Cycle

High-risk operations resolved as `Confirm` require an explicit, single-use, host-controlled `HumanAuthorizationToken` (evolving `ConfirmationToken` in `crates/edda-security-core/src/policy.rs`).

### Security Invariants

- **Non-Forgery (`!Deserialize`)**: `HumanAuthorizationToken` and `ConfirmationToken` intentionally **do not** implement `serde::Deserialize` and can never be constructed, injected, or forged over `edda-plugin-rpc/1`, `tieline/1`, MCP, or adapter sockets.
- **Zero API Auto-Approve**: No plugin, adapter, CLI flag, or MCP call can auto-approve a `Confirm` decision.
- **Zero Agent `stdin` Injection**: Approvals are communicated strictly over structured host authorization channels (modal -> host coordinator -> adapter RPC), never by writing `"y\n"` into an agent's PTY `stdin`.
- **Cryptographic/Digest Binding**: Bound to `(authorization_id, host_app_id, action, session_id, actor_id, scope_target_digest, payload_hash, policy_hash, protection_protected, ttl)`.
- **Anti-Fatigue Guard**: Confirmation UI defaults focus to **Cancel** (`confirm_focused = false`), cancels immediately on `Escape`, rejects held-key repeats (`is_held == true`), and rejects rapid `< 300ms` post-open `Enter` presses.

```mermaid
sequenceDiagram
    participant Caller as Actor / Adapter / Control / UI
    participant Coord as ExecutionCoordinator (Host TCB)
    participant UI as Host Authorization Gate (GPUI Modal / Headless Gate)
    participant Exec as Mediated Executor / Pty / FsMediator

    Caller->>Coord: ExecutionRequest (action, session, actor, target, payload_hash)
    Coord->>Coord: Evaluate PolicyPrecedence + Coverage -> Verdict::Confirm
    Coord->>Coord: Issue HumanAuthorizationToken<br/>(id, host_app_id, scope_target_digest, payload_hash, policy_hash, ttl)
    Coord->>UI: Present Prompt (Cancel focused by default, coverage badge, anti-spoof banner)

    alt User cancels / Escape / Window closes / TTL expires / Policy or Protection changes
        UI-->>Coord: Reject / Revoke
        Coord->>Coord: Mark token revoked
        Coord-->>Caller: Denied / Cancelled (0 side effects)
    else Explicit Human Confirm (cooldown >= 300ms, not held key)
        UI->>Coord: Approve(authorization_id)
        Coord->>Exec: Revalidate immediately prior to execution:<br/>1. !consumed.compare_exchange(false -> true)<br/>2. now <= expires_at<br/>3. current scope_target_digest == token.scope_target_digest<br/>4. current payload_hash == token.payload_hash<br/>5. current policy_hash == token.policy_hash
        alt Any invariant drifted (TOCTOU / replay / expiry)
            Coord-->>Caller: Reject (AuthorizationError -> Re-evaluate)
        else All invariants match
            Coord->>Exec: Commit Action
            Exec-->>Coord: ExecutionResult
            Coord->>Coord: AuditLog.record() + AfterAction
            Coord-->>Caller: ExecutionResult(Executed)
        end
    end
```

---

## 6. Context & Scope Propagation Across Hosts (`HostAppConfig`)

Different host applications have different structural hierarchies (e.g., Edda has `Application -> Workspace -> Group -> Tab -> Terminal -> Process`, while a Space-oriented host like Cynamon or `edda-headless-host` has `Application -> Workspace -> Session -> Agent -> Process` with zero tabs/groups/terminals).

```mermaid
flowchart LR
    subgraph EddaScopes["Edda Host Scope Hierarchy"]
        E_APP["Application('edda')"] --> E_WS["Workspace('prod-ops')"]
        E_WS --> E_GRP["Group('win:1:grp:2')"]
        E_GRP --> E_TAB["Tab('win:1:tab:5')"]
        E_TAB --> E_TERM["Terminal('win:1:pane:9')"]
        E_TERM --> E_PROC["Process(pid=4210)"]
        E_TAB --> E_AG["Agent('claude-code-1')"]
    end

    subgraph SpaceScopes["Space / Headless Host Scope Hierarchy"]
        S_APP["Application('headless-workspace-host' / 'cynamon')"] --> S_WS["Workspace('space-alpha')"]
        S_WS --> S_SES["Session('ses-01')"]
        S_SES --> S_AG["Agent('codex-agent')"]
        S_AG --> S_PROC["Process(pid=8812)"]
    end

    EddaScopes -->|"HostContextSnapshot<br/>ScopeTargetDigest"| CORE["edda-security-core<br/>(Host-Agnostic Policy & Digest)"]
    SpaceScopes -->|"HostContextSnapshot<br/>ScopeTargetDigest"| CORE

    subgraph Isolation["HostAppConfig Per-Host Isolated Stores"]
        STORE_E["<config_dir>/edda/<br/>consents.toml, config.toml,<br/>plugin-data/, audit/, adapters.sock"]
        STORE_H["<config_dir>/headless-workspace-host/<br/>consents.toml, policy.toml,<br/>plugin-data/, audit/, adapters.sock"]
        STORE_C["<config_dir>/cynamon/<br/>consents.toml, policy.toml,<br/>plugin-data/, audit/, adapters.sock"]
    end

    CORE --> STORE_E
    CORE --> STORE_H
    CORE --> STORE_C
```

---

## 7. Persistence, `config.toml` Migrations, Async `AuditLog` & Daemon Recovery

### 7.1 `config.toml` Precedence, Versioned Migrations & Hot-Reload

- **Schema Versioning**: `config_schema_version` enables idempotent forward migrations (preserving `migrated_production_profiles` opt-out semantics from `crates/edda-ui/src/config/mod.rs`).
- **Hot-Reload (`Ctrl+Shift+,`)**: Reloads `SecurityConfig`, `PluginsConfig`, policy overrides, and theme/language settings atomically, recomputing `policy_revision` (`AtomicU64`) and refreshing `PluginHost` without restarting running shells or clearing live `SessionCoverageSnapshot`s.
- **Zero Plaintext Secrets**: `config.toml` only stores secret variable names or `SecretRefId` identifiers, never raw secret values.

### 7.2 Bounded Async `AuditLog` (`crates/edda-exec-runtime/src/audit.rs`)

- **Non-Blocking Pipeline**: Producers push `AuditRecord`s into a bounded `std::sync::mpsc::sync_channel(1024)`. If saturated, `try_send` drops non-blockingly and increments an atomic `dropped_events_count` (never stalling GPUI render, keyboard input, or PTY I/O).
- **Integrity & Torn-Write Recovery**: Records are written as NDJSON lines wrapped with a per-record CRC32 (`crc32fast = 1.5.6`) envelope. On startup, `AuditLog::open()` scans the tail of the active log file; any incomplete or CRC-mismatched trailing partial line from an abrupt crash is truncated cleanly and logged as a recovery marker rather than failing startup.
- **Rotation, Retention, Redacted Export & Deletion**: Rotates on max file size, enforces max retained files/age, provides filtered search (`AuditFilter`), exports strictly redacted reports (`redact_secrets`), and supports controlled deletion from UI/CLI.

### 7.3 Daemon Detached Session Reconnection (`crates/edda-daemon/src/`)

- **Decision Ownership**: Policy evaluation and `HumanAuthorizationToken` issuance live strictly inside the active host coordinator (`EddaApp` / host coordinator), never delegated silently to background daemon PTY workers.
- **Multi-Window Deduplication**: Shared `ControlServer` (`crates/edda-control/src/server.rs`) and daemon client coordination route prompts without duplicate confirmation modals across multiple open windows.
- **Zero Persisted Single-Use Authorizations**: On daemon detach/reattach or UI restart, `DaemonResp::Attached` restores pane `ProtectionOverride`, `ProtectionOrigin`, `EffectiveProtection` (via `CAP_PROTECTION_METADATA`), and `SessionCoverageSnapshot`—while any unconsumed `HumanAuthorizationToken` is **never** persisted to disk and is invalid after disconnect/reconnect.

```mermaid
flowchart TB
    subgraph RuntimeProducers["Lock-Free / Async Producers (UI, PTY, Control, Adapters, Sandbox)"]
        PROD["PolicyVerdict / CoverageDegraded /<br/>SandboxEvent / SecretLease / ProcessEvent"]
    end

    PROD -->|"try_send (sync_channel 1024)"| CHAN{"Queue Full?"}
    CHAN -->|"Yes (non-blocking)"| DROP["Increment dropped_events_count (AtomicU64)"]
    CHAN -->|"No"| WRITER["Background Audit Thread (std::thread)"]

    WRITER -->|"redact_secrets + CRC32 (crc32fast)"| DISK["Active NDJSON Audit File<br/>(0600 permissions, <data_root>/audit/)"]
    DISK -->|"Size >= max_bytes"| ROT["Rotate & Prune by Retention Policy"]

    subgraph StartupRecovery["Startup & Daemon Reconnect Recovery"]
        OPEN["AuditLog::open()"] --> SCAN["Validate Tail Line + CRC32"]
        SCAN -->|"Torn Write Detected"| TRUNC["Truncate Partial Tail + Record Recovery Event"]
        SCAN -->|"Valid"| READY["AuditLog Ready (Search / Redacted Export / Clear)"]

        REATTACH["Daemon Reconnect (DaemonInfo + CAP_PROTECTION_METADATA)"] --> RESTORE_META["Restore EffectiveProtection + SessionCoverageSnapshot"]
        REATTACH --> PURGE_TOK["Zero Persisted HumanAuthorizationTokens<br/>(All stale/pending approvals invalidated)"]
    end
```
