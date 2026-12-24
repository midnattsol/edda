# Execution Threat Model, Trust Boundaries & Honest Security Matrix

**Status:** Approved Pre-Implementation Specification (Milestone M0 — Fase 0)\
**Scope:** End-to-end execution security across `edda-security-core`, `edda-plugin-host`, `edda-exec-runtime`, `edda-headless-host`, Edda UI/Daemon/Control/MCP, and external Agent Adapters.

---

## 1. Trust Boundaries

The execution platform explicitly separates **untrusted inputs/processes**, **kernel-authenticated local bridges**, the **host Trusted Computing Base (TCB)**, and **kernel/OS enforcement boundaries**.

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted / Semi-Trusted Actors (Outside Host TCB)"]
        AGENT["External AI Agents<br/>(Claude Code, Codex CLI, Gemini CLI, MCP Clients)"]
        PLG["External Policy & Utility Plugins<br/>(aws-shield, go-plugin, third-party binaries)"]
        CTL["Local Control Callers<br/>(edda ctl / scripts)"]
        ENV["Terminal Output & Clipboard<br/>(ANSI/OSC escapes, multiline paste, symlinks)"]
    end

    subgraph IPC["Authenticated Local IPC Boundaries"]
        ADAPT_CH["Adapter Bridge:<br/>Unix 0600 UDS + SO_PEERCRED/LOCAL_PEERCRED + 256-bit Token<br/>Windows Owner-DACL Pipe + Client PID + 256-bit Token<br/>(ZERO open HTTP listeners)"]
        RPC_CH["Plugin RPC:<br/>stdio NDJSON <= 1 MiB + Clean env_clear()<br/>+ SHA-256 capability_fingerprint"]
        TIELINE["tieline/1 Socket (0600) + Peer PID Cache<br/>(MCP read always redacted)"]
    end

    subgraph TCB["Host Trusted Computing Base (Per-Host Isolated Store)"]
        CORE["edda-security-core:<br/>PolicyPrecedenceResolver (DENY > CONFIRM > ALLOW)<br/>HumanAuthorizationToken (!Deserialize)<br/>ExecutionCoverage + redact_secrets"]
        HOST["edda-plugin-host:<br/>HostAppConfig (<config_dir>/<app_id>/)<br/>Default-Deny Capability Gate"]
        GATE["Human Authorization Gate:<br/>Cancel Default, Escape Cancels,<br/>300ms Cooldown, Held-Key Rejection"]
    end

    subgraph Enforcement["Runtime Mediation & OS Kernel Boundaries"]
        SANDBOX["ExecutionSandbox:<br/>Linux (Landlock + userns + seccomp + pgrp/pidfd)<br/>Windows (Job Objects + Restricted Token + AppContainer)<br/>macOS (Honest Probe — No Fake Enforced)"]
        FSNET["FsMediator (Canonical + O_NOFOLLOW + Case Norm)<br/>& NetMediator (Disabled / Loopback / Brokered)"]
        BROKER["CredentialBroker:<br/>SecretRefId Leases Only (Zero Raw Secrets to Plugins/Logs)"]
        AUDIT["Async Bounded AuditLog (sync_channel 1024 + CRC32)"]
    end

    AGENT --> ADAPT_CH --> HOST
    PLG --> RPC_CH --> HOST
    CTL --> TIELINE --> CORE
    ENV --> CORE
    HOST --> CORE
    CORE <--> GATE
    CORE --> SANDBOX
    CORE --> FSNET
    CORE --> BROKER
    CORE --> AUDIT
```

---

## 2. Attack & Failure Mode Decision Tree

```mermaid
flowchart TD
    ATT["Threat / Failure Scenario"] --> CAT{"Category"}

    CAT -->|"Identity & Replay"| ID_A["PID Reuse or Spoofed JSON Actor"] --> ID_M["Mitigation:<br/>Kernel SO_PEERCRED/LOCAL_PEERCRED/GetNamedPipeClientProcessId<br/>+ ProcessFingerprint (pid, start_time)<br/>Never trust JSON-reported PID"]
    CAT -->|"Identity & Replay"| TOK_A["Token Replay / API Auto-Approve / Stdin Injection"] --> TOK_M["Mitigation:<br/>HumanAuthorizationToken is !Deserialize, single-use compare_exchange,<br/>bound to scope_target_digest + payload_hash + policy_hash + ttl,<br/>zero API auto-approve, zero agent stdin injection"]

    CAT -->|"UX & Fatigue"| UX_A["Held-Enter / Rapid Accidental Confirm / Modal Spoofing"] --> UX_M["Mitigation:<br/>Cancel focused by default, Escape cancels, is_held rejected,<br/><300ms post-open Enter rejected, host anti-spoof banner"]

    CAT -->|"Coverage & Policy"| COV_A["Silent Downgrade / Mandatory Plugin Crash / Timeout"] --> COV_M["Mitigation:<br/>Mandatory fails closed (Confirm/Deny, never Allow);<br/>CoverageDegraded emits event + audit;<br/>below minimum_coverage blocks execution"]

    CAT -->|"Filesystem & Secrets"| FS_A["Symlink/Junction Escape / TOCTOU / Host Config Tampering"] --> FS_M["Mitigation:<br/>FsMediator canonicalize + bounded symlink depth + O_NOFOLLOW/openat;<br/>case normalization; HostMandatory deny on <config_dir>/<app_id>/"]
    CAT -->|"Filesystem & Secrets"| SEC_A["Secret Exfiltration via Logs, Audit, MCP, or Policy Plugins"] --> SEC_M["Mitigation:<br/>CredentialBroker passes SecretRefId only (zero raw bytes to plugins);<br/>non-bypassable redact_secrets on MCP, buffers, previews, and AuditLog"]

    CAT -->|"Multi-Host & Bridge"| BR_A["Cross-Host Consent Leakage or Local HTTP SSRF"] --> BR_M["Mitigation:<br/>HostAppConfig isolates <config_dir>/<app_id>/ per app;<br/>Zero open HTTP; 0600 UDS + 256-bit CSPRNG token"]
```

---

## 3. Threat Catalog & Concrete Mitigations

| ID | Threat Vector | Attack / Failure Mechanism | Mitigating Invariant & Owning Component | Verification Strategy |
|---|---|---|---|---|
| **T1** | **PID Reuse & Actor Spoofing** | A short-lived authorized process exits and the OS reassigns its PID to an untrusted process, or a client claims a privileged `actor_id` in JSON. | `ExecutionIdentity` binds `(os_pid, process_start_time)` (`ProcessFingerprint`); local bridges verify `SO_PEERCRED`/`LOCAL_PEERCRED`/Win32 pipe PID and never trust self-reported JSON IDs (`edda-security-core`, `edda-plugin-host`). | Unit & integration tests injecting stale `start_time` and mismatched peer metadata. |
| **T2** | **Approval Replay & TOCTOU Drift** | A user confirms a benign command or scope, and before execution the payload, target pane/workspace, protection state, or policy changes—or a token is reused twice. | `HumanAuthorizationToken` is `!Deserialize`, consumed atomically once (`compare_exchange`), and revalidated immediately before execution against `(host_app_id, session_id, actor_id, scope_target_digest, payload_hash, policy_hash, ttl)` (`edda-security-core`). | Offline tests mutating payload, target digest, policy hash, TTL, and attempting double-consume. |
| **T3** | **API Auto-Approval & Stdin Injection** | An external plugin, MCP caller, or agent attempts to forge a `HumanAuthorizationToken` over RPC or inject `"y\n"` into a confirmation prompt/PTY `stdin`. | `HumanAuthorizationToken` cannot be deserialized from RPC; zero auto-approve API endpoints exist; adapters never receive approvals via PTY `stdin` (`edda-security-core`, `edda-plugin-host`). | Static type boundary + negative deserialization/RPC regression tests. |
| **T4** | **Approval Fatigue & Modal Spoofing** | Rapid or held `Enter` keystrokes accidentally approve a destructive prompt, or a plugin tries to mimic a host security dialog. | `PendingProtectionConfirm` defaults focus to **Cancel**, cancels on `Escape`, rejects `is_held == true` and `< 300ms` post-open `Enter`, and renders a host-verified anti-spoof header (`crates/edda-ui/src/app/shortcuts.rs`, `crates/edda-ui/src/ui/modals/protection_confirm.rs`). | Deterministic state/shortcut unit tests + UI smoke checks. |
| **T5** | **Silent Coverage Downgrade & Mandatory Bypass** | A mandatory policy plugin crashes/times out, an agent runs unhooked, or `Strict` sandbox primitives are missing on the kernel, and the host silently falls back to `Allow`. | `Mandatory` plugins fail closed (`Confirm`/`Deny`); `ExecutionPolicy.minimum_coverage` blocks below-threshold sessions; `SandboxLevel::Strict` refuses process launch when mandatory OS primitives are absent (`edda-security-core`, `edda-exec-runtime`). | Negative fault-injection tests (plugin `SIGKILL`, timeout `>1500ms`, `Strict` launch without primitives). |
| **T6** | **Local Adapter Bridge Hijacking / SSRF** | Another local user process or browser script connects to a localhost HTTP adapter port and injects forged approvals or executes tools. | Zero open HTTP listeners; `AdapterBridge` uses `0700` dir + `0600` UDS (`SO_PEERCRED`/`LOCAL_PEERCRED`) or owner-only DACL Windows named pipe + 256-bit `getrandom` bearer token (`edda-plugin-host`). | Socket/pipe permission, peer-credential, and bad-token rejection tests. |
| **T7** | **Plugin Binary Swap / Capability Escalation** | A plugin binary on disk is swapped after user consent, or its manifest silently adds high-risk capabilities or symlink escapes outside `plugin_root`. | `capability_fingerprint` binds canonical entrypoint + binary SHA-256 + `args` + capabilities + events + hooks; mismatch triggers `PendingReconsent`; manifest validator enforces `canonicalize().starts_with(plugin_root)` (`edda-plugin-host`). | Symlink escape, binary mutation, and escalation regression tests. |
| **T8** | **Cross-Host Permission & Store Leakage** | Approving `aws-shield` or storing secrets/audit records in Edda leaks consent or history into `edda-headless-host` or a future `cynamon` host. | `HostAppConfig` partitions `<config_dir>/<app_id>/` (consents, settings, overrides, plugin data, audit, sockets) per `HostApplicationId` (`edda-plugin-host`). | Cross-host integration test verifying Edda approval does not grant `edda-headless-host` consent. |
| **T9** | **Filesystem Escape & Host Config Tampering** | An agent or tool attempts symlink/junction traversal, case-mismatch bypass (`.GIT`), or writes to `~/.config/edda/` / plugin manifests / audit logs. | `FsMediator` performs canonical resolution, bounded symlink depth, `O_NOFOLLOW`/`openat` checks, case normalization, and unoverridable `HostMandatory` protection of host config/secret paths (`edda-exec-runtime`). | Linux positive/negative FS escape, symlink loop, and protected-path tests. |
| **T10** | **Secret Leakage in Plugins, MCP, Logs & Audit** | Raw API keys, keyring credentials, or env vars leak via plugin `env`, `terminal.read_buffer`, `AuditLog`, or `PolicyEvaluationRequest` previews. | `env_clear()` clean environment; `CredentialBroker` issues opaque `SecretRefId` leases only (never raw values to policy plugins); non-bypassable `redact_secrets` across buffers, previews, MCP, and `AuditLog` (`edda-security-core`, `edda-exec-runtime`). | Secret leakage negative tests across `aws-shield`, `AuditLog`, MCP, and `CredentialBroker`. |
| **T11** | **Torn Audit Writes & Log-Induced UI Stalls** | An abrupt crash corrupts the tail of the audit file, or a flood of events stalls the GPUI render loop or PTY reader. | `AuditLog` uses bounded `sync_channel(1024)` with atomic `dropped_events_count`, CRC32-framed NDJSON lines, and startup tail truncation for torn writes (`edda-exec-runtime`). | Crash/torn-tail recovery and backpressure drop-counter tests. |
| **T12** | **Daemon Reconnect Replay & Orphaned Children** | Reattaching to a detached daemon session replays a stale single-use approval, or terminating a session leaves background descendant processes alive. | Single-use `HumanAuthorizationToken`s are **never** persisted across daemon detach/reconnect; `ProcessSupervisor` reaps full Unix process groups (`setpgid`/`killpg`) and Win32 Job Objects (`KILL_ON_JOB_CLOSE`). | Daemon reconnect invalidation & Linux descendant-reaping tests. |

---

## 4. Honest `ExecutionCoverage` Matrix Across Hosts, Shells, Agents & OSes

This matrix defines the **only** coverage claims Edda and its reusable core are permitted to surface to users, policies, and plugins:

| Target / Scenario | `CommandExec` | `ToolCall` | `FileSystem` | `Network` | `ProcessTree` | `CredentialAccess` |
|---|---|---|---|---|---|---|
| **Reference Harness + Linux `ExecutionSandbox::Strict`** | `Enforced` | `Enforced` | `Enforced` (Landlock + `FsMediator`) | `Enforced` (`CLONE_NEWNET`) | `Enforced` (`pidfd`/`setpgid`) | `Enforced` (`CredentialBroker`) |
| **Reference Harness (`Sandbox::Off`/`Observe`)** | `Cooperative` | `Cooperative` | `Cooperative` (`FsMediator`) | `Cooperative` | `Observed` | `Enforced` (`CredentialBroker`) |
| **Claude Code (`PreToolUse` bridged)** | `Cooperative` (via tool hooks) | `Cooperative` | `Observed` / `Cooperative` (tool-level) | `Observed` / `Unavailable` | `Observed` | `Cooperative` / `Enforced` (if brokered) |
| **OpenAI Codex CLI (`app-server` / trusted `hooks.json`)** | `Cooperative` | `Cooperative` | `Cooperative` (`requestApproval`) | `Observed` / `Unavailable` | `Observed` | `Cooperative` / `Enforced` (if brokered) |
| **Gemini CLI (`BeforeTool` bridged)** | `Cooperative` (via tool hooks) | `Cooperative` | `Observed` / `Cooperative` (tool-level) | `Observed` / `Unavailable` | `Observed` | `Cooperative` / `Enforced` (if brokered) |
| **Unhooked External Agent / `PostToolUse` / `AfterTool`** | `Observed` / `Unavailable` | `Observed` | `Observed` | `Unavailable` | `Observed` | `Unavailable` |
| **Edda Interactive PTY (`zsh` / `bash` / `fish` / `pwsh` w/ OSC 133)** | `Observed` (`can_prevent = false`) | `N/A` | `Unavailable` (OS-level unless sandboxed) | `Unavailable` (unless sandboxed) | `Observed` | `Enforced` (profile `CredentialBroker`) |
| **`cmd.exe` / `ssh` / `tmux -CC` / WSL2 Guest Internals** | `Unsupported` | `N/A` | `Unsupported` (remote/VM) | `Unsupported` (remote/VM) | `Observed` (outer host proc only) | `Unavailable` |
| **macOS Host Sandbox (without signed ES/AppSandbox)** | `Unavailable` | `Cooperative` (via adapter) | `Unavailable` / `Degraded` | `Unavailable` | `Observed` (`kqueue`/`killpg`) | `Enforced` (Keychain broker) |
| **Windows Host (`AppContainer` + Restricted Token + Job Object)** | `Cooperative` / `Observed` | `Cooperative` (via adapter) | `Enforced` (ACL/AppContainer, excl. WSL) | `Enforced` / `Unavailable` | `Enforced` (Job Object, excl. WSL) | `Enforced` (CredMan broker) |
| **`edda-headless-host` (`Workspace` + `Agent` + `FakeToolExecutor`)** | `Cooperative` / `Enforced` | `Cooperative` / `Enforced` | `Cooperative` / `Enforced` (`FsMediator`) | `Cooperative` (`NetMediator`) | `Observed` / `Enforced` | `Enforced` (`InMemorySecretStore`) |
