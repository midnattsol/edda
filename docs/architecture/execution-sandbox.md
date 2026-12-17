# Multiplatform Execution Sandbox, Mediation & Credential Broker

**Status:** Approved Pre-Implementation Specification (Milestone M0 — Fase 0)\
**Target Crates & Modules:** `crates/edda-exec-runtime/src/{sandbox/*,fs_mediation,credential_broker,process_supervision}.rs`, `src/{sandbox,fs_mediation,credential_broker,process_supervision,platform}.rs`

---

## 1. `ExecutionSandbox` Design Principles

`ExecutionSandbox` (`crates/edda-exec-runtime/src/sandbox/`) provides an extensible, OS-encapsulated isolation boundary that remains **optional for conventional interactive terminal usage** and **selectable per session** (`Off`, `Observe`, `Restricted`, `Strict`).

### Non-Negotiable Sandbox Invariants

1. **Never Claim Retroactive Isolation**:
   - Kernel sandboxes (Landlock, namespaces, seccomp, AppContainer, Restricted Tokens) apply at process launch (`pre_exec` / spawn). Edda **never** claims to isolate an already-running shell or child process retroactively; when a user upgrades an active session to `Restricted` or `Strict`, Edda honestly reports `CoverageDegraded` / `Unavailable` and offers a **consented relaunch**.
2. **`Strict` Fails Closed at Launch**:
   - In `SandboxLevel::Strict`, if any mandatory OS isolation primitive required by the session policy (e.g., Landlock filesystem rules or unprivileged network namespace) is unavailable on the host kernel/OS, `ExecutionSandbox` **refuses to launch** the process and surfaces the exact missing primitive rather than silently falling back to `Observe` or `Off`.
3. **Zero Admin/Root Requirement**:
   - Every Linux, macOS, and Windows sandbox primitive and offline integration test executes under a standard unprivileged user account.
4. **OS-Independent Public API**:
   - Public traits and configuration structs in `crates/edda-exec-runtime` expose zero `libc` or `windows-sys` types; platform implementations are encapsulated behind `#[cfg(target_os = "...")]` modules (`linux.rs`, `macos.rs`, `windows.rs`).

| `SandboxLevel` | Intended Behavior | Failure Policy if OS Primitives Unavailable | Resulting `ExecutionCoverage` |
|---|---|---|---|
| `Off` | Conventional terminal/session execution without OS sandbox overhead. | N/A | `Observed` / `Cooperative` (via hooks/telemetry) |
| `Observe` | Enables event-driven `ProcessSupervisor` tree tracking and `FsMediator`/`net` pre-hooks without kernel confinement. | Degrades gracefully to `Unavailable` with audit warning. | `Observed` (or `Cooperative` with hooks) |
| `Restricted` | Applies best-effort unprivileged OS confinement (e.g., Landlock + `NO_NEW_PRIVS` + seccomp/Job Object) and logs missing optional primitives. | Warns + marks uncovered domains `Degraded`; allows launch unless policy `minimum_coverage == Enforced`. | `Enforced` (covered domains) / `Degraded` (missing domains) |
| `Strict` | Requires verifiable OS confinement on all policy-mandated domains (FS, net, process tree) before process `exec`. | **Refuses launch** (`SandboxError::MissingRequiredPrimitive`); zero silent fallback. | `Enforced` |

---

## 2. Cross-Platform Sandbox Backends

```mermaid
flowchart TB
    REQ["Session Launch Request + SandboxPolicy<br/>(Level: Off | Observe | Restricted | Strict)"] --> PROBE["Runtime Capability Probe (Unprivileged, No Root)"]

    PROBE --> OS{"Target OS Backend"}

    OS -->|"Linux (crates/.../sandbox/linux.rs)"| LNX["Probe:<br/>1. Landlock ABI (landlock_create_ruleset)<br/>2. Unprivileged user/mnt/net/pid namespaces<br/>3. seccomp-bpf + PR_SET_NO_NEW_PRIVS<br/>4. User-delegated cgroup v2 (if available)<br/>5. setpgid + pidfd_open"]

    OS -->|"macOS (crates/.../sandbox/macos.rs)"| MAC["Honest Runtime Probe:<br/>- Report sandbox-exec/Seatbelt deprecation<br/>- Check App Sandbox / Xcode entitlements<br/>- Check Endpoint Security system ext availability<br/>(Never falsely claim Enforced without ES/AppSandbox)"]

    OS -->|"Windows (crates/.../sandbox/windows.rs)"| WIN["Probe & Apply:<br/>1. Job Objects (KILL_ON_JOB_CLOSE + UI/process limits)<br/>2. Restricted Tokens (CreateRestrictedToken)<br/>3. AppContainer (CreateAppContainerProfile + ConPTY ACLs)<br/>4. Exclude WSL guest internals (marked Observed/Unavailable)"]

    LNX --> EVAL{"Strict Mode &<br/>Mandatory Domains Covered?"}
    MAC --> EVAL
    WIN --> EVAL

    EVAL -->|"No & Strict"| REFUSE["Refuse Process Launch<br/>Emit AuditEvent + CoverageUnavailable"]
    EVAL -->|"No & Restricted/Observe"| DEGRADE["Launch with Explicit Degraded Coverage<br/>(Offer Consented Relaunch if Upgrade Requested)"]
    EVAL -->|"Yes"| APPLY["Apply Pre-Exec OS Isolation +<br/>Attach ProcessSupervisor + Start Session (Enforced)"]
```

### Honest Cross-Platform Capabilities & Verification Boundaries

| Platform | Available Unprivileged Primitives | Honest Coverage Reporting | Verification Boundary on Linux Host |
|---|---|---|---|
| **Linux** | **Landlock LSM** (`landlock_create_ruleset` / `add_rule` / `restrict_self`, ABI v1+ probed at runtime), **Unprivileged User/Mount/Net/PID Namespaces** (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWNS`), **`seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`**, **User-delegated cgroup v2** (if delegated by systemd), **`setpgid` + `pidfd_open`**. | `Enforced` for FS (Landlock/mount ns) and Network (`CLONE_NEWNET` / loopback-only) when kernel allows unprivileged creation; `Observed`/`Degraded` if kernel disables unprivileged userns or Landlock (`ENOSYS`/`EPERM`). | **Full runtime verification** with real disposable processes, temp dirs, positive/negative FS escape tests, and network-disabled checks. |
| **macOS** | `setpgid`/`killpg`, `kqueue EVFILT_PROC`, `sandbox_init` / `sandbox-exec` (officially deprecated by Apple for third-party use), App Sandbox (requires signed Xcode entitlements), Endpoint Security (`com.apple.developer.endpoint-security.client` Apple entitlement + System Extension approval). | Accurately distinguishes process-group lifecycle (`Observed`) from true kernel confinement. Never claims `Enforced` unless an active signed App Sandbox / Endpoint Security backend is verified at runtime; reports `Unavailable`/`Degraded` otherwise. | **Portable Rust compilation & unit logic only** on Linux host; native macOS runtime/entitlement behavior requires macOS hardware. |
| **Windows** | **Win32 Job Objects** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, active-process/UI/memory limits), **Restricted Tokens** (`CreateRestrictedToken`), **AppContainer** (`CreateAppContainerProfile` + SID ACLs compatible with ConPTY), **Named Pipe Owner DACLs**. | Separates **lifecycle control** (Job Objects) from **OS isolation** (Restricted Token + AppContainer). Explicitly excludes **WSL guest internals** (`Observed` / `Unavailable` across VM boundary — never claims Windows ACLs/Job Objects confine Linux syscalls inside WSL2). | **Static & cross-compile verified** via `cargo clippy --target x86_64-pc-windows-gnu -- -D warnings` + portable tests on Linux; native ConPTY/AppContainer execution requires Windows hardware. |

---

## 3. `FsMediator` & Network Mediation

### 3.1 `FsMediator` (`crates/edda-exec-runtime/src/fs_mediation.rs`)

Mediated filesystem requests (`before_file_read`, `before_file_write`, `before_file_delete`) pass through `FsMediator` before host execution or adapter approval:

1. **Canonical Path Resolution & Symlink/Junction Escape Defense**:
   - Resolves existing ancestors via canonicalization while normalizing non-existent trailing path segments without following untrusted symlinks or Windows NTFS junctions outside the allowed workspace roots.
   - Detects symlink loops (`ELOOP` / bounded depth) and rejects `..` traversal or mount-point escapes.
2. **Case-Sensitivity Normalization**:
   - Handles case-insensitive filesystem matching (`cfg!(windows)` / macOS APFS case-insensitive volumes) so allow/deny rules cannot be bypassed via mixed-case paths (e.g., `.GIT/hooks` vs `.git/hooks`).
3. **TOCTOU Defense**:
   - On Unix, opens verified directories/files using `O_NOFOLLOW` / `openat` directory-FD traversal patterns where supported, re-checking canonical target identity at open time rather than relying solely on string paths checked earlier.
4. **Protected Host Paths (Unoverridable Default-Deny)**:
   - Edda's and any host app's own config directory (`<config_dir>/<app_id>/`), consent store, `plugin.toml` manifests, plugin binaries, audit logs, runtime sockets, and credential stores are marked **protected-deny** against untrusted agent/plugin writes.

### 3.2 Network Mediation (`crates/edda-exec-runtime/src/sandbox/net.rs`)

Edda explicitly avoids fragile global TLS MITM proxies or privileged global firewall (`iptables`/`nftables`/Windows Firewall) mutations:

| `NetworkMode` | Mechanism | Honest Coverage |
|---|---|---|
| `Disabled` | On Linux `Strict`: unprivileged `CLONE_NEWNET` with loopback down (or zero network FDs); plus `before_network_request` `Deny`. | `Enforced` (with `CLONE_NEWNET`) / `Cooperative` (hook-only) |
| `LoopbackOnly` | Unprivileged network namespace with only `127.0.0.1`/`::1` loopback up, or host-mediated local socket check allowing loopback only. | `Enforced` (with netns) / `Cooperative` (broker-only) |
| `BrokeredEndpoints` | Default-deny external network; mediated outbound calls (`before_network_request`) evaluated against explicit `allow_hosts`/`ports` policy and optional `HumanAuthorizationToken`. | `Cooperative` for external processes; `Enforced` inside `CLONE_NEWNET` + brokered socket proxy |

```mermaid
flowchart LR
    OP["Agent / Harness FS or Network Request"] --> KIND{"Resource Kind"}

    KIND -->|"File Read / Write / Delete"| FS["FsMediator::resolve_and_check()"]
    FS --> SYM["Walk Components (Bounded Depth, O_NOFOLLOW)<br/>Block Symlink/Junction Escapes + Normalize Case"]
    SYM --> PROT{"Targets Host Config /<br/>Consent / Audit / Secrets?"}
    PROT -->|"Yes"| DENY_FS["HostMandatory Deny + AuditLog"]
    PROT -->|"No"| POL_FS["Evaluate before_file_{read,write,delete}<br/>(+ Landlock / AppContainer kernel check)"]

    KIND -->|"Network Connect / HTTP"| NET["NetMediator::evaluate(NetworkMode)"]
    NET -->|"Disabled"| DENY_NET["Deny (CLONE_NEWNET / Hook)"]
    NET -->|"LoopbackOnly"| LOOP["Allow 127.0.0.1 / ::1 Only"]
    NET -->|"BrokeredEndpoints"| POL_NET["Evaluate before_network_request<br/>(Allowlist + HumanAuthorizationToken)"]
```

---

## 4. `CredentialBroker` (`crates/edda-exec-runtime/src/credential_broker.rs`)

`CredentialBroker` decouples secret storage from agents, policy plugins, logs, and audit records:

- **`SecretStoreBackend` Trait**:
  - `InMemorySecretStore`: Deterministic 100% offline backend for unit/integration tests and headless hosts.
  - `KeyringSecretStore` (`src/credential_broker.rs`, Milestone M5): Wraps Edda's existing keyring backend (`crate::profiles::credential`) without modifying `src/profiles.rs` credential semantics.
- **Reference-Only Leases (`SecretRefId` -> `SecretLease`)**:
  - Agents and tools reference secrets strictly by opaque `SecretRefId` (e.g., `"sec:prod-db-token"`), never raw values.
  - Acquiring a lease triggers `ExecutionHookKind::BeforeSecretAccess` (`Confirm` or `Deny` by default, requiring a valid `HumanAuthorizationToken` bound to `SecretRefId`, session, actor, scope, and TTL).
- **Zero Secret Leakage**:
  - Policy plugins (`aws-shield`, etc.) receive only `{ ref_id, scope, sensitivity_tier }`—**never** secret bytes.
  - `SecretLease` implements zeroizing drop semantics and opaque `Debug`, and every log/audit/UI surface passes through `redact_secrets`.

```mermaid
sequenceDiagram
    participant Agent as Agent / Harness
    participant Broker as CredentialBroker
    participant Coord as ExecutionCoordinator (BeforeSecretAccess)
    participant Store as SecretStoreBackend<br/>(InMemory / KeyringSecretStore)
    participant Audit as AuditLog (Redacted)

    Agent->>Broker: request_secret_lease(SecretRefId("sec:api-token"), session, actor)
    Broker->>Coord: Evaluate BeforeSecretAccess (metadata only — NO secret value)
    Coord->>Coord: PolicyEngine + PolicyPlugins (e.g. aws-shield inspects ref_id & coverage)
    alt Denied / Unconfirmed
        Coord-->>Broker: Deny / Missing HumanAuthorizationToken
        Broker->>Audit: Record SecretAccessDenied (ref_id only)
        Broker-->>Agent: Err(Unauthorized)
    else Authorized + Valid Single-Use HumanAuthorizationToken
        Coord-->>Broker: Token Consumed
        Broker->>Store: fetch_secret(ref_id)
        Store-->>Broker: SecretValue (opaque, zeroized on drop)
        Broker->>Audit: Record SecretLeaseIssued (ref_id, lease_id, ttl — ZERO secret bytes)
        Broker-->>Agent: SecretLease (time-bounded, scoped to target execution only)
    end
```

---

## 5. Event-Driven `ProcessSupervisor` (`crates/edda-exec-runtime/src/process_supervision.rs`)

`ProcessSupervisor` tracks supervised child processes and their descendants across PTY, ConPTY, splits, daemon sessions, `tmux`, WSL, and SSH without busy polling:

- **PID-Reuse-Safe Identity**: Binds every tracked process to `ProcessFingerprint { pid, start_time }` (read from `/proc/<pid>/stat` on Linux, `sysinfo` / kernel APIs on macOS/Windows).
- **Platform Event Loops**:
  - **Linux**: `setpgid(0, 0)` + `pidfd_open` (kernel >= 5.3, fallback to `waitpid`/bounded watcher when unavailable) + `/proc/<pid>/task/*/children` descendant verification.
  - **macOS**: `kqueue` `EVFILT_PROC` (`NOTE_EXIT` / `NOTE_FORK` / `NOTE_EXEC`) + `killpg` + `sysinfo` fallback.
  - **Windows**: Win32 Job Objects (`AssignProcessToJobObject` + I/O completion / handle wait on `HANDLE`) for host-side Windows process trees.
- **Supervision-Loss Detection**: If a tracked child escapes the process group/Job Object, closes unexpectedly without exit telemetry, or crosses an opaque boundary (`ssh`, `tmux -CC`, WSL2 Linux guest), `ProcessSupervisor` emits `SupervisionLost`, transitions session coverage to `ExecutionCoverage::Degraded` (or `Unsupported` for remote/WSL internals), and triggers clean descendant reaping on cancellation/revocation.

```mermaid
flowchart TD
    SPAWN["Spawn Supervised Process<br/>(Verify Policy + Sandbox)"] --> REG["Register ProcessFingerprint (pid, start_time)<br/>in ProcessSupervisor"]

    REG --> WATCH{"OS Event-Driven Watcher"}
    WATCH -->|"Linux"| LNX_W["pidfd_open + setpgid + /proc tree"]
    WATCH -->|"macOS"| MAC_W["kqueue EVFILT_PROC + killpg"]
    WATCH -->|"Windows"| WIN_W["Job Object + WaitForSingleObject"]

    LNX_W --> EV{"Process Event"}
    MAC_W --> EV
    WIN_W --> EV

    EV -->|"Normal Exit"| REAP["Reap Process Group / Job +<br/>Emit ProcessExited + AuditLog"]
    EV -->|"Unexpected Escape / Opaque Boundary<br/>(SSH / tmux / WSL guest)"| LOST["Mark SupervisionLost -> Coverage::Degraded/Unsupported<br/>Emit ExecutionCoverageChanged + AuditLog"]
    EV -->|"Session Revoked / Host Quit"| KILL["Terminate Process Group / Close Job Handle<br/>(SIGTERM -> grace -> SIGKILL / KILL_ON_JOB_CLOSE)"]
```
