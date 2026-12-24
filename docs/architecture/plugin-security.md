# Plugin & Policy Security Architecture

**Status:** Approved Pre-Implementation Specification (Milestone 0)\
**Target Modules:** `crates/edda-app-host/src/plugin_host/capabilities.rs`, `crates/edda-app-host/src/plugin_host/supervisor.rs`, `crates/edda-security-core/src/policy.rs`, `crates/edda-app-host/src/llm.rs`, `crates/edda-control/src/mcp.rs`, `crates/edda-ui/src/config/mod.rs`

---

## 1. Threat Model & Trust Boundaries

Edda hosts terminal sessions that routinely handle production infrastructure, SSH keys, cloud credentials, and local codebases. Introducing third-party extensibility creates four primary threat vectors:

1. **Malicious or Compromised Plugin**: Attempts to read terminal scrollback containing secrets, inject commands into Protected tabs, escalate permissions silently after update/binary swap, escape its plugin directory, or exhaust host memory/CPU.
2. **Untrusted / Prompt-Injected AI or Control Caller**: Attempts to write destructive commands via `edda ctl`, `edda mcp`, `ProposeSend`, `SpawnTab{cmd}`, or `SpawnSplit{cmd}`, or bypass Protected Mode via alternative write paths.
3. **Faulty or Hung Plugin**: Crashes in a tight loop, hangs during a `Mandatory` policy evaluation, emits malformed JSON or multi-megabyte frames, or floods `stderr`.
4. **Silent Policy Bypass / Downgrade**: Attempts to disable Protected Mode via `before_protection_change` or rely on absent shell telemetry (`cmd.exe`, `ssh`, `tmux`) to treat `before_command` as `Allow`.

```mermaid
flowchart TB
    subgraph OS["OS User Account Boundary (Same UID — No Kernel Sandbox by Default)"]
        subgraph Host["Edda Host Process (Trusted Computing Base)"]
            CFG["Config & Consent Store (capability_fingerprint + SHA-256)"]
            PE["PolicyEngine (DENY > CONFIRM > ALLOW)"]
            CAP["Capability Gate + Secret Shield (redact_secrets)"]
            BUS["PluginEventBus (zero-cost when unsubscribed)"]
            CTX["ContextSnapshotV1 (stable IDs, zero secrets)"]
        end

        subgraph Boundary["Process & IPC Trust Boundary (stdio NDJSON <= 1 MiB, Clean Env, No FDs)"]
            PLG["External Plugin Process (e.g. aws-shield / third-party)"]
            LEG["Legacy Plugin (edda-arcade, 0 host RPC capabilities)"]
        end

        subgraph External["External Control Boundary (Local Socket / MCP)"]
            CTL["edda ctl / edda mcp / AI Agents"]
        end
    end

    PLG <-->|"JSON-RPC 2.0 (authenticated by host process identity)"| Boundary
    Boundary <--> CAP
    CAP <--> CTX
    CAP <--> PE
    CTL -->|"tieline/1 + Grants + redact_secrets"| PE
    PE -->|"Single-use ConfirmationToken + ProtectionTargetDigest"| PTY["PtySession Write"]
```

---

## 2. Three-Layer Security Distinction (API vs. Process vs. OS)

Edda documents and enforces a **strict distinction** among three security layers so users and plugin authors never confuse API gating with OS-level sandboxing:

### Layer A — Edda API Capabilities (Enforced by `PluginHost` & `PolicyEngine`)

- Governs what data and actions a plugin can access **through Edda**:
  - `context.read`: Tab/pane/group metadata, `EffectiveProtection`, CWD, shell capability level (never env vars or keyring secrets).
  - `terminal.read_buffer`: On-demand read of visible/scrollback lines, **always** filtered through `crate::llm::redact_secrets` before crossing IPC.
  - `terminal.write`: Write or propose input to panes, gated by `PolicyEngine` (`before_external_write`) and Protected Mode confirmation.
  - `ui.notify` / `commands.register`: Declarative toast notifications, command palette, and context menu contributions.
  - `policy.evaluate` participates in specific `PolicyHookKind` evaluations (`Mandatory` or `Advisory`). The host filters both `paste_scan.preview` and `command_preview` through `redact_secrets` before serialization. If the scan or preview is truncated, it withholds both previews because a partial credential may evade pattern matching. Plugins should check `truncated_scan` and `truncated_preview`. Pattern-based redaction can miss unfamiliar secret formats. Only authorize trusted plugins.
  - During plugin writes, the bridge releases its locks for policy evaluation. Before enqueueing input it verifies the window identity, target, protection epoch, current grant including expiry, host settings and policy revision. A stale evaluation is rejected. Queued proposals are checked again on delivery.
  - `shell.telemetry`: Receive `OSC 133` command lifecycle events.

### Layer B — Process-Level Isolation (Enforced by `PluginHost::supervisor`)

- **No In-Process Code Execution**: Plugins run in separate OS processes; Edda never loads `.so`/`.dylib`/`.dll` plugins into its address space.
- **Minimal Clean Environment (`env_clear()`)**:
  - Edda clears inherited environment variables before spawning a plugin, retaining **only** minimal OS runtime/linker variables:
    - Unix: `PATH`, `HOME`, `TMPDIR` (plus `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` only if strictly required by dynamic linker—stripped by default unless OS standard).
    - Windows: `SystemDrive`, `WINDIR`, `COMSPEC`, `PATHEXT`, `TEMP`, `TMP`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `SYSTEMROOT`.
  - Injects only explicit plugin runtime metadata: `EDDA_PLUGIN_PROTOCOL=1.0`, `EDDA_PLUGIN_ID`, `EDDA_PLUGIN_DATA_DIR`, `EDDA_LOCALE`.
  - **Strips all secrets and control handles**: `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, profile keyring secrets, and internal `EDDA_SOCKET` / `EDDA_*` control tokens are **never** passed to plugins.
- **No FD Sharing**: Only `stdin`, `stdout`, and `stderr` pipes are connected; PTY master file descriptors and control sockets are never inherited.
- **Frame & Diagnostic Caps**: `1 MiB` (`1_048_576` bytes) hard cap per NDJSON message; bounded `stderr` ringbuffer (`256` lines / `64 KiB`).
- **Host-Assigned Identity**: Plugin identity is bound by the host from the validated manifest and child handle—never trusted from self-reported JSON fields.

### Layer C — OS-Level Permissions (Explicit Honest Limitations)

- **Important Limitation**: External plugin processes execute under the **user's own OS user account (UID/SID)** without built-in kernel sandboxing (`seccomp`, Landlock, macOS App Sandbox/Seatbelt, or Windows AppContainer) unless the user launches Edda or wraps the plugin entrypoint inside an external OS sandbox.
- Consequently, **Edda API capabilities cannot prevent a malicious native binary from directly reading files, environment files on disk, or opening network connections permitted to the user's OS account**. Users must only consent to trusted local binaries, and Edda makes this OS trust boundary explicit in both documentation and consent dialogs.

---

## 3. Default-Deny Capabilities, Consent & Escalation Re-Consent

1. **Default Deny**:
   - Every newly discovered manifest plugin starts in `PendingConsent` with zero active capabilities.
   - Legacy executable plugins (`~/.config/edda/plugins/<name>`, `edda-<name>` on `$PATH`, `edda-arcade`) receive **zero** RPC host capabilities automatically.
2. **Explicit Consent Dialog**:
   - Host-rendered modal clearly displays the plugin's `name`, `id`, `version`, `author`, resolved binary path, requested capabilities, subscribed events, policy hooks, and risk classification (distinguishing metadata access from buffer read or terminal write) plus the OS-level process notice.
3. **`capability_fingerprint` Binding (Preventing Escalation & Silent Binary Swap)**:
   - On approval, `PluginsConfig` persists a SHA-256 `capability_fingerprint` computed canonically over:
     1. Resolved canonical entrypoint path (`entrypoint`)
     2. SHA-256 digest of the executable binary on disk
     3. Static manifest `args`
     4. Sorted granted `[capabilities.requested]`
     5. Sorted subscribed `[capabilities.events]`
     6. Sorted registered `[capabilities.policies]`
   - On every load, update, or activation, `PluginHost` recomputes the fingerprint. Any mismatch (new requested capability, new event/policy hook, modified `args`, or replaced binary) immediately transitions the plugin to **`PendingReconsent`** and blocks spawning/RPC until the user explicitly re-approves or revokes it.
4. **Revocation**:
   - Users can disable, uninstall, or revoke permissions at any time from `Settings → Plugins`; revoking stops the plugin process immediately and clears its persisted consent fingerprint.

---

## 4. Secret Shield, Supply-Chain & Path Rules

- **Non-Bypassable Secret Shield (`terminal.read_buffer`)**:
  - Unlike `ControlRequest::Read` (where local CLI `edda ctl` may opt out while `edda mcp` enforces redaction), plugin `terminal.read_buffer` calls **unconditionally** pass terminal text through `crate::llm::redact_secrets` in the host before serialization. Plugins have no parameter to disable redaction.
- **No Remote Code Fetch / Auto-Exec**:
  - `plugin.toml` validation rejects remote URLs in `[entrypoints]`. Edda installs and updates plugins strictly from local filesystem directories; no automatic remote registry download or remote binary execution exists.
- **Path Traversal & Symlink Escape Defense**:
  - Manifest validation verifies `canonicalize(entrypoint).starts_with(canonicalize(plugin_root))`, rejecting `..` components, absolute escape paths, and symlinks pointing outside the plugin directory.

---

## 5. Policy Engine Security Model (`crates/edda-security-core/src/policy.rs`)

### All 7 Canonical Policy Hooks (`PolicyHookKind`)

1. `before_paste`
2. `before_broadcast`
3. `before_agent_write`
4. `before_external_write` (`Control` / `MCP` / `Plugin` / `SpawnTab{cmd}` / `SpawnSplit{cmd}`)
5. `before_close`
6. `before_protection_change`
7. `before_command` (only where shell telemetry honestly supports pre-exec inspection)

### Deterministic Precedence & Fail-Closed Rules

```mermaid
flowchart LR
    REQ["Operation Request + TargetDigest + PayloadHash"] --> HOST["Host Native Rules (SecurityConfig + Protection)"]
    HOST -->|"Host Deny"| DENY["Verdict::Deny (Short-Circuit — Unoverridable)"]
    HOST -->|"Host Confirm / Allow"| PLUGINS["Enabled Plugin Policy Hooks (1500ms Deadline)"]

    PLUGINS -->|"Mandatory: Deny / Timeout / Crash / Malformed"| FAIL["Mandatory Fail-Closed -> Deny or Confirm (Never Allow)"]
    PLUGINS -->|"Advisory: Deny"| CAP["Capped to Verdict::Confirm + Warning"]
    PLUGINS -->|"Advisory: Timeout / Crash"| WARN["Log Diagnostic Warning (Does Not Block Host)"]
    PLUGINS -->|"Confirm"| MERGE["Combine: DENY > CONFIRM > ALLOW"]
    HOST --> MERGE
    FAIL --> MERGE
    CAP --> MERGE

    MERGE -->|"Confirm"| TOKEN["Issue Single-Use ConfirmationToken (target_digest + payload_hash + epoch)"]
    TOKEN -->|"Revalidated at commit"| EXEC["Execute Write / Action"]
```

- **Strict Precedence**: `DENY > CONFIRM > ALLOW`.
- **Host Supremacy**: A plugin can **never** override a host/user `DENY` or downgrade a host `CONFIRM` to `ALLOW`.
- **`Mandatory` vs `Advisory` Modes**:
  - **`Mandatory`**: Can issue `Allow`, `Confirm`, or `Deny`. Any timeout (`1500ms`), process crash, disconnect, or invalid response **fails closed** (`Confirm` with explicit failure reason, or `Deny` if configured strict — **never `Allow`**).
  - **`Advisory`**: Helpful warnings/guardrails only. Any `Deny` returned by an `Advisory` plugin is **capped to `Confirm`** with an advisory badge; timeout or crash logs a warning in `Settings → Plugins` without breaking host workflow.
- **Anti-Sabotage Invariant (`before_protection_change`)**:
  - Plugins subscribed to `before_protection_change` may inspect or require confirmation before **weakening/disabling** Protected Mode (`protected: true -> false`), and can **never** block enabling or strengthening Protected Mode (`false -> true`).
- **Single-Use Confirmation Tokens**:
  - `ConfirmationToken { id, consumed: AtomicBool, target_digest, payload_hash, expires_at }` prevents replay, TOCTOU target drift, or stale modal approvals after tab/group protection changes.
- **Shell Honesty Invariant**:
  - Edda never fakes `before_command` security by intercepting `Enter` in the terminal view, and never silently degrades a `Mandatory` `before_command` rule to `Allow` when running inside `cmd.exe`, `ssh`, `tmux`, or without shell integration.
