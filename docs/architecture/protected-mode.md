# Protected Mode Architecture

**Status:** Approved Pre-Implementation Specification (Milestone 0)\
**Target Modules:** `crates/edda-security-core/src/protection.rs`, `crates/edda-security-core/src/policy.rs`, `crates/edda-ui/src/profiles.rs`, `crates/edda-ui/src/config/mod.rs`, `crates/edda-ui/src/workspaces.rs`, `crates/edda-ui/src/session.rs`, `crates/edda-ui/src/app/*`, `crates/edda-control/src/*`, `crates/edda-daemon/src/*`, `crates/edda-ui/src/ui/*`

---

## 1. Purpose & Non-Negotiable Invariants

Protected Mode is a runtime/session safety overlay that protects high-risk terminals (such as production shells, deployment sessions, or sensitive infrastructure tunnels) from accidental destructive input—multiline/control-character pastes, unintended broadcast fan-out, unapproved AI/external/MCP writes, and accidental process termination—without interfering with interactive typing or shell execution.

### Core Invariants

1. **Strict Orthogonality (`Profile` vs `TabGroup` vs `Protected Mode`)**:
   - **`Profile`** (`crates/edda-ui/src/profiles.rs`): Static launch template (`name`, `color`, `secrets`, `common`/`linux`/`macos`/`windows`/`wsl` `Overrides`) stored in `config.toml` under `[profiles.<id>]`. Controls shell, working directory, startup hook, and keyring-backed secrets (`edda.profile.{id}`).
   - **`TabGroup`** (`crates/edda-ui/src/app/state.rs`): Visual tab organization (`id`, `name`, `color_idx`, `collapsed`, optional `profile`) extended with an optional default protection setting (`default_protected: bool`).
   - **`Protected Mode`**: Purely a **runtime/session safety overlay** resolved per tab (and inherited by all panes inside that tab). Toggling Protected Mode **never** restarts the shell, injects or clears environment variables, loads or unloads keyring secrets, mutates `profile_id`, or interrupts running foreground/background processes.
2. **Single Source of Truth (`crates/edda-security-core/src/protection.rs`)**:
   - One pure resolver (`resolve_protection`) computes `EffectiveProtection` from `(tab_override, tab_origin_hint, group_default_protected)`. Every subsystem—titlebar rendering, tooltips, Policy Engine, Broadcast targeting, Control/MCP APIs, Daemon metadata, Mission Control, and Plugin Context API—reads from this single resolver.
3. **Zero Silent Protection Downgrades**:
   - No structural or visual reorganization (splitting, detaching a pane, dragging between groups, ungrouping, disabling group default protection, closing/reopening tabs, session save/restore, daemon detach/reattach/upgrade, multi-window transfer, workspace launch, or `tmux -CC` gateway propagation) may silently reduce a terminal's effective protection. Every protection reduction requires an explicit, visible user action.
4. **Zero Per-Keystroke Blocking or Reentrancy**:
   - Normal interactive keyboard typing in `crates/edda-ui/src/app/shortcuts.rs` writes directly to `PtySession::write_input` with zero Policy Engine IPC.
   - All asynchronous titlebar, modal, or protection updates dispatch via GPUI's `cx.defer(...)` / `cx.spawn(...)` to prevent nested `update_window` borrow panics (preserving the fix from commit `fee7b6b`).

---

## 2. State Orthogonality Model

```mermaid
flowchart LR
    subgraph Profile["Profile (Launch & Credentials)"]
        P1["shell / args / cwd"]
        P2["env / keyring secrets"]
        P3["migrated production flag -> SecurityConfig"]
    end

    subgraph TabGroup["TabGroup (Visual Organization & Default Policy)"]
        G1["name / color_idx / collapsed"]
        G2["optional group profile"]
        G3["default_protected: bool"]
    end

    subgraph ProtectedMode["Protected Mode (Runtime Safety Overlay)"]
        M1["Tab::protection_override: ProtectionOverride"]
        M2["Tab::protection_origin_hint: ProtectionOrigin"]
        M3["resolve_protection() -> EffectiveProtection"]
    end

    P3 -. "initializes TabOverride on spawn only" .-> M1
    G3 -->|"inherited when TabOverride == Inherit"| M3
    M1 --> M3
    M2 --> M3
    M3 -->|"governs"| GATES["Paste / Broadcast / External & AI Writes / Close"]
    Profile -. "orthogonal (never mutated by toggle)" .- ProtectedMode
```

### Key Consequences of Orthogonality

- A tab with **no profile** can be Protected.
- A single profile (e.g., `ops`) can be active simultaneously on one Protected tab and one Unprotected tab.
- A single `TabGroup` can contain a mix of Protected and Unprotected tabs via per-tab `ProtectionOverride`.
- Moving a tab into or out of a group never alters its running PTY, `env`, or `Profile`.

---

## 3. Centralized Data Model (`crates/edda-security-core/src/protection.rs`)

### Core Types

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOverride {
    #[default]
    Inherit,
    Protected,
    Unprotected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOrigin {
    #[default]
    None,
    TabOverride,
    GroupDefault,
    WorkspaceRule,
    MigratedProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EffectiveProtection {
    pub protected: bool,
    pub origin: ProtectionOrigin,
    pub override_mode: ProtectionOverride,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupProtectionSummary {
    None,
    Partial { protected_tabs: usize, total_tabs: usize },
    Full { total_tabs: usize },
}
```

### Resolution Precedence (`resolve_protection`)

| `override_mode` | `group_default_protected` | `origin_hint` | `EffectiveProtection.protected` | `EffectiveProtection.origin` |
|---|---|---|---|---|
| `Protected` | `false` or `true` | `WorkspaceRule` | `true` | `WorkspaceRule` |
| `Protected` | `false` or `true` | `MigratedProfile` | `true` | `MigratedProfile` |
| `Protected` | `false` or `true` | `None` / `TabOverride` / `GroupDefault` | `true` | `TabOverride` |
| `Unprotected` | `false` or `true` | any | `false` | `None` |
| `Inherit` | `true` | any | `true` | `GroupDefault` |
| `Inherit` | `false` | any | `false` | `None` |

### Target Binding & Epoch Integrity

- **`protection_epoch: u64`**: Monotonically incremented on any tab/group protection change or pane topology change affecting targets.
- **`ProtectionTargetDigest`**: Deterministic hash computed over sorted `[(WindowId, TabId, PaneId, EffectiveProtection)]` paired with `protection_epoch`.
- Every confirmation modal (multiline paste, broadcast opt-in, external/AI write, policy prompt) binds a single-use `ConfirmationToken` to `(target_digest, payload_hash, protection_epoch)`. If targets or protection states change between prompt and confirmation, stale confirmations are invalidated and re-evaluated rather than writing to the wrong terminal.

---

## 4. Zero-Downgrade State Transition Matrix

```mermaid
stateDiagram-v2
    [*] --> Unprotected_Inherit : "New tab (unguarded group/ungrouped)"
    [*] --> Protected_GroupDefault : "New tab in default_protected=true group"
    [*] --> Protected_Explicit : "Workspace rule / Migrated profile / tmux -CC from protected pane"

    Unprotected_Inherit --> Protected_Explicit : "User Enable / Group->Ungrouped materialization"
    Protected_GroupDefault --> Protected_Explicit : "Move out of protected group / Ungroup / Disable group default (Materialize)"
    Protected_GroupDefault --> Unprotected_Exception : "Explicit 'Unprotect This Tab Only'"
    Protected_Explicit --> Unprotected_Inherit : "Explicit 'Disable Protected Mode' (unguarded)"
    Protected_Explicit --> Protected_GroupDefault : "Move into protected group (normalize Inherit)"
    Unprotected_Exception --> Protected_GroupDefault : "Explicit 'Inherit from Group' or Enable"
```

| Transition | Precondition | Postcondition | Silent Downgrade? |
|---|---|---|---|
| **Enable protection on tab** | Unguarded group or ungrouped | `override = Protected`, `origin_hint = TabOverride` (or preserved rule) | N/A |
| **Enable protection on tab** | In `default_protected = true` group, previously `Unprotected` | `override = Inherit` -> resolves `Protected (GroupDefault)` | N/A |
| **Disable protection on tab** | Explicit user action in unguarded group | `override = Inherit`, `origin_hint = None` | Explicit user action only |
| **Disable protection on tab** | Explicit user action in `default_protected = true` group | `override = Unprotected` | Explicit user action only |
| **Split pane inside tab** | Parent tab has `EffectiveProtection` | New pane inherits tab's `EffectiveProtection` immediately; zero shell/env restart | Never |
| **Detach pane to new tab / window** | Source tab `protected == true` | New tab gets `override = Protected` (preserving `origin_hint` if not placed directly into a protected group) | Never |
| **Move tab: Unguarded -> Protected group** | Source `Inherit` or `Protected` | Normalizes to `Inherit` (group-backed); explicit `Unprotected` inside protected group occurs only via explicit user toggle | Never |
| **Move tab: Protected group -> Unguarded / Ungrouped** | Tab was effectively protected | **Materialize:** `override = Protected` before updating `group_id` | Never |
| **Ungroup / Delete protected group** | `group.default_protected == true` | Every effectively-protected member tab materializes `override = Protected` before clearing `group_id` | Never |
| **Disable `default_protected` on group** | Group toggles `true -> false` | Inherited tabs materialize `override = Protected` automatically; separate explicit *"Unprotect Group & Inherited Tabs"* action clears all | Never |
| **Enable `default_protected` on group** | Group toggles `false -> true` | Member tabs with `Inherit` immediately resolve `Protected (GroupDefault)` | Strengthening only |
| **Collapse / Expand group** | Any `GroupProtectionSummary` | `override` and `EffectiveProtection` unchanged; collapsed chip shows full/partial shield | Never |
| **Multi-window transfer (menu/API)** | Target window destination | Effective `protected == true` materializes `ProtectionOverride::Protected` unless placed directly into a protected group | Never |
| **Drag & drop in tab strip** | Intra-window (`drag.owner == owner` in `crates/edda-ui/src/ui/titlebar/tab_strip.rs`) | Delegates to group move logic, materializing `Protected` when leaving a protected group | Never |
| **Close & Reopen tab (`Ctrl+Shift+U`)** | `ClosedTabRecord` (`crates/edda-ui/src/app/panes.rs`) | `ClosedTabRecord` stores `protection_override`, `protection_origin_hint`, and `effective_protected`; reopen restores `Protected` if it was effectively protected | Never |
| **Session Save / Restore (`crates/edda-ui/src/session.rs`)** | `SESSION_SCHEMA_VERSION = 1` | `SavedTab` adds `#[serde(default)] protection_override` + `protection_origin_hint`; `SavedTabGroup` adds `#[serde(default)] default_protected`. Legacy v1 files deserialize cleanly | Never |
| **Mission Control recovery / detached list** | `DetachedSessionInfo` + `DaemonResp::PaneList` | Recovered pane restores persisted protection metadata from daemon (`PROTECTION_METADATA`) or client-side map | Never |
| **Daemon detach / reattach / upgrade** | `DaemonInfo.capabilities` | `"protection_metadata"` additive capability on `Spawn`, `Attach`, `Attached`, `DaemonPaneInfo`, and `ClientReq::SetProtection`. Older daemons fall back to client-side metadata map re-synced on attach | Never |
| **Workspace launch (`crates/edda-ui/src/workspaces.rs`)** | `WorkspaceTabConfig.protected: Option<bool>` | `Some(true)` initializes `ProtectionOverride::Protected` with `ProtectionOrigin::WorkspaceRule` | Never |
| **SSH session (`edda ssh` / `pane_ssh`)** | SSH tab/pane | Orthogonal to protection; user/workspace/group/migrated-profile protection applies identically to SSH terminals | Never |
| **`tmux -CC` gateway (`crates/edda-ui/src/app/tmux_gateway.rs`)** | Gateway started from a Protected pane | Newly created `tmux` group sets `default_protected = true` and spawned gateway tabs inherit `ProtectionOverride::Protected` | Never |

---

## 5. Deprecation of `PROD` Badge & Migration of `production = true`

### UI Removal

- Remove the `"PROD · "` prefix from tab titles in `crates/edda-ui/src/ui/titlebar/mod.rs` and command palette profile entries in `crates/edda-ui/src/ui/palette.rs`.
- Remove the `"Production"` (`"Show PROD on tabs"`) checkbox from profile editing in `crates/edda-ui/src/ui/settings/profiles.rs`.

### Idempotent Migration with Persistent Opt-Out

1. `Profile` (`crates/edda-ui/src/profiles.rs`) retains `#[serde(default)] pub production: bool` so existing `config.toml` files under `[profiles.<id>]` continue to deserialize without errors or destructive edits.
2. `SecurityConfig` (`crates/edda-ui/src/config/mod.rs`) persists two `BTreeSet<String>` collections:
   - `auto_protect_profile_ids`: Profile IDs whose newly spawned terminals initialize with `ProtectionOverride::Protected` (`ProtectionOrigin::MigratedProfile`).
   - `migrated_production_profiles`: Profile IDs already processed by the one-time migration.
3. On `EddaConfig` load, for each `(id, profile)` where `profile.production == true` and `!security.migrated_production_profiles.contains(id)`:
   - Insert `id` into both `migrated_production_profiles` and `auto_protect_profile_ids`.
4. If the user later disables auto-protection for that profile in `Settings → Security` (removing `id` from `auto_protect_profile_ids`), `id` remains in `migrated_production_profiles`, preventing re-migration on subsequent startups even if `production = true` remains in `config.toml`.

---

## 6. UI & Design System Specification (Propuesta C — Escudo)

Based on the approved mockup `work/edda-produccion.html` (Propuesta C — Escudo):

### Visual Indicator (`crates/edda-ui/src/ui/titlebar/icons.rs`, `crates/edda-ui/src/ui/titlebar/tab_strip.rs`)

- **SVG Geometry**: `PROTECTED_SHIELD` on `viewBox="0 0 24 24"`, `fill="none"`, `stroke="black"`, `stroke-width="1.75"`, `stroke-linecap="round"`, `stroke-linejoin="round"`:
  ```text
  M12 2 3.8 5.7V11Q4 18 12 22Q20 18 20.2 11V5.7ZM12 7v5m0 4h.01
  ```
- **Sizing & Placement**: `14.0 px` via existing `icons::icon(PROTECTED_SHIELD, 14.0, color)` (`.text_color(color)`), placed **strictly to the left of the tab title** with zero background pill, zero borders, zero dot badges, zero `PROD` text, and zero terminal background tinting or gradients.
- **Semantic Color & Theme Validation**: Uses `theme.danger_hsla()` for protected tabs and fully protected collapsed groups; uses `theme.warning_hsla()` + compact `{protected}/{total}` count badge for partially protected collapsed groups. Contrast (>= 3:1 UI non-text contrast) is verified across all 8 built-in themes (`catppuccin-mocha`, `ghostty`, `kanagawa-wave`, `tokyo-night`, `nord`, `rose-pine`, `vesper`, `carbon`).
- **Layout Stability & Reduced Motion**: Zero layout shift when toggling; subtle appearance transition (`180ms` standard, `0ms` when `MotionPreference::Reduced` or `EDDA_REDUCED_MOTION` is active). Coexists cleanly with `KEEP_ALIVE` infinity icon, activity spinners, progress bars, agent badges, close (`×`) button, long/renamed titles, group outlines, and elastic drag.

### Localized ES/EN Tooltips

- **Tab override**: `"Protected mode active — tab"` / `"Modo protegido activo — pestaña"`
- **Group default**: `"Protected mode active — inherited from group '{name}'"` / `"Modo protegido activo — heredado del grupo '{name}'"`
- **Workspace rule**: `"Protected mode active — workspace rule"` / `"Modo protegido activo — regla de workspace"`
- **Migrated profile**: `"Protected mode active — migrated profile"` / `"Modo protegido activo — perfil migrado"`
- **Collapsed group (full)**: `"Protected mode active — all {total} tabs protected"` / `"Modo protegido activo — todas las {total} pestañas protegidas"`
- **Collapsed group (partial)**: `"Protected mode partially active — {protected}/{total} tabs protected"` / `"Modo protegido parcialmente activo — {protected}/{total} pestañas protegidas"`

### Menus, Settings & Cross-View Reflection

- **Tab Context Menu**: Single unified action (`Enable Protected Mode` / `Unprotect This Tab Only` when inside a protected group / `Disable Protected Mode`), plus `Inherit from Group` only when a tab inside a protected group has an explicit override.
- **Group Context Menu**: `Protect Tabs in Group by Default`, `Protect All Tabs in Group`, and explicit `Unprotect Group & Inherited Tabs`.
- **Command Palette**: Protection toggle actions, shield indicator on protected tabs, and declarative plugin commands.
- **`Settings → Security` (`Ajustes → Seguridad`)**:
  1. Paste confirmations (multiline/control-char paste on protected tabs; optional multiline paste on all tabs).
  2. Broadcast & bulk action guards (exclude protected by default; reconfirmation on opt-in).
  3. External / Agent / Control / MCP write policy (`Confirm` / `Deny` / `Allow` defaults; `SpawnTab`/`SpawnSplit` with `cmd`; read/write separation notice).
  4. Close confirmation with active child processes.
  5. **Installed Additional Policies Management**: list plugin policy hooks, toggle enablement, and choose `Mandatory` vs `Advisory` mode.
  6. Reduced motion (`Auto` / `Reduced` / `Full`) and migrated legacy profile auto-protection opt-out list.
- **Cross-View Reflection**: Mission Control cards (`card_header.rs`), broadcast exclusion counter (`bars.rs` / `toolbar.rs`), detached background sessions (`detached.rs`), AI proposal bar (`proposal_bar.rs`), and single unified Close Confirm modal (`close_confirm.rs`, never stacked dialogs).

---

## 7. Complete Write-Path Audit & Policy Evaluation Flow

```mermaid
flowchart TD
    IN["Input / Write Source"] --> CLASSIFY{"Path Kind"}

    CLASSIFY -->|"Interactive Keystroke"| DIRECT["PtySession::write_input (Lock-free, 0 IPC)"]

    CLASSIFY -->|"Paste / Drop / Snippet / History"| PASTE["PolicyEngine::check_paste (before_paste)"]
    PASTE -->|"Clean single-line"| WRITE_PTY["PtySession::write_paste"]
    PASTE -->|"Multiline or Ctrl/ESC"| MODAL_P["Paste Confirmation Modal (<=1MiB scan, 12-line preview)"]
    MODAL_P -->|"Confirm + valid ConfirmationToken"| WRITE_EXEC["write_paste (+ deferred \\r if snippet/history)"]
    MODAL_P -->|"Cancel / Epoch mismatch"| ABORT["Abort (0 bytes written)"]

    CLASSIFY -->|"Broadcast / MC Stop-All"| BCAST["Filter out Protected unless explicit opt-in + before_broadcast"]
    BCAST -->|"Revalidate ProtectionTargetDigest"| WRITE_B["Write to approved targets"]

    CLASSIFY -->|"Control / MCP / Agent / Plugin / MC Quick Btn"| EXT["PolicyEngine::check_external_write / check_agent_write"]
    EXT -->|"Host/Mandatory Deny"| ERR_DENY["ControlError::ProtectedDenied"]
    EXT -->|"Confirm"| REQ_CONF["ControlError::RequiresConfirmation / Pending Proposal / Modal"]
    EXT -->|"Allow + valid Grant/Token"| WRITE_EXT["PtySession::write_input"]

    CLASSIFY -->|"Close Tab/Pane/Group/Window"| CLOSE["PtySession::has_running_job_with + before_close"]
    CLOSE -->|"Active job or Policy Confirm"| MODAL_C["Unified Close Confirm Modal (Shield + Processes)"]
```

### Summary of Every Audited Input & Write Path

| Path | Current Location | Protection & Policy Gate |
|---|---|---|
| Interactive keyboard | `crates/edda-ui/src/app/shortcuts.rs` | Lock-free `write_to_active_targets`; **zero** per-keystroke plugin IPC. |
| Clipboard / Primary / Redacted paste & Drop | `crates/edda-ui/src/app/mod.rs`, `crates/edda-ui/src/app/panes.rs`, `crates/edda-ui/src/app/agent_tools.rs` | `PolicyEngine::check_paste`: triggers modal on `\n`/`\r` or dangerous control chars (`\x1b`, `< 0x20` except `\t`, `0x7f`) on protected tabs. Scan capped at `1 MiB` / `4096` lines; preview capped at `12` lines / `1024` UTF-8 chars with escaped control chars. Preserves `Mode::BRACKETED_PASTE` + `sanitize_bracketed_paste_into`. |
| Snippets (`run_snippet`) & History (`apply_history_command`) | `crates/edda-ui/src/app/agent_tools.rs`, `crates/edda-ui/src/app/overlays.rs` | Trailing `\r` is deferred into `post_confirm_send_cr` callback; **never** sent before confirmation or upon cancellation. |
| Broadcast & `mc-stop-all` | `crates/edda-ui/src/app/grants.rs`, `crates/edda-ui/src/app/mod.rs`, `crates/edda-ui/src/app/mission_control_input.rs`, `crates/edda-ui/src/ui/mission_control/toolbar.rs` | Protected panes excluded by default; explicit opt-in lists protected destinations and revalidates `ProtectionTargetDigest` before write; preserves existing cross-profile `BroadcastGuard`. |
| Control API & MCP (`Send`, `ProposeSend`, `SpawnTab{cmd}`, `SpawnSplit{cmd}`) | `crates/edda-ui/src/app/control_handler.rs`, `crates/edda-control/src/server.rs`, `crates/edda-control/src/mcp.rs` | Strict Read vs Write split. Reads (`Describe`, `List`, `Read`, `Status`, `Wait`) expose `protected` + `protection_origin` (MCP always enforces `redact_secrets`). Writes on protected targets evaluate synchronously: `Deny` -> `ControlError::ProtectedDenied`; `Confirm` -> `ControlError::RequiresConfirmation` (no silent `cmd` execution on `SpawnTab`/`SpawnSplit`). `ProposeSend` queues Protected-tagged `PaneProposal` unless `Deny`. |
| AI Proposal Approval | `crates/edda-ui/src/app/grants/proposals.rs` | `approve_pane_proposal` validates `pane_id`, `ProtectionTargetDigest`, and payload hash. Standard grants do not bypass protection unless explicitly `allow_protected` or reconfirmed. |
| Mission Control quick actions & reply | `crates/edda-ui/src/ui/mission_control/card_footer.rs`, `crates/edda-ui/src/app/mission_control_input.rs` | `card_footer.rs` `quick_btn` routed through `EddaApp::mc_quick_write(pane_id, bytes, cx)` governed by `PolicyEngine`. |
| Agent context send | `crates/edda-ui/src/app/agent_tools.rs` | `send_context_to_pane` routed through `PolicyEngine::check_programmatic_write`. |
| Alt-screen mouse wheel & Clear screen | `crates/edda-ui/src/ui/terminal_view/pane.rs`, `crates/edda-terminal-core/src/pty/input.rs` | Benign navigation/clear control; allowed without confirmation prompts. |
| Unified close confirm | `crates/edda-ui/src/ui/modals/close_confirm.rs` | Reuses `PtySession::has_running_job_with` + `before_close`; single modal showing active processes and Protected Mode shield/origin. |
