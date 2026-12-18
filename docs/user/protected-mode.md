# Protected Mode User Guide

**Protected Mode** is Edda's runtime safety overlay for high-risk terminals—such as production servers, deployment shells, database tunnels, and infrastructure consoles. It prevents accidental destructive input without restarting shells, modifying environment variables, or adding latency to normal keyboard typing.

---

## 1. Strict Separation: Profiles vs. Tab Groups vs. Protected Mode

Edda keeps three concepts strictly independent:

| Concept | Purpose | Mutated by Toggling Protected Mode? |
|---|---|---|
| **Profile** (`[profiles.<id>]`) | Defines shell, arguments, working directory, startup hook, environment variables, and keyring secrets (`edda.profile.{id}`). | **Never** |
| **Tab Group** | Organizes tabs visually (`name`, `color`, `collapsed`) and can set an optional group default (`default_protected = true`). | **Never** |
| **Protected Mode** | Runtime/session safety overlay resolved per tab (`ProtectionOverride`: `Inherit`, `Protected`, `Unprotected`) and inherited by all splits in that tab. | Runtime overlay only |

**What this means in practice:**
- A plain terminal **without a profile** can be protected.
- The **same profile** (e.g., `ops`) can be active simultaneously on one protected tab and one unprotected tab.
- A single **Tab Group** can contain both protected and unprotected tabs.
- Toggling Protected Mode **never** restarts your shell, alters environment variables, loads or clears keyring secrets, or interrupts running processes.

### Connect Claude Code

Install the optional executable first. From the Edda checkout, run `cargo install --locked --path adapters/claude-code`. Make sure Edda can find it next to its own executable or on PATH.

1. In **Settings → Plugins**, install the Claude Code hook or select **Repair hook** after upgrading an older installation. Edda backs up the existing file before editing it.
2. Under **Claude Code access**, select **Allow access**. This permission is independent of Protected Mode.
3. Set the profile startup command to `claude` or `claude --resume` and open a new tab. You can also use an absolute executable path or `~/.local/bin/claude`. On macOS, `⌘ + Ñ` types `~`.

Edda launches Claude directly. The tab's process exits when Claude exits. Shell scripts and compound commands receive no adapter token.

You can type `claude` in a regular shell with Protected Mode on or off. The global hook abstains and Claude keeps its own permission checks. **A manual launch does not connect the Edda adapter or enable its tool checks.** If an adapter session loses its token or connection, the hook still blocks tool calls.

Run `edda adapters list` to check the hook configuration. The `configured` status means the entry matches the installed build. Check the tab shield for session coverage.

---

## 2. Visual Indicator & Deprecated `PROD` Badge Migration

### Shield Indicator (Tabs & Collapsed Groups)

Protected tabs display a crisp **14 px shield outline icon** immediately to the **left of the tab title** in the semantic danger color of your active theme—with no background pill, no extra dots, no `PROD` text, and no terminal background tinting.

When a **Tab Group is collapsed**, its chip differentiates protection coverage:
- **Fully protected group**: Danger-tinted shield icon (`Protected mode active — all {total} tabs protected`).
- **Partially protected group**: Warning-tinted shield icon with a compact `{protected}/{total}` badge (`Protected mode partially active — {protected}/{total} tabs protected`).

Hovering any protected tab displays the exact source of protection:
- `Protected mode active — tab`
- `Protected mode active — inherited from group '{name}'`
- `Protected mode active — workspace rule`
- `Protected mode active — migrated profile`

### Migration from `PROD` Profile Badges

The legacy `PROD · ` prefix on tab titles/command palette entries and the **Production** checkbox in **Settings → Profiles** have been retired in favor of Protected Mode:

- Existing `config.toml` files with `production = true` under `[profiles.<id>]` continue to load without errors.
- On load, Edda performs an **idempotent one-time migration**: each `production = true` profile ID is added to `[security].auto_protect_profile_ids` and recorded in `[security].migrated_production_profiles` so new tabs launched with that profile start protected (`MigratedProfile` origin).
- If you later opt out of auto-protection for that profile in **Settings → Security**, Edda preserves your opt-out across future restarts even if `production = true` stays in `config.toml`.

---

## 3. Enabling, Disabling & Zero-Downgrade Guarantees

### Ways to Control Protected Mode

- **Tab Context Menu**: Right-click a tab to **Enable Protected Mode**, **Disable Protected Mode**, **Unprotect This Tab Only** (inside a protected group), or **Inherit from Group**.
- **Group Context Menu**: Right-click a group header to toggle **Protect Tabs in Group by Default**, **Protect All Tabs in Group**, or **Unprotect Group & Inherited Tabs**.
- **Command Palette** (`Ctrl+Shift+P` / `Cmd+Shift+P`): Search Protected Mode actions for the active tab or group.
- **Workspaces (`config.toml`)**: Add `protected = true` on any `[[workspaces.<name>.tabs]]` entry (`WorkspaceRule` origin).
- **`tmux -CC` Gateway**: Sessions launched from a protected pane create a protected gateway group (`default_protected = true`) and protected gateway tabs automatically.

### Zero Silent Downgrades

Reorganizing tabs or panes **never** silently removes protection:

| Action | Protection Behavior |
|---|---|
| **Split pane** | New split immediately shares the tab's `EffectiveProtection`. |
| **Detach pane to new tab/window** | Detached tab materializes `ProtectionOverride::Protected` unless entering a protected group. |
| **Move tab out of a protected group / Ungroup** | Protected tabs automatically materialize `ProtectionOverride::Protected` (`TabOverride`). |
| **Disable `default_protected` on a group** | Previously inherited tabs materialize `ProtectionOverride::Protected` unless you choose the explicit **Unprotect Group & Inherited Tabs** action. |
| **Close & Reopen closed tab (`Ctrl+Shift+U`)** | Reopened tab restores `Protected` if it was protected before closing. |
| **Session Save/Restore & Daemon Reattach** | Protection state persists across restarts and daemon reconnects (`protection_metadata`). |

---

## 4. Native Protections

1. **Interactive Keyboard Typing**: Normal keystrokes go directly to the PTY with **zero** confirmation prompts and **zero** plugin IPC overhead.
2. **Multiline & Control-Character Paste Guard**:
   - On protected tabs, pasting text containing newlines (`\n` / `\r`) or dangerous control/escape sequences (`ESC`, ASCII `< 0x20` other than `\t`, `DEL`) opens the **Paste Confirmation Modal**.
   - The modal displays a bounded, sanitized preview (control characters escaped as `<ESC>`, `<0x..>`, up to 12 lines / 1024 chars) and respects `BRACKETED_PASTE`.
   - **Snippets & History Apply**: When running a snippet or history entry with execute (`\r`), the trailing carriage return is deferred until you explicitly confirm—and discarded if you cancel.
3. **Broadcast & Bulk Action Exclusion**:
   - Protected terminals are **excluded from Broadcast targets by default**.
   - Explicit opt-in lists every affected protected destination and binds approval to a `ProtectionTargetDigest`; if targets or protection states change before sending, confirmation is invalidated and re-checked.
4. **External, AI Agent, Control API & MCP Writes**:
   - Reads (`Describe`, `List`, `Read`, `Status`, `Wait`, `edda mcp` read tools with Secret Shield redaction) are cleanly separated from writes.
   - Programmatic writes (`Send`, `SpawnTab{cmd}`, `SpawnSplit{cmd}`, `ProposeSend`, MCP write tools, Mission Control quick buttons, and plugin `terminal.send`) targeting protected terminals are evaluated by the centralized `PolicyEngine` (`Confirm` / `Deny` / `Allow`).
   - `Control` / `MCP` callers receive structured `RequiresConfirmation` or `ProtectedDenied` errors instead of silently executing commands.
5. **Unified Close Confirmation**:
   - Closing a protected tab/pane with an active running child process presents a single confirmation dialog displaying the active process(es) and protection origin.

---

## 5. `Settings → Security` Reference

Open **Settings (`Ctrl+,` / `Cmd+,`) → Security** (or edit `[security]` in `config.toml`):

```toml
[security]
confirm_protected_multiline_paste = true
confirm_all_multiline_paste = false
confirm_close_protected_running = true
exclude_protected_from_broadcast = true
require_broadcast_reconfirm = true
external_write_policy = "confirm"   # "confirm" | "deny" | "allow"
gate_spawn_cmd_on_protected = true
reduced_motion = "auto"             # "auto" | "reduced" | "full"
```

Under **Installed Additional Policies**, you can also view policy hooks registered by consented external plugins (such as `aws-shield`), enable or disable individual hooks, and set each hook's enforcement mode:
- **`Mandatory`**: Can return `Allow`, `Confirm`, or `Deny`. Timeouts (`1500 ms`), crashes, or malformed plugin responses **fail closed** (never `Allow`).
- **`Advisory`**: Helpful guardrails/warnings only. Any `Deny` returned by an `Advisory` plugin is capped to `Confirm`, and timeouts/crashes log a warning without blocking host rules.

Precedence is strictly deterministic: **`DENY > CONFIRM > ALLOW`**. Host/user `Deny` decisions can never be overridden by any plugin.

---

## 6. Shell Integration & Honest Capability Matrix

When optional shell integration (`[terminal].shell_integration = true`) is enabled, Edda uses `OSC 133` and `OSC 7` telemetry without faking pre-command security by intercepting raw `Enter` keystrokes:

| Shell / Environment | Prompt & Command Start (`OSC 133`) | Pre-Exec Marker | Final Command Text | Pre-Exec Blocking (`before_command`) | Accurate CWD (`OSC 7`) |
|---|---|---|---|---|---|
| **Zsh** | Yes | Yes | Partial (line editor/hook) | Hook-assisted only (not universal) | Yes |
| **Bash** | Yes | Yes (`DEBUG`/`PS0`) | Partial (`$BASH_COMMAND`) | Limited (fragile in pipelines/subshells) | Yes |
| **Fish** | Yes | Yes (`fish_preexec`) | Yes | No native abort from `fish_preexec` | Yes |
| **PowerShell (`pwsh`)** | Yes | Yes | Partial (PSReadLine) | Only via explicit PSReadLine hook | Yes |
| **`cmd.exe`** | No | No | No | No | No |
| **SSH (remote)** | Only if remote emits `OSC 133` | Only if remote emits | No | **No** | Only if remote emits `OSC 7` |
| **WSL** | Mirrors inner Linux shell | Mirrors inner shell | Mirrors inner shell | Same as inner Linux shell | Yes |
| **`tmux` / `tmux -CC`** | Passthrough-dependent | Passthrough-dependent | No | **No** | Passthrough-dependent |

If a `Mandatory` `before_command` policy runs in an environment lacking pre-exec blocking (`cmd.exe`, `ssh`, `tmux`, or disabled shell integration), Edda **never** silently converts it to `Allow`—it fails closed to `Confirm` and explains the shell limitation.

---

## 7. Troubleshooting & FAQ

- **Why didn't a single-line paste prompt on a protected tab?**\
  Clean single-line text without `\n`, `\r`, `\x1b`, or control characters pastes without friction. Multi-line text and escape/control sequences trigger the confirmation modal.
- **Does `reduced_motion` affect the shield icon?**\
  Setting `[security].reduced_motion = "reduced"` (or `EDDA_REDUCED_MOTION=1`) disables transition animations (`0 ms`) while keeping the shield icon visible.
- **Can a plugin turn off Protected Mode silently?**\
  No. On `before_protection_change`, plugins can only inspect or require confirmation on *downgrades* (`true -> false`); they can never block enabling protection (`false -> true`).
