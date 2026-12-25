# Configuration & Named Workspaces

## Interactive Settings (`Ctrl+,` / `Cmd+,`)

Press `Ctrl+,` (`Cmd+,` on macOS) or choose **Settings** from the Command Palette (`Ctrl+Shift+P`) to configure Edda interactively. Outside the profile editor, every change applies live and is saved atomically to `config.toml`.

Use `↑` and `↓` to switch sections, `Tab` and `Shift+Tab` to move between controls, and `Page Up` or `Page Down` to scroll. Press `Enter` or `Space` to activate a control. In a dropdown, browse with the arrow keys, `Home`, or `End`. Confirm with `Enter` or cancel with `Esc`. A second `Esc` closes Settings.

In a context menu, use the arrows or `Tab` to focus an action, `Enter` to activate it, and `Esc` to go back from a submenu or dismiss the menu.

- **Appearance**: Theme (`Carbon` by default, `Catppuccin Mocha`, `Graphite`, `Kanagawa Wave`, `Tokyo Night`, `Nord`, `Rosé Pine`, `Vesper`), UI language (`es` / `en`), font family, font ligatures, font size, line height, window opacity (`70%`–`100%`), and background blur.
- **Terminal**: Default shell (including auto-detected WSL distros on Windows), cursor blink (`Auto` / `On` / `Off`), scrollback lines (`1000`–`25000` or `Unlimited`), automatic shell integration, session restore on launch, persistent PTY sessions (daemon), close confirmation, close pane on shell exit, and long-command notifications.
- **AI & Agents**: Local `tieline/1` IPC / MCP server toggle, spawn permission, and read/write access scopes (`Off` / `Shared` / `All`).
- **Shortcuts**: Quick reference of active keybindings.

---

## Terminal profiles

Open **Settings → Profiles** and choose **New profile**. Give it a stable ID such as `acme`, a display name and a color. Use **Save** to apply the draft. Right-click **+**, search the command palette for the profile, or run `edda --profile acme`. A regular click on **+** still opens a normal terminal.

```toml
[profiles.acme]
name = "Acme"
color = "green"
production = false
secrets = []

[profiles.acme.env]
AWS_PROFILE = "acme"

[profiles.acme.linux]
shell = "/bin/bash"
cwd = "~/code"
startup = 'export CLIENT_NAME="Acme"'

[profiles.acme.macos]
shell = "/bin/zsh"
cwd = "~/code"

[profiles.acme.windows]
shell = "pwsh.exe"
cwd = 'C:\work'
startup = '$env:CLIENT_NAME = "Acme"'

[profiles.acme.wsl]
cwd = "/home/me/code"
startup = 'export CLIENT_NAME="Acme"'

[[workspaces.client.tabs]]
profile = "acme"
title = "Acme"
```

- IDs accept ASCII letters, numbers, underscores and hyphens. The shell receives the ID in `EDDA_PROFILE`. Colors follow the theme (`blue`, `green`, `yellow`, `purple`, `cyan`, `red`) or use a quoted `"#RRGGBB"` value.
- Set common `shell`, `cwd`, `startup` and `env` in the profile. Platform settings override those defaults, merging environment variables by name. With `shell = "wsl:Ubuntu"` on Windows, the WSL block supplies the directory, startup and environment overrides. Use absolute Linux paths there. WSL hooks use Bash.
- Startup runs trusted code in each new interactive shell. Use a shell executable without arguments for hooks (Bash, Zsh, Fish, PowerShell or CMD). Reattaching to a live session skips startup. Workspace paths take precedence and explicit workspace commands replace the hook.
- Expand **Environment variables** or **Secrets** to add multiple entries before saving. Use **⋯** on a row to edit it or remove it from this profile. For a stored secret, **Delete from keyring** also deletes the local credential after confirmation and **Save**. **Cancel** discards pending edits. Only variable names go in `secrets`. Each machine needs its own entry in Secret Service on Linux, Keychain on macOS or Credential Manager on Windows. The service is `edda.profile.<id>` and the account is the variable name. A missing or locked entry blocks launch. Removing a reference or deleting the profile leaves the credential in the system store.
- Ordinary variables and startup commands are plain text in the config. Processes in the terminal inherit the resolved environment, including secrets. Profiles share the OS account, shell settings and filesystem. Use separate CLI configuration directories where needed.
- Opening a profile reuses its active group, falls back to its first group or creates one. Right-click a tab and choose **Add to group → New group** to create a group without a profile. Right-click its header and choose **New tab profile** to associate it with a profile. Multiple groups can share a profile and keep their own names.
- Use **New tab in group** to launch with that group’s profile. Changing the group profile or moving an open tab preserves running shells and their credentials. Splits inherit the source pane’s profile. Mark production profiles to show **PROD**. To broadcast across profiles, repeat the action within five seconds with the same recipients.

## `config.toml` Reference

Edda creates its configuration automatically on first launch and supports live reload (`Ctrl+Shift+,` on Linux/Windows, `Cmd+Shift+,` on macOS):

- **Linux / macOS**: `~/.config/edda/config.toml` (or `$XDG_CONFIG_HOME/edda/config.toml`)
- **Windows**: `%APPDATA%\edda\config.toml`

`config.toml` is the single source of truth for all preferences (`state.toml` stores only ephemeral window width/height).

```toml
# Built-in themes (all enforce WCAG AA >= 4.5:1 text contrast):
# carbon, catppuccin-mocha, ghostty (Graphite), kanagawa-wave, tokyo-night, nord, rose-pine, vesper
theme = "carbon"

# UI language: "es" (default) or "en"
language = "es"

[font]
family = "MesloLGS NF"
size = 14.0          # clamped 8.0..=40.0
line_height = 1.18   # clamped 0.9..=2.0
ligatures = true     # enable/disable font ligatures

[window]
width = 1180.0
height = 760.0
padding_x = 12.0
padding_y = 8.0
opacity = 1.0        # 0.2..=1.0 (< 1.0 enables transparent window background)
blur = false         # requires opacity < 1.0 and desktop blur support
confirm_close_running = true
close_on_exit = true
restore_session = false         # auto-restore layout at startup only. New windows always start fresh.
persist_sessions = "selected"   # "never", "selected" or "always" (Linux/macOS)
daemon_detached_ttl_days = 30   # auto-reap detached daemon sessions after N days (0 = never)

[terminal]
right_click = "auto"            # "auto" | "menu" | "application"
scrollback_lines = 5000         # 0 = Unlimited (1M lazy cap), or clamped 100..=100000
# shell = "/bin/zsh"            # optional; also supports args & "wsl:<distro>" on Windows
notify_long_command_secs = 0    # desktop notification threshold in seconds (0 = disabled)
cursor_blink = "auto"           # "auto" (respect DECSCUSR), "on" (or true), "off" (or false)
cursor_blink_interval_ms = 530  # clamped 150..=2000
shell_integration = false       # opt-in auto-injection of OSC 133 + OSC 7 for zsh, bash, fish, pwsh

[control]
enabled = false                 # enables local tieline/1 socket for `edda ctl` and `edda mcp`
allow_spawn = true              # allow spawning new tabs and splits
allow_read = "shared"           # "none" | "shared" | "all"
allow_send = "shared"           # "none" | "shared" | "all"
```

---

## Right-click and pane access

In **Settings → Terminal → Right-click**, Auto opens the Edda menu when the clicked pane has a text selection or Edda recognizes an agent such as Codex or Antigravity. Other mouse-aware applications receive the click. Menu always opens Edda’s menu. Application gives mouse-aware programs priority. Shift + right-click always opens Edda’s menu.

With local control enabled, right-click the pane you want to share and choose **AI Access**. You can also search for `permissions` in the command palette or press `Ctrl+M` on a Mission Control card. The heading identifies the target window, tab and pane. Click the pane number to copy it, or click the service ID to copy a reference that includes the instance, window and pane.

1. Search for an application, terminal, tab, process ID (PID) or source pane such as `#7`. Click a result or use the arrow keys and `Enter`. You can change recipients in the same list while keeping your permission settings.
2. Check the permissions and duration. A new grant starts with **Read only** for 15 minutes when reading is enabled. Choose **Customize** for finer control.
3. Check the recipient and target in the summary, then select **Apply access** or press `Ctrl+Enter`. Applying replaces the previous grant and starts a fresh interval of 5, 15 or 60 minutes, or you can choose no expiry. `Esc` discards unapplied changes. Click the eye or pencil in a shared pane to review or revoke access.

Edda lists other recognized local shells across windows of the same instance, even before their first control request. Choosing a terminal authorizes `edda ctl` calls from that shell session. An application or agent needs its own grant. If it is missing, have it contact local control and refresh with `Ctrl+R`.

The list includes recently seen control clients whose PID and process start time still match. **Edda MCP** identifies Edda’s own MCP bridge when the OS can verify it. A separate Tieline program appears as **Tieline**. A shared bridge counts as one client. Selecting **All clients** also covers future connections. Tab names and process labels help identify a client but cannot authenticate it.

- Reading can be off, limited to the live screen, or include scrollback. Screen-only access excludes earlier rows from reads and status previews. You can enable input independently.
- Sending text permits printable input. Control keys also permit Enter, escape sequences and other control characters. Even printable input can trigger actions in interactive applications. Enable confirmation to review each direct write or split. Explicit command proposals still require approval.
- Split permission covers creating a new pane from this pane, including a launch command. New tabs remain subject to the global `allow_spawn` setting. Disable it to prevent all remote launches.
- Explicit pane choices restrict even `all` for the lifetime of that pane. Global `none` still blocks the corresponding operation. Untouched panes follow the global configuration.

For explicit pane settings, `edda ctl list` returns the detailed `access` object alongside the legacy Tieline `scope`. Check `access.read`, `access.input`, `access.split`, `access.confirm` and `access.expires_at_unix` before acting. A coarse `read_write` scope can represent text input with reading disabled.

## Named Workspaces

Define reusable multi-tab, grouped, split project setups under `[workspaces.<name>]` in `config.toml` and launch them with:

```sh
edda --workspace api
```

### Standard Tab + Panes Layout

```toml
[workspaces.api]
root = "~/projects/my-api"   # optional base directory for relative paths

[[workspaces.api.tabs]]
title = "Backend"
group = "API"
color = 1                    # tab group color index 0..=5
split = "horizontal"         # "horizontal" (side-by-side) or "vertical" (top/bottom)
ratio = 0.6                  # split ratio clamped to 0.15..=0.85

  [[workspaces.api.tabs.panes]]
  cwd = "services/auth"      # resolved relative to tab cwd -> workspace root -> launch cwd
  command = "cargo watch -x run"
  focus = true

  [[workspaces.api.tabs.panes]]
  cwd = "services/db"
  command = "docker compose logs -f"

[[workspaces.api.tabs]]
title = "Editor"
group = "API"
command = "nvim ."
```

### Nested Asymmetric Split Tree

For arbitrary nested layouts, use an explicit `layout` tree on any tab:

```toml
[[workspaces.fullstack.tabs]]
title = "Dev"

  [workspaces.fullstack.tabs.layout]
  type = "split"
  axis = "horizontal"
  ratio = 0.65

    [workspaces.fullstack.tabs.layout.first]
    type = "leaf"
    cwd = "~/projects/app"
    command = "nvim ."
    focus = true

    [workspaces.fullstack.tabs.layout.second]
    type = "split"
    axis = "vertical"
    ratio = 0.5

      [workspaces.fullstack.tabs.layout.second.first]
      type = "leaf"
      command = "cargo test"

      [workspaces.fullstack.tabs.layout.second.second]
      type = "leaf"
      command = "git status"
```

---

## Snippets (`Ctrl+Shift+K` / `Cmd+Shift+K`)

Place reusable commands or AI prompts as `.toml` files inside your snippets directory (loaded live every time you open the picker):

- **Linux / macOS**: `~/.config/edda/snippets/*.toml`
- **Windows**: `%APPDATA%\edda\snippets\*.toml`

Each `.toml` file uses its filename as a searchable category and supports either a **single snippet** or **multiple `[[snippets]]`**:

```toml
# ~/.config/edda/snippets/git.toml (single snippet)
name = "Short status"
text = "git status -sb"
run = true   # true = paste and press Enter; false (default) = paste only
```

```toml
# ~/.config/edda/snippets/ai.toml (multiple snippets)
[[snippets]]
name = "Debug prompt"
text = "Explain this error and propose the minimal fix:"
run = false
```

---

## Workspace recovery

With `[window] restore_session = true`, Edda saves a recovery snapshot after layout changes, grouping events over 300 ms. It writes the layout only when it changes. Starting Edda without a command, working directory, profile or workspace restores saved windows, including windows left behind by a crashed process. Windows still open in another process are skipped. Closing the last tab clears that window's recovery snapshot.

Recovery uses the same session settings as a normal close. It records layout, working directories and session identifiers for kept panes. Reconnecting to a running process requires a surviving daemon session. Other panes open fresh shells. The layout file contains no terminal output or command history.

## Persistent Session Daemon & External Plugins

- **Session Daemon (Linux/macOS):** By default, right-click a tab and choose **Keep alive on window close** to mark it with ∞. Closing the window keeps all panes of marked tabs running and ends the rest. Explicitly closing a tab or pane ends its processes even when marked. Reopening starts with a clean tab by default.

  Under **Settings → Terminal**, choose **Never**, **Selected only** (default), or **Always**. Existing boolean values `false` and `true` map to `"never"` and `"always"`. Tabs created in Never mode use local processes and cannot be marked later. Changing modes leaves previously detached processes alone.

  Reattached panes open as individual marked tabs in Selected mode. Open Mission Control and press `Alt+7` to see the detached session count and **Reattach** or **Terminate** individually or in bulk. Use `edda daemon ls` to inspect sessions. Bulk actions apply to all matching background sessions, including those outside the visible grid.

  **Daemon upgrades.** Run `edda daemon status` to compare builds, protocol versions and capabilities. Mission Control shows an update notice while an older service is hosting sessions. Compatible daemons retire automatically once all sessions and client connections have ended. The next persistent terminal starts the daemon from the launching Edda binary. Existing sessions stay on their original daemon.

  Legacy daemons that lack safe termination cannot close sessions from Mission Control. If attachment counts are missing, Edda reports the status as unknown and excludes those sessions from background actions. These daemons normally exit after 60 seconds with no live sessions or connections. Checking status also opens a connection. **`edda daemon stop` terminates all hosted sessions, including attached terminals.**
- **External Plugins:** Place any executable (or symlink) in `~/.config/edda/plugins/` (e.g. `edda-arcade`, `edda-tetris`). Edda automatically exposes it as `edda <name>` from CLI and as **`Plugin: <name>`** in the Command Palette (`Ctrl+Shift+P`). See [plugins/edda-arcade/README.md](../plugins/edda-arcade/README.md).

## Diagnosing terminal redraws

Start a new Edda process with `EDDA_TRACE_FRAMES=1 edda 2>frames.log` to trace redraws on Linux or macOS. Leave the variable unset for normal use. Reproduce the issue in that window, then close it.

Each `edda-frame` line includes a monotonic timestamp. A `key_batch` marks the first key in a batch. Snapshot events carry a generation number (`gen`) so you can match publications to paints. A `hold` means Edda kept the previous frame during a suspected erase. A `publish` records a snapshot available to the UI. A `paint` records GPUI drawing calls for a pane, including the number of rows that reported errors. Several snapshots can arrive between paints. A successful paint does not guarantee that the display presented the frame.

For an input latency sample, run a single Edda process with tracing enabled and type in a quiet, echoing shell. Run `python3 scripts/input_latency.py frames.log` (or add `--json`). It measures keyboard or IME dispatch to the first successful GPUI row paint of the same published generation. It reports both stages of the delay and the number of matched samples. This excludes the compositor and physical display.

A batch starts with the first key for a pane. An output chunk arriving within 250 ms associates that batch with the next publication, including any subsequent synchronized redraw delay. Multiple keys can share a batch. Unrelated output can also arrive first, so use a quiet shell for comparisons. A generation superseded before paint is counted separately and excluded from percentiles.

The trace records counts and identifiers without terminal text or keystrokes. The diagnostic queue drops samples if the reader falls behind. Other messages on standard error may contain sensitive information, so review the file before sharing it.
