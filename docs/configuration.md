# Configuration & Named Workspaces

## Interactive Settings (`Ctrl+,` / `Cmd+,`)

Press `Ctrl+,` (`Cmd+,` on macOS) or choose **Settings** from the Command Palette (`Ctrl+Shift+P`) to configure Edda interactively. Every change applies live and is saved atomically to `config.toml`.

- **Appearance**: Theme (`Catppuccin Mocha`, `Graphite`, `Kanagawa Wave`, `Tokyo Night`, `Nord`, `Rosé Pine`, `Vesper`), UI language (`es` / `en`), font size, line height, and window opacity (`70%`–`100%`).
- **Terminal**: Default shell (including auto-detected WSL distros on Windows), cursor blink (`Auto` / `On` / `Off`), scrollback lines (`1000`–`25000` or `Unlimited`), automatic shell integration, session restore, close confirmation, and long-command notifications.
- **AI & Agents**: Local `tieline/1` IPC / MCP server toggle, spawn permission, and read/write access scopes (`Off` / `Shared` / `All`).
- **Shortcuts**: Quick reference of active keybindings.

---

## `config.toml` Reference

Edda creates its configuration automatically on first launch and supports live reload (`Ctrl+Shift+,` on Linux/Windows, `Cmd+Shift+,` on macOS):

- **Linux / macOS**: `~/.config/edda/config.toml` (or `$XDG_CONFIG_HOME/edda/config.toml`)
- **Windows**: `%APPDATA%\edda\config.toml`

`config.toml` is the single source of truth for all preferences (`state.toml` stores only ephemeral window width/height).

```toml
# Built-in themes (all enforce WCAG AA >= 4.5:1 text contrast):
# catppuccin-mocha, ghostty (Graphite), kanagawa-wave, tokyo-night, nord, rose-pine, vesper
theme = "catppuccin-mocha"

# UI language: "es" (default) or "en"
language = "en"

[font]
family = "MesloLGS NF"
size = 14.0          # clamped 8.0..=40.0
line_height = 1.18   # clamped 0.9..=2.0

[window]
width = 1180.0
height = 760.0
padding_x = 12.0
padding_y = 8.0
opacity = 1.0        # 0.2..=1.0 (< 1.0 enables transparent window background)
confirm_close_running = true
restore_session = true

[terminal]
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
