# Edda

Fast, lightweight Rust terminal manager built on **`rio-vt`**, **`portable-pty`**, and **GPUI**.

## Features
- Native-feeling integrated titlebar + full-height connected tabs (draggable on Wayland)
- Unlimited horizontal and vertical split panes per tab with spatial `Alt+Arrow` navigation
- Standard **Kitty Graphics Protocol**, **Sixel**, and **iTerm2** image rendering via `rio-vt` + `gpui::img`
- DEC Mode 2026 synchronized output + bounded scrollback per pane (prevents runaway RAM growth)
- Automatic WCAG AA contrast enforcement (`>= 4.5:1`) so terminal text is always readable
- 6 built-in themes (`catppuccin-mocha`, `kanagawa-wave`, `tokyo-night`, `nord`, `rose-pine`, `vesper`)
- Sectioned TOML config at `~/.config/edda/config.toml` with live reload (`Ctrl+Shift+,`)
- Hybrid-GPU Vulkan ICD startup optimization on Linux

## Default Keybindings (Ghostty-style)

All shortcuts can be customized under `[keybindings]` in `~/.config/edda/config.toml`.

| Shortcut | Action |
|---|---|
| `Ctrl+Shift+N` | New window |
| `Ctrl+Shift+T` | New tab (inherits current directory) |
| `Ctrl+Shift+W` | Close active pane / tab |
| `Ctrl+Shift+O` | Split right (horizontal) |
| `Ctrl+Shift+E` | Split down (vertical) |
| `Ctrl+Shift+Z` | Zoom / unzoom active pane |
| `Ctrl+Shift+B` | Toggle broadcast input to all splits in active tab |
| `Ctrl+Shift+F` | Search scrollback (`Enter` / `Shift+Enter` to navigate) |
| `Ctrl+Click` | Open URL / OSC 8 hyperlink |
| Double-click tab | Rename tab inline |
| Drag split divider | Resize split ratio |
| `Alt+← / → / ↑ / ↓` | Move focus between split panes |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Previous / next tab |
| `Alt+1..9` | Jump to tab 1–9 |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | Copy / paste |
| `Ctrl+Shift+,` | Reload `~/.config/edda/config.toml` live |
| `Ctrl+Shift+L` | Cycle theme live |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom font in / out / reset |
| `Shift+PageUp` / `Shift+PageDown` / Wheel | Scrollback |

## Build & Run

```bash
cargo run --release
```
