# Edda

Fast, lightweight Rust terminal manager built on **`alacritty_terminal`**, **`portable-pty`**, and **GPUI**.

## Features
- Native-feeling integrated titlebar + tab bar (custom CSD, no generic winit grey border)
- Unlimited horizontal and vertical split panes per tab
- Bounded scrollback per pane (prevents runaway RAM growth)
- 6 built-in themes (`catppuccin-mocha`, `kanagawa-wave`, `tokyo-night`, `nord`, `rose-pine`, `vesper`) switchable live
- TOML config auto-created at `~/.config/edda/config.toml` (defaults to **Catppuccin Mocha** + **MesloLGS NF**)
- Hybrid-GPU Vulkan ICD startup optimization on Linux

## Keybindings

| Shortcut | Action |
|---|---|
| `Ctrl+Shift+T` | New tab (inherits current directory) |
| `Ctrl+Shift+W` | Close active pane / tab |
| `Ctrl+Shift+D` | Split horizontally |
| `Ctrl+Shift+E` | Split vertically |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Next / previous tab |
| `Alt+1..9` | Jump to tab 1–9 |
| `Ctrl+Shift+L` | Cycle theme live |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | Copy / paste |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom font in / out / reset |
| `Shift+PageUp` / `Shift+PageDown` / Wheel | Scrollback |

## Build & Run

```bash
cargo run --release
```
