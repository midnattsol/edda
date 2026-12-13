# `edda-arcade` (External Plugin)

Standalone **zero-bloat** external plugin for Edda — completely outside Edda's core binary and `Cargo.toml`.

Renders 60 FPS video via **Kitty Graphics Protocol** (`a=T, f=24`) with true simultaneous key press & release via **Kitty Keyboard Protocol** (`:1` / `:3`).

## Build & Install

```sh
cargo build --release --manifest-path plugins/edda-arcade/Cargo.toml
mkdir -p ~/.config/edda/plugins
cp plugins/edda-arcade/target/release/edda-arcade ~/.config/edda/plugins/
```

## Usage

```sh
# Built-in 60 FPS Starfighter pixel-art demo (no ROM required)
edda arcade

# Any NeoGeo / MAME / CPS1 / CPS2 / SNES / GBA / NES ROM via libretro
edda arcade --core /usr/lib/libretro/fbneo_libretro.so mslug.zip
edda arcade game.sfc
```

Or launch directly inside any running Edda window from the Command Palette: **`Ctrl+Shift+P` → `Plugin: arcade`**.

## Controls

| Key | Arcade Button |
|---|---|
| `Arrows` / `WASD` | D-Pad |
| `Z` / `Space` / `J` | Fire / Button B |
| `X` / `K` | Button A |
| `C` / `U` | Button Y |
| `V` / `I` | Button X |
| `Enter` | Start |
| `Tab` / `5` | Coin / Select |
| `Esc` / `Q` | Quit |
