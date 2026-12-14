# `edda-arcade` (External Plugin)

Standalone **zero-bloat** external plugin for Edda — completely outside Edda's core binary and `Cargo.toml`.

Renders 60 FPS video via **Kitty Graphics Protocol** (`a=T, f=24`) with true simultaneous key press & release via **Kitty Keyboard Protocol** (`:1` / `:3`).

## Build & Install

```sh
cargo build --release --manifest-path plugins/edda-arcade/Cargo.toml
mkdir -p ~/.config/edda/plugins
cp plugins/edda-arcade/target/release/edda-arcade ~/.config/edda/plugins/
ln -sf ~/.config/edda/plugins/edda-arcade ~/.config/edda/plugins/edda-tetris
```

## Usage

```sh
# Built-in 60 FPS Starfighter pixel-art demo (no ROM required)
edda arcade

# Built-in 60 FPS pixel-art Tetris (no ROM required)
edda arcade tetris
edda tetris

# Any NeoGeo / MAME / CPS1 / CPS2 / SNES / GBA / NES ROM via libretro
edda arcade --core /usr/lib/libretro/fbneo_libretro.so mslug.zip
edda arcade game.sfc
```

Or launch directly inside any running Edda window from the Command Palette: **`Ctrl+Shift+P` → `Plugin: arcade`** (or **`Plugin: tetris`**).

## Controls

| Key | Action |
|---|---|
| `Arrows` / `WASD` | D-Pad / Move (`Down` = Soft Drop in Tetris) |
| `Space` | Hard Drop (Tetris) / Fire (Starfighter) / Button B (`libretro`) |
| `Up` / `X` / `K` | Rotate CW (Tetris) / Fire (`X`/`K` in Starfighter) / Button A (`X`/`K` in `libretro`) |
| `Z` / `J` | Rotate CCW (Tetris) / Fire (Starfighter) / Button B (`libretro`) |
| `C` / `U` | Hold (Tetris) / Button Y (`libretro`) |
| `V` / `I` | Button X (`libretro`) |
| `Tab` / `5` | Hold (Tetris) / Coin / Select (`libretro`) |
| `Enter` | Start / Pause (Tetris) |
| `Esc` / `Q` / `Ctrl+C` | Quit |
