# Auditoría Técnica de Rendimiento, Estabilidad y Bugs — Edda (`396744f`)

[Verificación posterior y límites de las pruebas](verification.md)

**Repositorio:** `/home/midnattsol/code/oss/edda`\
**Revisión auditada:** `396744f` (rama `main`, `feat: add terminal profiles with startup hooks, keyring secrets and tab group integration`)\
**Stack y escala:** Rust (edition 2024, `rustc 1.100.0` / `cargo 1.100.0`), `gpui-pre 0.3.15` + parche local `patches/gpui-pre-linux`, `rio-vt 0.5.32`, `rio-graphics 0.5.32`, `portable-pty 0.9`, `tieline 0.2.0`, `keyring 4.2`, `sysinfo 0.35`. Base inspeccionada: **125 archivos** en `src/` (`47,734` líneas), **28 archivos** en `patches/gpui-pre-linux/src/` (`17,650` líneas), `Cargo.toml`, `Cargo.lock`, `build.rs`, `plugins/edda-arcade/` (contrato/ciclo de vida), `scripts/ui-smoke.sh` (solo análisis estático) y `docs/*.md`.\
**Aislamiento y solo lectura:** Fase 1 estrictamente de solo lectura sobre el código fuente (cero ediciones de código, cero commits, cero archivos residuales). Todas las pruebas dinámicas se ejecutaron en sandboxes temporales `/tmp/edda-audit.*` con `HOME`, `XDG_*`, `DBUS_SESSION_BUS_ADDRESS="unix:path=$ISO/runtime/disabled-dbus"`, `EDDA_NO_UPDATE_CHECK=1`, variables gráficas/sesión limpiadas y credenciales ficticias, sin contactar la sesión real de Edda, sus sockets ni el llavero del usuario.

---

## 1. Resumen ejecutivo

En el commit `396744f`, **Edda** exhibe una base técnica notablemente cuidada en sus rutas principales de renderizado local y emulación VT:
- El parseo VT alcanza **`115.6 MB/s`** (mediana en `edda bench`), la extracción de snapshot **`126.5 µs/frame`**, el conformado de líneas en canvas **`43.2 µs/frame`** y la codificación Kitty `CSI u` **`158.9 ns/key`**.
- En reposo absoluto sobre `ZED_HEADLESS=1` y `edda daemon`, el consumo medido es **`0.00%` CPU**, **`27.10–27.18 MiB`** RSS en GUI (`18` FDs, `30` hilos) y **`8.16 MiB`** RSS en `edda daemon` (`7` FDs, `1` hilo), con **`45` cambios de contexto en 10 s** (`4.50/s`) en la GUI y **`9` en 10 s** (`0.90/s`) en el daemon.
- La suite unitaria existente supera **`259 passed; 0 failed; 3 ignored`** (y los 3 tests de carga/microbenchmark marcados `#[ignore]` pasan al ejecutarse explícitamente), y el protocolo del daemon mantuvo **0 bytes perdidos y 0 duplicados** en 60 ciclos rápidos de `Attach`/`Detach` sobre salida activa (`500` líneas) y en pegados masivos de `100 KB` y `1 MB`.

Sin embargo, la auditoría ha identificado y verificado **69 hallazgos** (**2 `P0`**, **27 `P1`**, **30 `P2`**, **10 `P3`**) que comprometen la fiabilidad bajo carga intensa, la seguridad de secretos vía IPC/MCP, la estabilidad tras horas de uso prolongado y la calidad del nuevo subsistema de perfiles introducido en `396744f`:

| Severidad | Cantidad | Alcance resumido |
|---|---:|---|
| **`P0` (Crítico)** | **2** | Corte forzado de GUI por `Outbox::send` bajo ráfaga PTY dejando shell huérfano (`AUD-001`); bypass de Secret Shield en `edda ctl read`/`edda mcp`/LLM copy para `AWS_SECRET_ACCESS_KEY`, `SECRET_KEY`, `JWT_SECRET_KEY` y contraseñas con espacios (`AUD-002`). |
| **`P1` (Grave)** | **27** | Fallo de `cargo clippy` en `396744f` (`AUD-003`), ventana vacía con `--profile` si falla keyring (`AUD-004`), acumulación de pestañas terminadas sin podar fuera de `render()` hasta `EMFILE` (`AUD-005`), ausencia de `InputHandler`/IME en Linux (`AUD-006`), polling X11 60–144 Hz en reposo (`AUD-007`), tormenta de timers `calloop` por cursor blink (`AUD-008`), desfase Unicode ZWJ/VS16 en selección (`AUD-009`), bloqueos y timeout `INCR` 10 ms en portapapeles Linux (`AUD-010`), desincronización/salida prematura en `tmux -CC` (`AUD-011`, `AUD-012`), bugs en hooks `cmd.exe`/`zsh`/WSL (`AUD-013`, `AUD-014`, `AUD-024`), fuga/huérfanos en `PtySession::drop` y `persist_sessions="selected"` (`AUD-015`, `AUD-019`), pérdida de texto/inanición en `resize` (`AUD-016`, `AUD-017`), sobrescritura multi-ventana de `session.json` y `edda.sock` (`AUD-018`, `AUD-022`), carreras en `daemon::client` (`AUD-020`, `AUD-021`), escaneos globales `sysinfo` por petición (`AUD-023`), atasco de `reopen_closed_tab` y perfiles eliminados (`AUD-025`, `AUD-026`), bloqueo síncrono de keyring en hilo UI + fallos de `Draft`/`credentials::save` (`AUD-027`, `AUD-028`) y renderizado sin caché de `ShapedLine` en Mission Control (`AUD-029`). |
| **`P2` (Relevante)** | **30** | Ausencia de backend `x11` compilado en `Cargo.toml:30` (`AUD-030`), retención de RSS tras `CSI 3J` y churn daemon (`AUD-031`), escala O(N) de `ctl` y 6+2 FDs/tab (`AUD-032`), `align_to_grid` NFD (`AUD-033`), protocolo Kitty (`AUD-034`), `.unwrap()`/`panic!()` en GPUI Linux (`AUD-035`), HiDPI/fraccionario (`AUD-036`), `EddaApp::render` monolítico (`AUD-037`), desfase de enlaces ZWJ (`AUD-038`), fugas/caché/PID/SSH (`AUD-039`..`AUD-042`), socket daemon (`AUD-043`, `AUD-044`), `platform.rs` (`AUD-045`), `keyring v1` + 74 crates duplicados (`AUD-046`), WSL `cwd`/args (`AUD-047`), índices/drag/virtualización en pestañas (`AUD-048`..`AUD-050`), atajos `Alt` y `mac_menu` (`AUD-051`, `AUD-052`), contraste WCAG AA, `card_menu`, submenús, editor de perfiles, DS, inputs y SSH (`AUD-053`..`AUD-059`). |
| **`P3` (Menor)** | **10** | Error opaco `>64 KiB` en `edda ctl` (`AUD-060`), deuda DS/i18n/X11/`ui-smoke.sh` (`AUD-061`), `PtyWrite` (`AUD-062`), brechas de tests (`AUD-063`, `AUD-067`), `build.rs`/`ProposeSend`/`edda_manifest`/`edda-arcade` (`AUD-064`), aliasing `env`/color hex en perfiles (`AUD-065`), carrera debounced `config.toml`/`choose_settings_option` (`AUD-066`), i18n en paleta/ajustes (`AUD-068`) y `.unwrap()`/`mc-clean-done` (`AUD-069`). |

### Conclusiones clave sobre estabilidad prolongada, renderizado, daemon y `396744f`
1. **Estabilidad tras horas de uso prolongado:** Las mayores amenazas a largo plazo no provienen del grid terminal en reposo, sino de: (a) retención de memoria de scrollback tras `CSI 3J` (`109.75 MiB` retenidos tras limpiar 100k líneas) y arenas del asignador en el daemon tras churn de 500 PTYs (`+21.67 MiB` permanentes, `AUD-031`); (b) consumo de **6 FDs/tab** en daemon + **2 FDs y 2 hilos/tab** en GUI, alcanzando `EMFILE` bajo `ulimit -n=1024` a ~165 pestañas agravado por la falta de poda de paneles salidos cuando la ventana no renderiza (`AUD-005`, `AUD-032`); y (c) acumulación de paneles huérfanos en `edda daemon` tras errores de escritura o cierres rápidos con `persist_sessions = "selected"` (`AUD-015`, `AUD-019`).
2. **Rendimiento de renderizado:** El canvas terminal (`PaneLineCache`) está bien optimizado, pero **Mission Control** (`render_preview_canvas` sin caché de `ShapedLine`, clonado O(N_paneles) y actualización desfasada 1 frame, `AUD-029`) y la reconstrucción monolítica de **`EddaApp::render`** + `tab_strip` sin virtualización + refresh cada 40 ms (`AUD-037`, `AUD-050`) degradan la fluidez al escalar a 50–100 pestañas o decenas de tarjetas. En Linux, el backend X11 ni siquiera compila (`AUD-030`) y, si se compila, sufre polling incondicional a 60–144 Hz (`AUD-007`).
3. **Fiabilidad del daemon y multi-ventana:** El daemon responde con latencias sub-milisegundo en cargas moderadas, pero su `Outbox` de `512` frames expulsa al cliente GUI bajo ráfagas de ~344 KB–11 MB (`AUD-001`), y el uso concurrente de múltiples ventanas rompe tanto `session.json` (`AUD-018`) como el symlink `$XDG_RUNTIME_DIR/edda.sock` (`AUD-022`).
4. **Calidad del commit `396744f`:** El diseño conceptual de perfiles (aislamiento de nombres de secretos en `config.toml`, `BroadcastGuard` fail-closed, `std::fmt::Debug` opaco en `Draft`, rollback transaccional de keyring y conservación del entorno en pestañas vivas) es sólido, pero el commit rompió `cargo clippy` (`AUD-003`) e introdujo regresiones inmediatas en los hooks de `zsh` (`AUD-014`), WSL (`AUD-024`), `cmd.exe` (`AUD-013`), arranque `--profile` sin keyring (`AUD-004`), bloqueo síncrono de keyring en hilo UI (`AUD-027`), máquina de estados de `Draft` (`AUD-028`) y pérdida silenciosa de pestañas al eliminar perfiles (`AUD-026`).

### Resumen explícito de verificación empírica vs. análisis estático
- **Verificados empíricamente (ejecución real en Linux aislado `ZED_HEADLESS=1`, `edda daemon`, `edda ctl`, `edda mcp`, `cargo`, `/usr/bin/zsh`, `/usr/bin/bash`, sondas Python):** Todos los escenarios `B1`–`B8` y las reproducciones del Empirical Challenger: `AUD-001`, `AUD-002`, `AUD-003`, `AUD-004`, `AUD-005`, `AUD-014`, `AUD-019` (parcial: supervivencia en daemon tras `SIGTERM` reproducida; `cx.quit()` estático), `AUD-020`, `AUD-021`, `AUD-022`, `AUD-024`, `AUD-026` (parcial: restauración `session.json` y `--profile` reproducidos; `reload_config` interactivo estático), `AUD-030`, `AUD-031`, `AUD-032`, `AUD-060`, más verificación numérica WCAG de `AUD-053` y los 259 tests unitarios + 3 tests ignorados de `cargo test`.
- **Verificados únicamente por análisis estático (o análisis estático + tests unitarios existentes):** Todo código específico de **macOS** (`AppKit`, `mac_menu.rs`, Keychain, `Option+C/R/T`), **Windows** (ConPTY, `wsl.rs`, `cmd.exe`, `pwsh.exe`, `ssh_transfer.rs` console flags, Credential Manager, `send_desktop_notification`), **X11 / Wayland real** (ausencia de `weston`/`cage`/`sway`/`labwc` y feature `x11` deshabilitada en `Cargo.toml:30`), **`tmux -CC`** (`tmux` no instalado en el host; validados los 2 tests existentes de `tmux::parser`), **`fish`/`pwsh`** (ausentes en el host) y el **keyring real del usuario** (protegido deliberadamente por aislamiento D-Bus).

---

## 2. Tabla de métricas de rendimiento

Todas las mediciones se ejecutaron sobre `./target/release/edda` (`396744f`, `rustc 1.100.0`, Debian 13 `6.12.118+deb13-amd64`, Intel Core i9-13900H 20 CPUs lógicos, 62 GiB RAM, `ulimit -n = 1024`) bajo sandbox `ISO=$(mktemp -d /tmp/edda-audit.XXXXXX)` con `HOME="$ISO"`, `XDG_CONFIG_HOME="$ISO/config"`, `XDG_CACHE_HOME="$ISO/cache"`, `XDG_DATA_HOME="$ISO/data"`, `XDG_RUNTIME_DIR="$ISO/runtime"`, `EDDA_NO_UPDATE_CHECK=1`, `DBUS_SESSION_BUS_ADDRESS="unix:path=$ISO/runtime/disabled-dbus"`, y `WAYLAND_DISPLAY`, `DISPLAY`, `TERM_PROGRAM`, `ZDOTDIR`, `HISTFILE`, `GNOME_SETUP_DISPLAY`, `SSH_AUTH_SOCK`, `EDDA_SOCKET`, `EDDA_PANE_ID`, `EDDA_PROFILE`, `EDDA_PROFILE_INIT` eliminados.

| ID | Escenario | Comando exacto | Configuración / Entorno aislado | Medición observada |
|---|---|---|---|---|
| **B1.1** | `cargo clippy` CI | `cargo clippy --all-targets -- -D warnings` | Sandbox `ISO`, `RUSTUP_HOME`/`CARGO_HOME` preservados, `rustc 1.100.0` | **FAIL (`exit 101`)**, `real=30.735s`, 2 errores en `profiles.rs:358` y `shell_integration.rs:362,533` (`AUD-003`) |
| **B1.2** | Suite de tests | `cargo test --locked` | Sandbox `ISO`, `DBUS_SESSION_BUS_ADDRESS` deshabilitado | **PASS (`exit 0`)**, `real=2.929s` (`2.26s` runner), **`259 passed; 0 failed; 3 ignored`** |
| **B1.3** | Load tests PTY (100k / 50 PTYs) | `cargo test --locked pty::load_tests -- --ignored --nocapture --test-threads=1` | Sandbox `ISO`, tests ignorados ejecutados secuencialmente | **PASS (`exit 0`)**, `5.21s` runner; 100k líneas: `search 156.68ms`, `filter 143.35ms`, `incremental 97.13µs`, `max lock wait 3.01ms`; 50 PTYs slow paste: `queued 354.40µs`, `completed 1.012s` |
| **B1.4** | Microbench viewport filter | `cargo test --locked ui::terminal_view::lines::tests::filter_viewport_cost -- --ignored --nocapture` | Sandbox `ISO`, test ignorado | **PASS (`exit 0`)**, `0.02s` runner; **`22.145µs per frame`** (50 filas filtradas) |
| **B1.5** | Build release | `cargo build --release --locked` | Sandbox `ISO` (build incremental sobre `target/release/`) | **PASS (`exit 0`)**, `real=1.093s`; tamaño `target/release/edda`: **`55,928,280` bytes (`53.3 MiB`)** |
| **B2.1** | Bench VT ANSI parse | `./target/release/edda bench` (3 corridas) | Sandbox `ISO`, grid colored 160×50, 6.2 MB | Mediana **`115.6 MB/s`** (`112.8`, `115.6`, `116.4 MB/s`; `53.35–55.04 ms`) |
| **B2.2** | Bench Snapshot extract | `./target/release/edda bench` (3 corridas) | Sandbox `ISO`, grid 50×160 | Mediana **`126.5 µs/frame`** (`135.9`, `126.5`, `125.0 µs/frame`) |
| **B2.3** | Bench Canvas TextRuns | `./target/release/edda bench` (3 corridas) | Sandbox `ISO`, frame 50×160 | Mediana **`43.2 µs/frame`** (`43.2`, `43.1`, `43.3 µs/frame`) |
| **B2.4** | Bench Kitty CSI u encode | `./target/release/edda bench` (3 corridas) | Sandbox `ISO`, codificador de teclas | Mediana **`158.9 ns/key`** (`167.9`, `155.7`, `158.9 ns/key`) |
| **B3.1** | Daemon en reposo (10s) | `./target/release/edda daemon --ttl-days 30` | Sandbox `ISO`, sin clientes ni PTYs, tras 2s settle | Startup `5.6 ms`; **`0.00%` CPU**; RSS/VmHWM **`8.16 MiB`**; `7` FDs; `1` hilo; `9` vcs (`0.90/s`) |
| **B3.2** | GUI en reposo (`cursor_blink="auto"`) | `ZED_HEADLESS=1 ./target/release/edda` | Sandbox `ISO`, `[control] enabled = true`, `cursor_blink = "auto"`, 10s tras 2s settle | Startup socket `365.0 ms`; **`0.00%` CPU**; RSS/VmHWM **`27.10 MiB`**; `18` FDs; `30` hilos; `45` vcs (`4.50/s`); auto-daemon `10.14 MiB` / `13` FDs |
| **B3.3** | GUI en reposo (`cursor_blink="on"`) | `ZED_HEADLESS=1 ./target/release/edda` | Sandbox `ISO`, `[control] enabled = true`, `cursor_blink = "on"`, 10s tras 2s settle | Startup socket `211.1 ms`; **`0.00%` CPU**; RSS/VmHWM **`27.18 MiB`**; `18` FDs; `30` hilos; `45` vcs (`4.50/s`); auto-daemon `10.15 MiB` / `13` FDs |
| **B3.4** | Xvfb + Lavapipe (fallback headless) | `xvfb-run -a -s "-screen 0 1280x800x24" env VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json ./target/release/edda` | Sandbox `ISO`, `WAYLAND_DISPLAY` unset, `Cargo.toml:30` sin feature `x11` | Startup `2251.4 ms`; `0.00%` CPU; RSS **`27.35 MiB`**; `18` FDs; `30` hilos. **Cae a `HeadlessConnection`** (`0` `.so` XCB/Vulkan en `/proc/<pid>/maps`, `0` ventanas en `xwininfo`) (`AUD-030`) |
| **B4.1** | Escala `1` tab (`ZED_HEADLESS=1`) | `./target/release/edda ctl list` sobre GUI headless | Sandbox `ISO`, `[control] enabled = true` | GUI `27.29 MiB` (`18` FDs, `30` hilos); Daemon `9.74 MiB` (`13` FDs); `ctl list` **`10.73 ms`** |
| **B4.2** | Escala `10` tabs (`ZED_HEADLESS=1`) | `./target/release/edda ctl tab` (×9) + `ctl list` | Sandbox `ISO`, `[control] enabled = true` | GUI `28.59 MiB` (`36` FDs, `48` hilos); Daemon `11.82 MiB` (`67` FDs); `ctl tab` med **`12.30 ms`** (máx `31.71 ms`); `ctl list` **`10.71 ms`** |
| **B4.3** | Escala `50` tabs (`ZED_HEADLESS=1`) | `./target/release/edda ctl tab` (×40) + `ctl list` | Sandbox `ISO`, `[control] enabled = true` | GUI `32.98 MiB` (`116` FDs, `128` hilos); Daemon `21.02 MiB` (`307` FDs); `ctl tab` med **`23.68 ms`** (máx `72.60 ms`); `ctl list` **`24.41 ms`** |
| **B4.4** | Escala `100` tabs + reposo 10s | `./target/release/edda ctl tab` (×50) + `ctl list` + 10s idle | Sandbox `ISO`, `[control] enabled = true` | GUI **`38.50 MiB`** (`216` FDs, **`228` hilos**); Daemon **`30.89 MiB`** (**`607` FDs**); `ctl tab` med **`36.94 ms`** (máx `69.47 ms`); `ctl list` **`37.26 ms`**; idle 10s: GUI `0.00%` CPU (`4.00 vcs/s`), Daemon `0.10%` CPU (`1.00 vcs/s`) |
| **B4.5** | Multi-ventana (3 procesos GUI) | 3 × `ZED_HEADLESS=1 ./target/release/edda` concurrentes | Mismo `XDG_RUNTIME_DIR` y daemon compartido | `win[0]` `26.91 MiB`/`18 FDs`/`30` hilos; `win[1]` `27.50 MiB`/`18 FDs`/`29` hilos; `win[2]` `27.19 MiB`/`18 FDs`/`29` hilos; Daemon `10.79 MiB`/`25 FDs`; `edda.sock` apunta solo a última ventana y queda huérfano tras `SIGTERM` (`AUD-022`) |
| **B5.1** | Churn 500 tabs en GUI | Bucle `edda ctl tab --cmd /bin/true` en lotes de 50 | `ZED_HEADLESS=1`, `close_on_exit = true`, `ulimit -n = 1024` | **Abortado en lote 4 (~165 tabs)**: `failed to spawn PTY` (`EMFILE`); `prune_exited_panes` no corre sin `Render::render()` (`AUD-005`) |
| **B5.2** | Churn 500 PTYs en daemon | Sonda Python: 10 lotes × 50 `Spawn` (`/bin/true`, `direct_command=true`) + `Kill` | `./target/release/edda daemon` directo, `ulimit -n = 1024` | **`3.71 s`** total; RSS **`8.15 -> 29.82 MiB`** (`VmHWM 31.23 MiB`, **`+21.67 MiB`** retenidos 3s post-settle); FDs `7 -> 7`; `0` zombies, `0` PTYs vivos (`AUD-031`) |
| **B6.1a** | Ráfaga 100k líneas (daemon) | `gen100k.py` (100,000 × 113 B ≈ 11.3 MB ANSI) en GUI | `ZED_HEADLESS=1`, `persist_sessions = "selected"` (default) | **FALLO P0 (`AUD-001`)**: a los 3s daemon pasa a `detached (3s)`, GUI muestra `"PTY has exited"`, `ctl wait` expira a `60s`, shell huérfano vivo |
| **B6.1b** | Ráfaga 100k líneas + `CSI 3J` (PTY directo) | `gen100k.py` + `printf '\033[2J\033[3J\033[H'` + `edda ctl read` | `ZED_HEADLESS=1`, `persist_sessions = "never"`, `scrollback_lines = 100000` | **`0.311 s` (`~34.62 MB/s`)**, GUI CPU `86.7%`, RSS `26.87 -> 109.59 MiB` (`+82.72 MiB`); `ctl read` `8.16–8.45 ms` (tope 500 líneas/`48,887` chars); **post-`CSI 3J` + 3s: RSS `109.75 MiB` (`0 MiB` liberados, `AUD-031`)** |
| **B6.2a** | Tormenta resize sobre burst sin pausa | Sonda Python: `gen30k.py` (~3.3 MB) + `TAG_RESIZE` cada 5ms | Daemon directo (`AF_UNIX`) | **Reproduce `AUD-001`**: corte `EOFError` a **`0.042 s`** (`8` resizes, `398,754` B leídos), daemon vivo (`dproc.poll()=None`) |
| **B6.2b** | Tormenta resize sobre salida regulada | Sonda Python: 5,000 líneas (250 cada 20ms) + `TAG_RESIZE` cada 5ms | Daemon directo (`AF_UNIX`) | **`84` resizes en `0.441 s`**, `555,073` B recibidos, `err=None`, `stty size` final exacto (`43 132`) |
| **B6.3a** | Límite `edda ctl send` | `./target/release/edda ctl send 1 <32KB|70KB>` | `ZED_HEADLESS=1`, `[control] enabled = true` | `32 KB`: `rc=0` (`9.7 ms`); `70 KB`: `rc=1` (`5.7 ms`, `response id mismatch: expected Some(1), got None`, `AUD-060`) |
| **B6.3b** | Pegado masivo `TAG_DATA` (100 KB / 1 MB) | Sonda Python: `TAG_DATA` (chunks 32 KB) en `stty raw -echo` | Daemon directo (`AF_UNIX`) + verificación SHA-256 | `100 KB`: `queued=0.1 ms`, `total=20.3 ms`, `102400/102400` B, **`sha_match=True`**; `1 MB`: `queued=1.6 ms`, `total=21.7 ms`, `1048576/1048576` B, **`sha_match=True`** |
| **B7.1** | 20 sesiones persistentes + `SIGTERM` | 20 tabs con `persist_sessions="always"`, `restore_session=true`, luego `SIGTERM` y relanzar | `ZED_HEADLESS=1` | Con 20 tabs: Daemon `15.00 MiB`, `127 FDs`; post-`SIGTERM`: **`20` `detached`**, `14.86 MiB`, `67 FDs`; al reabrir (`2303.9 ms`) restaura `1` tab porque `save_workspace_session()` solo corre al cerrar UI |
| **B7.2** | 60 ciclos rápidos `Attach`/`Detach` | Sonda Python: 60 × (`Attach`+`Detach`) durante 500 líneas activas + `edda daemon stop` | Daemon directo (`AF_UNIX`) + verificación secuencia | **`1.88 s`** (`~31.3 ms/ciclo`), replay final `5640` B (`LINE_0001..LINE_0500` + `SEQ_DONE`), **`contiguous_no_loss_no_dupe=True`**, `10.39 MiB`, `13 FDs`, `3.2%` CPU; tras `stop`: `0` zombies/huérfanos/socket |
| **B8.1** | `--profile` + secreto sin keyring | `ZED_HEADLESS=1 ./target/release/edda --profile audit_sec` + `ctl list` | `[profiles.audit_sec] secrets=["EDDA_AUDIT_DUMMY_SECRET"]`, `DBUS_SESSION_BUS_ADDRESS` muerto | Socket listo en `386 ms`, `alive=yes`, `stderr` vacío, **`edda ctl list` -> `{"panes": [], "private_panes": 0}`** (`AUD-004`) |
| **B8.2** | Churn/escala 100 perfiles | 100 perfiles en `config.toml` + `--profile nonexistent_prof` y `prof_099` | Sandbox `ISO`, D-Bus muerto | Escritura `0.20 ms`; perfil desconocido: `rc=2` en `6.6 ms`; `--profile prof_099`: `354.2 ms` |
| **B8.3** | Syscalls en reposo (`strace`) | `strace -f -c` 5s sobre GUI `ZED_HEADLESS=1` | Sandbox `ISO` | `66` syscalls totales (`43 futex` 74.5%, `4 epoll_pwait` 11.6%, `2 restart_syscall` 9.6%, `1 timerfd_settime`, `5 epoll_ctl`, `7 read`, `4 write`); `perf stat` bloqueado (`perf_event_paranoid = 3`) |
| **B8.4** | Suites MC y Tab Groups | `cargo test --locked ui::mission_control` y `app::tests::` | Sandbox `ISO` | `ui::mission_control`: `26 passed; 0 failed` (`0.00s`); `app::tests::`: `20 passed; 0 failed` (`0.00s`) |
| **CR-01** | Bypass Secret Shield end-to-end | `edda ctl read 3` y `edda mcp` (`tieline_read`) sobre env vars reales simuladas | `ZED_HEADLESS=1`, `[control] enabled = true` | `AWS_SECRET_ACCESS_KEY`, `SECRET_KEY`, `JWT_SECRET_KEY` y `DB_PASSWORD="my secret phrase"` **filtrados sin redactar**; solo `API_KEY` redactada (`redacted_secrets: 2`) (`AUD-002`) |
| **CR-02** | Carrera `List`/`Attach` + doble `SIGWINCH` | Sonda Python (`Barrier(2)`, 50 ensayos) + `restore_session` PTY `140x42` | `./target/release/edda daemon` + `ZED_HEADLESS=1` | `List` vio `attached_clients != 0` en **`50/50`** ensayos mientras `Attach` tuvo éxito **`50/50`**; `restore_session` emitió **`WINCH:(30, 100)`** antes de **`WINCH:(38, 120)`** (`AUD-020`) |
| **CR-03** | `Ping` EOF durante `Shutdown` | Sonda Python: `ClientReq::Shutdown` + `ClientReq::Ping` concurrente (10 ensayos) | `./target/release/edda daemon --ttl-days 30` | `Ping` devolvió EOF (`None`) en **`2/10`** ensayos (`AUD-021`) |
| **CR-04** | Multi-ventana `ControlServer` | 2 instancias `ZED_HEADLESS=1 ./target/release/edda` en mismo `$XDG_RUNTIME_DIR` + `SIGTERM` W2 | Sandbox `ISO`, `[control] enabled = true` | W2 sobrescribe `edda.sock -> edda-<pid2>.sock`; tras cerrar W2, `edda ctl list` falla con **`Connection refused (os error 111)`** aunque W1 sigue viva (`AUD-022`) |
| **CR-05** | Recursión `.zshenv` en `zsh` | `ZED_HEADLESS=1 ./target/release/edda --profile ztest` (`ZDOTDIR` heredado) y `/usr/bin/zsh` directo | Sandbox `ISO`, `[profiles.ztest]` con `shell = "/usr/bin/zsh"`, `startup` | **`.zshenv:1: job table full or recursion limit exceeded`** en `edda ctl read` y en `/usr/bin/zsh` directo (`AUD-014`) |
| **CR-06** | Error sintaxis script WSL | `/usr/bin/bash -n -c '<literal src/app/panes.rs:205>'` | Sandbox `ISO`, `bash` nativo | **`rc=2`**, `EOF inesperado mientras se buscaba un '"' coincidente` (`AUD-024`) |
| **CR-07** | Perfil eliminado en `session.json` | Borrar `[profiles.tmpprof]` de `config.toml` y relanzar `ZED_HEADLESS=1 ./target/release/edda` | `restore_session = true`, `session.json` con Tab 0 (`tmpprof`) + Tab 1 (`null`) | Tab 0 **desaparece silenciosamente** (`edda: restore failed: Unknown profile: tmpprof` en stderr), queda solo Tab 1 (`AUD-026`) |

---

## 3. Top 10 problemas más importantes

1. **`AUD-001` (`P0`) — Desconexión abrupta de la GUI en `edda daemon` ante ráfagas PTY (`Outbox::send` `sync_channel(512)`)**: En configuraciones por defecto (`persist_sessions = "selected"`), imprimir ~344 KB–11 MB en ráfaga llena los 512 slots de `Outbox` (`src/daemon/server.rs:61, 86-90`). El daemon ejecuta `socket.shutdown(Shutdown::Both)` sobre la propia GUI de Edda y `daemon_pty.rs:322-325` marca el panel como `"PTY has exited"`, perdiendo la salida restante y dejando el shell huérfano en segundo plano. **Solución:** Coalescer chunks en `Outbox` con cota por bytes/backpressure y reconectar/avisar en `daemon_pty` ante EOF sin `DaemonResp::Exited`.
2. **`AUD-002` (`P0`) — Bypass de Secret Shield en `edda ctl read`, `edda mcp` y copia LLM (`src/llm.rs:68`)**: El regex rígido `\b` después de `SECRET|API_KEY|PRIVATE_KEY` deja sin redactar variables reales críticas como `AWS_SECRET_ACCESS_KEY=...`, `SECRET_KEY=...`, `JWT_SECRET_KEY=...`, valores entrecomillados con espacios (`DB_PASSWORD="my secret phrase"`) y secretos cortos (`< 8` chars), exponiéndolos íntegros a agentes IA por MCP (`tieline_read`) y CLI. **Solución:** Permitir sufijos `[A-Z0-9_]*\b`, valores entrecomillados con espacios y longitud mínima menor tras asignación explícita.
3. **`AUD-004` (`P1`) — `edda --profile <id>` abre ventana vacía (`0` pestañas) si el keyring no está disponible (`src/app/mod.rs:290-304`)**: Cuando el perfil declara `secrets` y falla la consulta al almacén de credenciales, `spawn_profile_tab` devuelve `false`, pero `EddaApp::new` ignora el retorno, asigna `launched = true` y omite la pestaña de respaldo sin imprimir error en `stderr`. **Solución:** Asignar `launched = app.spawn_profile_tab(...)` y registrar el error en `stderr`.
4. **`AUD-005` (`P1`) — `prune_exited_panes` acoplado a `Render::render()`, acumulando FDs hasta `EMFILE` (`src/app/render.rs:30`)**: Cuando la ventana está oculta, minimizada o headless, los paneles con `close_on_exit = true` nunca se podan hasta que se vuelve a renderizar, reteniendo `6 FDs` en daemon + `2 FDs / 2 hilos` en GUI por pestaña hasta agotar `ulimit -n = 1024` (~165 pestañas). **Solución:** Disparar la poda/limpieza desde el bucle de eventos `wake_rx` cuando un PTY notifica `exited`.
5. **`AUD-019` (`P1`) — Posibles sesiones huérfanas en daemon tras cerrar ventana con `persist_sessions = "selected"` (`src/app/session_io.rs:23-31`, `src/pty/session.rs:112-123`)**: Por defecto todas las pestañas corren en el daemon; al cerrar la ventana, `PtySession::drop` envía `ClientReq::Kill` de forma asíncrona al hilo `edda-pty-writer` antes de `cx.quit()`, y si el proceso sale o el escritor falla (`AUD-015`), el EOF en el daemon hace `detach_subscriber` manteniendo los procesos vivos hasta 30 días. **Solución:** Enviar `ClientReq::Kill` de manera síncrona (timeout acotado) para paneles no persistentes durante el cierre ordenado de ventana y desacoplar el control en `Drop`.
6. **`AUD-018` + `AUD-022` (`P1`) — Colisiones destructivas multi-ventana en `session.json` y `edda.sock`**: Cerrar una ventana sobrescribe el `session.json` único descartando las pestañas de las demás ventanas y duplica shells al relanzar (`AUD-018`), mientras que abrir una segunda ventana sobrescribe `$XDG_RUNTIME_DIR/edda.sock` y al cerrarla borra el symlink dejando incomunicada la ventana superviviente (`AUD-022`). **Solución:** Esquema multi-ventana en `SavedSession` y `ControlServer` único por proceso / restauración de symlink.
7. **`AUD-027` + `AUD-028` (`P1`) — Bloqueo del hilo UI por `keyring` síncrono y errores de estado en editor de perfiles (`credentials.rs`, `profiles.rs`)**: Guardar un perfil ejecuta múltiples rondas IPC síncronas contra D-Bus Secret Service / Keychain / Credential Manager directamente en el hilo principal de GPUI (`AUD-027`), congelando toda la terminal; además, `Draft` impide re-añadir una clave marcada para borrado, enlaza un secreto antiguo huérfano si el campo se deja vacío y bloquea el borrado de entradas corruptas (`AUD-028`). **Solución:** Mover `credentials::save` a `background_executor` con estado `saving` y corregir las validaciones de `Draft`.
8. **`AUD-026` (`P1`) — Pérdida silenciosa de pestañas y bloqueo de splits/grupos tras eliminar un perfil (`session_io.rs`, `mod.rs`, `panes.rs`)**: Al restaurar `session.json` con un perfil borrado de `config.toml`, la pestaña completa se descarta; tras `reload_config` o `reattach`, los grupos y paneles conservan el ID obsoleto y bloquean `Split` y *New tab in group* con `"Unknown profile"`. **Solución:** Reconciliar `tab_groups` en `reload_config`/`restore` y degradar perfiles inexistentes a `None` con aviso al hacer split/restore.
9. **`AUD-006` (`P1`) — Ausencia total de `InputHandler` / IME en GPUI (`patches/gpui-pre-linux`, `terminal_view`)**: Edda deshabilita `zwp_text_input_v3` en cada frame en Wayland, descarta commits XIM en X11 y pierde el carácter inicial en teclas muertas canceladas. **Solución:** Registrar `EntityInputHandler` en `TerminalView` para habilitar IME CJK/Wayland/X11 y preedición.
10. **`AUD-029` (`P1`) — Mission Control re-moldea texto sin caché de `ShapedLine` y clona todas las tarjetas por frame (`card_footer.rs`, `state.rs`, `mod.rs`)**: Con decenas de paneles, cada blink/hover/tick re-ejecuta 100+ llamadas a `shape_line()`, escanea todos los paneles del árbol y calcula el estado un frame por detrás de `refresh_mission_previews()`. **Solución:** Caché por tarjeta indexado por `(generation, history_end, compact, theme, width)` y orden correcto de refresco.

*(Mención destacada en calidad/regresión de `396744f`: `AUD-003` rompe `cargo clippy --all-targets -- -D warnings`, `AUD-014` provoca recursión infinita en `zsh`, `AUD-024` rompe el 100% de hooks WSL por una comilla sin cerrar, y `AUD-013` filtra `EDDA_PROFILE_INIT` en `cmd.exe`.)*

---

## 4. Quick wins de alto impacto y bajo riesgo

Todos los puntos siguientes tienen riesgo **`Bajo`**, alcance localizado y efecto inmediato medible (sin cambios cosméticos ni refactorizaciones especulativas):

| Prioridad | IDs | Cambio concreto y archivos | Impacto esperado |
|---|---|---|---|
| **1** | `AUD-003` | Cambiar `% 2 == 0` por `.is_multiple_of(2)` en `src/ui/settings/profiles.rs:358` y mover `profile_shell` antes de `mod tests` en `src/pty/shell_integration.rs:362,533`. | Restaura `cargo clippy --all-targets -- -D warnings` en CI (`exit 0`). |
| **2** | `AUD-002` | Ajustar regex de `redact_secrets` en `src/llm.rs:68` para admitir sufijos `[A-Z0-9_]*\b`, valores entrecomillados con espacios y mínimos adecuados. | Elimina fuga P0 de `AWS_SECRET_ACCESS_KEY`, `SECRET_KEY`, `JWT_SECRET_KEY` y passwords en MCP/CLI/LLM copy. |
| **3** | `AUD-004`, `AUD-014`, `AUD-024` | Asignar `launched = app.spawn_profile_tab(...)` + log en `src/app/mod.rs:291`; añadir guarda `!= '{escaped_dir}'` en `profile_shell` (`src/pty/shell_integration.rs:550-569`); quitar `"` sobrante en `src/app/panes.rs:205`. | Arranque seguro sin ventana vacía sin keyring, fin de recursión infinita en `zsh` y reparación inmediata de hooks WSL. |
| **4** | `AUD-025`, `AUD-026` | No re-empujar en `closed_tabs` registros cuyo perfil ya no existe (`src/app/panes.rs:586-600`) + reconciliar `tab_groups` en `reload_config` (`src/app/mod.rs:549`) y degradar perfil eliminado en splits/restore. | Desbloquea `Ctrl+Shift+U`, splits y restauración de pestañas cuando se borra un perfil. |
| **5** | `AUD-012`, `AUD-017`, `AUD-041` | Ignorar `\x1b\\` si `self.in_block.is_some()` (`src/tmux/parser.rs:128`); acotar `hold_until` en `take_ready_snapshot` (`src/pty/session.rs:455-461`); usar `self.shell_pid()?` en `src/pty/query.rs:124`. | Evita caída de `tmux -CC` con OSC 8, elimina congelación visual durante `resize` continuo y evita reciclaje de PID tras salir el shell. |
| **6** | `AUD-008`, `AUD-009`, `AUD-038` | Sustituir relanzamiento de `cursor_blink_task` por un único `Instant` deadline (`src/app/hover.rs:189-235`); unificar `src/selection.rs` y `src/pty/extract.rs:241` sobre clusters grafémicos / `UnicodeWidthStr::width`. | Elimina cientos de timers `calloop` huérfanos/s y corrige selección, enlaces y búsqueda junto a emojis ZWJ/VS16. |
| **7** | `AUD-020`, `AUD-021`, `AUD-043` | Reintentar `list_on` breve en `attach_on_daemon` y pasar tamaño estimado en lugar de `100x30` (`daemon/client.rs:371`, `session_io.rs:272,418`); reintentar `DaemonStatus::Unavailable` en `connect_for_spawn` (`daemon/client.rs:339`); cerrar stream tras error en `send_daemon_resize` (`daemon/client.rs:75`). | Elimina carreras de reconexión, doble `SIGWINCH` en Neovim/`htop` y desalineación de frames. |
| **8** | `AUD-023` | Cachear `grant_owner` leyendo `/proc/{pid}` en Linux (`src/control/server.rs:24-46`) y añadir TTL corto (500 ms) a `ProcessTreeSnapshot::capture()` (`src/platform.rs:482-526`). | Reduce syscalls/asignaciones por petición IPC y contención global en macOS/Windows/Mission Control. |
| **9** | `AUD-010` (parcial), `AUD-035` | Añadir `O_NONBLOCK` en `wayland/clipboard.rs:229`, subir `SHORT_TIMEOUT_DUR` `INCR` en `x11/clipboard.rs:105`, proteger `.unwrap()`/`panic!()` críticos en `gpui-pre-linux`. | Evita bloqueos al copiar >64 KB en Wayland, fallos de pegado grande en X11 y panics ante anomalías del compositor. |
| **10** | `AUD-051`, `AUD-052`, `AUD-053`, `AUD-054`, `AUD-057`, `AUD-068` | Reutilizar guarda de composición `AltGr`/`Option` en `overlays.rs`, añadir guarda `is_window_active` en `mac_menu.rs:182-187`, aplicar `ensure_contrast_rgb(..., 4.5)` en helpers semánticos de `Theme`, añadir backdrop + `.truncate()` en `card_menu.rs`, preservar tono `hover` en `quiet_action` y localizar `"paste"`→`"pegar"`. | Corrige atajos en teclados internacionales, legibilidad AA en 4 temas, clics accidentales en Mission Control y coherencia UI/i18n. |

---

## 5. Optimizaciones estructurales

1. **Coalescencia y backpressure por bytes en `DaemonPty` / `Outbox` (`AUD-001`)**:
   - *Justificación:* `sync_channel(512)` por número de mensajes corta el socket en ráfagas reales de ~344 KB–11 MB (`B6.1a`, `B6.2a`).
   - *Diseño:* Cambiar `Outbox` a un búfer coalescido en bytes por suscriptor (p. ej. ring/deque de bytes acotado en MB con coalescencia cuando se acumulan múltiples chunks antes de que despierte el hilo escritor, más drenaje o señal de desconexión controlada únicamente ante clientes genuinamente muertos por timeout de escritura prolongado). En el cliente `daemon_pty.rs`, distinguir `DaemonResp::Exited` de corte de transporte y re-adjuntar o avisar sin marcar el PTY como muerto.
2. **Desacoplamiento de renderizado GPUI: `TitlebarView` + caché de `ShapedLine` en Mission Control (`AUD-037`, `AUD-050`, `AUD-029`)**:
   - *Justificación:* `EddaApp::render` reconstruye toda la ventana y todas las pestañas no colapsadas (con hasta 3 `with_spring` cada una) en cada `cx.notify()` (incluyendo blink y sweep de 40 ms), y Mission Control llama 100+ veces a `shape_line()` por frame.
   - *Diseño:* Extraer la barra de pestañas (`TitlebarView`) a una sub-entidad GPUI propia (adjuntando `with_spring` de drag solo cuando `cx.has_active_drag()`), y dotar a `MissionControlState` de un caché por `PaneId` de `ShapedLine` indexado por `(generation, history_end, compact, theme_id, font_family, width_bits)` evaluado *después* de refrescar previews.
3. **Bucle de frames bajo demanda en X11 (`FrameLoop`) (`AUD-007`, `AUD-030`)**:
   - *Justificación:* Si se habilita `"x11"` en `Cargo.toml:30` (o para usuarios Linux X11), `start_refresh_loop` ejecuta polling perpetuo a 60–144 Hz en reposo absoluto.
   - *Diseño:* Replicar en `x11/window.rs` y `x11/client.rs` la máquina `FrameLoop` (`Parked`/`Scheduled`) ya usada en `wayland/window.rs`, disparando refrescos únicamente bajo `schedule_frame()` o `Expose`.
4. **Arquitectura multi-ventana para `session.json`, `ControlServer` y multiplexación del daemon (`AUD-018`, `AUD-022`, `AUD-032`)**:
   - *Justificación:* El modelo actual asume implícitamente una ventana única (sobrescribiendo `session.json` y `edda.sock`) y consume **6 FDs/tab** en daemon + **2 FDs / 2 hilos/tab** en GUI (`607 FDs` / `228 hilos` con 100 pestañas, causando `EMFILE` en `ulimit -n=1024`).
   - *Diseño:* Evolucionar `SavedSession` a `windows: Vec<SavedWindow>` (retrocompatible v1), compartir un único `ControlServer` por proceso (o restaurar el symlink `edda.sock` al cerrar ventanas secundarias) y evaluar a medio plazo multiplexar los streams PTY GUI↔daemon sobre una conexión Unix por ventana (eliminando ~2 FDs y 2 hilos por pestaña).
5. **Credenciales asíncronas y desacoplamiento de `keyring` (`AUD-027`, `AUD-046`)**:
   - *Justificación:* `keyring v1` realiza IPC síncrona bloqueante (hasta ~25 s de timeout D-Bus) en el hilo UI de GPUI y fija un `LazyLock` global irreversible ante el primer fallo.
   - *Diseño:* Ejecutar todas las lecturas/escrituras del llavero en `background_executor` con estado transitorio en UI y evaluar migrar de la API `v1` obsoleta a `keyring-core` + almacenes explícitos con inicialización reintentable.
6. **Canal de control independiente en `PtySession::drop` y `tmux -CC` (`AUD-015`, `AUD-019`, `AUD-011`)**:
   - *Justificación:* Depender de la cola de datos `PtyWriter::control` en `Drop` y mezclar `send-keys` sin token en `TmuxPaneWriter` provoca sesiones huérfanas y desincronización de `pending_cmds`.
   - *Diseño:* Enviar `ClientReq::Kill` síncrono (o mediante conexión de control dedicada con timeout corto) para paneles no persistentes al cerrar pestaña/ventana, y contabilizar/emparejar explícitamente las respuestas de `TmuxPaneWriter` en `TmuxGatewayState`.

---

## 6. Plan de corrección ordenado por prioridad

### Fase 0 — Bloqueantes `P0` (inmediato)
1. **`AUD-002` (Secret Shield):** Corregir `src/llm.rs:68` y añadir tests de regresión cubriendo `AWS_SECRET_ACCESS_KEY`, `SECRET_KEY`, `JWT_SECRET_KEY`, valores entrecomillados con espacios y secretos cortos, validando end-to-end con `edda ctl read` y `edda mcp`.
2. **`AUD-001` (`Outbox` daemon):** Rediseñar `Outbox` (`src/daemon/server.rs`) con coalescencia/límite en bytes y manejo de reconexión/error en `src/pty/daemon_pty.rs`. **Criterio de validación:** La prueba `B6.1a` (100k líneas / 11.3 MB bajo `persist_sessions = "selected"`) y `B6.2a` (resize continuo durante burst de 3.3 MB) completan sin desconexión ni mensaje `"PTY has exited"`, entregando el marcador final íntegro.

### Fase 1 — Regresiones de `396744f`, estabilidad y ciclo de vida `P1`
1. **Desbloqueo de CI y regresiones directas de `396744f`:** `AUD-003` (`clippy`), `AUD-004` (`--profile` sin keyring), `AUD-014` (`zsh` `.zshenv`), `AUD-024` (comilla WSL), `AUD-013` (`cmd.exe` `EDDA_PROFILE_INIT`), `AUD-025` (`reopen_closed_tab`), `AUD-026` (reconciliación de perfiles borrados en `reload_config`/`session_io`/`panes`).
2. **Estabilidad de daemon, FDs y cierre limpio:** `AUD-005` (`prune_exited_panes` fuera de `render`), `AUD-015` + `AUD-019` (`Kill` fiable al cerrar pestaña/ventana con `persist_sessions = "selected"`), `AUD-020` + `AUD-021` (carreras `attach`/`Ping` y doble `SIGWINCH`), `AUD-018` + `AUD-022` (multi-ventana `session.json` y `edda.sock`).
3. **Bloqueos UI, entrada/emulación y caché crítica:** `AUD-027` + `AUD-028` (`credentials::save` asíncrono y `Draft`), `AUD-029` (`ShapedLine` cache y orden de refresco en Mission Control), `AUD-023` (`grant_owner` + `ProcessTreeSnapshot`), `AUD-008` (deadline único `cursor_blink`), `AUD-009` (`selection.rs` grafemas), `AUD-010` (portapapeles Linux `O_NONBLOCK` + `INCR`), `AUD-016` + `AUD-017` (`resize` seguro y tope `hold_until`), `AUD-011` + `AUD-012` (`tmux -CC`), `AUD-006` (`InputHandler`/IME) y `AUD-007` (si se habilita X11 en `Cargo.toml:30`).
- **Criterio de validación Fase 1:** `cargo clippy --all-targets -- -D warnings` con `exit 0`; `cargo test --locked` al 100% incluyendo nuevos tests de regresión; churn `B5.1` de 500 tabs en headless sin `EMFILE`; `--profile` con D-Bus muerto abre pestaña fallback + error claro; 2 ventanas cerradas en orden conservan sesiones y `edda.sock` operativo.

### Fase 2 — Rendimiento a escala, multiplataforma, UX y hardening `P2`
1. **Backend X11 / HiDPI / GPUI Linux (`AUD-030`, `AUD-035`, `AUD-036`):** Decidir soporte explícito de `"x11"` en `Cargo.toml:30` (junto con `AUD-007`) o fallo explícito si falta Wayland; proteger `.unwrap()`/`panic!()` en `gpui-pre-linux` y redondear coordenadas fraccionarias + incluir `scale_factor` en `sync_key`.
2. **Rendimiento a escala y memoria prolongada (`AUD-031`, `AUD-032`, `AUD-037`, `AUD-050`, `AUD-046`):** Compactación en `CSI 3J` + `malloc_trim(0)` periódico en daemon; `TitlebarView` + `with_spring` condicional; evaluar multiplexación daemon y limpieza de `keyring v1` / duplicados críticos.
3. **Emulación, WSL/SSH y seguridad daemon (`AUD-033`, `AUD-034`, `AUD-038`..`AUD-045`, `AUD-047`..`AUD-049`):** `align_to_grid` NFD, Kitty `:3u`, `display_width`, guarda post-spawn, `FilterCache` epoch, `current_cwd`, `ssh_transfer`, `send_daemon_resize` shutdown, `0700` en socket daemon, `has_child_process`/notificaciones, precedencia WSL, `Tab.id` en `ContextMenuTarget` y coherencia drop de grupo.
4. **UI, accesibilidad y atajos (`AUD-051`..`AUD-059`):** Guarda `AltGr`/`Option` y `mac_menu`, contraste WCAG AA en temas, backdrop/truncamiento en `card_menu`, foco/scroll en submenús, mejoras del editor de perfiles, variantes DS, scroll horizontal en `TextInput` y ajustes de `ssh.rs`.
- **Criterio de validación Fase 2:** Medición comparativa de `B4` (100 tabs) y `B6.1b` (liberación RSS tras `CSI 3J`), verificación de contraste AA (`>= 4.5`) en los 8 temas, y smoke test visual en Wayland/X11.

### Fase 3 — Deuda técnica, documentación y cobertura `P3`
- Resolver `AUD-060`..`AUD-069`: validación >64 KiB en `edda ctl`, limpieza DS/i18n/dead code/`ui-smoke.sh`, `PtyWrite` ECHO, batería de tests para `profile_shell`/`spawn_configured`/WSL/tmux, `EDDA_BUILD_ID`/`ProposeSend`/`edda_manifest`/`edda-arcade`, aliasing/hex en perfiles, mutex de guardado `config.toml` + `.get(idx)` y ajuste documental en `docs/shortcuts.md`.
- **Criterio de validación Fase 3:** Cobertura unitaria añadida para todos los flujos sin tests de `396744f` y ausencia de regresiones en `cargo test --locked`.

---

## 7. Análisis específico del commit `396744f`

El commit `396744f` (*`feat: add terminal profiles with startup hooks, keyring secrets and tab group integration`*, 48 archivos, `+3009/-355` líneas) constituye la adición arquitectónica más importante reciente. A continuación se evalúa cada componente introducido, separando lo que funciona sólidamente de los defectos confirmados:

1. **Modelo de perfiles, validación y aislamiento (`src/profiles.rs`, `src/app/profiles.rs`, `src/config/mod.rs`):**
   - *Fortalezas:* `config.toml` almacena únicamente nombres de variables en `secrets: Vec<String>` (`src/profiles.rs:1, 22, 68-74, 148-161`) sin persistir jamás valores secretos en disco. `valid_id` y `valid_key` bloquean prefijos reservados (`EDDA_*`, `WSLENV`), caracteres inválidos, bytes `\0` y colisiones case-insensitive entre `env` y `secrets` en Windows. Los clientes quedan aislados mediante el servicio de llavero `edda.profile.<id>`. Las configuraciones anteriores sin `[profiles]` ni el antiguo campo `auto_group` deserializan sin fallos (`src/app/profiles.rs:178-184`, `src/config/mod.rs:94-96`).
   - *Defectos:* Error de lint `clippy::manual-is-multiple-of` en `src/ui/settings/profiles.rs:358` (`AUD-003`), falso rechazo case-insensitive cuando `windows.env`/`wsl.env` intenta sobrescribir `common.env` y colisión visual del color `#RRGGBB` con el swatch `0` (`AUD-065`).

2. **Hooks de inicio (`startup`), `EDDA_PROFILE_INIT` y compatibilidad de shells (`src/pty/shell_integration.rs`, `src/pty/spawn.rs`, `src/app/panes.rs`):**
   - *Fortalezas:* Evita inyectar comandos por `stdin` tras el arranque (protegiendo el historial interactivo), elimina `EDDA_PROFILE` y `EDDA_PROFILE_INIT` del entorno padre en `spawn.rs:56-57` y `daemon/server.rs:319-323`, y ajusta `direct_command` en `spawn.rs:322-326` y `daemon_pty.rs:100-101, 117` para que el shell con hook siga siendo interactivo. Bash, Zsh, Fish y PowerShell borran `EDDA_PROFILE_INIT` antes de evaluarlo.
   - *Defectos graves:*
     - **`zsh` (`AUD-014`, reproducido dinámicamente):** `profile_shell` (`src/pty/shell_integration.rs:550-569`) omite la guarda `!= '{escaped_dir}'` de `prepare_zsh_with_orig`, provocando recursión infinita en `.zshenv` si `ZDOTDIR` heredado apunta a `profile-init/.../zsh`, e ignora `ZDOTDIR` definido en `[profiles.<id>.env]`; la rama Bash omite `/etc/bash.bashrc`. Además, `profile_shell` se ubicó tras `mod tests` rompiendo `clippy` (`AUD-003`).
     - **WSL (`AUD-024`, reproducido dinámicamente):** `src/app/panes.rs:205` contiene una comilla doble sobrante (`)" -i`) que produce `bash -c` `rc=2` en el 100% de perfiles WSL con `startup`; además de fallos de precedencia de `cwd` y colocación de `--cd` tras `--` (`AUD-047`).
     - **`cmd.exe` (`AUD-013`, análisis estático):** `src/pty/shell_integration.rs:598-609` pasa `["/K", "%EDDA_PROFILE_INIT%"]` sin limpiar `EDDA_PROFILE_INIT` (fuga hacia procesos hijos) y rompiendo hooks multilínea. En `pwsh` (`589-596`), el orden inverso respecto a Bash/Zsh hace que un hook que redefina `prompt` pise el wrapper `OSC 133`.
     - **Cobertura (`AUD-063`, `AUD-067`):** `profile_shell` y `spawn_configured` se integraron sin ningún test unitario dedicado.

3. **Almacén de credenciales (`keyring`) y editor de perfiles (`src/ui/settings/profiles/{mod,entries,credentials}.rs`, `Cargo.toml`):**
   - *Fortalezas:* `Draft` implementa `std::fmt::Debug` opaco (`"Profile draft"`, `profiles.rs:60-64`), enmascara valores (`"•".repeat(...)`), bloquea `Ctrl/Cmd+C` y `Ctrl/Cmd+X` sobre secretos (`372-374, 394-400`), y `credentials::save` implementa verificación previa y rollback inverso ante fallo de `config.save_to` (`credentials.rs:44-93`).
   - *Defectos:* `keyring = "4.2"` usa feature `v1` (`LazyLock` irreversible + D-Bus `zbus` duplicado, `AUD-046`); todas las llamadas a `keyring::Entry` corren síncronamente en el hilo UI de GPUI (`AUD-027`); `Draft` y `credentials::save` sufren errores de estado (imposible re-añadir clave en `delete_keys`, enlace silencioso a secreto viejo si el campo está vacío, bloqueo ante entradas no-UTF-8, `AUD-028`); el editor oculta `common.cwd`/`startup`/`local.env` y atrapa `Tab` (`AUD-056`), tiene `.unwrap()` encadenados (`AUD-069`), y en arranque CLI con `--profile` sin keyring abre ventana vacía (`AUD-004`).

4. **`BroadcastGuard`, grupos de pestañas, workspaces, CLI, daemon y restauración (`grants.rs`, `tab_groups.rs`, `session_io.rs`, `workspaces.rs`, `main.rs`, `daemon/*`):**
   - *Fortalezas:* `BroadcastGuard` (`src/app/grants.rs:10-36, 226-233`) liga la confirmación en dos pasos (<5 s) al conjunto exacto `(mode, sorted_targets)` y falla cerrado ante paneles nuevos de distinto perfil. Mover pestañas entre grupos conserva íntegro el entorno vivo de la shell (`src/app/profiles.rs:19-49`), y los splits manuales heredan correctamente el perfil del panel origen (`panes.rs:482-486`). `DaemonResp::Attached` y `SavedPaneNode::Leaf`/`SavedTabGroup` usan `#[serde(default)]`, manteniendo retrocompatibilidad; el daemon limpia `EDDA_PROFILE*` y no retiene secretos en memoria (`daemon/server.rs:319-323, 348-351`). `main.rs` valida `--profile` frente a `--workspace`/`--command` y excluye `--profile` de `should_restore`.
   - *Defectos:* Eliminar o renombrar un perfil en `config.toml` deja IDs obsoletos tras `reload_config` y en `session.json`/`reattach`, descartando pestañas completas al restaurar y bloqueando `Split` y *New tab in group* (`AUD-026`, reproducido dinámicamente), además de atascar `Ctrl+Shift+U` (`AUD-025`). La validación de `--profile` en `main.rs` lee dos veces `config.toml` (`AUD-061`), `docs/configuration.md:57` promete precedencia de `cwd` de workspace incumplida en WSL (`AUD-047`), y las nuevas cadenas UI evitaron `UiStrings` (`AUD-068`).

---

## 8. Cobertura exhaustiva por áreas (Áreas 1 a 9)

### 8.1 Área 1: Rendimiento de renderizado
- **Lo que funciona bien (verificado empírica y estáticamente):** El pipeline local de la vista de terminal (`src/ui/terminal_view/{canvas,lines}.rs`) logra `43.2 µs/frame` en `edda bench` (50×160) gracias a `PaneLineCache` (indexado por `snap.generation`, `overlay_hash` y `row_pool`) y a que el filtro de viewport cuesta `22.145 µs/frame` (`B1.4`). En Wayland, GPUI usa `FrameLoop::Parked` para no despertar en reposo.
- **Lo que falla y cobertura:**
  - **En Linux (análisis estático):** X11 mantiene un timer incondicional a 60–144 Hz mientras la ventana es visible (`AUD-007`), `reset_cursor_blink` genera decenas/centenas de timers `calloop` sin cancelación (`AUD-008`), y `Cargo.toml:30` ni siquiera compila el feature `x11` (reproducido dinámicamente en `B3.4`, `AUD-030`). En HiDPI/escalado fraccionario Wayland se trunca `as i32`, en X11 la escala es estática y `sync_key` omite `scale_factor` (`AUD-036`, estático).
  - **Multiplataforma (análisis estático):** `EddaApp::render` es monolítico y reconstruye todo el árbol y la `tab_strip` completa en cada `cx.notify()` incluyendo `schedule_tab_sweep` cada 40 ms y `with_spring` en pestañas fuera de pantalla (`AUD-037`, `AUD-050`); Mission Control carece de caché de `ShapedLine` y desincroniza `refresh_mission_previews` 1 frame (`AUD-029`); `align_to_grid` pisa el `x_offset` de marcas NFD (`AUD-033`).
  - **Limitación gráfica:** No se midieron tiempos reales de frame GPU con Lavapipe/Wayland por ausencia de compositor headless (`weston`/`cage`/`sway`) en el host.

### 8.2 Área 2: CPU y memoria
- **Lo que funciona bien (verificado empíricamente):** En reposo absoluto (`B3`), tanto `edda daemon` (`0.00%` CPU, `8.16 MiB` RSS, `0.90 vcs/s`) como la GUI `ZED_HEADLESS=1` (`0.00%` CPU, `27.10–27.18 MiB` RSS, `4.50 vcs/s`) y la GUI con 100 pestañas inactivas (`0.00%` GUI / `0.10%` daemon en `B4.4`) no hacen polling activo.
- **Lo que falla y cobertura:**
  - **Fugas/retención/agotamiento de recursos (reproducido dinámicamente):** `prune_exited_panes` solo corre en `Render::render`, acumulando pestañas muertas en headless/minimizado hasta agotar `ulimit -n=1024` (`EMFILE` a ~165 tabs en `B5.1`, `AUD-005`). Cada pestaña abierta consume **6 FDs en daemon + 2 FDs y 2 hilos en GUI** (`607 FDs` y `228 hilos` a 100 tabs, `AUD-032`). Tras 100k líneas (`+82.72 MiB`), `CSI 3J` retiene `109.75 MiB` (0 MiB liberados), y tras 500 PTYs el daemon retiene `+21.67 MiB` permanentes (`AUD-031`).
  - **Bloqueos y contención (análisis estático):** `credentials::save` bloquea el hilo principal de GPUI en llamadas `keyring` (`AUD-027`); `grant_owner` crea `sysinfo::System::new()` por cada petición IPC y `ProcessTreeSnapshot::capture()` serializa escaneos globales en un `Mutex` (`AUD-023`); `scan_process_titles` barre todas las pestañas cada 1.5 s (`AUD-037`). En `pty/*`, `Arc`/`Mutex` están bien acotados (espera máxima de lock en 100k load test: `3.01 ms`), pero `Box::leak` sin cota existe en `ATOM_NAME_CACHE` de X11 (`AUD-061`).

### 8.3 Área 3: PTY y emulación de terminal (`rio-vt`)
- **Lo que funciona bien (verificado empíricamente):** Parseo VT a `115.6 MB/s` (`B2.1`), `34.62 MB/s` end-to-end en PTY directo con 100k líneas (`B6.1b`), búsqueda en 100k líneas en `156.68 ms` y filtro incremental en `97.13 µs` (`B1.3`), integridad SHA-256 al 100% en pegados masivos de `100 KB` y `1 MB` por `TAG_DATA` (`B6.3b`), y `84` resizes en `0.441 s` sin errores con salida regulada (`B6.2b`). Todos los 83 tests de `pty::`/`tmux::`/`wsl::`/`ssh_transfer::`/`pane::` pasaron.
- **Lo que falla y cobertura:**
  - **Backpressure/salida masiva (reproducido dinámicamente):** `Outbox::send` del daemon expulsa al cliente GUI con `shutdown(Both)` al saturar `512` chunks (~344 KB–11.3 MB, `AUD-001`).
  - **Unicode/selección/enlaces (análisis estático):** `selection.rs` (`AUD-009`) y `extract::display_width` (`AUD-038`) suman por `char` en vez de clusters grafémicos, rompiendo selección, doble clic, enlaces y búsqueda junto a emojis ZWJ/VS16; `align_to_grid` rompe NFD (`AUD-033`).
  - **Resize, Kitty, portapapeles e IME (análisis estático):** `PtySession::resize` borra destructivamente 2 filas y puede partir `Wide` sin `Spacer` (`AUD-016`); `hold_until` sin tope congela snapshots en resize continuo (`AUD-017`); faltan `EntityInputHandler` / IME / dead keys (`AUD-006`), ajustes Kitty `:3u` y `REPORT_ALTERNATE_KEYS` (`AUD-034`), y soporte no bloqueante/`INCR` en portapapeles Linux (`AUD-010`).
  - **Tmux, post-spawn, caché y `PtyWrite` (análisis estático; `tmux` ausente en el host):** Desincronización de `pending_cmds` en `TmuxPaneWriter` (`AUD-011`), salida prematura de `tmux -CC` por `\x1b\\` dentro de bloques (`AUD-012`), fuga de hijo post-spawn (`AUD-039`), caché obsoleta en `FilterCache` tras `clear_screen` (`AUD-040`), `current_cwd` con PID tras `exited` (`AUD-041`), e inconsistencias menores en `PtyWrite` (`AUD-062`).

### 8.4 Área 4: Daemon y persistencia de sesiones (revisión especial)
- **Lo que funciona bien (verificado empíricamente):** El daemon arranca en `5.6 ms` (`8.16 MiB`), sobrevive a `SIGTERM` de la GUI conservando `20/20` sesiones `detached` (`B7.1`), logra **60/60 ciclos `Attach`/`Detach`** en `1.88 s` sobre salida activa sin perder ni duplicar 1 solo byte (`B7.2`), y limpia su socket con 0 zombies/huérfanos en `edda daemon stop`. Los 24 archivos de Shard 3 y la lógica de `replay` funcionan correctamente en flujo nominal.
- **Lo que falla y cobertura:**
  - **Reproducido dinámicamente:** Corte de GUI por `Outbox` (`AUD-001`); bypass de Secret Shield en `edda ctl read`/`edda mcp` (`AUD-002`); `List` devuelve `attached_clients != 0` en 50/50 barreras de desconexión rápida y `restore_session` lanza `SIGWINCH` intermedio a `100x30` (`AUD-020`); `Ping` devuelve EOF en 2/10 cierres concurrentes abortando `connect_for_spawn` (`AUD-021`); multi-ventana sobrescribe y rompe `edda.sock` (`AUD-022`); y perfiles eliminados desaparecen de `session.json` (`AUD-026`).
  - **Parcialmente reproducido + estático:** Con `persist_sessions = "selected"`, los paneles `keep_alive = false` corren en daemon y sobreviven a `SIGTERM` (reproducido en `ZED_HEADLESS=1`), mientras la carrera asíncrona en `PtySession::drop` durante `cx.quit()` se verificó estáticamente (`AUD-019`, `AUD-015`).
  - **Análisis estático:** Sobrescritura multi-ventana y duplicación de shells en `session.json` (`AUD-018`), `send_daemon_resize` sin `shutdown` tras error parcial (`AUD-043`), permisos/atomicidad/symlinks en directorio/socket del daemon (`AUD-044`), límite de `64 KiB` opaco en `ctl` (`AUD-060`, reproducido) y `SOURCE_DATE_EPOCH`/`ProposeSend`/`edda_manifest`/`edda-arcade` (`AUD-064`).

### 8.5 Área 5: Pestañas, grupos y drag and drop
- **Lo que funciona bien (análisis estático + 20 tests `app::tests`):** `Tab::index_by_id` existe, el drag colapsa grupos limpiamente, mover pestañas entre grupos preserva el entorno vivo del PTY y el árbol `PaneNode` de splits es sólido.
- **Lo que falla (análisis estático en entorno sin compositor GUI):** `reopen_closed_tab` bloquea la pila LIFO si el último perfil desapareció y pierde `wsl_cwd` (`AUD-025`); los grupos mantienen IDs de perfil eliminados tras `reload_config` (`AUD-026`); `ContextMenuTarget::Tab(usize)` usa índice posicional obsoleto al podarse pestañas inactivas (`AUD-048`); arrastrar sobre la cabecera del propio grupo previsualiza movimiento pero hace no-op al soltar (`AUD-049`); y `tab_strip.rs` materializa todas las pestañas fuera de pantalla con 3 `with_spring` + `cx.notify()` cada 40 ms (`AUD-050`).

### 8.6 Área 6: Perfiles, variables y secretos
- **Lo que funciona bien:** Validación estricta de IDs/claves en `src/profiles.rs`, separación por cliente `edda.profile.<id>`, `Debug` opaco, ocultación en clipboard del editor, rollback en `credentials::save`, `BroadcastGuard` en `grants.rs` y limpieza de `EDDA_PROFILE*` en `spawn.rs`/`daemon/server.rs`.
- **Lo que falla:**
  - *Reproducido dinámicamente:* Bypass de Secret Shield en `src/llm.rs:68` (`AUD-002`), ventana vacía en `--profile` sin keyring (`AUD-004`), recursión `.zshenv` en `zsh` (`AUD-014`), error de comilla WSL (`AUD-024`), pérdida de pestañas al restaurar perfiles borrados (`AUD-026`) y fallos de `clippy` (`AUD-003`).
  - *Análisis estático:* Fuga/truncado de `EDDA_PROFILE_INIT` en `cmd.exe` (`AUD-013`), bloqueo síncrono del hilo UI en `credentials::save` (`AUD-027`), máquina de estados de `Draft` (`AUD-028`), precedencia de `cwd` y `--cd` en WSL (`AUD-047`), `keyring v1` (`AUD-046`), ocultamiento de campos heredados/comunes en el editor (`AUD-056`) y aliasing case-insensitive/swatch 0 (`AUD-065`).

### 8.7 Área 7: Interfaz y Design System
- **Lo que funciona bien (análisis estático + 82 tests `theme`/`i18n`/`ui`):** La arquitectura de `ui/ds/{tokens,surface,button,badge,controls,picker,toolbar}.rs` define primitivos limpios, `context_menu` implementa volteo automático en bordes y retardo diagonal de 150 ms, y los 8 temas cubren claro/oscuro con contraste verificado para texto principal.
- **Lo que falla (análisis estático + cálculo WCAG exacto):** Ratios WCAG < 4.5:1 (hasta `2.18:1`) en colores semánticos sobre `panel_hsla`/píldoras en `kanagawa-wave`, `nord`, `rose-pine` y `ghostty` (`AUD-053`); desbordamiento español y falta de backdrop en `card_menu` (`AUD-054`); colisión de `tab_index` y scroll en submenús por teclado (`AUD-055`); editor de perfiles sin navegación `Tab` completa ni edición por clic (`AUD-056`); `quiet_action` pierde tono destructivo/acento en hover y botones ad-hoc fuera del DS (`AUD-057`); `TextInput` sin scroll horizontal al caret, etiquetas sin `.truncate()`, clic derecho atravesando `proposal_bar` (`AUD-058`); etiquetas engañosas de `ControlMaster` y ambigüedad de prefijo en `ssh.rs` (`AUD-059`); y cadenas menores fuera de `UiStrings` / `"paste"` sin traducir (`AUD-068`, `AUD-061`, `AUD-067`).

### 8.8 Área 8: Multiplataforma (Linux, macOS y Windows)
- **Verificado empíricamente en Linux:** `Cargo.toml:30` omite `"x11"` cayendo a `HeadlessConnection` (`AUD-030`), comportamiento daemon/Unix/proc/D-Bus ausente, `/usr/bin/zsh` (`AUD-014`) y sintaxis `bash -n -c` del literal WSL (`AUD-024`).
- **Verificado únicamente por análisis estático:**
  - **Linux X11 / Wayland real:** Polling 60–144 Hz en X11 (`AUD-007`), portapapeles `INCR`/`O_NONBLOCK` (`AUD-010`), ausencia de `InputHandler`/IME (`AUD-006`), HiDPI/fraccionario (`AUD-036`), `.unwrap()`/`panic!()` en `gpui-pre-linux` (`AUD-035`) y `has_child_process` solo en TID principal (`AUD-045`).
  - **macOS:** Guardas ausentes en 4 acciones de `mac_menu.rs` (`AUD-052`), `Option+C/R/T` capturados en overlays (`AUD-051`), `ProcessTreeSnapshot` en `scan_process_titles` (`AUD-023`, `AUD-037`), y rutas NFD en `align_to_grid` (`AUD-033`). Keychain y AppKit no ejecutados.
  - **Windows / ConPTY / WSL:** `cmd.exe` `EDDA_PROFILE_INIT` (`AUD-013`), comilla WSL y precedencia `cwd`/`--cd` (`AUD-024`, `AUD-047`), pérdida de `wsl_cwd` en `reopen_closed_tab` (`AUD-025`), `scp` parpadeando consola sin `CREATE_NO_WINDOW` (`AUD-042`), `send_desktop_notification` no-op (`AUD-045`), `ControlMaster` mostrado en UI Windows (`AUD-059`) y aliasing case-insensitive `common.env`→`windows.env` (`AUD-065`).

### 8.9 Área 9: Calidad del código y arquitectura
- **Lo que funciona bien:** Cero `.unwrap()`/`.expect()` en producción dentro de `src/pty/*` (salvo dos `.expect("checked Some")` validados en `src/tmux/parser.rs:163,174`), escritura atómica de configuraciones/sesiones, uso limpio de `PoisonError::into_inner` y 259 tests unitarios verdes.
- **Lo que falla:** Falla `cargo clippy --all-targets -- -D warnings` (`AUD-003`), múltiples `.unwrap()`/`panic!()` en `patches/gpui-pre-linux` (`AUD-035`) y `.unwrap()` encadenados en `profiles.rs`/`entries.rs` (`AUD-069`), indexado `[idx]` sin `get()` y guardado debounced no serializado en `settings.rs` (`AUD-066`), 74 crates duplicados en `Cargo.lock` con `keyring v1` (`AUD-046`), duplicación de `load_or_create()` en `main.rs` y código muerto `pre_key_char_down` en X11 (`AUD-061`), y brechas críticas de tests unitarios para `profile_shell`, `spawn_configured`, WSL, `reopen_closed_tab` y `tmux` (`AUD-063`, `AUD-067`).

---

## 9. Catálogo completo de hallazgos (`AUD-001` .. `AUD-069`)

Todos los hallazgos siguen la escala `P0`–`P3` y contienen los 13 campos obligatorios exigidos. El mapeo global consolida y renumera sin duplicados todos los hallazgos verificados por los 5 shards, benchmarks y Challenger.

### 9.1 Severidad `P0` (2 hallazgos)

#### `AUD-001` — `edda daemon` desconecta a la GUI bajo ráfagas de salida PTY (`Outbox::send`)
1. **Identificador único:** `AUD-001`
2. **Severidad:** `P0`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/daemon/server.rs:55-95`, `src/daemon/server.rs:365-406`, `src/pty/daemon_pty.rs:322-328`
5. **Descripción:** Bajo una ráfaga intensa de salida PTY (~344 KB en burst rápido o 100,000 líneas ANSI), `edda daemon` cierra abruptamente el socket Unix del cliente conectado (incluida la propia ventana GUI de Edda) y la GUI marca el panel como terminado (`"PTY has exited"`), aunque el shell del usuario sigue vivo y huérfano en `edda daemon`.
6. **Causa raíz:** `Outbox::start()` (`src/daemon/server.rs:61`) crea un `sync_channel::<Outgoing>(512)` acotado por *número de mensajes* (no bytes). Cuando el PTY emite chunks pequeños rápidamente, 512 lecturas (~344 KB observados) llenan la cola antes de que el hilo escritor o el cliente drenen el socket; `Outbox::send` (`src/daemon/server.rs:86-90`) usa `try_send` y al llenarse ejecuta inmediatamente `self.socket.shutdown(Shutdown::Both)` y expulsa al suscriptor. En el cliente, `daemon_pty.rs:322-325` interpreta cualquier error/EOF en `read_frame_into` sin `DaemonResp::Exited` como salida del proceso (`exited_bg.store(true)`).
7. **Pasos de reproducción:**
   - Iniciar Edda con configuración por defecto (`persist_sessions = "selected"`).
   - Ejecutar `python3` imprimiendo 100,000 líneas de 113 bytes (~11.3 MB) en el panel activo.
   - Observar a los 3s `edda daemon ls` y `edda ctl send 1 "echo test\r"`.
8. **Evidencia o mediciones:**
   - En B6.1a: antes del burst `edda daemon ls` muestra `CLIENTS=1 STATUS=attached`; tras el burst muestra `CLIENTS=0 STATUS=detached (3s)` con el shell `PID 89` vivo, mientras `edda ctl send 1` falla con `edda ctl error: pane 1: PTY has exited` y se pierde el marcador final `SENTINEL_100K_COMPLETE`.
   - En reproducer directo (`B6.2a`): tras `344,527`–`398,754` bytes recibidos (`0.042s`), el daemon cierra la conexión (`EOFError` / `BrokenPipeError`) manteniendo `dproc.poll() == None`.
9. **Impacto en el usuario:** Pérdida silenciosa de salida de comandos pesados (`cat`, compilaciones, logs largos), congelamiento aparente de la pestaña como si hubiera muerto y fuga de procesos shell en segundo plano.
10. **Plataformas afectadas:** `Linux`, `macOS` (todos los sistemas Unix que usan `edda daemon`).
11. **Solución recomendada:** (a) Coalescer/acumular bytes pendientes en `Outbox` o usar backpressure con búfer en bytes por suscriptor + timeout en `write_to`, evitando expulsar a clientes activos ante ráfagas cortas; (b) si `daemon_pty` recibe EOF inesperado sin `DaemonResp::Exited`, intentar reattach automático o mostrar estado de desconexión recuperable en lugar de marcar el PTY como `exited`.
12. **Riesgo de la corrección:** `Medio` (requiere cuidar que un cliente realmente muerto no bloquee el hilo lector global del PTY).
13. **Test de regresión recomendado:** Test de integración en `daemon::tests` que emita ≥16 MB en ráfagas de líneas cortas hacia un cliente `DaemonPty` real sin provocar desconexión ni pérdida de bytes.

#### `AUD-002` — Bypass de Secret Shield (`redact_secrets`) en `edda ctl read`, `edda mcp` y copia LLM
1. **Identificador único:** `AUD-002`
2. **Severidad:** `P0`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/llm.rs:66-70` (impacta en `src/app/control_handler.rs:175-179, 212`, `src/app/agent_tools.rs:334`, `src/app/mod.rs:476, 677`, `src/control/mcp.rs:10-19`)
5. **Descripción:** La regla de variables de entorno/configuración en `redact_secrets` deja pasar sin redactar variables reales muy frecuentes con sufijos (`AWS_SECRET_ACCESS_KEY=...`, `SECRET_KEY=...`, `JWT_SECRET_KEY=...`, `PRIVATE_KEY_PEM=...`), valores entrecomillados con espacios (`DB_PASSWORD="my secret phrase"`) y secretos cortos (`< 8` caracteres) en `edda ctl read`, `edda mcp` (`tieline_read`), `edda ctl wait` y copia LLM.
6. **Causa raíz:** En `src/llm.rs:68`, la expresión regular `r#"(?i)(\b[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)\b\s*[:=]\s*["']?)[^\s"';]{8,}"#` coloca `\b` inmediatamente después de `(?:API_KEY|SECRET|...)`. Si el nombre continúa tras `SECRET` o `PRIVATE_KEY` (`_ACCESS_KEY`, `_KEY`, `_PEM`), `\b` falla y toda la regla se salta. Además, `[^\s"';]{8,}` exige ≥8 caracteres y se detiene en el primer espacio.
7. **Pasos de reproducción:**
   - Imprimir en un panel `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, `SECRET_KEY=supersecretvalue123`, `JWT_SECRET_KEY=myjwtsecretkey123` y `DB_PASSWORD="my secret phrase"`.
   - Leer el panel con `./target/release/edda ctl read 3` o mediante `edda mcp` (`tools/call` -> `tieline_read`).
8. **Evidencia o mediciones:** Reproducción end-to-end en sandbox (`CR-01`) con `ZED_HEADLESS=1`: tanto `edda ctl read 3` como `edda mcp` (`tieline_read`, reportando `"redacted_secrets": 2` sobre `API_KEY`) devuelven íntegros y sin redactar `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, `SECRET_KEY=supersecretvalue123`, `JWT_SECRET_KEY=myjwtsecretkey123` y `DB_PASSWORD="my secret phrase"`.
9. **Impacto en el usuario:** Exposición directa de credenciales reales (claves AWS, `SECRET_KEY`, JWT, contraseñas) hacia agentes IA vía MCP (`mcp_authorize` exige redacción obligatoria), IPC local y portapapeles LLM.
10. **Plataformas afectadas:** `Todas` (`Linux`, `macOS`, `Windows`).
11. **Solución recomendada:** Permitir sufijos `[A-Z0-9_]*\b` tras la palabra clave (`(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\b`), contemplar valores entrecomillados (`"[^"\r\n]+"` / `'[^'\r\n]+'`) con longitud mínima menor (p. ej. `{4,}`), y cubrir bloques PEM (`-----BEGIN [A-Z ]*PRIVATE KEY-----`).
12. **Riesgo de la corrección:** `Bajo` (mantener idempotencia con `[REDACTED`).
13. **Test de regresión recomendado:** Ampliar `src/llm.rs::tests::redacts_api_keys_urls_and_env_secrets` con `AWS_SECRET_ACCESS_KEY=...`, `SECRET_KEY=...`, `JWT_SECRET_KEY=...`, `DB_PASSWORD="my secret phrase"` y `PASSWORD=hunter2`.

---

### 9.2 Severidad `P1` (27 hallazgos)

#### `AUD-003` — `cargo clippy --all-targets -- -D warnings` falla en código introducido en `396744f`
1. **Identificador único:** `AUD-003`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/ui/settings/profiles.rs:358` y `src/pty/shell_integration.rs:362, 533`
5. **Descripción:** El comando canónico de CI `cargo clippy --all-targets -- -D warnings` falla con `exit 101` debido a dos errores de lint introducidos en el commit `396744f` bajo `rustc 1.100.0`.
6. **Causa raíz:** En `src/ui/settings/profiles.rs:358` se escribe `(index - HOOK) % 2 == 0` (`clippy::manual-is-multiple-of`), y en `src/pty/shell_integration.rs:533` se definió `pub(crate) fn profile_shell(...)` después de `mod tests` (`src/pty/shell_integration.rs:362`, `clippy::items-after-test-module`).
7. **Pasos de reproducción:** Ejecutar `cargo clippy --all-targets -- -D warnings` en el entorno aislado con `rustc 1.100.0`.
8. **Evidencia o mediciones:** `B1.1`: `CLIPPY_EXIT=101` (`real=30.735s`), errores exactos `error: manual implementation of .is_multiple_of() --> src/ui/settings/profiles.rs:358:50` y `error: items after a test module --> src/pty/shell_integration.rs:362:1` / `533:1`.
9. **Impacto en el usuario:** Bloquea el pipeline de calidad/CI en toolchains Rust 1.100+ donde `-D warnings` es obligatorio.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Sustituir `(index - HOOK) % 2 == 0` por `(index - HOOK).is_multiple_of(2)` y mover `profile_shell` antes de `#[cfg(test)] mod tests`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Mantener `cargo clippy --all-targets -- -D warnings` como gate obligatorio en CI.

#### `AUD-004` — `edda --profile <id>` con `secrets` y keyring inaccesible abre ventana vacía (`0` pestañas) sin error en `stderr`
1. **Identificador único:** `AUD-004`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/app/mod.rs:290-304`, `src/app/profiles.rs:85-106`, `src/app/panes.rs:157-180`
5. **Descripción:** Al iniciar Edda con `--profile <id>` donde el perfil declara `secrets = [...]` y el almacén de credenciales (D-Bus Secret Service / keyring) no está disponible o falla, Edda abre una ventana vacía con cero pestañas (`panes: []`) y sin emitir ningún error en `stderr`.
6. **Causa raíz:** En `src/app/mod.rs:290-292`, `app.spawn_profile_tab(id, &start_dir, None, cx)` retorna `false` cuando `spawn_configured` falla en `p.launch(id, &default)?` (`src/app/panes.rs:179`), pero `EddaApp::new` descarta el booleano y fija `launched = true` incondicionalmente, saltándose el fallback `if !launched { app.spawn_tab_with_command(...); }` (`src/app/mod.rs:298-304`).
7. **Pasos de reproducción:** Configurar `[profiles.audit_sec]` con `secrets = ["EDDA_AUDIT_DUMMY_SECRET"]`, exportar `DBUS_SESSION_BUS_ADDRESS="unix:path=$ISO/runtime/disabled-dbus"` y ejecutar `ZED_HEADLESS=1 ./target/release/edda --profile audit_sec`.
8. **Evidencia o mediciones:** `B8.1`: `startup_ms=386`, `alive=yes`, `prof.log` (`0` bytes en stderr), `./target/release/edda ctl list` -> `{"panes": [], "private_panes": 0}` y `edda ctl send 1` -> `edda ctl error: pane 1 not found`.
9. **Impacto en el usuario:** En entornos SSH/headless, contenedores, sesiones sin keyring o tras fallo del Secret Service, `edda --profile <id>` abre una ventana inutilizable sin terminal.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Asignar `launched = app.spawn_profile_tab(...)` en `src/app/mod.rs:291` (y registrar el error en `stderr` junto al toast cuando falle el arranque CLI).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test que simule fallo en `spawn_profile_tab` durante `EddaApp::new` verificando que `tabs` no queda vacío y el error es observable.

#### `AUD-005` — `prune_exited_panes` acoplado a `Render::render()`, acumulando pestañas cerradas hasta `EMFILE`
1. **Identificador único:** `AUD-005`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/app/render.rs:30`, `src/app/panes.rs:522-534`
5. **Descripción:** El cierre automático de paneles/pestañas al terminar el shell (`close_on_exit = true`) se ejecuta únicamente en `Render::render()`, por lo que cuando la ventana no renderiza (minimizada, oculta en otro workspace o `ZED_HEADLESS=1`), los paneles terminados nunca se podan ni liberan sus FDs/hilos/buffers hasta agotar los descriptores (`EMFILE`).
6. **Causa raíz:** `self.prune_exited_panes(window, cx)` solo se invoca en `src/app/render.rs:30` dentro del trait `Render`, sin dispararse en el bucle de eventos PTY / `wake_rx` en `src/app/mod.rs` o `src/app/layout.rs`.
7. **Pasos de reproducción:** Iniciar `ZED_HEADLESS=1 ./target/release/edda` con `[window] close_on_exit = true` y `[control] enabled = true`; lanzar pestañas con `edda ctl tab --cmd "exit"` o en lotes de 50 (`B5.1`).
8. **Evidencia o mediciones:** Tras 2s de `edda ctl tab --cmd "exit"`, `edda ctl list` mantiene `pane_id: 3` vivo (`2` pestañas). En `B5.1`, las 50 pestañas quedan retenidas en `panes=51` y al llegar al lote 4 (~165 tabs) `edda daemon` supera `ulimit -n=1024` y falla con `edda ctl error: failed to spawn PTY`.
9. **Impacto en el usuario:** En uso prolongado con ventanas minimizadas o en segundo plano, las pestañas ya finalizadas retienen FDs, hilos y memoria de scrollback hasta volver a enfocar la ventana, pudiendo causar `EMFILE`.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Disparar la poda de paneles terminados desde la notificación de `exited` en el bucle de `wake_rx` en `src/app/mod.rs` (liberando entidades `PtySession` aunque `Render::render()` no se ejecute).
12. **Riesgo de la corrección:** `Bajo`–`Medio` (manejar acceso a `Window` vía `window.defer` / `update_window` o limpiar `PtySession` inmediatamente).
13. **Test de regresión recomendado:** Test headless que marque `is_exited() == true` sin invocar `Render::render()` y verifique la liberación de `panes` y recursos.

#### `AUD-006` — Sin `InputHandler` registrado en GPUI (deshabilita `zwp_text_input_v3` en Wayland y descarta commits XIM/dead-keys en Linux)
1. **Identificador único:** `AUD-006`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `patches/gpui-pre-linux/src/linux/wayland/window.rs:1082-1106, 1505-1530`; `patches/gpui-pre-linux/src/linux/wayland/client.rs:2194-2208, 2302-2358`; `patches/gpui-pre-linux/src/linux/x11/client.rs:1190-1201, 1563-1573`; `patches/gpui-pre-linux/src/linux/x11/window.rs:1246-1270` (`src/ui/terminal_view/pane.rs`, `src/app/render.rs`, `src/app/shortcuts.rs`)
5. **Descripción:** Edda nunca registra ningún `PlatformInputHandler` / `EntityInputHandler` para los paneles del terminal. En Linux Wayland esto deshabilita `zwp_text_input_v3` en cada frame y descarta commits IME multi-byte; en Linux X11 con XIM activo (IBus/Fcitx/Compose) descarta todos los `XimCommitEvent`; y al cancelar teclas muertas (`Status::Cancelled`), el carácter pendiente enviado vía `ImeInput::InsertText` se pierde.
6. **Causa raíz:** `WaylandWindowStatePtr::update_ime_enabled()` (`wayland/window.rs:1082-1106`) comprueba `state.input_handler` al final de cada `frame()` y, al ser `None`, llama a `client.disable_ime()`. `ZwpTextInputV3::CommitString` (`wayland/client.rs:2312-2324`) solo emite `KeyDown` si `commit_text.len() == 1`; texto multi-byte pasa por `window.handle_ime(ImeInput::InsertText(...))`, que no hace nada sin `input_handler`. Lo mismo ocurre en `X11WindowStatePtr::handle_ime_commit` (`x11/window.rs:1246-1257`) y en `xkb::compose` (`Status::Cancelled`).
7. **Pasos de reproducción:** Abrir Edda bajo Wayland o X11 con IBus/Fcitx5 e intentar escribir texto CJK o pulsar `dead_acute` seguido de `x` (`Status::Cancelled`).
8. **Evidencia o mediciones:** Búsqueda exhaustiva en `src/` de `InputHandler`, `input_handler`, `EntityInputHandler`, `ElementInputHandler` e `ime_candidate` devuelve 0 coincidencias; inspección directa de `wayland/window.rs:1088-1105`, `wayland/client.rs:2308-2325` y `x11/window.rs:1246-1257`.
9. **Impacto en el usuario:** Imposibilidad total de usar IME (japonés, chino, coreano, IBus/Fcitx5) en Wayland, pérdida de entrada bajo XIM en X11 y pérdida del carácter inicial al cancelar teclas muertas.
10. **Plataformas afectadas:** `Linux` (Wayland y X11); ausencia análoga de `EntityInputHandler` en `macOS`/`Windows`.
11. **Solución recomendada:** Registrar un `EntityInputHandler` en el panel terminal (`src/ui/terminal_view/pane.rs` + `src/app/shortcuts.rs`) exponiendo `bounds_for_range` en la celda del cursor e implementando `replace_text_in_range` y `replace_and_mark_text_in_range`.
12. **Riesgo de la corrección:** `Medio` (coordinar atajos de `EddaApp` con `InputHandler` sin duplicar commits ASCII de 1 byte en `wayland/client.rs:2312`).
13. **Test de regresión recomendado:** Test que verifique el registro de `InputHandler` al enfocar `TerminalView`, escritura UTF-8 vía `replace_text_in_range(None, "日本語")` y posición de `ime_candidate_bounds()`.

#### `AUD-007` — Timer periódico incondicional de refresco 60–144 Hz en reposo en X11
1. **Identificador único:** `AUD-007`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `patches/gpui-pre-linux/src/linux/x11/client.rs:1975-2094`
5. **Descripción:** En X11, mientras una ventana esté visible (`is_mapped && !FULLY_OBSCURED`), `X11ClientState::start_refresh_loop` ejecuta un temporizador periódico incondicional a la frecuencia del monitor (60–144+ Hz) de forma indefinida, despertando el bucle principal aunque la terminal esté en reposo absoluto.
6. **Causa raíz:** `update_refresh_loop` (`x11/client.rs:1975-2053`) entra en `RefreshState::PeriodicRefresh` en cuanto la ventana es visible y llama a `start_refresh_loop` (`2056-2094`), que invoca `window.refresh(...)` y `process_x11_events` cada `refresh_rate` (`16.6 ms` / `6.9 ms`) sin esperar invalidación (a diferencia de `FrameLoop::Parked` en `wayland/window.rs:1024`). Tras suspensiones, `while instant < now { instant += refresh_rate; }` (`2087-2089`) itera síncronamente.
7. **Pasos de reproducción:** Ejecutar Edda compilado con `x11` bajo sesión X11 en reposo absoluto con `cursor_blink = "off"` y medir wakeups por segundo.
8. **Evidencia o mediciones:** Lectura directa de `patches/gpui-pre-linux/src/linux/x11/client.rs:2056-2094` frente a `wayland/window.rs:983-1075`.
9. **Impacto en el usuario:** Consumo continuo de CPU y 60–144 wakeups/s por ventana en reposo bajo X11, reduciendo autonomía de batería.
10. **Plataformas afectadas:** `Linux (X11)`
11. **Solución recomendada:** Introducir una máquina `FrameLoop` equivalente a Wayland en `x11/window.rs` / `x11/client.rs` para disparar refrescos solo bajo `schedule_frame()` / `Expose`, aparcando el bucle en reposo; sustituir el `while instant < now` por cálculo aritmético directo.
12. **Riesgo de la corrección:** `Medio` (asegurar que `Expose` y animaciones GPUI sigan disparando `schedule_frame()`).
13. **Test de regresión recomendado:** Prueba bajo Xvfb midiendo `voluntary_ctxt_switches` durante 5 s en reposo con `cursor_blink = "off"` verificando ausencia de polling a 60 Hz.

#### `AUD-008` — `reset_cursor_blink` crea timers `calloop` sin cancelación por cada tecla o snapshot
1. **Identificador único:** `AUD-008`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/hover.rs:189-235`; `src/app/layout.rs:390-397`; `src/app/shortcuts.rs:504`; `patches/gpui-pre-linux/src/linux/dispatcher.rs:54-95, 135-142`
5. **Descripción:** Cada pulsación de tecla y cada snapshot publicado donde cambie el cursor destruye `cursor_blink_task = None` y crea un nuevo `Task` con `cx.background_executor().timer(interval)`. En Linux, cada llamada a `timer()` inserta en el hilo `Timer` de `LinuxDispatcher` una fuente `calloop::timer::Timer` sin cancelación hasta expirar a los `530 ms`.
6. **Causa raíz:** `EddaApp::reset_cursor_blink` (`hover.rs:225-235`) hace `self.cursor_blink_task = None` y llama a `ensure_cursor_blink_task` (`189-223`), lanzando siempre un nuevo `timer(interval).await`. `handle_key_down` (`shortcuts.rs:504`) y `publish_ready_snapshots` (`layout.rs:394-396`) invocan `reset_cursor_blink` hasta ~250 veces/s bajo `COALESCE_TICK_MS` (`4 ms`), y `LinuxDispatcher::dispatch_after` (`dispatcher.rs:73-88`) registra timers huérfanos no cancelables.
7. **Pasos de reproducción:** Con `cursor_blink = "auto"` / `"on"`, ejecutar `seq 1 100000` o teclear rápido: `publish_ready_snapshots` genera cientos de timers `calloop` huérfanos por segundo.
8. **Evidencia o mediciones:** Traza exacta `src/app/layout.rs:394-396` -> `src/app/hover.rs:225-235` -> `204-205` -> `patches/gpui-pre-linux/src/linux/dispatcher.rs:73-88, 135-142`.
9. **Impacto en el usuario:** Acumulación transitoria de decenas/centenas de timers `calloop` muertos durante salida continua o tecleo rápido y ráfagas de wakeups 530 ms después.
10. **Plataformas afectadas:** `Todas` (mayor impacto en `Linux` por ausencia de cancelación en `calloop::timer::Timer`).
11. **Solución recomendada:** Mantener un único `cursor_blink_task` vivo con `cursor_blink_deadline: Instant`; `reset_cursor_blink` solo actualiza el `Instant` y `cursor_blink_on = true` sin destruir ni relanzar la tarea.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario verificando que llamadas repetidas a `reset_cursor_blink` no crean nuevas tareas mientras `cursor_blink_task` está activa y posponen el parpadeo hasta `interval`.

#### `AUD-009` — `selection.rs` calcula columnas por `char` en vez de clusters grafémicos y omite inicio en 2ª celda ancha
1. **Identificador único:** `AUD-009`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/selection.rs:59-134`; `src/ui/terminal_view/pane.rs:192-225`
5. **Descripción:** `TextSelection::extract_text` y `word_bounds_at` calculan columnas iterando `char` a `char` (`UnicodeWidthChar`), en lugar de clusters grafémicos (`graphemes(true)`) con `UnicodeWidthStr`, como hacen `lines.rs` y `canvas.rs`. Además, iniciar un arrastre en la segunda mitad de un carácter de doble ancho omite dicho carácter de la selección.
6. **Causa raíz:** `src/ui/terminal_view/lines.rs:120-128` y `canvas.rs:304-313` usan `span.text.graphemes(true)` y `UnicodeWidthStr::width` (`"👨‍💻"` = 2 cols), pero `selection.rs:85-99, 112-116` itera por `char` (`"👨‍💻"` = 4 cols, `"👍🏽"` = 4 cols, `"❤️"` = 1 col), provocando un desfase acumulado de columnas entre lo pintado y lo copiado. Asimismo, `pane.rs:215-225` fija `anchor = (row, 1)` en la 2ª celda de `"中"` y `col >= sc` (`selection.rs:93`) excluye `"中"`.
7. **Pasos de reproducción:** Imprimir `echo "👨‍💻 hello world"` o `echo "❤️ test"` y seleccionar `"hello"` o hacer doble clic: el texto copiado está desplazado 2 columnas (o 1 tras `❤️`).
8. **Evidencia o mediciones:** Comparación directa de `src/selection.rs:85-99, 112-116` frente a `src/ui/terminal_view/lines.rs:120-128` y `src/ui/terminal_view/canvas.rs:304-313, 972-981`.
9. **Impacto en el usuario:** Al copiar o hacer doble clic en líneas con emojis ZWJ, modificadores de piel o VS16 (prompts, `claude`, `codex`, `git`), el texto copiado no coincide con lo resaltado.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Unificar `extract_text` y `word_bounds_at` sobre `span.text.graphemes(true)` + `cluster.width()`, e incluir caracteres anchos cuyo rango `[col, col + w)` intersecte `[sc, ec)`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests en `src/selection.rs` con `"👨‍💻 abc"`, `"👍🏽 abc"`, `"❤️ abc"` e inicio de selección en 2ª celda de `"中"`.

#### `AUD-010` — Portapapeles Linux bloqueante en hilo UI, sin `O_NONBLOCK` en `wayland::send_bytes`, sin límite y `10ms` `INCR` en X11
1. **Identificador único:** `AUD-010`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `patches/gpui-pre-linux/src/linux/wayland/clipboard.rs:17-23, 79-118, 177-256`; `patches/gpui-pre-linux/src/linux/platform.rs:1332-1370`; `patches/gpui-pre-linux/src/linux/x11/clipboard.rs:104-105, 376-467, 622-669`
5. **Descripción:** En Wayland, `read()`/`read_primary()` lee síncronamente en el hilo UI hasta 4 s sin tope de tamaño de buffer, omite `"text/plain"`, y `Clipboard::send_bytes` escribe en el pipe receptor **sin `O_NONBLOCK`** (bloqueando la UI si se copia >64 KiB a un cliente lento). En X11, `read_single` hace polling con `sleep(1ms)` hasta 4 s y fija `SHORT_TIMEOUT_DUR = 10ms` para transferencias `INCR`, haciendo fallar pegados masivos (>256 KB).
6. **Causa raíz:** `wayland/clipboard.rs:229-256` registra `File::from(fd)` en `calloop` esperando `WouldBlock` sin haber llamado `fcntl(..., O_NONBLOCK)`; `read_fd_with_timeout` carece de cota; y `x11/clipboard.rs:105, 435, 665` aplica `SHORT_TIMEOUT_DUR = 10ms` entre eventos `PropertyNotify` de `INCR`.
7. **Pasos de reproducción:** En X11, pegar ≥512 KB vía `INCR` desde un emisor con >10 ms entre fragmentos -> falla silenciosamente; en Wayland, copiar >128 KB hacia un lector que no drena el pipe o pegar de un cliente colgado -> congela la UI hasta 4 s.
8. **Evidencia o mediciones:** Lectura directa de `wayland/clipboard.rs:22, 79-118, 207, 229-256`, `platform.rs:1333-1370` y `x11/clipboard.rs:104-105, 409-436, 665`.
9. **Impacto en el usuario:** Congelaciones de la interfaz hasta 4 s al copiar/pegar en Wayland, consumo sin cota en pegados gigantes y fallos silenciosos en pegados masivos (`INCR`) en X11.
10. **Plataformas afectadas:** `Linux` (Wayland y X11).
11. **Solución recomendada:** Configurar `O_NONBLOCK` en `fd` en `wayland/clipboard.rs:229`; establecer límite máximo en `read_fd_with_timeout` / caché y añadir `"text/plain"`; en `x11/clipboard.rs`, subir `SHORT_TIMEOUT_DUR` para `INCR` (p. ej. 1,000 ms) y usar `poll` en vez de `sleep(1ms)`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test de envío no bloqueante >256 KiB con lector lento en `wayland/clipboard.rs` y simulación `INCR` con pausas de 50 ms en `x11/clipboard.rs`.

#### `AUD-011` — `TmuxPaneWriter::write` desincroniza `gw.pending_cmds` en `tmux -CC`
1. **Identificador único:** `AUD-011`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/tmux/mod.rs:54-90`, `src/app/tmux_gateway.rs:31-38, 157-225`
5. **Descripción:** `TmuxPaneWriter::write` envía comandos `send-keys -H -t %{tmux_pane_id} ...\n` directamente al escritor del gateway `tmux -CC` sin registrar entrada en `gw.pending_cmds`. Como `tmux -CC` emite un `%begin ... %end` por cada comando, las respuestas vacías de `send-keys` consumen entradas de `ListWindows`/`CapturePane` en `gw.pending_cmds.pop_front()`, desincronizando el estado.
6. **Causa raíz:** Desacoplamiento entre `TmuxPaneWriter` (hilo `edda-pty-writer`) y la cola FIFO implícita `gw.pending_cmds` en `TmuxGatewayState`, asumiendo que solo `EddaApp::send_tmux_cmd` genera `TmuxEvent::Response`.
7. **Pasos de reproducción:** Conectar `tmux -CC`, abrir/dividir paneles (encola `ListWindows`/`CapturePane`) mientras se teclea o pega texto en un panel virtual `tmux`.
8. **Evidencia o mediciones:** `src/tmux/mod.rs:73-80` escribe `encode_tmux_send_keys` directo en `gateway_writer` (pegados de `N` bytes producen `ceil(N/96)` respuestas sin emparejar); `src/app/tmux_gateway.rs:157-169` ejecuta `gw.pending_cmds.pop_front()` en cada `TmuxEvent::Response`.
9. **Impacto en el usuario:** Pérdida de sincronización de ventanas/layouts (`list-windows` vacío) o contenido inicial vacío en nuevos paneles (`capture-pane`) durante tecleo o pegado en `tmux -CC`.
10. **Plataformas afectadas:** `Todas` (al conectar a `tmux -CC` local o remoto).
11. **Solución recomendada:** Contabilizar/emparejar explícitamente los comandos enviados desde `TmuxPaneWriter` (p. ej. cola o contador compartido para descartar exactamente sus respuestas `send-keys`, o canal único de comandos `tmux` con token/cmd_num).
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test en `tmux_gateway` intercalando `TmuxPaneWriter::write` con `ListWindows` y respuestas `send-keys` previas comprobando que la lista de ventanas se aplica íntegra.

#### `AUD-012` — `TmuxControlParser` sale de modo control ante `\x1b\\` dentro de bloques `%begin ... %end`
1. **Identificador único:** `AUD-012`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático + cargo test)` *(no reproducible end-to-end por ausencia de `tmux` en el host; validados tests de `tmux::parser`)*
4. **Archivo y líneas exactas:** `src/tmux/parser.rs:127-142, 159-186` y `src/app/tmux_gateway.rs:378`
5. **Descripción:** Al detectar el terminador ST (`\x1b\\`) en `TmuxControlParser::feed` (línea 128), el parser cierra el modo control (`self.in_control_mode = false`) incluso dentro de un bloque `%begin ... %end` (`self.in_block.is_some()`). Como `capture-pane -p -e` (`tmux_gateway.rs:378`) captura secuencias OSC terminadas en ST (p. ej. hipervínculos OSC 8 de `tmux 3.4+`), aborta toda la sesión `tmux -CC`.
6. **Causa raíz:** La condición `b == b'\\' && self.line_buf.last() == Some(&0x1b)` se evalúa antes de comprobar `self.in_block.is_some()`.
7. **Pasos de reproducción:** Adjuntarse con `tmux -CC` a un panel `tmux 3.4+` que contenga `\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\`; al ejecutar `capture-pane -p -e`, `TmuxControlParser::feed` cierra `in_control_mode` y dispara `teardown_tmux_gateway`.
8. **Evidencia o mediciones:** Lectura directa de `src/tmux/parser.rs:128-141` frente a líneas 156–158; validados los 2 tests existentes de `tmux::parser` en `CR-05` (`which tmux` -> `rc=1`).
9. **Impacto en el usuario:** Desconexión súbita de toda la sesión `tmux -CC` al abrir o capturar un panel con enlaces OSC 8 o secuencias terminadas en ST.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Ignorar el cierre DCS `\x1b\\` cuando `self.in_block.is_some()`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `src/tmux/parser.rs` alimentando `%begin 1 1 0\r\n\x1b]8;;https://edda.dev\x1b\\link\x1b]8;;\x1b\\\r\n%end 1 1 0\r\n` y verificando `parser.is_active() == true`.

#### `AUD-013` — `profile_shell` para `cmd.exe` filtra `EDDA_PROFILE_INIT` y rompe hooks multilínea
1. **Identificador único:** `AUD-013`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/shell_integration.rs:598-609`
5. **Descripción:** En `profile_shell` (añadido en `396744f`), la rama `cmd` / `cmd.exe` lanza `["/K", "%EDDA_PROFILE_INIT%"]` sin limpiar `EDDA_PROFILE_INIT` del entorno y pasando el script completo en un solo `/K`. Esto filtra `EDDA_PROFILE_INIT` a todos los procesos hijos y rompe/trunca hooks multilínea.
6. **Causa raíz:** A diferencia de `bash`/`zsh`/`fish`/`pwsh`, la rama `cmd.exe` delegó en `%EDDA_PROFILE_INIT%` sin archivo `.cmd` auxiliar ni `set "EDDA_PROFILE_INIT="`.
7. **Pasos de reproducción:** Configurar en Windows un perfil con `windows.shell = "cmd.exe"` y `startup = "echo line1\necho line2"`, abrirlo y ejecutar `set EDDA_PROFILE_INIT`.
8. **Evidencia o mediciones:** `src/pty/shell_integration.rs:608`: `plan.args = vec!["/K".into(), "%EDDA_PROFILE_INIT%".into()];` frente a las líneas `544`, `587` y `589`.
9. **Impacto en el usuario:** Fuga del hook de inicio al entorno de `cmd.exe` y subprocesos, e incapacidad de usar hooks multilínea en `cmd.exe`.
10. **Plataformas afectadas:** `Windows` (`cmd.exe` / ConPTY).
11. **Solución recomendada:** Generar/invocar un `.cmd` auxiliar en `cache_dir/profile-init/.../cmd/init.cmd` (o limpiar `set "EDDA_PROFILE_INIT="` tras volcar/ejecutar el payload antes del prompt interactivo).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario para `profile_shell("cmd.exe", false)` verificando limpieza de `EDDA_PROFILE_INIT` y smoke test en Windows con hook multilínea.

#### `AUD-014` — `profile_shell` para `zsh` entra en recursión infinita en `.zshenv` cuando `ZDOTDIR` apunta a `profile-init/.../zsh`
1. **Identificador único:** `AUD-014`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/pty/shell_integration.rs:550-569` (y `src/app/panes.rs:219-224`)
5. **Descripción:** En `profile_shell` (`396744f`), la rama `ShellKind::Zsh` genera `.zshenv` sin comprobar si `ZDOTDIR` heredado ya coincide con `dir` (`cache_dir/profile-init/.../zsh`), entrando en recursión infinita sobre sí mismo. Adicionalmente, `profile_shell` ignora un `ZDOTDIR` definido en `[profiles.<id>.env]` (pisado luego en `panes.rs:223`), y la rama `Bash` (línea 568) omite `/etc/bash.bashrc`.
6. **Causa raíz:** Al escribir `profile_shell` no se reutilizó la guarda `!= '{escaped_dir}'` ni la exclusión de `EDDA_ORIG_ZDOTDIR` cuando `orig == dir` de `prepare_zsh_with_orig` (`shell_integration.rs:116, 125, 139`).
7. **Pasos de reproducción:** Lanzar `./target/release/edda --profile ztest` (con `shell = "/usr/bin/zsh"` y `startup`) heredando `ZDOTDIR=$XDG_CACHE_HOME/edda/profile-init/plain/zsh`, o ejecutar `/usr/bin/zsh` directamente con `ZDOTDIR` y `EDDA_ORIG_ZDOTDIR` apuntando a ese directorio.
8. **Evidencia o mediciones:** Reproducido tanto end-to-end vía `ZED_HEADLESS=1 ./target/release/edda --profile ztest` (`edda ctl read`: `/tmp/edda-audit.131wcsr0/cache/edda/profile-init/plain/zsh/.zshenv:1: job table full or recursion limit exceeded`) como directamente con `/usr/bin/zsh` (`CR-05`).
9. **Impacto en el usuario:** Arranque roto de `zsh` con error de recursión cuando `ZDOTDIR` coincide con `profile-init/.../zsh`, y pérdida silenciosa de `ZDOTDIR` configurado en `[profiles.<id>.env]`.
10. **Plataformas afectadas:** `Linux`, `macOS`, `Windows (WSL)`.
11. **Solución recomendada:** Aplicar en `profile_shell` las mismas guardas `!= '{escaped_dir}'` y `Path::new(orig) != dir` de `prepare_zsh_with_orig`, respetar `ZDOTDIR` del mapa `env` del perfil y añadir `/etc/bash.bashrc` en Bash.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario sobre `profile_shell("zsh", ...)` con `ZDOTDIR` preapuntando a `profile-init/.../zsh` + prueba de ejecución real en `zsh`.

#### `AUD-015` — `PtySession::drop` pierde `Kill`/`Detach` si `PtyWriter` falló o está bloqueado en `write_all`
1. **Identificador único:** `AUD-015`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/session.rs:110-123` y `src/pty/writer.rs:125-136, 174-177`
5. **Descripción:** Al destruir un `PtySession` respaldado por `edda daemon` (`Drop`), el envío de `ClientReq::Kill` o `ClientReq::Detach` se delega a `self.writer.control(...)`. Si el hilo `edda-pty-writer` terminó por un error de escritura previo (`writer.rs:130`, `break;`) o está bloqueado en `sink.write_all(&bytes)` ante un lector lento/pausado, `control(...)` descarta el closure silenciosamente o queda atascado y el `Kill` nunca llega al daemon.
6. **Causa raíz:** Reutilizar la FIFO secuencial de datos `PtyWriter` (que muere ante el primer error o se bloquea en `write_all`) para señales críticas del ciclo de vida en `Drop` (`let _ = self.tx.send(...)` ignorando `SendError`).
7. **Pasos de reproducción:** Abrir una pestaña persistente en `edda daemon`, provocar un error en `DaemonPtyWriter` (o pausar lector con `SIGSTOP` y pegar >64 KiB) y cerrar la pestaña (`detach == false`).
8. **Evidencia o mediciones:** Lectura directa de `src/pty/writer.rs:125-130, 175-177` y `src/pty/session.rs:114-122`.
9. **Impacto en el usuario:** Al cerrar una pestaña tras un fallo o bloqueo de escritura, la sesión del daemon sobrevive como huérfana consumiendo recursos en segundo plano.
10. **Plataformas afectadas:** `Linux`, `macOS` (`#[cfg(unix)]`).
11. **Solución recomendada:** Hacer que `PtyWriter::control` devuelva `Result` y, si falla o en caso de `Kill` con escritor bloqueado (`try_lock` fallido), enviar `ClientReq::Kill { id }` mediante una conexión de control directa con timeout corto.
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test que fuerce `writer.failed == true` (`BrokenPipe` en sink) y verifique que al dropear `PtySession` con `detach = false`, el daemon recibe `Kill`.

#### `AUD-016` — `PtySession::resize` borra destructivamente 2 filas sobre el cursor y puede partir caracteres anchos
1. **Identificador único:** `AUD-016`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/session.rs:377-396`
5. **Descripción:** Al estrechar el terminal (`cols < old_cols`) fuera de `ALT_SCREEN` y cuando `!self.has_running_job_cached()`, `PtySession::resize` sobreescribe manualmente todas las celdas `new_cols..len` de las filas `(cursor_row - 1)..=cursor_row` antes de `guard.resize(...)`. Esto trunca irreversiblemente salida previa en `cursor_row - 1`, puede partir un carácter ancho (`Wide` sin su `Spacer`) en `new_cols - 1..new_cols` y afecta a programas recién lanzados dentro de la caché de `150 ms` (`CHILD_CHECK_CACHE_MS`).
6. **Causa raíz:** Heurística ad-hoc para evitar reflow de `RPROMPT` aplicada indiscriminadamente sobre dos filas sin consultar marcadores `SemanticPrompt`, sin verificar `row[Column(new_cols)].is_spacer()` y confiando en una caché de `150 ms`.
7. **Pasos de reproducción:** Imprimir una línea de 100 caracteres en un shell en reposo (o un carácter CJK en cols `79..80` a 80 cols) y encoger la ventana a 79 o 60 cols.
8. **Evidencia o mediciones:** `src/pty/session.rs:384-396` frente a `src/pty/mod.rs:67`.
9. **Impacto en el usuario:** Pérdida permanente de salida visible/texto al estrechar la ventana y posible corrupción de celdas CJK/emoji en el borde derecho.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Limitar la limpieza derecha exclusivamente a filas `SemanticPrompt::Prompt` (con comando inactivo), comprobar `is_spacer()` en `new_cols` (limpiando `new_cols - 1` si aplica) y consultar `has_running_child()` / `osc133.command_running`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `src/pty/tests.rs` con salida larga en `cursor_row - 1` y carácter ancho en borde derecho tras `resize` a menor ancho.

#### `AUD-017` — Inanición de `take_ready_snapshot` durante ráfagas continuas de `resize`
1. **Identificador único:** `AUD-017`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/session.rs:297-306, 425, 454-461`
5. **Descripción:** En redimensionado continuo, `PtySession::resize` llama en cada frame a `arm_redraw_grace()`, fijando `t.hold_until = Some(now + 35ms)`. En `take_ready_snapshot()` (`455-461`), la rama `if let Some(until) = t.hold_until` rechaza publicar mientras `now < until && !settled` y **carece de tope `MAX_COALESCE_MS`**, congelando el contenido del terminal indefinidamente mientras lleguen eventos cada ~16 ms.
6. **Causa raíz:** La comprobación de tope `first_dirty_at` (`MAX_COALESCE_MS`) solo se implementó en la rama `else` (`hold_until.is_none()`, líneas 462–477) y no en `if let Some(until) = t.hold_until`.
7. **Pasos de reproducción:** Arrastrar continuamente el borde de la ventana o divisor de split durante 2 segundos a 60 Hz sobre texto activo o `htop`/`nvim`.
8. **Evidencia o mediciones:** `src/pty/session.rs:297-303` (`REDRAW_GRACE_MS = 35`) y `455-461` sin chequeo de `first_dirty_at`.
9. **Impacto en el usuario:** Congelación visual del terminal y desajuste temporal respecto al layout durante todo el arrastre de redimensionamiento.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Aplicar un tope máximo desde `t.first_dirty_at` (p. ej. `REDRAW_GRACE_MS * 2`) dentro de `if let Some(until) = t.hold_until` o no reiniciar `hold_until` indefinidamente en `arm_redraw_grace`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario llamando a `session.resize(...)` cada 10 ms durante 100 ms verificando que `take_ready_snapshot()` publica al menos un snapshot intermedio.

#### `AUD-018` — `session.json` único se sobrescribe entre ventanas y duplica shells al relanzar
1. **Identificador único:** `AUD-018`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/session.rs:94-96, 131-139`; `src/app/session_io.rs:17-91, 135-189, 206-220` (`src/app/panes.rs:838-856`)
5. **Descripción:** Con `restore_session = true` y múltiples ventanas abiertas, cerrar la segunda ventana sobrescribe íntegramente `~/.config/edda/session.json`, descartando las pestañas y grupos de la primera ventana. Además, abrir una segunda instancia de Edda mientras la primera sigue activa lee el mismo `session.json`, falla al adjuntar los `daemon_pane_id` ya ocupados en la ventana 1 y abre shells nuevos duplicados.
6. **Causa raíz:** `session_file_path()` (`session.rs:94-96`) retorna una ruta global única. `save_workspace_session()` (`session_io.rs:85-90`) escribe un `SavedSession` solo con `self.tabs` de esa ventana. `try_restore_workspace_session()` (`session_io.rs:135-189`) no reclama entradas ya restauradas, y `restore_pane_node()` (`206-220`) cae a `spawn_configured` cuando `attach_daemon_pane(id)` falla porque el PTY ya está adjunto en otra ventana.
7. **Pasos de reproducción:** Activar `restore_session = true` y `persist_sessions = "always"`; abrir Ventana 1 (A, B) y Ventana 2 (C, D); cerrar Ventana 1 y luego Ventana 2; al relanzar solo aparecen C y D (A y B quedan huérfanas en daemon). O abrir una segunda instancia mientras la primera usa la sesión restaurada -> abre shells duplicados.
8. **Evidencia o mediciones:** Traza exacta `src/app/panes.rs:845` -> `save_workspace_session()` -> `src/app/session_io.rs:85-90` -> `src/session.rs:131-134`; y `session_io.rs:206-220`.
9. **Impacto en el usuario:** Pérdida del layout de trabajo multi-ventana al reiniciar y aparición de pestañas/shells duplicados al abrir nuevas instancias.
10. **Plataformas afectadas:** `Todas` (`Linux`, `macOS`, `Windows`).
11. **Solución recomendada:** Persistir múltiples ventanas dentro de `SavedSession` (`windows: Vec<SavedWindow>`, manteniendo compatibilidad v1) o ficheros coordinados en cierre de app, y distinguir en `attach_daemon_pane` entre "PTY muerto" y "PTY ya adjunto a otra ventana" para no duplicar shells.
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test en `src/session.rs` simulando guardado de dos ventanas sin sobrescritura y test de no duplicación cuando `attach` reporta sesión ya adjunta.

#### `AUD-019` — Cierre de ventana con `persist_sessions = "selected"` puede dejar paneles `keep_alive = false` vivos en el daemon
1. **Identificador único:** `AUD-019`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (parcialmente reproducido dinámicamente + análisis estático)`
4. **Archivo y líneas exactas:** `src/app/session_io.rs:23-31` y `src/daemon/server.rs:974-976` (`src/pty/session.rs:112-123`, `src/main.rs:323-328`)
5. **Descripción:** Con `persist_sessions = "selected"` (valor por defecto), las pestañas con `keep_alive = false` corren dentro de `edda daemon` (`uses_daemon() == true`) pero no deben sobrevivir al cierre de ventana. Sin embargo, ante `SIGTERM` sobreviven como `detached`, y al cerrar la ventana limpiamente, `PtySession::drop` envía `ClientReq::Kill` de forma asíncrona al hilo `edda-pty-writer` antes de `cx.quit()`; si el proceso termina antes de vaciarse ese comando, el daemon interpreta el EOF del socket como desconexión inesperada (`detach_subscriber`) y mantiene vivos esos procesos hasta 30 días.
6. **Causa raíz:** `save_workspace_session` (`session_io.rs:23-31`) solo marca `mark_detach_on_drop()` para las conservadas; luego `main.rs:324-326` llama a `cx.quit()` y `PtySession::drop` (`pty/session.rs:115-121`) delega `send_daemon_kill` asíncronamente en `self.writer.control(...)` sin `join`, por lo que el cierre del descriptor al salir dispara `prev.detach_subscriber(sub_id)` en `server.rs:974-976`.
7. **Pasos de reproducción:** Con `persist_sessions = "selected"`, abrir una pestaña normal (`keep_alive = false`), cerrar Edda (`SIGTERM` o cierre de ventana cuando `edda-pty-writer` no drena antes de salir `main()`) y consultar `edda daemon ls`.
8. **Evidencia o mediciones:** Reproducción parcial en `CR-02` (`ZED_HEADLESS=1` + `SIGTERM`): `edda daemon ls` pasa de `3374994275028451 79 1 attached` a `3374994275028451 79 0 detached (0s)`. La ruta de cierre interactivo `cx.quit()` está verificada estáticamente en `pty/session.rs:113-122` vs `daemon/server.rs:974-976` (bloqueada su ejecución interactiva por `AUD-030` y ausencia de `weston`).
9. **Impacto en el usuario:** Consumo oculto de RAM/CPU por shells y procesos que el usuario cerró explícitamente creyendo que se terminarían (vivos hasta `daemon_detached_ttl_days = 30`).
10. **Plataformas afectadas:** `Linux`, `macOS` (Unix daemon).
11. **Solución recomendada:** Enviar explícitamente `ClientReq::Kill` de forma síncrona (con timeout corto, p. ej. 200 ms) desde `save_workspace_session` / `prepare_window_close` para todos los paneles sin `detach_on_drop` antes de permitir `cx.quit()`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `daemon::tests` + `session_io` que verifique que tras el cierre ordenado de un cliente sin `keep_alive`, el daemon no conserva `DaemonPaneInfo` vivo.

#### `AUD-020` — Carrera de `List` sin reintento en `attach_on_daemon` y doble `SIGWINCH` (`100x30`) en `attach_daemon_pane` / `reattach_sessions`
1. **Identificador único:** `AUD-020`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/daemon/client.rs:358-390`; `src/app/session_io.rs:206-220, 260-285, 417-420` (`src/daemon/server.rs:846-861`)
5. **Descripción:** Durante el reattach al daemon: (1) si la conexión previa acaba de cerrarse, `attach_on_daemon` consulta `list_on` una sola vez sin reintento; si ve `attached_clients != Some(0)` mientras el hilo saliente drena EOF, aborta con error y `restore_pane_node` abre un shell nuevo abandonando la sesión viva; (2) tanto `attach_daemon_pane` (`272-273`) como `reattach_sessions` (`418`) pasan un tamaño fijo `100x30` al adjuntar, provocando un `SIGWINCH` espurio a `100x30` antes de aplicar el tamaño real del viewport.
6. **Causa raíz:** `attach_on_daemon` (`client.rs:371-376`) carece de breve backoff si `attached_clients > 0`, y `session_io.rs` usa literales `100, 30` en vez de calcular filas/columnas desde `window.viewport_size()` o `config.load_window_size()`.
7. **Pasos de reproducción:** (1) Cerrar un socket adjunto y lanzar `List` + `Attach` en otro socket inmediatamente (barrera de 2 hilos); (2) restaurar con `restore_session = true` un PTY de `140x42` registrando `SIGWINCH` en una ventana `1400x900`.
8. **Evidencia o mediciones:** Reproducido en `CR-02`: (1) en `50/50` ensayos con `threading.Barrier(2)`, `List` reportó `attached_clients != 0` mientras `Attach` inmediato tuvo éxito `50/50` veces; (2) en `restore_session = true`, `winch.log` registró `INIT:(42, 140)` -> **`WINCH:(30, 100)`** -> **`WINCH:(38, 120)`**.
9. **Impacto en el usuario:** Pérdida de recuperación de sesiones en reinicios rápidos y parpadeo/corrupción de layout por doble `SIGWINCH` en `Neovim`, `Claude Code`, `htop` o `tmux`.
10. **Plataformas afectadas:** `Linux`, `macOS`.
11. **Solución recomendada:** En `attach_on_daemon`, reintentar `list_on` brevemente (p. ej. 2–3 veces cada 30 ms) si `attached_clients > 0`; y estimar dimensiones reales desde `window.viewport_size()` / `load_window_size()` en `session_io.rs` en lugar de `100x30`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `daemon::tests` cerrando socket adjunto e invocando `attach_on_daemon` inmediato, y test de `restore_session` verificando ausencia de `100x30`.

#### `AUD-021` — `connect_for_spawn` aborta sin reintento si el daemon responde EOF en `Ping` durante cierre/retiro
1. **Identificador único:** `AUD-021`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/daemon/client.rs:161-181, 189-216, 332-344`; `src/daemon/server.rs:737-740` (`src/pty/daemon_pty.rs:44-59`)
5. **Descripción:** Durante el retiro por actualización (`RetireWhenIdle`) o cierre por inactividad de 60 s del daemon, si `connect_for_spawn` conecta antes de `drop(listener)` y envía `ClientReq::Ping`, el servidor en `shutdown` cierra la conexión con EOF sin responder; `connect_for_spawn` devuelve `None` en el primer intento sin reintentar ni arrancar un daemon nuevo, degradando la pestaña silenciosamente a PTY local no persistente.
6. **Causa raíz:** En `server.rs:737-740`, `if state.shutdown.load(...) { break; }` cierra sin respuesta. `handshake` (`client.rs:172-180`) convierte el EOF en `Err(DaemonStatus::Unavailable)`, y `connect_for_spawn` (`339`) hace `if negotiate(&mut stream).ok()? != DaemonStatus::Offline`, saliendo de la función con `?` en lugar de reintentar.
7. **Pasos de reproducción:** Enviar `ClientReq::Shutdown` en un socket y `ClientReq::Ping` concurrentemente en otro socket contra `edda daemon --ttl-days 30` (10 ensayos).
8. **Evidencia o mediciones:** Reproducido en `CR-03`: en **`2/10` ensayos**, `Ping` recibió EOF (`None`) mientras `Shutdown` retornó `{'op': 'ok'}`, disparando `DaemonStatus::Unavailable` en `handshake()`.
9. **Impacto en el usuario:** Pestañas creadas durante actualizaciones o tras periodos de inactividad pierden silenciosamente persistencia en daemon y mueren al cerrar la ventana.
10. **Plataformas afectadas:** `Linux`, `macOS`.
11. **Solución recomendada:** En `connect_for_spawn`, ante `Err(DaemonStatus::Unavailable)` / `Err(_)` durante `negotiate`, continuar el bucle de reintentos (`continue` tras ~30 ms) para permitir levantar el nuevo daemon.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `daemon::tests` simulando servidor que cierra en `Ping` seguido de daemon válido en el segundo intento verificando `connect_for_spawn(...) -> Some`.

#### `AUD-022` — `ControlServer::start_in_dir` sobrescribe y rompe el symlink `$XDG_RUNTIME_DIR/edda.sock` con múltiples ventanas
1. **Identificador único:** `AUD-022`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/control/server.rs:57-106`
5. **Descripción:** Con `[control] enabled = true`, abrir una segunda ventana (`Ctrl+Shift+N` o segundo proceso) sobrescribe el symlink global `$XDG_RUNTIME_DIR/edda.sock` hacia `edda-<pid2>.sock`; al cerrar la Ventana 2, `tieline::Server::drop` elimina `edda.sock` (o lo deja roto apuntando al socket cerrado de Ventana 2), dejando incomunicada a Ventana 1 para `edda ctl` y `edda mcp`.
6. **Causa raíz:** `ControlServer::start_in_dir` (`control/server.rs:70, 76-78`) pasa incondicionalmente `.with_latest_symlink(symlink_dir.join("edda.sock"))` en cada ventana sin multiplexar ventanas sobre un servidor por proceso ni restaurar el symlink al cerrar una ventana secundaria.
7. **Pasos de reproducción:** Lanzar Ventana 1 y Ventana 2 en el mismo `$XDG_RUNTIME_DIR` con `[control] enabled = true`, terminar Ventana 2 (`SIGTERM` o cierre limpio) y ejecutar `edda ctl list`.
8. **Evidencia o mediciones:** Reproducido en `CR-04`: `edda.sock` cambia de `edda-41.sock` a `edda-83.sock`; `edda ctl list` en Ventana 2 no ve el panel compartido de Ventana 1; tras cerrar Ventana 2 (`W1 alive=True`), `edda ctl list` falla con `Connection refused (os error 111)`. Adicionalmente, el test existente `unified_tieline_server_supports_discovery_pubsub_progress_and_mcp_bridge` confirma `!link_path.exists()` tras `drop(server)`.
9. **Impacto en el usuario:** `edda ctl` y clientes MCP (`edda mcp`) dejan de ver ventanas activas o fallan al cerrar una ventana secundaria.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Compartir un único `ControlServer` por proceso (enrutando entre ventanas) y/o validar y re-apuntar `edda.sock` hacia otro socket `edda-*.sock` vivo al destruirse una ventana.
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test en `src/control/mcp.rs` creando dos `ControlServer` en el mismo directorio, cerrando el segundo y verificando que `edda.sock` sigue alcanzando al primero.

#### `AUD-023` — `grant_owner` crea `sysinfo::System::new()` por petición IPC y `ProcessTreeSnapshot::capture()` serializa escaneos globales en `Mutex`
1. **Identificador único:** `AUD-023`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/control/server.rs:24-46, 85-91`; `src/platform.rs:482-526` (`src/app/layout.rs:125-128`, `src/app/overlays.rs:161, 230`, `src/app/agent_tools.rs:373, 419`, `src/app/session_io.rs:340`)
5. **Descripción:** `grant_owner(pid)` instancia un `sysinfo::System::new()` completo en **cada** petición IPC `tieline` (`list`, `read`, `status`, `send`, `wait`). Por otro lado, `ProcessTreeSnapshot::capture()` usa un `static SYS: Mutex<Option<sysinfo::System>>` global que refresca `ProcessesToUpdate::All` (con `cmd` y `memory`) serializando todos los hilos de fondo (títulos en macOS/Windows cada 1.5 s, telemetría MC, paleta Send-to-Agent y diálogo de cierre) y reteniendo su `HashMap` indefinidamente.
6. **Causa raíz:** Falta de caché/fast-path `/proc` en `grant_owner` y escaneo global indiferenciado bajo un único `Mutex` estático en `ProcessTreeSnapshot::capture()`.
7. **Pasos de reproducción:** Realizar ráfagas de `edda ctl status`/`read` vía `edda mcp`, o abrir Mission Control / cerrar pestañas con procesos activos en macOS/Windows donde `scan_process_titles` también llama a `ProcessTreeSnapshot::capture()`.
8. **Evidencia o mediciones:** Lectura directa de `src/control/server.rs:27-35` (invocado en `Server::bind_streaming` línea 87) y `src/platform.rs:485-525`.
9. **Impacto en el usuario:** Picos evitables de CPU, E/S en `/proc` (o syscalls en macOS/Windows) y latencia por contención de `Mutex` en telemetría MC, diálogos de cierre y respuestas IPC.
10. **Plataformas afectadas:** `Todas` (mayor impacto de `ProcessTreeSnapshot` en `macOS`/`Windows` por `scan_process_titles`).
11. **Solución recomendada:** En `grant_owner`, usar fast-path `/proc/{pid}/{cmdline,exe,stat}` en Linux + caché con TTL breve por `(pid, start_time)`; en `ProcessTreeSnapshot::capture()`, cachear resultados por ventana corta (p. ej. 500 ms).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario para `grant_owner` verificando caché con refresco tras cambio de `start_time`/PID y fallo limpio ante PID inexistente.

#### `AUD-024` — Comilla doble sin cerrar (`)" -i`) en hook WSL provoca error de sintaxis `bash -c` (`rc=2`)
1. **Identificador único:** `AUD-024`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/app/panes.rs:203-206`
5. **Descripción:** Al abrir en Windows un perfil configurado con WSL (`shell = "wsl:..."` o `wsl.exe`) y `startup` definido, la cadena pasada a `wsl.exe --exec bash -c` contiene una comilla doble sin cerrar (`)" -i`), provocando un fallo inmediato de sintaxis en Bash (`rc=2`).
6. **Causa raíz:** En `src/app/panes.rs:205`, el literal crudo `r#"exec bash --rcfile <(printf '%s\n' '[ ! -r ~/.bashrc ] || . ~/.bashrc' 'eval "$EDDA_PROFILE_INIT"; unset EDDA_PROFILE_INIT')" -i"#` tiene una comilla doble `"` sobrante tras `)`.
7. **Pasos de reproducción:** Configurar un perfil con `windows.shell = "wsl:Ubuntu"` y `wsl.startup = "export FOO=1"` o evaluar la cadena exacta con `/usr/bin/bash -n -c`.
8. **Evidencia o mediciones:** Reproducido en `CR-06` con `/usr/bin/bash -n -c`: **`rc=2`**, `stderr='/usr/bin/bash: -c: línea 1: EOF inesperado mientras se buscaba un `"' coincidente'`.
9. **Impacto en el usuario:** El 100% de los perfiles WSL con `startup` fallan inmediatamente al abrirse antes de mostrar el prompt.
10. **Plataformas afectadas:** `Windows` (WSL).
11. **Solución recomendada:** Eliminar el carácter `"` sobrante tras `)` en `src/app/panes.rs:205` (y considerar `unset EDDA_PROFILE_INIT` antes o envolver si hace `exec`).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Extraer el constructor de argumentos WSL a una función pura testable y validarla con `bash -n -c` en CI Unix.

#### `AUD-025` — `reopen_closed_tab` reinserta registro fallido en la cima LIFO bloqueando la pila y pierde `wsl_cwd`
1. **Identificador único:** `AUD-025`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/panes.rs:561-610` (y `src/app/panes.rs:169`)
5. **Descripción:** `reopen_closed_tab` (`Ctrl+Shift+U` / `Cmd+Shift+U`) queda permanentemente atascado si el último elemento de `closed_tabs` falla al relanzarse (p. ej. porque su perfil se eliminó o falla su secreto/hook), impidiendo reabrir cualquier otra pestaña cerrada válida inferior en la pila. Además, en pestañas WSL cerradas, `record_closed_tab` omite `wsl_linux_cwd()` y al reabrir hereda `active_wsl_cwd()` del panel enfocado actual.
6. **Causa raíz:** En `src/app/panes.rs:586-600`, ante `Err(error)` en `spawn_configured`, `reopen_closed_tab` ejecuta `self.closed_tabs.push(rec)` en la cima de la pila LIFO sin descartar perfiles borrados; y `ClosedTabRecord` no guarda `wsl_cwd`.
7. **Pasos de reproducción:** Cerrar pestaña A, cerrar pestaña con perfil `"demo"`, eliminar `"demo"` en Ajustes → Perfiles y pulsar `Ctrl+Shift+U` repetidamente: `"Unknown profile: demo"` bloquea para siempre la recuperación de A.
8. **Evidencia o mediciones:** Lectura directa de `src/app/panes.rs:568-572, 586-600` y `169`.
9. **Impacto en el usuario:** Inutiliza `Ctrl+Shift+U` durante toda la vida de la ventana cuando el elemento superior falla; pérdida del CWD Linux al reabrir pestañas WSL.
10. **Plataformas afectadas:** `Todas` (pila `closed_tabs`); `Windows` (`wsl_cwd`).
11. **Solución recomendada:** Si `rec.profile` ya no existe en `self.config.profiles`, descartar `rec` (o reabrir sin perfil con aviso) sin re-empujarlo a la cima; guardar `wsl_cwd: Option<String>` en `ClosedTabRecord`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario que cierre pestaña A y pestaña con perfil `P`, elimine `P` y compruebe que `reopen_closed_tab` recupera A.

#### `AUD-026` — Referencias obsoletas a perfiles eliminados tras `reload_config` y restauración/reattach de sesión
1. **Identificador único:** `AUD-026`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (parcialmente reproducido dinámicamente + análisis estático)` *(restauración de `session.json` y CLI `--profile` reproducidos dinámicamente en `CR-07`; `reload_config` interactivo y `split_active_with_command` por análisis estático)*
4. **Archivo y líneas exactas:** `src/app/mod.rs:534-560`, `src/app/panes.rs:482-492`, `src/app/tab_groups.rs:191-195`, `src/app/session_io.rs:141-220, 442-445`
5. **Descripción:** Al eliminar o renombrar un perfil en `config.toml`, tres rutas fallan por referencias obsoletas: (1) al restaurar `session.json` sin sesión viva en daemon, la pestaña afectada se descarta silenciosamente con `"Unknown profile"`; (2) al recargar `config.toml` (`reload_config`, `Ctrl+Shift+,`), `EddaApp` no reconcilia `tab_groups` ni los `profile` de paneles existentes, bloqueando *New tab in group* y splits (`split_active_with_command`); (3) al re-adjuntar desde daemon un panel con perfil borrado, `session.profile` sigue apuntando al ID inexistente y bloquea futuros splits.
6. **Causa raíz:** `restore_pane_node` (`session_io.rs:217-219`) aborta la pestaña si `spawn_configured` devuelve error por perfil desconocido; `EddaApp::reload_config` (`mod.rs:549`) sobrescribe `self.config = cfg` sin reconciliar `tab_groups` (a diferencia de `ui/settings/profiles.rs:293-308`); y `split_active_with_command` (`panes.rs:482-486`) pasa `self.profile_of(target)` a `spawn_configured` sin comprobar si existe en `self.config.profiles`.
7. **Pasos de reproducción:** Guardar `session.json` con Tab 0 (`profile: "tmpprof"`) + Tab 1 (`profile: null`), borrar `[profiles.tmpprof]` de `config.toml` y lanzar Edda con `restore_session = true`; o recargar configuración y pulsar `Split Right` / *New tab in group*.
8. **Evidencia o mediciones:** Reproducido en `CR-07`: con `[profiles.tmpprof]` eliminado, al restaurar `session.json` Tab 0 desaparece por completo (`edda: restore failed: Unknown profile: tmpprof` en stderr), quedando únicamente Tab 1 (`pane_id: 3`, `tab_index: 0`); `edda --profile tmpprof` falla con `rc=2`. Rutas `reload_config` y `panes.rs:482-492` confirmadas estáticamente.
9. **Impacto en el usuario:** Pérdida silenciosa de pestañas al restaurar sesiones tras editar/borrar un perfil y bloqueo de splits y creación de pestañas en grupos.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Extraer `reconcile_group_profiles` y llamarlo desde `reload_config` y tras restaurar sesión; si `profile` ya no está en `self.config.profiles`, degradar a `None` con aviso no bloqueante en `restore_pane_node`, `reattach_sessions` y `split_active_with_command` (sin degradar perfiles existentes cuando falla su keyring).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests unitarios y de integración verificando restauración de `session.json`, reconciliación en `reload_config` y splits sobre paneles cuyo perfil se eliminó.

#### `AUD-027` — Llamadas síncronas bloqueantes a `keyring::Entry` / D-Bus Secret Service en el hilo UI de GPUI
1. **Identificador único:** `AUD-027`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/settings/profiles/credentials.rs:21-94`, `src/ui/settings/profiles.rs:249-291, 469-474`
5. **Descripción:** Al pulsar «Guardar» (`profile-save`) en Ajustes → Perfiles, `save()` invoca `credentials::save(...)` de forma completamente síncrona dentro del hilo principal de GPUI, realizando múltiples rondas IPC bloqueantes contra D-Bus Secret Service / Keychain / Credential Manager (`get_password`, `set_password`, `delete_credential` y rollback) junto con `config.save_to`.
6. **Causa raíz:** El handler `on_click` de `profile-save` (`profiles.rs:469-474`) ejecuta `credentials::save` directamente en el hilo de render/eventos en lugar de despacharlo a `cx.background_executor()`.
7. **Pasos de reproducción:** Abrir Ajustes → Perfiles, añadir un secreto y pulsar «Guardar» mientras GNOME Keyring / KWallet espera diálogo de desbloqueo o D-Bus tarda hasta el timeout estándar (~25 s).
8. **Evidencia o mediciones:** Lectura directa de `src/ui/settings/profiles.rs:290, 469` y `src/ui/settings/profiles/credentials.rs:45-93`, en contraste con `overlays.rs:58-71` y `settings.rs:93-107` que sí usan `background_executor`.
9. **Impacto en el usuario:** Congelación total de toda la ventana de Edda (terminales, teclado, ratón y compositor marcando "no responde"; posible bloqueo mutuo si el diálogo del keyring depende del mismo escritorio).
10. **Plataformas afectadas:** `Todas` (`Linux` D-Bus Secret Service, `macOS` Keychain, `Windows` Credential Manager).
11. **Solución recomendada:** Añadir `saving: bool` al `Draft`, deshabilitar «Guardar» durante el proceso, ejecutar `credentials::save` + `config.save_to` en `cx.background_executor().spawn(...)` y aplicar el resultado en `this.update(cx, ...)` validando que `Draft` siga abierto (sin `.unwrap()`).
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test que verifique bloqueo de dobles guardados concurrentes y cierre limpio si el usuario cancela el borrador mientras guarda en segundo plano.

#### `AUD-028` — Fallos de máquina de estados en `Draft` + `credentials::save` (borrado/re-alta, valor vacío, entrada corrupta)
1. **Identificador único:** `AUD-028`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/settings/profiles.rs:149-158, 217-234`, `src/ui/settings/profiles/credentials.rs:34-68`
5. **Descripción:** La máquina de estados de edición de secretos presenta tres defectos: (1) si se marca una clave `KEY` para borrar (`delete_keys`) y luego se vuelve a añadir `KEY` con valor nuevo antes de guardar, `Draft::data()` falla con `"Pending deletion: KEY"` sin poder deshacerlo; (2) si existe una entrada homónima previa en el llavero (p. ej. tras borrar antes ese perfil, pues `profiles.rs:660` conserva secretos en keyring) y el usuario añade `!d.stored(i)` con valor vacío, `credentials::save()` enlaza silenciosamente el secreto viejo sin pedir valor; y (3) si `get_password()` falla por encoding/corrupción, `credentials::save()` impide borrar o sobrescribir la entrada.
6. **Causa raíz:** `Draft::data()` (`profiles.rs:226-232`) rechaza claves en `delete_keys` sin reconciliar nuevas altas; `credentials::save` (`credentials.rs:52-61`) no distingue `!d.stored(i)` de `d.stored(i)` ante `Some("")`; y línea `47-51` aborta en cualquier `Err` de `get_password()` distinto de `NoEntry`.
7. **Pasos de reproducción:** (1) Marcar `API_KEY` para borrado al guardar, añadir `API_KEY` con nuevo valor y guardar -> error `"Pending deletion"`. (2) Borrar perfil `demo` con secreto `API_KEY`, recrear `demo` añadiendo `API_KEY` vacío -> guarda sin error reutilizando el secreto antiguo.
8. **Evidencia o mediciones:** Lectura directa de `src/ui/settings/profiles.rs:226-232` y `src/ui/settings/profiles/credentials.rs:34-61`.
9. **Impacto en el usuario:** Pérdida del borrador al reemplazar un secreto, asociación involuntaria de credenciales antiguas e imposibilidad de limpiar entradas corruptas desde la UI.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Exigir valor no vacío en `Draft::data()` cuando `!d.stored(i)`; retirar la clave de `delete_keys` si se re-introduce con valor no vacío; y permitir `delete_credential()` aunque `get_password()` devuelva `BadEncoding` u otro error de lectura.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests unitarios en `profiles.rs`/`credentials.rs` cubriendo valor vacío con mock previo y re-adición de clave pendiente de borrado.

#### `AUD-029` — Mission Control: `render_preview_canvas` sin caché de `ShapedLine`, clonado O(N_paneles) y orden desfasado 1 frame
1. **Identificador único:** `AUD-029`
2. **Severidad:** `P1`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/mission_control/mod.rs:94-158, 226-267`, `src/ui/mission_control/state.rs:610-794, 797-855`, `src/ui/mission_control/card_footer.rs:251-323`
5. **Descripción:** Con decenas de paneles en Mission Control: (1) `render_preview_canvas` carece de caché de `ShapedLine` y llama a `build_line_text_and_runs()` + `window.text_system().shape_line(...)` en cada frame para todas las líneas de todas las tarjetas visibles (100–120 llamadas/frame); (2) `collect_mission_cards_with_counts()` recorre todos los paneles del workspace clonando `String`s y llamando a `home_dir()`; y (3) `render_mission_control` llama a `collect_mission_cards_with_counts()` (`mod.rs:105`) **antes** de `refresh_mission_previews()` (`mod.rs:156`), dejando títulos/estados/barras desfasados 1 frame respecto al contenido de la tarjeta.
6. **Causa raíz:** Ausencia de un caché por tarjeta equivalente a `PaneLineCache` en `render_preview_canvas` y orden invertido entre recolección de tarjetas y refresco de snapshots en `render_mission_control`.
7. **Pasos de reproducción:** Abrir 30–60 paneles (uno con salida activa o cursor de filtro parpadeando), abrir Mission Control (`Ctrl+Shift+M`) y mover el ratón entre tarjetas.
8. **Evidencia o mediciones:** Lectura directa de `src/ui/mission_control/card_footer.rs:274-300`, `src/ui/mission_control/mod.rs:105, 156, 240` y `src/ui/mission_control/state.rs:650-774, 854`.
9. **Impacto en el usuario:** Uso elevado de CPU y caída de FPS en Mission Control con decenas de terminales (especialmente en Lavapipe o HiDPI), además de desfase visual de 1 frame entre estado y preview.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Introducir en `MissionControlState` un caché por `PaneId` indexado por `(generation, history_end, compact, theme_id, font_family, width_bits)` para `ShapedLine`, llamar a `refresh_mission_previews` antes de `collect_mission_cards_with_counts` y cachear `cwd` acortado / `home_dir`.
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test unitario de invalidación de clave de caché de preview ante cambios de `generation`/`compact`/`theme_id`/`width` y verificación de actualización síncrona de estado/preview.

### 9.3 Severidad `P2` (30 hallazgos)

#### `AUD-030` — `Cargo.toml:30` no compila feature `x11` en Linux; sesiones X11/Xvfb caen silenciosamente a `HeadlessConnection`
1. **Identificador único:** `AUD-030`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `Cargo.toml:30`, `patches/gpui-pre-linux/src/linux/display_connection.rs:23-38`, `docs/platforms.md:47-51`
5. **Descripción:** El binario Linux de Edda solo compila el feature `wayland` (`Cargo.toml:30`), excluyendo `x11`. En entornos Linux bajo X11 puro (sin `WAYLAND_DISPLAY`, incluido `xvfb-run`), Edda no abre ninguna ventana ni informa error: cae silenciosamente a `HeadlessConnection`, contradiciendo además a `docs/platforms.md:47-51` que pide dependencias X11/XCB.
6. **Causa raíz:** `Cargo.toml:30` declara `gpui-platform = { package = "gpui-pre-platform", version = "0.3.15", features = ["wayland"] }` en vez de `["wayland", "x11"]`. En `display_connection.rs:33-36`, el bloque `#[cfg(feature = "x11")]` queda compilado fuera y `select_backend` retorna `None`.
7. **Pasos de reproducción:** Ejecutar `cargo tree -p gpui-pre-linux -f "{p} [{f}]" --depth 0` y lanzar `./target/release/edda` bajo `xvfb-run -a -s "-screen 0 1280x800x24"` con `WAYLAND_DISPLAY` sin definir.
8. **Evidencia o mediciones:** `B3.4` y `CR-02`: `cargo tree` lista `[ashpd,...,wayland,...]` sin `x11`; bajo `xvfb-run`, `/proc/<pid>/maps` no carga librerías `xcb` ni `vulkan`/`lvp`, `xwininfo -root -tree` muestra `0 children` y el proceso queda en `27.35 MiB` / `30` hilos (idéntico a `ZED_HEADLESS=1`).
9. **Impacto en el usuario:** Usuarios de X11 (i3, bspwm, Xfce, VNC, X2Go, Xvfb) ejecutan `edda` sin que aparezca ventana alguna y el proceso queda vivo en segundo plano.
10. **Plataformas afectadas:** `Linux (X11)`
11. **Solución recomendada:** Habilitar `"x11"` junto a `"wayland"` en `Cargo.toml:30` (junto con el arreglo de polling X11 `AUD-007`), o documentar que Linux requiere Wayland y abortar con mensaje claro si falta `WAYLAND_DISPLAY` en modo interactivo.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test sobre `select_backend` / arranque en Linux verificando el comportamiento esperado con `DISPLAY` presente y `WAYLAND_DISPLAY` ausente.

#### `AUD-031` — `CSI 3J` tras 100k líneas no libera RSS y `edda daemon` retiene `+21.67 MiB` tras churn de 500 PTYs
1. **Identificador único:** `AUD-031`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/pty/session.rs` (manejo de `Crosswords` / `CSI 3J` sin `shrink_to_fit`) y `src/daemon/server.rs:27, 112`
5. **Descripción:** Tras llenar un historial de 100,000 líneas (`+82.72 MiB` en GUI) y limpiar pantalla e historial con `CSI 3J` (`\033[2J\033[3J\033[H`), el RSS del proceso GUI no desciende nada ni tras 3 s en reposo (`109.59 -> 109.75 MiB`). Asimismo, tras un churn de 500 PTYs en lotes de 50, `edda daemon` retiene `+21.67 MiB` de RSS con 0 PTYs activos (`8.15 -> 29.82 MiB`).
6. **Causa raíz:** Las estructuras internas del scrollback (`rio-vt::Crosswords` / `Storage`) y las arenas del asignador glibc (`malloc` sin `malloc_trim` ni compactación tras `CSI 3J`) retienen la capacidad máxima asignada durante picos previos.
7. **Pasos de reproducción:** En `scrollback_lines = 100000` (`persist_sessions = "never"`), emitir 100k líneas (`gen100k.py`), ejecutar `printf '\033[2J\033[3J\033[H'`, esperar 3 s y leer `/proc/<pid>/status` (`VmRSS`); o ejecutar 10 lotes × 50 `Spawn`+`Kill` en `edda daemon`.
8. **Evidencia o mediciones:** `B6.1b`: baseline `26.87 MiB` -> post-100k `109.59 MiB` -> post-`CSI 3J` + 3s: **`109.75 MiB`**. `B5.2`: baseline `8.15 MiB` -> pico `31.23 MiB` -> post-settle 3s: **`29.82 MiB`** (`7 FDs`, `0` PTYs vivos).
9. **Impacto en el usuario:** Tras logs extensos o sesiones prolongadas abriendo/cerrando muchas pestañas, el consumo de RAM permanece cerca del pico histórico aunque se ejecute `clear`.
10. **Plataformas afectadas:** `Todas` (retención de scrollback); retención en arenas glibc específica de `Linux`.
11. **Solución recomendada:** Compactar/reasignar los buffers de scrollback al procesar `CSI 3J` en `PtySession` y evaluar `libc::malloc_trim(0)` periódico o tras liberar lotes grandes en `edda daemon` en Linux.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test que llene 100k líneas, envíe `CSI 3J` y verifique reducción significativa de capacidad/RSS respecto al pico.

#### `AUD-032` — Escalado lineal de `ctl tab`/`ctl list` (`10.7 -> 37.3 ms` a 100 tabs) y consumo de 6 FDs/tab en daemon + 2 FDs/2 hilos/tab en GUI
1. **Identificador único:** `AUD-032`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/app/control_handler.rs:98-149`, `src/control/server.rs:24-46`, `src/daemon/server.rs:347-372`, `src/pty/daemon_pty.rs`
5. **Descripción:** La latencia de `edda ctl tab` y `edda ctl list` crece linealmente con el número de pestañas (`10.7 ms -> 37.3 ms` a 100 tabs), y cada pestaña abierta consume **6 FDs en `edda daemon`** + **2 FDs y 2 hilos en la GUI**, alcanzando `607 FDs` en daemon y `216 FDs / 228 hilos` en GUI a 100 pestañas (tocando `ulimit -n=1024` a ~165 pestañas).
6. **Causa raíz:** `ControlRequest::List` (`control_handler.rs:120-124`) consulta `current_cwd()` y grants para todos los paneles, mientras `grant_owner` (`control/server.rs:27-35`) crea `sysinfo::System::new()` por petición. Además, el protocolo del daemon abre una conexión `UnixStream` + 2 FDs duplicados + 2 hilos dedicados por cada panel en vez de multiplexar por ventana.
7. **Pasos de reproducción:** Abrir 1, 10, 50 y 100 pestañas mediante `edda ctl tab` y medir latencias de `ctl tab`/`ctl list` y `/proc/<pid>/{fd,status}`.
8. **Evidencia o mediciones:** `B4.1`–`B4.4`: `ctl tab` mediana `12.30 ms` (1→10) -> `23.68 ms` (10→50) -> `36.94 ms` (50→100); `ctl list` `10.73 -> 10.71 -> 24.41 -> 37.26 ms`; FDs daemon `13 -> 67 -> 307 -> 607`; GUI `18/30 -> 36/48 -> 116/128 -> 216/228` (FDs/hilos).
9. **Impacto en el usuario:** Usuarios con >100–160 pestañas pueden agotar `ulimit -n = 1024` (`failed to spawn PTY`) y crear cientos de hilos por ventana.
10. **Plataformas afectadas:** `Linux`, `macOS` (6 FDs/tab en daemon y `ulimit`); O(N) en `ctl` y 2 hilos/tab en `Todas`.
11. **Solución recomendada:** Cachear `grant_owner` y `current_cwd` a corto plazo; a medio plazo, multiplexar los canales PTY GUI↔daemon sobre un único socket Unix por ventana.
12. **Riesgo de la corrección:** `Bajo` (optimizar `grant_owner`/`current_cwd`); `Medio`–`Alto` (multiplexación daemon).
13. **Test de regresión recomendado:** Benchmark de latencia `ctl list`/`ctl tab` y conteo de FDs a 100 pestañas verificando cota sublineal por ventana.

#### `AUD-033` — `align_to_grid` sobrescribe `x_offset` de HarfBuzz en marcas combinadas
1. **Identificador único:** `AUD-033`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/terminal_view/canvas.rs:304-339`
5. **Descripción:** `align_to_grid` sobreescribe incondicionalmente `glyph.position.x = x(glyph.index)` para todos los glifos en líneas no ASCII (o ASCII con delta >= 0.1), eliminando el desplazamiento horizontal (`x_offset`) calculado por HarfBuzz/CosmicText para diacríticos y glifos secundarios de un mismo cluster.
6. **Causa raíz:** `cluster_columns` asigna la misma columna a todo el cluster (`'e'` + `'\u{0301}'`), y `glyph.position.x = x(glyph.index)` (`canvas.rs:328`) fuerza todos los glifos del cluster al origen exacto `col * cell_w`, perdiendo `glyph.x_offset * font_size`.
7. **Pasos de reproducción:** Imprimir texto Unicode en forma NFD (`printf 'e\xcc\x81 w\xcc\x82 i\xcc\x88\n'`).
8. **Evidencia o mediciones:** Lectura directa de `src/ui/terminal_view/canvas.rs:304-339` contrastada con `gpui-pre-wgpu-0.3.15/src/cosmic_text_system.rs:816-824`.
9. **Impacto en el usuario:** Desalineación visual de acentos y marcas combinadas en texto NFD (frecuente en nombres de archivos de macOS o salida Unicode sin normalizar).
10. **Plataformas afectadas:** `Todas` (`Linux`, `macOS`, `Windows`).
11. **Solución recomendada:** Anclar a `col * cell_w` únicamente el primer glifo de cada cluster y desplazar los glifos secundarios por el mismo delta `target_x - base_glyph_x`, conservando su `x_offset` relativo.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `canvas.rs` con un `ShapedLine` sintético de 2 glifos en el mismo cluster verificando que `align_to_grid` preserva el desplazamiento relativo del segundo glifo.

#### `AUD-034` — Inconsistencias del protocolo Kitty (`:3u` sin `REPORT_ALL_KEYS_AS_ESC`, `REPORT_ALTERNATE_KEYS` sin implementar, `Ctrl+Alt+<letra>` en legacy)
1. **Identificador único:** `AUD-034`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/keys.rs:13, 87-137, 176-318, 386-408`
5. **Descripción:** (1) `key_up_event_to_bytes` emite `:3u` al soltar teclas imprimibles/`enter`/`tab`/`backspace`/`space` aunque `REPORT_ALL_KEYS_AS_ESC` no esté activo (solo `DISAMBIGUATE | REPORT_EVENT_TYPES`), pese a que el `KeyDown` se envió como texto legado; (2) `KittyKeyboardFlags::REPORT_ALTERNATE_KEYS` (`keys.rs:13`, activable en `pty/input.rs:95`) está declarado pero nunca implementado, y en X11 teclas desplazadas con Shift envían el codepoint desplazado; y (3) en `encode_legacy_key` (`405`), `Ctrl+Alt+<letra>` donde `key_char == ks.key` envía la letra literal en vez de `ESC` + control.
6. **Causa raíz:** `key_up_event_to_bytes` solo comprueba `REPORT_EVENT_TYPES` sin replicar las reglas de elegibilidad de `encode_kitty_key`, `format_csi_u` omite `:shifted_key:base_layout_key`, y `!ctrl || alt` en `405` deja pasar `Ctrl+Alt`.
7. **Pasos de reproducción:** En Neovim/TUI que active `CSI > 3 u` (`DISAMBIGUATE | REPORT_EVENT_TYPES`), pulsar y soltar `z`: `KeyDown` envía `"z"`, `KeyUp` envía `"\x1b[122;1:3u"` (confirmado por el test existente en `keys.rs:619-623`).
8. **Evidencia o mediciones:** Lectura directa de `src/keys.rs:87-137, 176-318, 405, 619-623` y búsqueda `rg REPORT_ALTERNATE_KEYS src/`.
9. **Impacto en el usuario:** Secuencias `:3u` inesperadas en TUIs con `DISAMBIGUATE | REPORT_EVENT_TYPES`, pérdida de teclas alternas y fallo de `Ctrl+Alt+<letra>` en modo legacy.
10. **Plataformas afectadas:** `Todas` (con impacto extra en X11 para Shift en símbolos).
11. **Solución recomendada:** Aplicar en `key_up_event_to_bytes` las mismas condiciones de elegibilidad de `encode_kitty_key`, añadir soporte de tecla alterna para `REPORT_ALTERNATE_KEYS` y corregir `!ctrl` en `encode_legacy_key`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test de simetría `KeyDown`/`KeyUp` en `src/keys.rs` bajo `DISAMBIGUATE | REPORT_EVENT_TYPES` vs `REPORT_ALL_KEYS_AS_ESC | REPORT_EVENT_TYPES`.

#### `AUD-035` — Múltiples `.unwrap()`/`panic!()` en rutas activas de `patches/gpui-pre-linux`
1. **Identificador único:** `AUD-035`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `patches/gpui-pre-linux/src/linux/wayland/client.rs:2076, 2120, 2165, 2257, 2439, 2498, 2558, 2568, 2575, 2590, 2704, 2717, 2913`; `patches/gpui-pre-linux/src/linux/wayland/clipboard.rs:80, 87, 255`; `patches/gpui-pre-linux/src/linux/x11/client.rs:2638, 2646`
5. **Descripción:** El backend Linux de GPUI contiene numerosos `.unwrap()` y `panic!()` en el despacho de teclado/ratón/portapapeles (`keymap_state.unwrap()`, `mouse_location.unwrap()`, `Pipe::new().unwrap()`, `flush().unwrap()`, `insert_source().unwrap()`) y en la lectura de `GPUI_X11_SCALE_FACTOR`.
6. **Causa raíz:** Uso de `.unwrap()` sin guarda defensiva ante eventos fuera de orden del compositor Wayland, agotamiento de FDs (`EMFILE`), desconexión del socket o valores inválidos de entorno.
7. **Pasos de reproducción:** Lanzar con `GPUI_X11_SCALE_FACTOR=invalid` (en X11 -> `panic!`), o recibir en Wayland `wl_keyboard.modifiers`/`key` antes de `keymap`, evento de puntero sin `mouse_location` o `EMFILE` al copiar/pegar.
8. **Evidencia o mediciones:** Verificado línea a línea con `rg -n "unwrap\(|expect\(|panic!\(" patches/gpui-pre-linux/src/`.
9. **Impacto en el usuario:** Cierre abrupto (`panic`) de toda la ventana y todas sus pestañas ante anomalías del compositor o variables malformadas.
10. **Plataformas afectadas:** `Linux` (Wayland y X11).
11. **Solución recomendada:** Reemplazar por retornos tempranos con `log::warn!`/`log::error!` (`let Some(...) = ... else { return; }`, `unwrap_or_default()`, propagación de `Result` y fallback a `DpiMode::NotSet`).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests en `x11/client.rs` para `GPUI_X11_SCALE_FACTOR` inválido y en `wayland/client.rs` para `Modifiers`/`Key` con `keymap_state == None`.

#### `AUD-036` — Inconsistencias HiDPI y escalado fraccionario en Linux
1. **Identificador único:** `AUD-036`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `patches/gpui-pre-linux/src/linux/x11/client.rs:628-631, 2624-2697`; `patches/gpui-pre-linux/src/linux/wayland/window.rs:1185-1198, 1458, 1480, 1494, 1570-1573, 1821-1837`; `src/app/layout.rs:460-478`
5. **Descripción:** (1) En X11, el factor de escala se calcula una vez al inicio y `XDPEvent::TextScaleFactor` es no-op; (2) en Wayland, `wp_viewport.set_destination` y `xdg_surface.set_window_geometry` truncan tamaños lógicos con `as i32` en lugar de `.round() as i32` (y si falta `wp_viewporter`, `PreferredBufferScale` queda ignorado); y (3) `sync_pane_sizes` construye `sync_key` sin `window.scale_factor()`.
6. **Causa raíz:** Falta de manejo de cambios dinámicos DPI en X11, truncamiento hacia cero `f32::from(...) as i32` en Wayland (`wayland/window.rs:1190, 1572, 1829`), y omisión de `scale_factor` en `sync_key` (`layout.rs:465`).
7. **Pasos de reproducción:** Redimensionar ventana bajo compositor Wayland con escala `1.25x`/`1.5x` generando dimensiones lógicas fraccionarias, o cambiar DPI/monitor en X11 con Edda abierto.
8. **Evidencia o mediciones:** Lectura directa de `x11/client.rs:628-631`, `wayland/window.rs:1190, 1572, 1829` y `src/app/layout.rs:465`.
9. **Impacto en el usuario:** Desajuste de 1 px / ligero desenfoque bajo escalado fraccionario Wayland y falta de reescalado dinámico en X11.
10. **Plataformas afectadas:** `Linux` (Wayland y X11).
11. **Solución recomendada:** Usar `.round() as i32` en `wayland/window.rs`, aplicar `set_buffer_scale` como fallback cuando `viewport.is_none()`, e incluir `window.scale_factor().to_bits()` en `sync_key`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `wayland/window.rs` para redondeo de viewport fraccionario y en `layout.rs` para invalidación de `sync_key` al cambiar `scale_factor`.

#### `AUD-037` — `EddaApp::render` monolítico reconstruyendo toda la barra/árbol y `scan_process_titles` barriendo todas las pestañas
1. **Identificador único:** `AUD-037`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/render.rs:18-409`; `src/app/layout.rs:89-181, 290-295`
5. **Descripción:** Toda la ventana (barra de título, pestañas, grupos, árbol de splits, scrollbars y overlays) se reconstruye en `EddaApp::render` ante cualquier `cx.notify()` (incluyendo blink del cursor o salida de un único panel). Además, `publish_ready_snapshots` dispara periódicamente `scan_process_titles` sobre **todas** las pestañas sin título personalizado cada 1,5 s.
6. **Causa raíz:** Todo reside en la entidad raíz `EddaApp` (`render.rs:18`), y `scan_process_titles` (`layout.rs:89-181, 290-295`) recorre `self.tabs` completo (consultando `/proc` en Linux o `ProcessTreeSnapshot::capture()` en macOS/Windows).
7. **Pasos de reproducción:** Abrir 50–100 pestañas sin `custom_title` y mantener actividad en la pestaña activa: cada tick/blink reconstruye toda la UI y cada 1,5 s escanea procesos de las 100 pestañas.
8. **Evidencia o mediciones:** Lectura directa de `src/app/render.rs:18-86, 271-363` y `src/app/layout.rs:89-181, 290-295`.
9. **Impacto en el usuario:** Mayor coste por frame en Taffy/GPUI durante blink, selección o streaming PTY en sesiones con decenas de pestañas.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Extraer la barra de pestañas (`TitlebarView`) a una sub-entidad independiente y priorizar `scan_process_titles` para pestañas activas/visibles o con cambio reciente de actividad.
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Benchmark de tiempo de frame con 100 pestañas durante blink de cursor y salida PTY en un único panel.

#### `AUD-038` — `extract::display_width` por `char` desalinea enlaces y resaltado de búsqueda en emojis ZWJ/VS16
1. **Identificador único:** `AUD-038`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/extract.rs:236-243`, `src/pty/query.rs:381-409`, `src/pty/links.rs:114-121, 167-177`
5. **Descripción:** `extract::display_width` calcula el ancho como `s.chars().map(|c| c.width().unwrap_or(1)).sum()` por codepoint suelto en vez de cluster/celda del grid (`UnicodeWidthStr::width`). En líneas con `👨‍👩‍👧‍👦` (`8` vs `2` cols) o `❤️` (`1` vs `2` cols), desalinea las columnas devueltas por `search_all` y `find_link_at_col`/`link_at`.
6. **Causa raíz:** Suma por `char` en `extract.rs:241` en lugar de usar `UnicodeWidthStr::width(s)` o la geometría real de celdas de `Crosswords` / `TermLine` (coherente con `ui/terminal_view/lines.rs:21, 121`).
7. **Pasos de reproducción:** Imprimir `\x1b[?2027h👨‍👩‍👧‍👦 https://edda.dev\r\n` y llamar a `session.link_at(0, 5)` o `search_all("edda", ...)`: `display_width("👨‍👩‍👧‍👦 ")` devuelve `9` en lugar de `3`.
8. **Evidencia o mediciones:** Lectura directa de `src/pty/extract.rs:237-243` frente a `rio-vt-0.5.32/src/crosswords/mod.rs:3752-3757` y `unicode-width-0.2.3/src/lib.rs:257-261`.
9. **Impacto en el usuario:** Imposibilidad de hacer clic en URLs/`file:line` a la derecha de emojis compuestos y resaltado desplazado en `Ctrl+F`.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Usar `unicode_width::UnicodeWidthStr::width(s)` en `extract::display_width` (o mapear columnas directamente desde las celdas de `Crosswords` / `TermLine`).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `src/pty/tests_osc.rs` con `\x1b[?2027h👨‍👩‍👧‍👦 https://edda.dev` y `❤️ src/main.rs:10` comprobando `link_at` y `search_all`.

#### `AUD-039` — Fuga de proceso hijo en `spawn.rs` ante fallo de inicialización post-spawn
1. **Identificador único:** `AUD-039`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/spawn.rs:142-156, 215-291`
5. **Descripción:** Tras lanzar el proceso hijo en `PtySession::spawn_with_shell_integration` (`pair.slave.spawn_command(cmd)` en línea 142), si falla `try_clone_reader()`, `take_writer()`, `PtyWriter::for_master()` o `thread::Builder::spawn()`, se retorna `Err` dejando al `child` vivo sin `kill()` ni `wait()`.
6. **Causa raíz:** Uso directo de `?` / `.map_err(...)` tras `spawn_command` sin guarda RAII de limpieza (a diferencia de `src/daemon/server.rs:431-433`).
7. **Pasos de reproducción:** Ejecutar `spawn_with_shell_integration` bajo presión de `RLIMIT_NPROC`/`EMFILE` de modo que `spawn_command` tenga éxito y `thread::Builder::spawn` (`217`) falle.
8. **Evidencia o mediciones:** Lectura directa de `src/pty/spawn.rs:142-155, 291`.
9. **Impacto en el usuario:** Procesos shell huérfanos o zombis cuando falla parcialmente la apertura de una pestaña bajo agotamiento de recursos.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Añadir una pequeña guarda local antes de devolver `Ok(Self)` que llame a `child.kill()` y `child.wait()` si algún paso intermedio devuelve `Err`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario sobre helper post-spawn con fallo simulado verificando la terminación y recolección del hijo.

#### `AUD-040` — `FilterCache` devuelve resultados obsoletos tras `clear_saved_history` + nuevo crecimiento
1. **Identificador único:** `AUD-040`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/query.rs:422-466`
5. **Descripción:** `FilterCache::update` invalida su caché solo si cambia `geometry` o disminuyen `start` o `screen`. Si se ejecuta `clear_screen()` (`clear_saved_history()` pone `history_size = 0` manteniendo `lines_evicted`) y se imprime suficiente salida nueva para superar el `history_size` anterior antes del próximo `FilterCache::update`, el caché no se resetea y devuelve coincidencias fantasma del historial borrado.
6. **Causa raíz:** `FilterCache` carece de un contador/epoch de borrado de historial (`history_epoch`).
7. **Pasos de reproducción:** Llenar 100 líneas con `"hit"`, abrir Live Filter (`screen = 100`), ejecutar `clear_screen()` (`Ctrl+L`) e imprimir 120 líneas sin `"hit"` antes de la siguiente actualización del filtro.
8. **Evidencia o mediciones:** `src/pty/query.rs:463-465` frente a `src/pty/input.rs:246`.
9. **Impacto en el usuario:** Coincidencias fantasma o desfasadas en Live Filter tras limpiar pantalla durante salida rápida.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Incrementar un `AtomicU64` (`history_epoch`) en `PtySession::clear_screen` y validarlo en `FilterCache::update`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `src/pty/tests.rs` que filtre 30 líneas con `"hit"`, llame `clear_screen()`, alimente 50 líneas sin `"hit"` y verifique 0 coincidencias.

#### `AUD-041` — `PtySession::current_cwd` consulta `shell_pid` tras finalizar el proceso (riesgo de reciclaje de PID)
1. **Identificador único:** `AUD-041`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/query.rs:118-137`
5. **Descripción:** `PtySession::current_cwd` lee `self.shell_pid?` directamente en lugar de `self.shell_pid()?`, sin verificar `self.is_exited()`. Si la sesión terminó (y no hay `OSC 7` local), sigue consultando `/proc/<pid>/cwd` o información del proceso con riesgo de consultar un PID reciclado tras horas de uso.
6. **Causa raíz:** Omisión de la comprobación `self.is_exited()` ya presente en `PtySession::shell_pid(&self)` (`src/pty/session.rs:536-538`).
7. **Pasos de reproducción:** Abrir una pestaña sin `OSC 7`, dejar que finalice (`exited == true`), mantenerla retenida y consultar `current_cwd()` (p. ej. al guardar sesión o duplicar).
8. **Evidencia o mediciones:** `src/pty/query.rs:124` (`let pid = self.shell_pid?;`) frente a `src/pty/session.rs:536-538`.
9. **Impacto en el usuario:** Syscalls innecesarias o directorio de trabajo erróneo si el SO recicla el PID tras uso prolongado.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Sustituir `self.shell_pid?` por `self.shell_pid()?` en `src/pty/query.rs:124`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario con `exited = true` y `shell_pid = Some(std::process::id())` verificando `current_cwd() == None` sin `osc7`.

#### `AUD-042` — `ssh_transfer.rs` parpadea consola en Windows, no expande `~/` en `-i` y carece de `ConnectTimeout`
1. **Identificador único:** `AUD-042`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ssh_transfer.rs:289-292, 329-340`
5. **Descripción:** Al soltar archivos para subida `scp` en un panel SSH: (1) en Windows, `run_scp_upload` lanza `Command::new("scp")` sin `.creation_flags(CREATE_NO_WINDOW)`, parpadeando ventanas de consola; (2) si `target.identity` usa `~/...` (`user@host -i ~/.ssh/id`), `~` no se expande y `scp` falla; y (3) no se pasa `-o ConnectTimeout=...`, bloqueando el worker ante hosts que descartan paquetes.
6. **Causa raíz:** Invocación directa de `Command::new("scp")` sin helper `#[cfg(windows)]` (`0x0800_0000` como `src/wsl.rs:25-29`), sin expansión con `home_dir()` y sin opción `ConnectTimeout`.
7. **Pasos de reproducción:** En Windows soltar archivo sobre panel SSH -> parpadeo consola; o usar target `"user@host -i ~/.ssh/prod"` -> `Identity file ~/.ssh/prod not accessible`.
8. **Evidencia o mediciones:** Lectura directa de `src/ssh_transfer.rs:289-292, 330, 337`.
9. **Impacto en el usuario:** Parpadeos de consola en Windows, fallos de subida con `-i ~/...` y bloqueos largos del hilo de transferencia ante hosts inaccesibles.
10. **Plataformas afectadas:** `Todas` (parpadeo consola en `Windows`; `-i ~/` y `ConnectTimeout` en `Todas`).
11. **Solución recomendada:** Aplicar `CREATE_NO_WINDOW` en `#[cfg(windows)]`, expandir `~/` en `target.identity` vía `platform::home_dir()` y añadir `-o ConnectTimeout=10` en `build_scp_args`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `src/ssh_transfer.rs` verificando `-o ConnectTimeout=10` y expansión de `-i ~/.ssh/prod`.

#### `AUD-043` — `send_daemon_resize` ignora errores de escritura parcial sin cerrar el stream del daemon
1. **Identificador único:** `AUD-043`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/daemon/client.rs:68-78, 352, 427` y `src/daemon/protocol.rs:154-181` (`src/pty/writer.rs:33-38`)
5. **Descripción:** `DaemonPtyWriter::write` cierra explícitamente el `UnixStream` tras error porque `write_frame` (`write_vectored` en bucle) puede haber escrito un frame parcial. Sin embargo, `send_daemon_resize` comparte el mismo `Arc<Mutex<UnixStream>>` (con `write_timeout = 2s`) y hace `let _ = write_resize(...)` sin cerrar el stream ante fallo (mismo patrón en `ReplyRoute::Remote` en `pty/writer.rs:35-37`), dejando bytes truncados que desalinean los frames siguientes.
6. **Causa raíz:** Omisión de `s.shutdown(Shutdown::Both)` en la rama de error de `send_daemon_resize` (`daemon/client.rs:75-77`) y `ReplyRoute::Remote`.
7. **Pasos de reproducción:** Saturar la lectura en el daemon o provocar timeout parcial de 2 s durante `send_daemon_resize` y luego enviar teclas (`write_data`).
8. **Evidencia o mediciones:** Comparación directa `src/daemon/client.rs:51-57` vs `68-77` y `src/daemon/protocol.rs:165-179`.
9. **Impacto en el usuario:** Desconexión abrupta de la sesión o corrupción del framing binario tras un timeout transitorio de redimensionamiento.
10. **Plataformas afectadas:** `Linux`, `macOS`.
11. **Solución recomendada:** Ejecutar `let _ = s.shutdown(Shutdown::Both);` cuando `write_resize` retorne `Err` en `send_daemon_resize` y en `ReplyRoute::Remote`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `src/daemon/client.rs` con stream bloqueado/timeout corto comprobando `shutdown` tras fallo de `send_daemon_resize`.

#### `AUD-044` — Directorio y socket del daemon sin endurecimiento `0700`/validación de symlinks ni atomicidad en `.lock`/`bind`
1. **Identificador único:** `AUD-044`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/daemon/mod.rs:63-70` y `src/daemon/server.rs:529-580`
5. **Descripción:** A diferencia de `ControlServer` (`src/control/server.rs:338-385`), `daemon_socket_path()` crea `~/.cache/edda` con permisos por defecto de `umask`, cae directamente a `/tmp/edda-{uid}-daemon.sock` si falla `cache_dir()`, abre `.lock` sin validar symlinks/propietario y ajusta `0o600` del socket *después* de `UnixListener::bind` (ventana TOCTOU).
6. **Causa raíz:** Falta de reutilización de `ensure_secure_runtime_dir` en `daemon/mod.rs:64-69` y orden `bind` -> `set_permissions(0o600)` en `daemon/server.rs:577-579`.
7. **Pasos de reproducción:** Ejecutar `edda daemon` con `umask 0022` o sin `HOME`/`XDG_CACHE_HOME` y observar permisos de directorio/socket y apertura del `.lock`.
8. **Evidencia o mediciones:** Comparación directa entre `src/control/server.rs:338-385` y `src/daemon/mod.rs:63-70` + `src/daemon/server.rs:534-580`.
9. **Impacto en el usuario:** Posible exposición en sistemas multiusuario si `cache_dir()` cae a `/tmp` o breve ventana tras `bind`.
10. **Plataformas afectadas:** `Linux`, `macOS`.
11. **Solución recomendada:** Aplicar `0700` y rechazo de symlinks en el directorio padre (usando `/tmp/edda-{uid}` `0700` en fallback), validar `symlink_metadata` en `.lock` y proteger creación del socket dentro del directorio `0700`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `src/daemon/tests.rs` verificando permisos `0700`/`0600` y rechazo de symlinks en el directorio del socket.

#### `AUD-045` — `send_desktop_notification` no-op en Windows y `has_child_process` en Linux limitado a `/proc/{pid}/task/{pid}/children`
1. **Identificador único:** `AUD-045`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/platform.rs:338-357, 448-455`
5. **Descripción:** (1) `send_desktop_notification` descarta `(title, body)` en Windows (`#[cfg(target_os = "windows")]`), anulando `terminal.notify_long_command_secs`; y (2) `has_child_process` en Linux lee únicamente `/proc/{pid}/task/{pid}/children`, devolviendo `false` en kernels sin `CONFIG_PROC_CHILDREN` o cuando un proceso padre multihilo hace `fork` desde otro `tid != pid`.
6. **Causa raíz:** Falta de implementación Toast en Windows (`platform.rs:352-355`) y lectura exclusiva de `/proc/{pid}/task/{pid}/children` sin fallback a `/proc/{pid}/task/*/children` (`448-455`).
7. **Pasos de reproducción:** En Windows habilitar `notify_long_command_secs = 5` tras comando largo -> sin notificación; en Linux con padre multihilo haciendo `fork` desde hilo secundario y `confirm_close_running = true` -> cierra sin confirmar.
8. **Evidencia o mediciones:** Lectura directa de `src/platform.rs:352-355` y `452-454`.
9. **Impacto en el usuario:** Silencio de notificaciones de comandos largos en Windows y posible omisión de confirmación al cerrar pestañas con subprocesos en Linux.
10. **Plataformas afectadas:** `Windows` (notificaciones) y `Linux` (`has_child_process`).
11. **Solución recomendada:** Implementar notificaciones Toast en Windows y en Linux recorrer `/proc/{pid}/task/*/children` (o fallback acotado) cuando `/proc/{pid}/task/{pid}/children` falle o esté vacío con múltiples hilos.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en Linux con proceso multihilo creando un hijo desde hilo secundario para verificar `has_child_process`.

#### `AUD-046` — `keyring = "4.2"` con feature `v1` (`LazyLock` irreversible) y `74` crates con versiones duplicadas en `Cargo.lock`
1. **Identificador único:** `AUD-046`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático + inspección de Cargo.lock)`
4. **Archivo y líneas exactas:** `Cargo.toml:12, 21, 22` y `Cargo.lock` (`src/profiles.rs:68-74, 150-154`, `src/ui/settings/profiles/credentials.rs:45-93`)
5. **Descripción:** `keyring = "4.2"` (añadido en `396744f`) activa su feature por defecto `v1`, cuya propia documentación desaconseja usarla en aplicaciones que requieren control del almacén. `keyring::v1::Entry` usa `static SET_CREDENTIAL_STORE_RESULT: LazyLock<Result<()>>` que fija de forma irreversible cualquier fallo inicial de D-Bus/llavero durante toda la vida del proceso y ejecuta IPC síncrona (`zbus 5.19.0`). Además, `Cargo.lock` acumula `74` paquetes con versiones duplicadas sobre `683` totales.
6. **Causa raíz:** Uso de `keyring = "4.2"` (`v1`) y divergencia de versiones entre dependencias directas y `gpui-pre`/`notify-rust` (`zbus 5.19.0` + `6.6.0`, `sysinfo 0.31.4` + `0.35.2`, `toml 0.8.23` + `1.2.3`, `rand 0.8.8` + `0.9.5`, `getrandom` ×3, `windows*` ×3).
7. **Pasos de reproducción:** Inspeccionar `Cargo.toml:12`, `keyring-4.2.0/src/v1.rs` y contar versiones múltiples por paquete en `Cargo.lock`.
8. **Evidencia o mediciones:** Análisis directo de `Cargo.lock`: `683` paquetes totales, `74` crates duplicados (`zbus: ['5.19.0', '6.6.0']`, `sysinfo: ['0.31.4', '0.35.2']`, `toml: ['0.8.23', '1.2.3+spec-1.1.0']`, `rand: ['0.8.8', '0.9.5']`, `getrandom` ×3, `windows` ×3); `keyring-4.2.0/src/v1.rs` contiene `static SET_CREDENTIAL_STORE_RESULT: LazyLock<Result<()>>`.
9. **Impacto en el usuario:** Mayor tamaño de binario (`53.3 MiB`) y tiempo de compilación, y bloqueo irreversible del almacén si el llavero estaba bloqueado/caído en el primer acceso.
10. **Plataformas afectadas:** `Todas` (especial impacto de `zbus` en `Linux`).
11. **Solución recomendada:** Desacoplar acceso a credenciales del hilo UI (`AUD-027`), evaluar `keyring-core` + stores nativos reintentables en lugar de `v1`, y alinear versiones compatibles (`toml`, `sysinfo`) a medio plazo.
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test en sandbox sin D-Bus verificando que si el servicio de secretos arranca después, la aplicación puede recuperarse sin quedar bloqueada permanentemente.

#### `AUD-047` — Precedencia de `cwd` y orden de `--cd` tras `--`/`--exec` en rama WSL de `spawn_configured`
1. **Identificador único:** `AUD-047`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/panes.rs:191-207` (`src/app/workspace_launch.rs:134-136`, `docs/configuration.md:57`)
5. **Descripción:** En la rama WSL (`if wsl`) de `spawn_configured`: (1) cuando `use_profile_dir == false` (p. ej. `launch_workspace` con `profile = "acme"` y un `cwd` de workspace) y `wsl_cwd == None`, `panes.rs:197-202` aplica `resolved.cwd` ignorando el directorio del workspace pese a `docs/configuration.md:57`; y (2) al hacer `args.extend(["--cd".into(), path.into()])`, si el `shell` del perfil ya contiene `--`, `-e`, `--exec` o `--cd` (`wsl.exe -d Ubuntu -- zsh`), `--cd` queda al final como flag del shell Linux en vez de antes de `--`.
6. **Causa raíz:** Uso directo de `args.extend` en lugar de `crate::wsl::append_wsl_cd_arg`, y evaluación incondicional de `resolved.cwd` cuando `use_profile_dir == false`.
7. **Pasos de reproducción:** Definir un perfil `acme` con `windows.shell = "wsl.exe -d Ubuntu -- zsh"` y `wsl.cwd = "/home/me"`: genera `["-d", "Ubuntu", "--", "zsh", "--cd", "/home/me"]`.
8. **Evidencia o mediciones:** Lectura directa de `src/app/panes.rs:197-202` frente a `src/app/workspace_launch.rs:134-136` y `docs/configuration.md:57`.
9. **Impacto en el usuario:** Fallo al lanzar perfiles WSL con flags tras `--` y pérdida de prioridad de `cwd` en workspaces WSL.
10. **Plataformas afectadas:** `Windows` (WSL).
11. **Solución recomendada:** Usar `crate::wsl::append_wsl_cd_arg(&program, &mut args, Some(path))` (soportando `~` y `/...`) para insertar `--cd` antes de `--`/`-e`/`--exec`, y respetar el `cwd` del workspace cuando `use_profile_dir == false`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario comprobando que `wsl.exe -d Ubuntu -- zsh` recibe `--cd` antes de `--`.

#### `AUD-048` — Índice posicional `ContextMenuTarget::Tab(usize)` obsoleto cuando pestañas inactivas cierran
1. **Identificador único:** `AUD-048`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/panes.rs:99-102, 522-537`, `src/ui/titlebar/tab_strip.rs:471-500, 613-619`, `src/ui/context_menu/tab_menu.rs:83-134, 304-346`, `src/ui/context_menu/mod.rs`
5. **Descripción:** `ContextMenuTarget::Tab(idx)` y los clics de `tab_strip` almacenan el índice posicional `usize` de `self.tabs` en lugar del identificador estable `Tab.id` (`u64`). Cuando una pestaña inactiva cierra (`prune_exited_panes` no se detiene ante `context_menu.is_some()` y `finalize_after_tab_removal` solo limpia el menú si `removed_active == true`) o cambia `self.tabs` (`tmux -CC` / `SpawnTab`), el menú abierto apunta a otra pestaña o queda fuera de rango.
6. **Causa raíz:** Representación `ContextMenuTarget::Tab(usize)` por índice vectorial (`tab_strip.rs:498`, `tab_menu.rs:83-134`) y ausencia de cierre/invalidación del menú contextual cuando se elimina una pestaña inactiva.
7. **Pasos de reproducción:** Abrir pestañas `[0: sleep 2 && exit, 1: bash, 2: bash]`, abrir menú contextual de pestaña 2 (`Tab(2)`), esperar 2 s a que termine pestaña 0 y hacer clic en «Cerrar pestaña».
8. **Evidencia o mediciones:** Lectura directa de `src/app/panes.rs:99-102, 523`, `src/ui/titlebar/tab_strip.rs:498` y `src/ui/context_menu/tab_menu.rs:83, 98, 134, 304, 316, 346`.
9. **Impacto en el usuario:** Cierre, renombrado o movimiento accidental de la pestaña equivocada cuando termina un proceso en segundo plano mientras el menú contextual está abierto.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Cambiar `ContextMenuTarget::Tab(usize)` a `ContextMenuTarget::Tab(u64)` (`Tab.id`), resolver con `Tab::index_by_id(&app.tabs, id)` en render/acciones, y limpiar `context_menu` si esa pestaña desaparece o cambia `tabs`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario comprobando que tras eliminar una pestaña anterior, `ContextMenuTarget::Tab(id)` sigue resolviendo exactamente la pestaña original.

#### `AUD-049` — Desacuerdo entre vista previa de drag y resultado no-op del drop sobre la cabecera del propio grupo
1. **Identificador único:** `AUD-049`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/titlebar/tab_strip.rs:364-368, 735-748` y `src/app/tab_groups.rs:85`
5. **Descripción:** Al arrastrar una pestaña sobre la cabecera de su propio grupo expandido (`#edda-tab-group`), `DropPreview::new` anima y muestra la pestaña desplazada al final del grupo, pero al soltar el ratón la pestaña regresa a su posición inicial sin moverse.
6. **Causa raíz:** `strip_target` (`tab_strip.rs:735-748`) devuelve `Some(TabDrop::After(index + count - 1))`, pero `.on_drop` de `#edda-tab-group` (`364-368`) llama a `assign_tab_to_group(source, Some(gid), cx)` en vez de `drop_tab`, retornando sin efecto en `if old_group == group_id { return; }` (`tab_groups.rs:85`).
7. **Pasos de reproducción:** En un grupo expandido `[T0(G), T1(G)]`, arrastrar `T0` sobre la cabecera `#edda-tab-group` de `G` (se previsualiza detrás de `T1`) y soltar (`T0` vuelve a la posición 0).
8. **Evidencia o mediciones:** Lectura directa de `src/ui/titlebar/tab_strip.rs:364-368` frente a `740-746`.
9. **Impacto en el usuario:** Salto visual contradictorio entre la previsualización del arrastre y el resultado final del drop.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** En `.on_drop` de `#edda-tab-group`, si la pestaña origen ya pertenece a `gid`, delegar en `drop_tab` al final del grupo (o ajustar la previsualización).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario sobre `DropPreview` y `reposition_tab` verificando coherencia entre vista previa y resultado al soltar sobre cabecera del mismo grupo.

#### `AUD-050` — Materialización completa de elementos y `with_spring` fuera de pantalla + `cx.notify()` cada 40 ms en `schedule_tab_sweep`
1. **Identificador único:** `AUD-050`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/titlebar/tab_strip.rs:248-634` y `src/app/mod.rs:354-368`
5. **Descripción:** Con 50–100 pestañas no colapsadas, `render_tab_strip_and_spacer` construye el árbol completo de elementos GPUI, `SharedString`s y hasta 3 `with_spring` por pestaña (`tab-group-drop` incluso sin drag activo, `tab-preview`, `tab-surface`) para las decenas de pestañas fuera del viewport horizontal. Además, `schedule_tab_sweep` llama `cx.notify()` sobre la entidad raíz `EddaApp` cada 40 ms (25 FPS) mientras exista alguna pestaña visible en estado `Working`.
6. **Causa raíz:** `div().overflow_x_scroll()` sin descarte/virtualización fuera de pantalla en `tab_strip.rs`, instanciación incondicional de `with_spring` y `cx.notify()` raíz cada 40 ms (`app/mod.rs:364`, `activity.rs:36`).
7. **Pasos de reproducción:** Abrir 50–100 pestañas sin agrupar y ejecutar un comando activo (`sleep 10`) en una pestaña visible inactiva.
8. **Evidencia o mediciones:** Lectura directa de `src/ui/titlebar/tab_strip.rs:512-528, 596-600, 626-633`, `src/app/mod.rs:364` y `src/ui/titlebar/activity.rs:36`.
9. **Impacto en el usuario:** Consumo elevado de CPU en reposo aparente durante tareas en segundo plano y mayor tiempo de layout en la barra con 50–100 pestañas.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Adjuntar `with_spring(("tab-group-drop", id))` y `with_spring(("tab-preview", id))` solo cuando `cx.has_active_drag()` o haya transición activa, descartar fuera de viewport y aislar la barra en una sub-entidad GPUI independiente (`AUD-037`).
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Benchmark bajo B4/B6 (100 pestañas + proceso activo en segundo plano) midiendo CPU% y tiempo de frame.

#### `AUD-051` — Atajos `Alt+R`/`Alt+C`/`Alt+T` en overlays interceptan composición `Option`/`AltGr`
1. **Identificador único:** `AUD-051`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/overlays.rs:386-393, 604-618, 883-889` (`src/app/mission_control_input.rs:473-477`)
5. **Descripción:** Los atajos locales `Alt+R` (Live Filter y Search), `Alt+C` (Search) y `Alt+T` (SSH Quick-Connect) interceptan `ks.modifiers.alt` manualmente sin comprobar `prefer_character_input` ni `key_char != key`, impidiendo escribir caracteres compuestos como `ç` (`Option+C`), `®` (`Option+R`) o `†` (`Option+T`) en macOS o combinaciones `AltGr` en Windows.
6. **Causa raíz:** `overlays.rs` evalúa `ks.modifiers.alt && !ks.modifiers.control && !ks.modifiers.platform` sin reutilizar la guarda ya implementada en `src/config/shortcuts.rs:10-21`.
7. **Pasos de reproducción:** Abrir búsqueda (`Cmd+F`) en macOS y pulsar `Option+C` para escribir `ç`: se conmuta `case_sensitive` sin insertar `ç`.
8. **Evidencia o mediciones:** Lectura directa de `src/app/overlays.rs:386-393, 604-618, 883-889` frente a `src/config/shortcuts.rs:10-21`.
9. **Impacto en el usuario:** Imposibilidad de introducir caracteres compuestos sobre `r`/`c`/`t` con `Option`/`AltGr` en cajas de búsqueda/filtro/SSH.
10. **Plataformas afectadas:** `macOS`, `Windows (AltGr)`, `Linux` (teclados con composición Alt).
11. **Solución recomendada:** Reutilizar `matches_shortcut` o un helper `is_alt_shortcut` que herede la guarda de composición de `src/config/shortcuts.rs:10-21`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario con `alt = true`, `key = "c"`, `key_char = Some("ç")` verificando que pasa al `TextInput`.

#### `AUD-052` — Acciones `PreviousTab`/`ReopenTab`/`Find`/`Palette` en `mac_menu.rs` omiten guarda de ventana activa/sin overlays
1. **Identificador único:** `AUD-052`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/mac_menu.rs:182-187`
5. **Descripción:** En la barra de menús nativa de macOS (`mac_menu::attach`), `PreviousTab`, `ReopenTab`, `Find` y `Palette` omiten la guarda `if window.is_window_active() && !app.has_active_overlay()` que sí aplica la macro `command!` justo encima (`164-181`).
6. **Causa raíz:** Uso directo de `cx.listener(...)` en líneas 182–187 sin replicar la comprobación documentada en línea 167.
7. **Pasos de reproducción:** En macOS, con un diálogo modal abierto (`pending_close`) o la ventana en segundo plano, disparar `ReopenTab`/`Find`/`Palette`/`PreviousTab` desde el menú nativo.
8. **Evidencia o mediciones:** Lectura directa de `src/app/mac_menu.rs:164-187`.
9. **Impacto en el usuario:** Acciones del menú nativo en macOS mutan estado detrás de modales de confirmación o sobre ventanas inactivas.
10. **Plataformas afectadas:** `macOS`
11. **Solución recomendada:** Añadir `if window.is_window_active() && !app.has_active_overlay()` a los 4 listeners (y validar `is_window_active()` + `pending_close.is_none()` en `Settings`).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario comprobando que con `pending_close = Some(...)`, las 4 acciones no mutan el estado.

#### `AUD-053` — Fallos de contraste WCAG AA (< 4.5:1) para colores semánticos en `kanagawa-wave`, `nord`, `rose-pine` y `ghostty`
1. **Identificador único:** `AUD-053`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)` *(ratios verificados numéricamente sobre constantes sRGB de `src/theme.rs`)*
4. **Archivo y líneas exactas:** `src/theme.rs:90-164, 272-286, 533-560`, `src/ui/ds/button.rs:44-63`, `src/ui/ds/badge.rs:44-57`, `src/ui/ds/toolbar.rs:77-176`, `src/ui/modals/diff_modal.rs:53-54`
5. **Descripción:** `Theme::success_hsla()`, `error_hsla()`, `warning_hsla()` e `info_hsla()` devuelven `self.ansi[1..=6]` sin ajustar contraste frente a `panel_hsla()` (`tab_active`) tintado al 14–22%, cayendo muy por debajo de WCAG AA (4.5:1) en `kanagawa-wave` (`error`: `2.50:1` / `2.18:1`), `nord` (`error`: `2.68:1` / `2.25:1`), `rose-pine` (`success`: `2.62:1` / `2.20:1`) y `ghostty` (`error`: `3.54:1` / `2.79:1`).
6. **Causa raíz:** Ausencia de ajuste con `ensure_contrast_rgb` en los helpers semánticos de UI de `Theme` y omisión de esos pares en `dialog_and_destructive_text_meet_contrast_target` (`theme.rs:533-560`).
7. **Pasos de reproducción:** Seleccionar `Rosé Pine`, `Kanagawa Wave`, `Nord` o `Graphite` y abrir Mission Control, `diff_modal`, `ssh` o `proposal_bar`.
8. **Evidencia o mediciones:** Cálculo exacto sRGB de `src/theme.rs`: `kanagawa-wave error(ansi1): on panel=2.50, on pill(20%)=2.18`; `nord error(ansi1): on panel=2.68, on pill(20%)=2.25`; `rose-pine success(ansi2): on panel=2.62, on pill(20%)=2.20`; `ghostty error(ansi1): on panel=3.54, on pill(20%)=2.79`.
9. **Impacto en el usuario:** Baja legibilidad en badges de estado (`Working`, `LIVE`), errores de perfil, diffs y botones de acción.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Aplicar `ensure_contrast_rgb(hex, self.tab_active, 4.5)` en los helpers semánticos de UI de `Theme` manteniendo intacto `self.ansi` para el grid terminal.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Ampliar `theme::tests::dialog_and_destructive_text_meet_contrast_target` exigiendo contraste `>= 4.5` sobre `panel` y píldora 20% en todos los temas.

#### `AUD-054` — Desbordamiento de texto en español en `card_menu.rs` y persistencia del menú tras clics con `stop_propagation()`
1. **Identificador único:** `AUD-054`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/mission_control/card_menu.rs:38-70`, `src/ui/mission_control/mod.rs:298-317, 364-368`, `src/ui/mission_control/card_footer.rs:74-108, 179-207`, `src/ui/mission_control/toolbar.rs:381-560, 717-780`
5. **Descripción:** En el menú contextual de tarjetas de Mission Control (`card_menu`): (1) `row_item` inserta `label` sin `.min_w_0().truncate()` dentro de `248px`, por lo que etiquetas en español (`"MCP: Cambiar a Lectura/Escritura"`, `"⤢ Abrir en pantalla completa"`) expulsan el badge de atajo fuera del menú; y (2) `render_card_context_menu` carece de backdrop propio, por lo que clics sobre botones con `cx.stop_propagation()` (`^C`, `y ↵`, `mc-more`, barra superior) ejecutan acciones destructivas directamente sin cerrar el menú abierto.
6. **Causa raíz:** Omisión de `div().min_w_0().truncate()` (`card_menu.rs:65`) y de capa backdrop `.occlude()` alrededor de `mc-card-context-menu` (`mod.rs:364-368`).
7. **Pasos de reproducción:** En español, abrir Mission Control -> clic derecho en una tarjeta -> observar desbordamiento y pulsar `^C Detener` o `Limpiar` fuera del menú.
8. **Evidencia o mediciones:** Lectura directa de `src/ui/mission_control/card_menu.rs:38, 55-68`, `src/i18n/es.rs:173, 175` y `src/ui/mission_control/mod.rs:364-368`.
9. **Impacto en el usuario:** Atajos recortados en español y disparo accidental de acciones destructivas (`^C`, cierres) al intentar descartar el menú contextual.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Envolver `label` en `div().min_w_0().truncate()` (ajustando ancho si procede) y envolver `render_card_context_menu` en un backdrop `.absolute().inset_0().occlude()` que cierre `mc.card_menu = None` ante clic izquierdo/derecho.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test UI verificando que un clic fuera de `mc-card-context-menu` sobre otra tarjeta/botón descarta el menú sin activar la acción subyacente.

#### `AUD-055` — Colisión de `tab_index` y pérdida de foco/scroll en navegación por teclado de submenús contextuales
1. **Identificador único:** `AUD-055`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/context_menu/mod.rs:162-176, 314-371`, `src/ui/context_menu/pane_menu.rs:42-109`, `src/ui/context_menu/tab_menu.rs:52-139, 295-403`, `src/ui/context_menu/send_submenu.rs:68-76`, `src/app/shortcuts.rs:159-187`
5. **Descripción:** Cada submenú (`populate_submenu`, `groups_submenu`, `profiles_submenu`) instancia un `MenuRows::default()` nuevo reiniciando `tab_index` desde `0` (y `send_submenu.rs:74` fija `tab_index(0)` en todas las filas), colisionando con los `tab_index(0..N)` del menú principal que sigue montado. Al navegar con `Down`/`Up`, el foco salta alternadamente entre el menú principal y el submenú, y `follow_focus(&menu.scroll, ...)` desplaza el menú principal en lugar de `submenu_scroll`.
6. **Causa raíz:** Uso de `MenuRows::default()` independientes mientras ambos menús comparten árbol de foco, y falta de conexión de `submenu_scroll` y transferencia de foco al abrir submenús.
7. **Pasos de reproducción:** Clic derecho en panel -> `Down` hasta «Dividir» (o «Enviar a») -> `Enter` -> pulsar `Down`/`Up` con teclado.
8. **Evidencia o mediciones:** Lectura directa de `pane_menu.rs:50`, `tab_menu.rs:303, 363` y `send_submenu.rs:74` frente a `context_menu/mod.rs:314-371`.
9. **Impacto en el usuario:** Navegación por teclado rota en submenús contextuales (`Dividir`, `Grupos`, `Perfiles`, `Enviar a`).
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Deshabilitar `tab_index` del menú principal mientras `menu.submenu.is_some()` (o usar rangos disjuntos), mover el foco al primer ítem del submenú al abrirlo, asignar índices incrementales en `send_submenu` y conectar `menu.submenu_scroll`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario verificando `tab_index` disjuntos cuando hay submenú abierto y secuencia incremental en `send_submenu`.

#### `AUD-056` — Editor de perfiles oculta `common.cwd`/`startup`/`local.env`, atrapa `Tab`, no edita filas por clic y no trunca errores/etiquetas
1. **Identificador único:** `AUD-056`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/settings/profiles.rs:76-107, 194-205, 351-371, 438-475, 518-520`, `src/ui/settings/profiles/entries.rs:102-156`
5. **Descripción:** En el editor de perfiles: (1) `Draft::new` solo carga `local.cwd`/`local.startup` y `common.env`, ocultando `common.cwd`/`common.startup` o `local.env` definidos en `config.toml`; (2) `profiles::handle_key` atrapa `Tab` dentro de `visible_fields()`, impidiendo tabular hacia selectores de color, «Producción», «Guardar» o «Eliminar»; (3) las filas en `entries.rs` no tienen `on_mouse_down` cuando no están editándose (solo son accesibles por el menú `⋯` oculto hasta hover); y (4) `d.error` y `profile_label(id)` (`flex_shrink_0`) no truncan.
6. **Causa raíz:** Diseño de `Draft` acoplado solo a `local_mut(os)` + `common.env`, manejo manual de `Tab` limitado a `d.fields` y falta de handlers/clases de truncamiento.
7. **Pasos de reproducción:** Definir `cwd = "~/code"` a nivel `[profiles.demo]` y `FOO = "bar"` en `[profiles.demo.linux.env]`, abrir Ajustes -> Perfiles -> Editar, intentar tabular a botones o hacer clic directo sobre una fila existente.
8. **Evidencia o mediciones:** Lectura directa de `profiles.rs:87-103, 351, 433-453, 518-520` y `entries.rs:125-155`.
9. **Impacto en el usuario:** Confusión/pérdida de configuración heredada al editar desde UI, accesibilidad por teclado incompleta, mala descubribilidad de edición de variables y cabecera rota con errores/nombres largos.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Mostrar/indicar valores heredados de `common` y overrides `local.env`, permitir clic directo en filas de `entries.rs`, liberar `Tab` en los extremos hacia controles con `tab_index`, añadir `.truncate()` a `d.error` y `.flex_1().min_w_0()` en `profile_label`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests unitarios para `Draft::new` con campos `common`/`local` y navegación `Tab` en `profiles::handle_key`.

#### `AUD-057` — `quiet_action` borra el tono destructivo/acento en `hover` y botones/badges sortean el Design System
1. **Identificador único:** `AUD-057`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/ds/button.rs:135-151`, `src/ui/settings/profiles.rs:466-467, 494-495, 663-664`, `src/ui/mission_control/card_footer.rs:33-109, 166-209`, `src/ui/mission_control/detached.rs:22-42`, `src/ui/mission_control/toolbar.rs:647-783`, `src/ui/search_bar.rs:301-310`, `src/ui/ds/picker.rs:21`, `src/ui/mission_control/chrome.rs:119`
5. **Descripción:** (1) `quiet_action()` (`button.rs:145`) fuerza `.text_color(t.fg_hsla())` en `hover`, borrando el color rojo/acento de «Eliminar» y «Guardar» en perfiles; (2) `detached.rs:22-42` usa `t.muted_hsla()` en reposo para «Terminar…» haciéndolo parecer deshabilitado; (3) `card_footer.rs` y `toolbar.rs` construyen botones ad-hoc con alturas y opacidades dispares fuera de `ds::button`/`ds::toolbar`; y (4) `search_bar.rs` no usa `ds::tinted_badge`, mientras `picker::panel` y `shortcut_popover` eliminan el borde estándar `t.border_hsla()`.
6. **Causa raíz:** Falta de variante `quiet_action_tone` y crecimiento ad-hoc de helpers locales en Mission Control / Search Bar.
7. **Pasos de reproducción:** Pasar el puntero sobre «Eliminar»/«Guardar» en Ajustes -> Perfiles o abrir Mission Control -> «En segundo plano».
8. **Evidencia o mediciones:** Lectura directa de `button.rs:145`, `profiles.rs:663-664`, `detached.rs:38`, `card_footer.rs:33-109, 166-209`, `toolbar.rs:647-783`, `search_bar.rs:301-310`, `picker.rs:21` y `chrome.rs:119`.
9. **Impacto en el usuario:** Inconsistencias visuales, botones destructivos que parecen deshabilitados o pierden señal de peligro en hover y tamaños heterogéneos.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Introducir `quiet_action_tone`, migrar botones/badges locales a `ds::button`/`ds::tinted_badge`, usar `error_hsla` en «Terminar…» y restaurar `t.border_hsla()` en `picker::panel` y `shortcut_popover`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Inspección visual automatizada sobre los 8 temas bajo Wayland/X11.

#### `AUD-058` — `TextInput` sin scroll horizontal al caret en overlays, etiquetas sin truncar y manejo inconsistente de clic derecho en `proposal_bar`/`diff_modal`/`ssh`
1. **Identificador único:** `AUD-058`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/palette.rs:648`, `src/ui/ssh.rs:371-394, 437-449`, `src/ui/mission_control/card_header.rs:152-164`, `src/ui/modals/proposal_bar.rs:30-62`, `src/ui/modals/diff_modal.rs:146-158`, `src/ui/search_bar.rs:130-139`, `src/ui/mission_control/toolbar.rs:110-140`, `src/ui/mission_control/bars.rs:129-140`, `src/ui/mission_control/card_footer.rs:114-129`, `src/ui/settings/agents_shortcuts.rs:404-427`
5. **Descripción:** (1) Todos los `TextInput` fuera de `profiles.rs` (`search_bar`, `toolbar`, `bars`, `card_footer`, `palette`, `history`, `ssh`) usan `overflow_hidden()` en lugar de `overflow_x_scroll().track_scroll(...)`, ocultando el caret al escribir cadenas largas; (2) `palette.rs:648`, `ssh.rs:371-394`, `card_header.rs:154`, `proposal_bar.rs:56-62` y `agents_shortcuts.rs:410-422` no aplican `.min_w_0().truncate()`; y (3) `proposal_bar.rs` deja atravesar el clic derecho hacia el terminal subyacente y `diff_modal.rs`/`ssh.rs` no cierran con clic derecho en el backdrop.
6. **Causa raíz:** Falta de componente reutilizable `TextInput` con scroll al caret y omisión puntual de `.truncate()` / `MouseButton::Right`.
7. **Pasos de reproducción:** Redimensionar a ~500×400 px con títulos/hosts largos, escribir >25 caracteres en `Ctrl+Shift+F` / MC `/`, o hacer clic derecho sobre `proposal_bar`.
8. **Evidencia o mediciones:** Lectura directa de todas las líneas citadas.
9. **Impacto en el usuario:** Escritura a ciegas en búsquedas largas, solapamiento/recorte de badges y menús contextuales abriéndose debajo de `proposal_bar`.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Envolver etiquetas con `.flex_1().min_w_0().truncate()`, dotar de scroll horizontal al caret a los `TextInput` de overlays y capturar `MouseButton::Right` en `proposal_bar`, `diff_modal` y `ssh`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Smoke test visual en ventana estrecha (`520×360`) y verificación de clics derecho/izquierdo en `proposal_bar`.

#### `AUD-059` — Etiquetas engañosas de `ControlMaster` en Windows y resolución ambigua por prefijo en `ssh.rs::resolved_target()`
1. **Identificador único:** `AUD-059`
2. **Severidad:** `P2`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/ssh.rs:99-112, 125-159, 334-339`, `src/i18n/en.rs:115, 122`, `src/i18n/es.rs:115, 122`
5. **Descripción:** (1) Aunque `build_ssh_command()` limita `ControlMaster` a `#[cfg(unix)]`, el overlay SSH muestra `"Conectar por SSH (ControlMaster reutilizable)"` y `"(ControlMaster activo)"` en Windows; y (2) en `ssh.rs:104`, `!typed.contains('@')` provoca que al teclear una IP/host literal sin `@` (p. ej. `10.0.0.5`) que sea subcadena de un host guardado en `~/.ssh/known_hosts` (`10.0.0.50`), `Enter` conecte a `10.0.0.50` en lugar de `10.0.0.5`.
6. **Causa raíz:** Textos de `ControlMaster` sin guarda `cfg!(unix)` y condición `!typed.contains('@')` en `resolved_target()`.
7. **Pasos de reproducción:** En Windows abrir `Ctrl+Shift+S`; o teniendo `10.0.0.50` en `known_hosts`, escribir `10.0.0.5` y pulsar `Enter`.
8. **Evidencia o mediciones:** `src/ui/ssh.rs:104` y `133-144` vs `337, 425`.
9. **Impacto en el usuario:** Mensajes falsos sobre `ControlMaster` en Windows y posible conexión al servidor equivocado por coincidencia parcial de IP/alias.
10. **Plataformas afectadas:** `Windows` (`ControlMaster`); `Todas` (`resolved_target`).
11. **Solución recomendada:** Condicionar con `cfg!(unix)` los textos de `ControlMaster` y en `resolved_target()` priorizar coincidencia exacta o entrada literal cuando `typed` no coincida exactamente y el usuario no haya seleccionado una fila de la lista.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests unitarios en `ssh::tests` para `resolved_target()` con prefijo de IP en `hosts` y textos `cfg!(unix)` vs `not(unix)`.

---

### 9.4 Severidad `P3` (10 hallazgos)

#### `AUD-060` — `edda ctl send >64 KiB` falla con error opaco de `tieline` (`response id mismatch`)
1. **Identificador único:** `AUD-060`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (reproducido dinámicamente)`
4. **Archivo y líneas exactas:** `src/control/mod.rs:18`, `src/control/server.rs:79`
5. **Descripción:** Al enviar un payload mayor que `MAX_REQUEST_BYTES` (`64 KiB`) mediante `edda ctl send`, la CLI falla con un error interno críptico de `tieline` (`response id mismatch: expected Some(1), got None`) sin indicar el límite de 64 KiB.
6. **Causa raíz:** `ControlServer` fija `max_line_bytes = MAX_REQUEST_BYTES` (`64 * 1024`), y al rechazar/cortar la línea sobredimensionada en el servidor, el cliente reporta desincronización de ID en lugar de validar antes de enviar.
7. **Pasos de reproducción:** Con `[control] enabled = true`, ejecutar `./target/release/edda ctl send 1 "<payload_70KB>"`.
8. **Evidencia o mediciones:** `B6.3a`: `32KB: rc=0 (9.7 ms)` | `70KB: rc=1 (5.7 ms) err=edda ctl error: tieline call error: io error: response id mismatch: expected Some(1), got None`.
9. **Impacto en el usuario:** Scripts o agentes que envían bloques grandes reciben un error incomprensible sin indicación del límite de 64 KiB.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Validar en `edda ctl` / `send_request` antes de enviar si la línea serializada supera `MAX_REQUEST_BYTES` y devolver un error explícito (`request exceeds 64 KiB limit`).
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `control::cli` comprobando el mensaje de error legible al superar `64 KiB`.

#### `AUD-061` — Inconsistencias menores de DS/i18n en `pane.rs`, `Box::leak`/código muerto en X11, doble `load_or_create` en `main.rs` y `target/` en `ui-smoke.sh`
1. **Identificador único:** `AUD-061`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/terminal_view/pane.rs:386-417, 461-467, 528-558`; `patches/gpui-pre-linux/src/linux/x11/clipboard.rs:520-535`; `patches/gpui-pre-linux/src/linux/x11/client.rs:227, 1157, 1536`; `patches/gpui-pre-linux/src/linux/x11/xim_handler.rs:34`; `src/main.rs:144-149, 197-205, 252`; `scripts/ui-smoke.sh:9, 30, 32, 51-81`
5. **Descripción:** (1) `pane.rs` hardcodea `" · Reconnect ↵"` / `" · Reconectar ↵"` y usa `px(...)` literales fuera de `ds::space::*`; (2) `x11/clipboard.rs:528` usa `Box::leak` en `ATOM_NAME_CACHE`, `x11/client.rs` mantiene `pre_key_char_down` sin leer y `xim_handler.rs:34` fija locale `"C"`; (3) `main.rs` llama dos veces a `EddaConfig::load_or_create()` al validar `--profile`/`--workspace` (creando `config.toml` incluso si `--profile` falla con `rc=2`) e ignora `--working-dir=` vacío; y (4) `scripts/ui-smoke.sh` crea `$PWD/target/ui-smoke.*` sin limpieza, depende de `weston` y usa coordenadas fijas.
6. **Causa raíz:** Literales locales fuera de `ds`/`i18n`, restos de `zed@a36d485` en `gpui-pre-linux`, validaciones duplicadas en `main.rs` y script smoke no aislado en `$TMPDIR`.
7. **Pasos de reproducción:** Inspección estática de los rangos citados y ejecución conceptual de `edda --profile invalido` sin `config.toml` previo.
8. **Evidencia o mediciones:** Lectura directa de `pane.rs`, `x11/{clipboard,client,xim_handler}.rs`, `main.rs` y `scripts/ui-smoke.sh`.
9. **Impacto en el usuario:** Deuda técnica menor; creación inesperada de `config.toml` ante error CLI; suciedad en `target/` tras `ui-smoke.sh`.
10. **Plataformas afectadas:** `pane.rs`/`main.rs`: `Todas`; `x11/*` y `ui-smoke.sh`: `Linux`.
11. **Solución recomendada:** Mover strings/tokens de `pane.rs` a `i18n`/`ds`, eliminar `pre_key_char_down`, usar lectura sin creación de `config.toml` para validar CLI y mover `ui-smoke.sh` a `mktemp -d` con `trap` de limpieza.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `main.rs` verificando que `--profile desconocido` y `--working-dir=` no escriben en `XDG_CONFIG_HOME`.

#### `AUD-062` — Respuestas `RioEvent::PtyWrite` no DA1/DA2 omiten comprobación de `ECHO` y `DeviceReply`
1. **Identificador único:** `AUD-062`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/pty/radar.rs:163-170`, `src/pty/writer.rs:18-43`
5. **Descripción:** `EddaEventListener::flush_deferred` solo enruta vía `writer.device_reply(...)` respuestas DA1/DA2 (`\x1b[?...c` / `\x1b[>...c`). Otras respuestas automáticas (`DECRQM`, Kitty `?u`, `XTVERSION`, OSC 10/11, CPR/DSR) pasan por `writer.input()`, saltándose el chequeo `termios.ECHO` en `ReplyRoute::Local` y `ClientReq::DeviceReply` en `ReplyRoute::Remote`.
6. **Causa raíz:** Filtro excesivamente estrecho en `src/pty/radar.rs:165`.
7. **Pasos de reproducción:** Un TUI consulta `\x1b[?u` o `\x1b[?2026$p` y sale restaurando `stty sane` (`ECHO` activo) antes de vaciarse la respuesta.
8. **Evidencia o mediciones:** Lectura directa de `src/pty/radar.rs:165-169` frente a `src/pty/writer.rs:22-38`.
9. **Impacto en el usuario:** Impresión ocasional de códigos de escape en el prompt al cerrar bruscamente un TUI.
10. **Plataformas afectadas:** `Linux`, `macOS` (`#[cfg(unix)]`).
11. **Solución recomendada:** Enrutar al menos `DECRQM`, Kitty `?u`, `XTVERSION` (`>|`) y OSC 10/11 por `device_reply` (manteniendo compatibilidad de herramientas simples con `\x1b[6n` si dependen de tty cooked).
12. **Riesgo de la corrección:** `Medio`
13. **Test de regresión recomendado:** Test PTY enviando consulta `\x1b[?u` / `\x1b[?2026$p` en raw mode y verificando ausencia de eco tras `stty sane`.

#### `AUD-063` — Brechas de cobertura unitaria en `profile_shell` y casos borde PTY/tmux
1. **Identificador único:** `AUD-063`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático + cargo test)`
4. **Archivo y líneas exactas:** `src/pty/shell_integration.rs:533-613`, `src/pty/tests.rs`, `src/tmux/parser.rs:356-474`, `src/pty/links.rs:234-316`
5. **Descripción:** `profile_shell` (`396744f`) carece por completo de tests unitarios para sus 5 shells (`zsh`, `bash`, `fish`, `pwsh`, `cmd.exe`), lo que dejó pasar `AUD-013` y `AUD-014`. Faltan también tests unitarios para `\x1b\\` dentro de `%begin...%end`, intercalado de `TmuxPaneWriter`, `resize` bajo `REDRAW_GRACE_MS` y `link_at`/`search_all` con emojis ZWJ.
6. **Causa raíz:** Omisión de tests unitarios en `396744f` y casos borde de emulación/tmux.
7. **Pasos de reproducción:** Ejecutar `cargo test --locked -- profile_shell` -> 0 tests coinciden.
8. **Evidencia o mediciones:** `rg "profile_shell" src/` muestra 0 apariciones en módulos `#[cfg(test)]`.
9. **Impacto en el usuario:** Regresiones silenciosas en hooks de perfiles y casos borde VT/`tmux`.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Añadir suite de tests unitarios para `profile_shell` (5 shells) y los 4 escenarios borde citados.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Batería de tests en `shell_integration.rs`, `tmux/parser.rs` y `pty/tests.rs`.

#### `AUD-064` — `SOURCE_DATE_EPOCH` en `EDDA_BUILD_ID`, `ProposeSend` sin redacción, `edda_manifest` incompleto y contrato Unix-only/60FPS de `edda-arcade`
1. **Identificador único:** `AUD-064`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/daemon/protocol.rs:38-44`, `build.rs:5-16`, `src/app/control_handler.rs:277-295`, `src/control/protocol.rs:180-210`, `src/plugins.rs:28-44`, `plugins/edda-arcade/src/main.rs:279-283, 344-407`
5. **Descripción:** (1) En builds reproducibles con `SOURCE_DATE_EPOCH` fijo y sin cambiar `CARGO_PKG_VERSION`, `EDDA_BUILD_ID` no cambia y `older_than` nunca pide `RetireWhenIdle` (y `rerun-if-changed=src` puede cachear `EDDA_BUILD_ID` en incrementales); (2) `ProposeSend` emite `text`/`reason` al `EventBus` (`pane.proposal`) y `agent_audit_log` sin `redact_secrets`; (3) `edda_manifest` omite `color`/`share` en `spawn_tab` y `share` en `spawn_split`; y (4) `edda-arcade` falla en Windows (`#[cfg(not(unix))]`) y sigue enviando frames a 60 FPS a `REPLAY_CAP_BYTES` del daemon si se cierra la ventana con `persist_sessions = "always"`.
6. **Causa raíz:** Detalles menores en límites entre build reproducible, esquema MCP, auditoría de propuestas y contrato de plugins.
7. **Pasos de reproducción:** Compilar con `SOURCE_DATE_EPOCH=1700000000`; ejecutar `edda ctl propose <id> "export SECRET_KEY=..."`; consultar `edda_manifest`.
8. **Evidencia o mediciones:** Lectura directa de `build.rs:5-16`, `daemon/protocol.rs:38-44`, `control_handler.rs:277-295`, `control/protocol.rs:186-210` y `plugins/edda-arcade/src/main.rs:279-283, 341-407`.
9. **Impacto en el usuario:** Upgrades ignorados en distros reproducibles, opciones ocultas en MCP, posible exposición local de texto propuesto y CPU en daemon si se deja abierto `edda-arcade`.
10. **Plataformas afectadas:** `Todas` (`edda-arcade`: solo Unix).
11. **Solución recomendada:** Incluir hash corto del fuente/git en `EDDA_BUILD_ID`, pasar `redact_secrets` en `agent_audit_log`/`pane.proposal`, completar `params_schema` en `edda_manifest` y no activar persistencia automática en `launch_plugin`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test en `control/mcp.rs` verificando `color`/`share` en `edda_manifest`.

#### `AUD-065` — Falso duplicado case-insensitive entre `common.env` y `windows.env` + colisión de color `#RRGGBB` con swatch `0`
1. **Identificador único:** `AUD-065`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/profiles.rs:84-92, 120-142` y `src/app/profiles.rs:75-83`
5. **Descripción:** (1) En Windows, si `[profiles.<id>.env]` define `Api_Url = "a"` y `windows.env` (o `wsl.env`) intenta sobrescribirla como `API_URL = "b"`, `Profile::resolve` rechaza el perfil como duplicado; y (2) un perfil con `color = "#77aabb"` devuelve `color_idx() == 0`, por lo que al cambiar el color de su grupo desde el menú al swatch `0` (azul del tema), `group_color` sigue pintando `#77aabb`.
6. **Causa raíz:** `BTreeMap` sensible a mayúsculas antes de comprobar `seen` en `profiles.rs:130-141`, y uso de `p.color_idx() == g.color_idx` como heurística en `app/profiles.rs:79`.
7. **Pasos de reproducción:** Llamar `Profile::resolve("p", "windows", "cmd")` con `common.env["Foo"]` y `windows.env["FOO"]`; o elegir swatch `0` en un grupo de perfil hex.
8. **Evidencia o mediciones:** Lectura directa de `src/profiles.rs:84-86, 130-141` y `src/app/profiles.rs:75-83`.
9. **Impacto en el usuario:** Error inesperado al sobrescribir `env` en Windows con distinta capitalización e imposibilidad de elegir el swatch `0` en grupos con perfil hex.
10. **Plataformas afectadas:** `Windows` (`env`), `Todas` (color de grupo).
11. **Solución recomendada:** En `Profile::resolve`, eliminar claves equivalentes case-insensitive de `result.env` antes de mezclar `overrides.env` en Windows (manteniendo rechazo contra `secrets` y dentro del mismo bloque); guardar `custom_color: Option<u32>` o sentinel en `TabGroup`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario en `src/profiles.rs` validando sobrescritura case-insensitive `common.env` -> `windows.env`.

#### `AUD-066` — Escritura en segundo plano no cancelable de `save_config_debounced` + indexado `[idx]` sin `get()` en `choose_settings_option`
1. **Identificador único:** `AUD-066`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/app/settings.rs:82-108, 204-260`
5. **Descripción:** (1) `discard_pending_config_save()` suelta el `Task` GPUI pero no cancela ni serializa una escritura `cfg.save()` ya en curso en el threadpool, pudiendo sobrescribir `config.toml` tras guardar un perfil o recargar; y (2) 8 de las 11 ramas de `choose_settings_option` indexan slices con `[idx]` directo en vez de `.get(idx)`.
6. **Causa raíz:** Ausencia de mutex/cola serializada para escritura de `config.toml` e indexación sin chequeo de límites en función `pub fn`.
7. **Pasos de reproducción:** Editar ajuste y guardar perfil exactamente a los ~200 ms mientras corre `cfg.save()`; o llamar `choose_settings_option(Opacity, 99, ...)`.
8. **Evidencia o mediciones:** Lectura directa de `src/app/settings.rs:82-108, 219-258`.
9. **Impacto en el usuario:** Ventana estrecha de carrera sobre `config.toml` y riesgo teórico de panic ante índice inválido.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Proteger `EddaConfig::save_to` con un `Mutex` global o cola única de escritura y reemplazar `[idx]` por `.get(idx)` en `choose_settings_option`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario pasando `idx` fuera de rango a `choose_settings_option` verificando ausencia de panic.

#### `AUD-067` — Desajuste doc `Shift+Insert` en `docs/shortcuts.md`, `px(...)` literales en `titlebar` y brechas de tests en `app/`
1. **Identificador único:** `AUD-067`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `docs/shortcuts.md:52` (vs `src/app/shortcuts.rs:461-469`), `src/ui/titlebar/tab_strip.rs:230, 453, 457, 565`, `src/ui/titlebar/progress.rs:18-20`, `src/app/tests.rs`
5. **Descripción:** (1) `docs/shortcuts.md:52` afirma que `Shift+Insert` pega desde *primary selection*, pero en Windows/macOS `shortcuts.rs:463-467` pega desde el portapapeles estándar; (2) `tab_strip.rs` y `progress.rs` usan `px(8.)`/`px(4.0)`/`px(2.)` literales en lugar de `ds::space::*`; y (3) faltan tests unitarios para `spawn_configured` (WSL), `reopen_closed_tab` con perfiles/grupos, `set_group_profile` y `launch_workspace` con perfiles.
6. **Causa raíz:** Desfase documental y cobertura incompleta en `396744f`.
7. **Pasos de reproducción:** Comparar `docs/shortcuts.md:52` con `src/app/shortcuts.rs:463-467` y revisar `src/app/tests.rs`.
8. **Evidencia o mediciones:** Lectura directa de `docs/shortcuts.md:52`, `src/app/shortcuts.rs:463-467` y ejecución de `cargo test --locked -- profiles workspaces config:: app:: ui::titlebar::` (`54 passed`, sin ejercitar `spawn_configured` ni `reopen_closed_tab`).
9. **Impacto en el usuario:** Documentación inexacta para Windows/macOS y menor protección frente a regresiones en perfiles/grupos.
10. **Plataformas afectadas:** `Windows`/`macOS` (`Shift+Insert`), `Todas` (DS y tests).
11. **Solución recomendada:** Aclarar `Shift+Insert` por plataforma en `docs/shortcuts.md:52`, usar `ds::space::*` en `titlebar` y añadir tests unitarios para argumentos WSL, `reopen_closed_tab` y `set_group_profile`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Tests unitarios en `src/app/tests.rs` para `ClosedTabRecord`/`reopen_closed_tab` y reconciliación tras `reload_config`.

#### `AUD-068` — `"paste"` sin traducir en `palette.rs:355`, `"Broadcast a splits"` en `agents_shortcuts.rs:315` y cadenas fuera de `UiStrings`
1. **Identificador único:** `AUD-068`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/i18n/mod.rs:78-136`, `src/ui/palette.rs:111-115, 355`, `src/ui/settings/agents_shortcuts.rs:315`, `src/ui/settings/profiles.rs`, `src/ui/settings/profiles/entries.rs`, `src/ui/settings/profiles/credentials.rs`, `src/ui/mission_control/*.rs`
5. **Descripción:** (1) `palette.rs:355` muestra `"paste"` en inglés incluso en `Language::Es` (a diferencia de `new_snippets_only` en `111-115` que muestra `"pegar"`); (2) `agents_shortcuts.rs:315` muestra el anglicismo `"Broadcast a splits"` en vez de `"Difusión a paneles"` (`src/i18n/es.rs:62`); y (3) gran parte de las cadenas recientes (incluyendo `396744f`) usan lambdas locales `tr(en, es)` fuera de `UiStrings`, eludiendo `all_ui_strings_are_non_empty_in_en_and_es`.
6. **Causa raíz:** Uso ad-hoc de literales inline sin registrar en `define_ui_strings!`.
7. **Pasos de reproducción:** Abrir paleta (`Ctrl+Shift+P`) en español con snippet `run = false`, y Ajustes -> Atajos en español.
8. **Evidencia o mediciones:** Lectura directa de `src/ui/palette.rs:355` y `src/ui/settings/agents_shortcuts.rs:315`.
9. **Impacto en el usuario:** Inconsistencias menores de traducción en español y mayor coste de mantenimiento i18n.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Usar `"pegar"` en español en `palette.rs:355`, unificar `"Difusión a paneles"` en `agents_shortcuts.rs:315` y migrar progresivamente cadenas inline a `UiStrings`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Ampliar `palette_localizes_entries_for_en_and_es` con snippet `run = false` en `Language::Es`.

#### `AUD-069` — Cadenas `.unwrap()` en `profiles.rs`/`entries.rs` y contador optimista `mc-clean-done` en `toolbar.rs`
1. **Identificador único:** `AUD-069`
2. **Severidad:** `P3`
3. **Estado de verificación:** `Confirmado (análisis estático)`
4. **Archivo y líneas exactas:** `src/ui/settings/profiles.rs:240-247, 310, 459, 498, 529`, `src/ui/settings/profiles/entries.rs:68-69`, `src/ui/mission_control/toolbar.rs:757-778`
5. **Descripción:** (1) `profiles.rs` y `entries.rs` ejecutan 8 `.unwrap()` sobre `app.settings_overlay.as_mut()` y `draft.as_mut()`, lo que provocaría `panic!` ante cierre concurrente o al volver asíncrono el guardado (`AUD-027`); y (2) `mc-clean-done` (`toolbar.rs:757-778`) incrementa `closed += 1` incondicionalmente tras `close_pane(*pid, ...)` aunque se difiera a `pending_close` o `tmux -CC`, mostrando un toast inexacto.
6. **Causa raíz:** Suposición síncrona en `profiles.rs`/`entries.rs` y de cierre inmediato en `mc-clean-done`.
7. **Pasos de reproducción:** Inspección directa de `profiles.rs:240-247` y `toolbar.rs:757-778` (pulsar Limpiar con un panel que tenga `confirm_close_running = true` tras finalizar o en transición).
8. **Evidencia o mediciones:** Lectura directa de las líneas citadas.
9. **Impacto en el usuario:** Riesgo de panic futuro al hacer asíncrono el editor de perfiles y contador optimista inexacto en el toast de Mission Control.
10. **Plataformas afectadas:** `Todas`
11. **Solución recomendada:** Reemplazar `draft(app)` y `.unwrap()` por retornos tempranos `let Some(...) = ... else { return; };`; en `mc-clean-done`, contar solo paneles eliminados realmente de `this.panes` y omitir toast si se activó `pending_close`.
12. **Riesgo de la corrección:** `Bajo`
13. **Test de regresión recomendado:** Test unitario verificando que `mc-clean-done` no incrementa el contador cuando `close_pane` abre `pending_close`.

---

## 10. Resultados de pruebas, benchmarks y escenarios de estrés

Todas las corridas se realizaron en sandbox temporal `ISO=$(mktemp -d /tmp/edda-audit.XXXXXX)` con variables `HOME`/`XDG_*`/`DBUS_SESSION_BUS_ADDRESS="unix:path=$ISO/runtime/disabled-dbus"` aisladas (`EDDA_NO_UPDATE_CHECK=1`, `WAYLAND_DISPLAY`/`DISPLAY`/`TERM_PROGRAM`/etc. eliminados).

### 10.1 Compilación, Clippy, Tests y Micro-benchmarks (`B1` y `B2`)
- **`cargo clippy --all-targets -- -D warnings` (`B1`):** **FALLO (`exit 101`, `real=30.735s`)** por 2 errores en código de `396744f` bajo `rustc 1.100.0`:
  - `src/ui/settings/profiles.rs:358:50` (`clippy::manual-is-multiple-of`)
  - `src/pty/shell_integration.rs:362:1` / `533:1` (`clippy::items-after-test-module`)
- **`cargo test --locked` (`B1`):** **PASS (`exit 0`, `real=2.929s`, `2.26s` runner)**: **`259 passed; 0 failed; 3 ignored`** (de 262 registrados).
  - Corridas focalizadas adicionales también pasaron al 100%: `pty:: tmux:: wsl:: ssh_transfer:: pane::` (`83 passed`), `profiles workspaces config:: app:: ui::titlebar::` (`54 passed`), `theme:: i18n:: ui::` (`82 passed, 1 ignored`), `ui::mission_control` (`26 passed`), `app::tests::` (`20 passed`), y `unified_tieline_server_supports_discovery_pubsub_progress_and_mcp_bridge` (`1 passed`).
- **Tests `#[ignore]` ejecutados explícitamente:**
  - `cargo test --locked pty::load_tests -- --ignored --nocapture --test-threads=1`: **PASS (`5.21s`)** — 100k líneas: `search 156.68ms`, `filter 143.35ms`, `incremental 97.13µs`, `max lock wait 3.01ms`; 50 PTYs slow paste: `queued 354.40µs`, `completed 1.012s`.
  - `cargo test --locked ui::terminal_view::lines::tests::filter_viewport_cost -- --ignored --nocapture`: **PASS (`0.02s`)** — 50 filas filtradas: `22.145µs per frame`.
- **`cargo build --release --locked` (`B1`):** **PASS (`exit 0`, `real=1.093s` incremental)** — `target/release/edda`: `55,928,280` bytes (`53.3 MiB`).
- **`./target/release/edda bench` (`B2`, 3 corridas):**
  - VT ANSI parse (colored 160×50, 6.2 MB): `112.8`, `115.6`, `116.4 MB/s` -> mediana **`115.6 MB/s`** (`53.35–55.04 ms`).
  - Snapshot extract (50×160): `135.9`, `126.5`, `125.0 µs/frame` -> mediana **`126.5 µs/frame`**.
  - Canvas TextRuns (50×160): `43.2`, `43.1`, `43.3 µs/frame` -> mediana **`43.2 µs/frame`**.
  - Kitty CSI u key encode: `167.9`, `155.7`, `158.9 ns/key` -> mediana **`158.9 ns/key`**.

### 10.2 Reposo, Escala, Multi-ventana y Churn (`B3`, `B4`, `B5`)
- **Reposo 10 s (`B3`):**
  - `edda daemon`: startup `5.6 ms`, `0.00%` CPU, `8.16 MiB` RSS/VmHWM, `7` FDs, `1` hilo, `9` vcs (`0.90/s`).
  - GUI `ZED_HEADLESS=1` (`cursor_blink="auto"` / `"on"`): startup `365.0 ms` / `211.1 ms`, `0.00%` CPU, `27.10` / `27.18 MiB` RSS, `18` FDs, `30` hilos, `45` vcs (`4.50/s`).
  - `xvfb-run` + `VK_DRIVER_FILES=lvp_icd.json`: startup `2251.4 ms`, `0.00%` CPU, `27.35 MiB` RSS; cae silenciosamente a `HeadlessConnection` sin abrir ventana X11 ni cargar `xcb`/`vulkan` (`AUD-030`).
- **Escala 1→100 pestañas (`B4`, `ZED_HEADLESS=1`):**
  - GUI RSS/FDs/Hilos: `27.29 MiB`/`18`/`30` (1 tab) -> `28.59 MiB`/`36`/`48` (10 tabs) -> `32.98 MiB`/`116`/`128` (50 tabs) -> `38.50 MiB`/`216`/`228` (100 tabs).
  - Daemon RSS/FDs: `9.74 MiB`/`13` (1) -> `11.82 MiB`/`67` (10) -> `21.02 MiB`/`307` (50) -> `30.89 MiB`/`607` (100).
  - Latencia `ctl tab` mediana: `12.30 ms` (1→10) -> `23.68 ms` (10→50) -> `36.94 ms` (50→100, máx `72.60 ms`); `ctl list`: `10.73 -> 10.71 -> 24.41 -> 37.26 ms` (`AUD-032`). Reposo con 100 tabs: GUI `0.00%` CPU (`4.00 vcs/s`), Daemon `0.10%` CPU (`1.00 vcs/s`).
- **Multi-ventana (3 procesos `edda` concurrentes):** `win[0..2]` consumen `26.91` / `27.50` / `27.19 MiB` (`18` FDs cada una) compartiendo 1 daemon (`10.79 MiB`, `25` FDs), pero `edda.sock` solo apunta a la última ventana y queda roto/residual tras cierre (`AUD-022`).
- **Churn 500 pestañas (`B5`):**
  - En GUI `ZED_HEADLESS=1` con `ctl tab --cmd /bin/true`: abortado en lote 4 (~165 tabs) por `EMFILE` (`ulimit -n=1024`) debido a falta de poda fuera de `Render::render()` (`AUD-005`).
  - En protocolo directo `edda daemon` (10 lotes × 50 `Spawn`+`Kill` de `/bin/true`): `3.71 s` total, `0` zombies, `0` PTYs vivos, `7 -> 7` FDs, pero RSS retenido `8.15 -> 29.82 MiB` (`VmHWM 31.23 MiB`, `+21.67 MiB`, `AUD-031`).

### 10.3 Alta salida, 100k scrollback, resize continuo, pegado, daemon y profiling (`B6`, `B7`, `B8`)
- **Ráfaga 100k líneas (`B6.1a` / `B6.1b`, ~11.3 MB ANSI):**
  - Con daemon por defecto (`persist_sessions="selected"`): la GUI se desconecta a los 3s (`CLIENTS=0 STATUS=detached`), marca `"PTY has exited"` y `ctl wait` expira a `60s` (`AUD-001`).
  - Con PTY directo (`persist_sessions="never"`, `scrollback_lines=100000`): completa en `0.311 s` (`~34.62 MB/s`), `86.7%` CPU, RSS `26.87 -> 109.59 MiB` (`+82.72 MiB`); `ctl read` responde en `8.16–8.45 ms` (tope 500 líneas/`48,887` chars); tras `CSI 3J` + 3s el RSS permanece en **`109.75 MiB`** (`AUD-031`).
- **Tormenta de `resize` (`B6.2a` / `B6.2b`):** Burst sin pausa (`gen30k.py`, ~3.3 MB) + `TAG_RESIZE` cada 5ms corta por `Outbox` a `0.042 s` (`AUD-001`); con salida regulada (5,000 líneas en bloques de 250 cada 20ms) completa **`84` resizes en `0.441 s`** con `stty size` final exacto (`43 132`) y `0` errores.
- **Pegado masivo y límite IPC (`B6.3a` / `B6.3b`):** `edda ctl send` acepta `32 KB` (`9.7 ms`) y falla a `70 KB` con `response id mismatch: expected Some(1), got None` (`AUD-060`). Pegado directo por `TAG_DATA` en daemon (`stty raw -echo`): `100 KB` en `20.3 ms` (`sha_match=True`) y `1 MB` en `21.7 ms` (`sha_match=True`).
- **20 sesiones persistentes + 60 reconexiones (`B7`):** 20 tabs en GUI -> `15.00 MiB` / `127 FDs` en daemon -> tras `SIGTERM` sobreviven `20/20` `detached` (`14.86 MiB` / `67 FDs`, aunque `restore_session` solo restaura 1 porque `save_workspace_session()` no corre ante `SIGTERM`). En 60 ciclos rápidos `Attach`/`Detach` (`1.88 s`, `31.3 ms/ciclo`) sobre 500 líneas activas: `5640` bytes finales contiguos `LINE_0001..LINE_0500` + `SEQ_DONE` sin pérdida ni duplicación (`contiguous_no_loss_no_dupe=True`).
- **Keyring inaccesible, 100 perfiles y `strace` (`B8`):** `--profile audit_sec` con secreto y D-Bus muerto arranca en `386 ms` con `panes: []` y `stderr` vacío (`AUD-004`). 100 perfiles en `config.toml` arrancan `--profile prof_099` en `354.2 ms`; perfil inexistente falla con `rc=2` en `6.6 ms`. `strace -f -c` (5s en reposo `ZED_HEADLESS=1`): `66` syscalls totales (`43 futex` 74.5%, `4 epoll_pwait` 11.6%, `2 restart_syscall` 9.6%, `1 timerfd_settime`, `5 epoll_ctl`, `7 read`, `4 write`). `perf` bloqueado por `kernel.perf_event_paranoid = 3`.

### 10.4 Reproducciones dirigidas del Empirical Challenger (`CR-01` .. `CR-07`)
- **`CR-01` (`AUD-002`):** Confirmado end-to-end en `edda ctl read 3` y `edda mcp` (`tieline_read` JSON-RPC) que `AWS_SECRET_ACCESS_KEY`, `SECRET_KEY`, `JWT_SECRET_KEY` y `DB_PASSWORD="my secret phrase"` salen sin redactar mientras `API_KEY` sí se redacta (`redacted_secrets: 2`).
- **`CR-02` (`AUD-020`):** Confirmado en `50/50` barreras `threading.Barrier(2)` que `List` ve `attached_clients != 0` mientras `Attach` inmediato tiene éxito `50/50`; y `restore_session = true` dispara `WINCH:(30, 100)` antes de `WINCH:(38, 120)`.
- **`CR-03` (`AUD-021`):** Confirmado que `ClientReq::Ping` concurrente a `ClientReq::Shutdown` devuelve EOF (`None`) en `2/10` ensayos.
- **`CR-04` (`AUD-022`):** Confirmado con 2 ventanas headless que Ventana 2 sobrescribe `edda.sock -> edda-<pid2>.sock` y su cierre rompe `edda ctl list` (`Connection refused (os error 111)`) mientras Ventana 1 sigue viva.
- **`CR-05` (`AUD-014`):** Confirmado end-to-end (`--profile ztest` + `edda ctl read`) y directo con `/usr/bin/zsh`: `.zshenv:1: job table full or recursion limit exceeded`.
- **`CR-06` (`AUD-024`):** Confirmado con `/usr/bin/bash -n -c` sobre el literal de `src/app/panes.rs:205`: `rc=2`, `EOF inesperado mientras se buscaba un '"' coincidente`.
- **`CR-07` (`AUD-026`):** Confirmado que tras eliminar `[profiles.tmpprof]` de `config.toml` y restaurar `session.json`, Tab 0 desaparece silenciosamente (`edda: restore failed: Unknown profile: tmpprof`).

---

## 11. Limitaciones de la auditoría

Para garantizar rigor absoluto y no presentar hipótesis como hechos medidos, se detallan las fronteras exactas entre lo ejecutado empíricamente y lo verificado exclusivamente por análisis estático:

1. **Plataformas no ejecutadas dinámicamente (solo análisis estático):**
   - **macOS (`aarch64` / `x86_64`):** Arrastre de ventana AppKit, barra de menú nativa (`src/app/mac_menu.rs`, `AUD-052`), composición `Option+C/R/T` (`AUD-051`), teclas muertas macOS, `ProcessTreeSnapshot` en `scan_process_titles` (`AUD-023`, `AUD-037`), Keychain (`keyring` macOS), empaquetado `.dmg` y renderizado `font-kit`/Metal.
   - **Windows (`x86_64`):** ConPTY (`portable-pty`), descubrimiento e interoperabilidad WSL (`src/wsl.rs`, `src/app/panes.rs`, `AUD-024`, `AUD-047`), `cmd.exe` y `pwsh.exe` (`AUD-013`), `ssh_transfer.rs` sin `CREATE_NO_WINDOW` (`AUD-042`), notificaciones Toast (`AUD-045`), `AltGr`, `Shift+Insert`, `WM_NCHITTEST`, DPI 100%/150% y Windows Credential Manager (`keyring`).
2. **Entorno gráfico Linux, compositor Wayland, X11 y Vulkan hardware:**
   - **Ausencia de compositor Wayland headless (`weston`, `cage`, `sway`, `labwc` no instalados; `gnome-shell --headless` sufre `SIGSEGV` sin bus de sistema):** No fue posible ejecutar `scripts/ui-smoke.sh` (que además escribe en `$PWD/target/ui-smoke.*` y requiere `weston`) ni capturar tiempos reales de frame GPU con Lavapipe, renderizado visual interactivo de Mission Control con 20+ tarjetas, drag-and-drop real de pestañas/grupos, `reload_config` interactivo (`Ctrl+Shift+,`), ni cierre limpio de ventana (`cx.quit()` en `AUD-019`).
   - **Backend X11 no compilado en `Cargo.toml:30` (`AUD-030`):** Bajo `xvfb-run` + `VK_DRIVER_FILES=lvp_icd.json`, el binario compilado cae silenciosamente a `HeadlessConnection` sin abrir ventana X11 ni cargar `xcb`/`vulkan`; por ello, tanto el polling 60–144 Hz en X11 (`AUD-007`) como el portapapeles X11/Wayland (`AUD-010`) y el escalado fraccionario/IME real en Wayland (`AUD-006`, `AUD-036`) se verificaron estáticamente.
   - **GPU real vs software:** No se probó renderizado con Vulkan hardware (Intel/NVIDIA híbrido).
3. **Herramientas y binarios ausentes o restringidos en el host:**
   - **`perf` bloqueado (`kernel.perf_event_paranoid = 3`):** No fue posible obtener flamegraphs o contadores CPU hardware (`perf stat`/`perf record`); se utilizaron `strace -f -c`, contadores de `/proc/<pid>/*` y micro-benchmarks internos (`edda bench`).
   - **`valgrind` y `heaptrack` no instalados:** El seguimiento de memoria y retención (`AUD-031`) se midió mediante `VmRSS`/`VmHWM` en `/proc/<pid>/status` y pruebas de churn controlado.
   - **`tmux` no instalado (`which tmux` -> `rc=1`):** Los defectos de `tmux -CC` (`AUD-011`, `AUD-012`) se verificaron mediante análisis estático exacto del protocolo y los tests unitarios existentes de `src/tmux/parser.rs`.
   - **`fish` y `pwsh` no instalados:** Los scripts generados por `profile_shell` para `fish` y PowerShell (`src/pty/shell_integration.rs`) se revisaron estáticamente.
4. **Protección deliberada del llavero real del usuario (`D-Bus Secret Service`):**
   - Todas las pruebas dinámicas aislaron `DBUS_SESSION_BUS_ADDRESS="unix:path=$ISO/runtime/disabled-dbus"` para no leer ni escribir en las entradas `edda.profile.*` reales del usuario; las interacciones exitosas/lentas contra GNOME Keyring/KWallet (`AUD-027`, `AUD-028`) se verificaron por análisis estático, mientras que el comportamiento ante keyring inaccesible (`AUD-004`) se reprodujo dinámicamente.
