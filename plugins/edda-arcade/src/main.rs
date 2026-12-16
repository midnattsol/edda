//! `edda-arcade` — External 60 FPS Kitty Graphics arcade & libretro plugin for Edda.
//!
//! Platform & Frame-Rate Contract:
//! - **Unix-only runtime**: Relies on POSIX `termios` raw mode, `TIOCGWINSZ` ioctl geometry,
//!   and `libc::poll` over `STDIN_FILENO`; non-Unix targets exit immediately with status `1`.
//! - **60 FPS Kitty Graphics loop**: Presents full RGB24 frames at a `16_667 us` (~60 Hz) budget
//!   over the PTY using Kitty Graphics APC frames and Kitty Keyboard Protocol (`>11u`). Because it
//!   continuously emits frame updates at 60 FPS, Edda launches plugins in ephemeral local PTYs
//!   (without `edda daemon` persistence) so closing the tab/window terminates the plugin cleanly
//!   instead of streaming 60 FPS frames into `edda daemon` replay buffers.
//!
//! Usage:
//! - `edda arcade`                                   -> Play built-in 60 FPS pixel-art Starfighter demo
//! - `edda arcade tetris` / `edda tetris`            -> Play built-in 60 FPS pixel-art Tetris
//! - `edda arcade <rom>`                             -> Auto-detect installed libretro core and play
//! - `edda arcade --core fbneo_libretro.so mslug.zip` -> Run NeoGeo / MAME / SNES / GBA ROM via libretro

mod demo;
mod kitty;
mod libretro;
mod tetris;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use demo::ArcadeDemo;
use kitty::{InputParser, JoypadState, KittyRenderer, PlacementRect};
use tetris::TetrisGame;

#[cfg(unix)]
struct RawTermGuard {
    orig: libc::termios,
}

#[cfg(unix)]
impl RawTermGuard {
    fn enter() -> io::Result<Self> {
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = orig;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Note: never set O_NONBLOCK on STDIN_FILENO because stdin/stdout share the same PTY
            // open file description — setting O_NONBLOCK on stdin makes stdout return EAGAIN mid-frame.
            // Alt-screen + hide cursor + Kitty Keyboard Protocol (disambiguate + report press/repeat/release + report all)
            let mut out = io::stdout().lock();
            let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[>11u\x1b[2J\x1b[H");
            let _ = out.flush();
            Ok(Self { orig })
        }
    }
}

#[cfg(unix)]
impl Drop for RawTermGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
        }
        let mut out = io::stdout().lock();
        // Delete Kitty image 1, pop Kitty Keyboard Protocol, restore cursor & main screen
        let _ = out.write_all(b"\x1b_Ga=d,d=i,i=1,q=2\x1b\\\x1b[<u\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
    }
}

#[cfg(unix)]
fn term_geometry() -> (u16, u16, u16, u16) {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0
            && ws.ws_col >= 16
            && ws.ws_row >= 8
        {
            return (ws.ws_col, ws.ws_row, ws.ws_xpixel, ws.ws_ypixel);
        }
    }
    (80, 24, 0, 0)
}

/// Computes a centered, aspect-ratio-preserving `PlacementRect` inside `(cols, rows)` so the
/// framebuffer is never stretched or clipped regardless of terminal window aspect ratio.
fn fit_placement_rect(
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    frame_w: u32,
    frame_h: u32,
) -> PlacementRect {
    if cols == 0 || rows == 0 {
        return PlacementRect {
            left_col: 0,
            top_row: 0,
            cols: 0,
            rows: 0,
        };
    }
    let avail_cols = cols.saturating_sub(2).max(16.min(cols)).max(1);
    let header_rows = u16::from(rows >= 2);
    let max_rows = rows - header_rows;
    let avail_rows = rows.saturating_sub(2).max(4.min(max_rows)).max(1);
    let cell_w = if xpixel > 0 {
        (f32::from(xpixel) / f32::from(cols)).max(2.0)
    } else {
        8.0
    };
    let cell_h = if ypixel > 0 {
        (f32::from(ypixel) / f32::from(rows)).max(4.0)
    } else {
        16.0
    };
    let avail_w_px = f32::from(avail_cols) * cell_w;
    let avail_h_px = f32::from(avail_rows) * cell_h;
    let img_aspect = (frame_w.max(1) as f32) / (frame_h.max(1) as f32);

    let (fit_cols, fit_rows) = if avail_w_px / avail_h_px > img_aspect {
        let fit_c = ((avail_h_px * img_aspect) / cell_w)
            .floor()
            .clamp(1.0, f32::from(avail_cols)) as u16;
        (fit_c, avail_rows)
    } else {
        let fit_r = ((avail_w_px / img_aspect) / cell_h)
            .floor()
            .clamp(1.0, f32::from(avail_rows)) as u16;
        (avail_cols, fit_r)
    };

    let left_col = (1 + (cols.saturating_sub(fit_cols)) / 2).clamp(1, cols);
    let top_row = (1 + header_rows + (avail_rows.saturating_sub(fit_rows)) / 2).clamp(1, rows);
    PlacementRect {
        left_col,
        top_row,
        cols: fit_cols,
        rows: fit_rows,
    }
}

#[cfg(unix)]
fn poll_stdin(parser: &mut InputParser, pad: &mut JoypadState) {
    let mut buf = [0u8; 512];
    loop {
        let mut pfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ready <= 0 {
            break;
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            pad.quit = true;
            break;
        }
        if (pfd.revents & libc::POLLIN) == 0 {
            break;
        }
        let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            if n == 0 {
                pad.quit = true;
            }
            break;
        }
        parser.feed(&buf[..n as usize], pad);
    }
    let now = Instant::now();
    parser.flush_stale_esc(pad, now);
    pad.expire_legacy_holds(now);
}

fn draw_header(title: &str, hint: &str, cols: u16) {
    let mut out = io::stdout().lock();
    let line = format!(" {title}  |  {hint}");
    let clipped: String = line.chars().take(usize::from(cols)).collect();
    let _ = write!(out, "\x1b[1;1H\x1b[2K\x1b[38;5;117m{clipped}\x1b[0m");
    let _ = out.flush();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltinGame {
    Starfighter,
    Tetris,
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Run {
        builtin: BuiltinGame,
        core: Option<PathBuf>,
        rom: Option<PathBuf>,
    },
}

fn invoked_as_tetris_from(argv0: Option<&str>) -> bool {
    argv0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("edda-tetris") || name.eq_ignore_ascii_case("tetris")
        })
}

fn invoked_as_tetris() -> bool {
    let arg0 = std::env::args().next();
    invoked_as_tetris_from(arg0.as_deref())
}

fn parse_cli_args<I: IntoIterator<Item = String>>(default_tetris: bool, args: I) -> CliAction {
    let mut args = args.into_iter();
    let mut core_arg: Option<PathBuf> = None;
    let mut rom_arg: Option<PathBuf> = None;
    let mut builtin = if default_tetris {
        BuiltinGame::Tetris
    } else {
        BuiltinGame::Starfighter
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return CliAction::Help,
            "--core" | "-c" => {
                core_arg = args.next().map(PathBuf::from);
            }
            "--game" | "-g" => {
                if let Some(name) = args.next() {
                    if name.eq_ignore_ascii_case("tetris") {
                        builtin = BuiltinGame::Tetris;
                    } else if name.eq_ignore_ascii_case("starfighter") {
                        builtin = BuiltinGame::Starfighter;
                    }
                }
            }
            "tetris"
                if rom_arg.is_none() && core_arg.is_none() && !Path::new("tetris").exists() =>
            {
                builtin = BuiltinGame::Tetris;
            }
            "starfighter"
                if rom_arg.is_none()
                    && core_arg.is_none()
                    && !Path::new("starfighter").exists() =>
            {
                builtin = BuiltinGame::Starfighter;
            }
            other => {
                rom_arg = Some(PathBuf::from(other));
            }
        }
    }

    CliAction::Run {
        builtin,
        core: core_arg,
        rom: rom_arg,
    }
}

fn main() {
    let (builtin, core_arg, rom_arg) = match parse_cli_args(
        invoked_as_tetris(),
        std::env::args().skip(1),
    ) {
        CliAction::Help => {
            println!(
                "edda-arcade — External 60 FPS Kitty Graphics arcade & libretro plugin for Edda\n\n\
                 USAGE:\n  \
                   edda arcade                                   Play built-in Starfighter demo\n  \
                   edda arcade tetris  (or: edda tetris)         Play built-in 60 FPS Tetris\n  \
                   edda arcade <ROM>                             Auto-detect libretro core & run ROM\n  \
                   edda arcade --core <core.so> <ROM>            Run NeoGeo/MAME/SNES/GBA ROM\n\n\
                 CONTROLS:\n  \
                   Arrows / WASD   D-Pad / Move\n  \
                   Space           Hard Drop (Tetris) / Fire\n  \
                   Up / X / K      Rotate CW (Tetris) / Button A\n  \
                   Z / J           Rotate CCW (Tetris) / Button B\n  \
                   C / U / Tab     Hold (Tetris) / Coin / Select\n  \
                   Enter           Start / Pause\n  \
                   Esc / Q         Quit"
            );
            return;
        }
        CliAction::Run { builtin, core, rom } => (builtin, core, rom),
    };

    #[cfg(not(unix))]
    {
        eprintln!("edda-arcade currently targets Linux/macOS TTYs.");
        std::process::exit(1);
    }

    #[cfg(unix)]
    {
        let mut libretro_runner = if let Some(rom) = rom_arg {
            let core = core_arg
                .or_else(|| libretro::auto_find_core(&rom))
                .unwrap_or_else(|| {
                    eprintln!(
                        "edda-arcade: no libretro core found for {}.\n\
                         Install RetroArch cores (e.g. fbneo_libretro.so in ~/.config/edda/cores/) \
                         or pass --core <path.so>.",
                        rom.display()
                    );
                    std::process::exit(2);
                });
            match libretro::LibretroRunner::load(&core, &rom) {
                Ok(r) => Some(r),
                Err(e) => {
                    eprintln!("edda-arcade: {e}");
                    std::process::exit(2);
                }
            }
        } else {
            None
        };

        let _guard = match RawTermGuard::enter() {
            Ok(g) => g,
            Err(e) => {
                eprintln!("edda-arcade: requires an interactive TTY ({e})");
                std::process::exit(1);
            }
        };

        let mut renderer = KittyRenderer::new();
        let mut input_parser = InputParser::default();
        let mut pad = JoypadState::default();
        let mut demo_game = ArcadeDemo::new();
        let mut tetris_game = TetrisGame::new();
        let (title, hint) = if let Some(r) = libretro_runner.as_ref() {
            (
                r.title.clone(),
                "Arrows/WASD move · Space/Z fire · Enter start · Esc/Q quit",
            )
        } else {
            match builtin {
                BuiltinGame::Starfighter => (
                    "EDDA ARCADE · STARFIGHTER (60 FPS Kitty Graphics)".to_owned(),
                    "Arrows/WASD move · Space/Z fire · Enter start · Esc/Q quit",
                ),
                BuiltinGame::Tetris => (
                    "EDDA ARCADE · TETRIS (60 FPS Kitty Graphics)".to_owned(),
                    "Arrows/WASD move · Up/X rot · Z ccw · Space drop · C hold · Enter pause · Esc/Q quit",
                ),
            }
        };

        let frame_budget = Duration::from_micros(16_667);
        let mut last_size = (0u16, 0u16);

        while !pad.quit {
            let tick_start = Instant::now();
            poll_stdin(&mut input_parser, &mut pad);
            if pad.quit {
                break;
            }

            let (cols, rows, xpixel, ypixel) = term_geometry();
            if (cols, rows) != last_size {
                last_size = (cols, rows);
                draw_header(&title, hint, cols);
            }

            if let Some(runner) = libretro_runner.as_mut() {
                if let Some((w, h, rgb)) = runner.step(&pad) {
                    let rect = fit_placement_rect(cols, rows, xpixel, ypixel, w, h);
                    if renderer.present_rgb24(&rgb, w, h, rect).is_err() {
                        break;
                    }
                }
            } else {
                match builtin {
                    BuiltinGame::Starfighter => {
                        demo_game.tick(&pad);
                        let rect = fit_placement_rect(
                            cols,
                            rows,
                            xpixel,
                            ypixel,
                            demo::W as u32,
                            demo::H as u32,
                        );
                        if renderer
                            .present_rgb24(&demo_game.rgb, demo::W as u32, demo::H as u32, rect)
                            .is_err()
                        {
                            break;
                        }
                    }
                    BuiltinGame::Tetris => {
                        tetris_game.tick(&pad);
                        let rect = fit_placement_rect(
                            cols,
                            rows,
                            xpixel,
                            ypixel,
                            tetris::W as u32,
                            tetris::H as u32,
                        );
                        if renderer
                            .present_rgb24(
                                &tetris_game.rgb,
                                tetris::W as u32,
                                tetris::H as u32,
                                rect,
                            )
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }

            let elapsed = tick_start.elapsed();
            if elapsed < frame_budget {
                std::thread::sleep(frame_budget - elapsed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_rect_within_bounds(rect: PlacementRect, cols: u16, rows: u16) {
        assert!(
            rect.cols <= cols,
            "rect.cols ({}) exceeded terminal cols ({cols})",
            rect.cols
        );
        assert!(
            rect.rows <= rows,
            "rect.rows ({}) exceeded terminal rows ({rows})",
            rect.rows
        );
        assert!(
            rect.left_col <= cols,
            "rect.left_col ({}) exceeded terminal cols ({cols})",
            rect.left_col
        );
        assert!(
            rect.top_row <= rows,
            "rect.top_row ({}) exceeded terminal rows ({rows})",
            rect.top_row
        );
        if rect.cols > 0 {
            assert!(rect.left_col >= 1);
            assert!(rect.left_col + rect.cols - 1 <= cols);
        }
        if rect.rows > 0 {
            assert!(rect.top_row >= 1);
            assert!(rect.top_row + rect.rows - 1 <= rows);
        }
    }

    #[test]
    fn fit_placement_rect_landscape_preserves_aspect_ratio() {
        // 80x24 with 8x16 cells (640x384), 320x200 frame (1.6 aspect)
        let rect = fit_placement_rect(80, 24, 640, 384, 320, 200);
        assert_rect_within_bounds(rect, 80, 24);
        assert_eq!(rect.rows, 22);
        assert_eq!(rect.cols, 70);
        let rendered_aspect = (f32::from(rect.cols) * 8.0) / (f32::from(rect.rows) * 16.0);
        assert!((rendered_aspect - 1.6).abs() < 0.05);
    }

    #[test]
    fn fit_placement_rect_portrait_preserves_aspect_ratio() {
        // 80x24 with 8x16 cells, portrait 200x400 frame (0.5 aspect)
        let rect = fit_placement_rect(80, 24, 640, 384, 200, 400);
        assert_rect_within_bounds(rect, 80, 24);
        assert_eq!(rect.rows, 22);
        assert_eq!(rect.cols, 22);
        let rendered_aspect = (f32::from(rect.cols) * 8.0) / (f32::from(rect.rows) * 16.0);
        assert!((rendered_aspect - 0.5).abs() < 0.05);
    }

    #[test]
    fn fit_placement_rect_zero_pixel_size_uses_fallback_cell_ratio() {
        let rect_zero = fit_placement_rect(80, 24, 0, 0, 320, 200);
        let rect_default = fit_placement_rect(80, 24, 640, 384, 320, 200);
        assert_eq!(
            (
                rect_zero.left_col,
                rect_zero.top_row,
                rect_zero.cols,
                rect_zero.rows
            ),
            (
                rect_default.left_col,
                rect_default.top_row,
                rect_default.cols,
                rect_default.rows
            )
        );
        assert_rect_within_bounds(rect_zero, 80, 24);
    }

    #[test]
    fn fit_placement_rect_tiny_and_zero_terminal_bounds_never_overflow() {
        for &(cols, rows) in &[
            (10, 4),
            (15, 5),
            (8, 3),
            (4, 2),
            (2, 1),
            (0, 0),
            (10, 0),
            (0, 10),
        ] {
            for &(fw, fh) in &[(320, 200), (200, 400), (800, 100), (0, 0)] {
                let rect = fit_placement_rect(cols, rows, 0, 0, fw, fh);
                assert_rect_within_bounds(rect, cols, rows);
                if cols == 0 || rows == 0 {
                    assert_eq!(rect.cols, 0);
                    assert_eq!(rect.rows, 0);
                } else {
                    assert!(rect.cols >= 1);
                    assert!(rect.rows >= 1);
                }
            }
        }
        // Specific check for 10x4 with 320x200 frame (8x16 cells -> 9x3 preserves 1.5 ~ 1.6)
        let tiny = fit_placement_rect(10, 4, 0, 0, 320, 200);
        assert_eq!(
            (tiny.left_col, tiny.top_row, tiny.cols, tiny.rows),
            (1, 2, 9, 3)
        );
    }

    #[test]
    fn invoked_as_tetris_and_cli_parsing() {
        assert!(invoked_as_tetris_from(Some("tetris")));
        assert!(invoked_as_tetris_from(Some("/usr/local/bin/edda-tetris")));
        assert!(invoked_as_tetris_from(Some("EDDA-TETRIS")));
        assert!(!invoked_as_tetris_from(Some("edda-arcade")));
        assert!(!invoked_as_tetris_from(None));
        let _ = invoked_as_tetris();

        assert_eq!(
            parse_cli_args(false, ["tetris".to_owned()]),
            CliAction::Run {
                builtin: BuiltinGame::Tetris,
                core: None,
                rom: None,
            }
        );
        assert_eq!(
            parse_cli_args(false, ["--game".to_owned(), "tetris".to_owned()]),
            CliAction::Run {
                builtin: BuiltinGame::Tetris,
                core: None,
                rom: None,
            }
        );
        assert_eq!(
            parse_cli_args(
                invoked_as_tetris_from(Some("/usr/bin/edda-tetris")),
                std::iter::empty::<String>()
            ),
            CliAction::Run {
                builtin: BuiltinGame::Tetris,
                core: None,
                rom: None,
            }
        );
        assert_eq!(
            parse_cli_args(true, ["-g".to_owned(), "starfighter".to_owned()]),
            CliAction::Run {
                builtin: BuiltinGame::Starfighter,
                core: None,
                rom: None,
            }
        );
        assert_eq!(
            parse_cli_args(
                false,
                [
                    "--core".to_owned(),
                    "fbneo.so".to_owned(),
                    "mslug.zip".to_owned()
                ]
            ),
            CliAction::Run {
                builtin: BuiltinGame::Starfighter,
                core: Some(PathBuf::from("fbneo.so")),
                rom: Some(PathBuf::from("mslug.zip")),
            }
        );
        assert_eq!(
            parse_cli_args(false, ["--help".to_owned()]),
            CliAction::Help
        );
    }
}
