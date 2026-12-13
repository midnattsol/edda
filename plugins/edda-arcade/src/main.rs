//! `edda-arcade` — External 60 FPS Kitty Graphics arcade & libretro plugin for Edda.
//!
//! Usage:
//! - `edda arcade`                                   -> Play built-in 60 FPS pixel-art Starfighter demo
//! - `edda arcade <rom>`                             -> Auto-detect installed libretro core and play
//! - `edda arcade --core fbneo_libretro.so mslug.zip` -> Run NeoGeo / MAME / SNES / GBA ROM via libretro

mod demo;
mod kitty;
mod libretro;

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use demo::ArcadeDemo;
use kitty::{InputParser, JoypadState, KittyRenderer, PlacementRect};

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
fn term_cells() -> (u16, u16) {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0
            && ws.ws_col >= 16
            && ws.ws_row >= 8
        {
            return (ws.ws_col, ws.ws_row);
        }
    }
    (80, 24)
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

fn draw_header(title: &str, cols: u16) {
    let mut out = io::stdout().lock();
    let hint = "Arrows/WASD move · Space/Z fire · Enter start · Esc/Q quit";
    let line = format!(" {title}  |  {hint}");
    let clipped: String = line.chars().take(usize::from(cols)).collect();
    let _ = write!(out, "\x1b[1;1H\x1b[2K\x1b[38;5;117m{clipped}\x1b[0m");
    let _ = out.flush();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut core_arg: Option<PathBuf> = None;
    let mut rom_arg: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "edda-arcade — External 60 FPS Kitty Graphics arcade & libretro plugin for Edda\n\n\
                     USAGE:\n  \
                       edda arcade                                   Play built-in Starfighter demo\n  \
                       edda arcade <ROM>                             Auto-detect libretro core & run ROM\n  \
                       edda arcade --core <core.so> <ROM>            Run NeoGeo/MAME/SNES/GBA ROM\n\n\
                     CONTROLS:\n  \
                       Arrows / WASD   D-Pad\n  \
                       Z / Space / J   Button B / Fire\n  \
                       X / K           Button A\n  \
                       Enter           Start\n  \
                       Tab / 5         Coin / Select\n  \
                       Esc / Q         Quit"
                );
                return;
            }
            "--core" | "-c" => {
                core_arg = args.next().map(PathBuf::from);
            }
            other => {
                rom_arg = Some(PathBuf::from(other));
            }
        }
    }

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
        let title = libretro_runner
            .as_ref()
            .map_or_else(|| "EDDA ARCADE · STARFIGHTER (60 FPS Kitty Graphics)".to_owned(), |r| r.title.clone());

        let frame_budget = Duration::from_micros(16_667);
        let mut last_size = (0u16, 0u16);

        while !pad.quit {
            let tick_start = Instant::now();
            poll_stdin(&mut input_parser, &mut pad);
            if pad.quit {
                break;
            }

            let (cols, rows) = term_cells();
            if (cols, rows) != last_size {
                last_size = (cols, rows);
                draw_header(&title, cols);
            }
            let rect = PlacementRect {
                left_col: 2,
                top_row: 2,
                cols: cols.saturating_sub(2).max(16),
                rows: rows.saturating_sub(2).max(4),
            };

            if let Some(runner) = libretro_runner.as_mut() {
                if let Some((w, h, rgb)) = runner.step(&pad)
                    && renderer.present_rgb24(&rgb, w, h, rect).is_err()
                {
                    break;
                }
            } else {
                demo_game.tick(&pad);
                if renderer
                    .present_rgb24(&demo_game.rgb, demo::W as u32, demo::H as u32, rect)
                    .is_err()
                {
                    break;
                }
            }

            let elapsed = tick_start.elapsed();
            if elapsed < frame_budget {
                std::thread::sleep(frame_budget - elapsed);
            }
        }
    }
}
