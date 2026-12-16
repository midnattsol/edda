//! Built-in terminal throughput and latency micro-benchmark suite (`edda bench`).
//!
//! Measures the hot paths of Edda's terminal pipeline in release mode:
//! 1. `rio-vt` ANSI/VT parser throughput (MB/s on colored output bursts)
//! 2. Full-frame snapshot extraction (`50x160` colored grid, µs/frame)
//! 3. Canvas `TextRun` generation + highlight coalescing (`50x160` frame, µs/frame)
//! 4. Kitty Keyboard Protocol encoding latency (ns/key)

use std::hint::black_box;
use std::time::Instant;

use gpui::{KeyDownEvent, Keystroke, Modifiers, SharedString, font};
use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::pos::Line;
use rio_vt::crosswords::{Crosswords, CrosswordsSize};
use rio_vt::event::{EventListener, RioEvent, WindowId};
use rio_vt::performer::handler::Processor;

use crate::keys::{KittyKeyboardFlags, key_event_to_bytes_with_kitty};
use crate::pty::{TermLine, extract_line_for_bench};
use crate::theme::THEMES;
use crate::ui::terminal_view::build_line_text_and_runs;

struct NoopListener;
impl EventListener for NoopListener {
    fn send_event(&self, _event: RioEvent, _window: WindowId) {}
}

pub fn run_bench_cli() -> i32 {
    println!(
        "Edda {} — Terminal Performance Benchmarks\n",
        env!("CARGO_PKG_VERSION")
    );

    // 1. VT parser throughput (colored ANSI burst)
    let mut chunk = Vec::with_capacity(64 * 1024);
    for i in 0..800 {
        let line = format!(
            "\x1b[38;5;39m[2026-12-13 04:50:{:02}]\x1b[0m \x1b[1;32mINFO\x1b[0m worker-{:02}: processed request id={} latency=\x1b[33m{:.2}ms\x1b[0m status=200\r\n",
            i % 60,
            i % 16,
            100_000 + i,
            (i % 97) as f32 * 0.13
        );
        chunk.extend_from_slice(line.as_bytes());
    }
    let size = CrosswordsSize::new_with_dimensions(160, 50, 160 * 8, 50 * 16, 8, 16);
    let mut term = Crosswords::new(
        size,
        CursorShape::Block,
        NoopListener,
        WindowId::from(0),
        0,
        5000,
    );
    let mut parser: Processor = Processor::default();
    let vt_iters = 64usize;
    let total_bytes = chunk.len() * vt_iters;
    let t0 = Instant::now();
    for _ in 0..vt_iters {
        parser.advance(&mut term, &chunk);
    }
    let vt_dur = t0.elapsed();
    let mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / vt_dur.as_secs_f64();
    println!(
        "  1. VT ANSI parse (colored 160x50):  {:8.1} MB/s  ({:.2} ms for {:.1} MB)",
        mb_per_sec,
        vt_dur.as_secs_f64() * 1000.0,
        total_bytes as f64 / (1024.0 * 1024.0)
    );

    // 2. Full-frame snapshot extraction (50x160 colored grid)
    let snap_iters = 500usize;
    let mut last_frame: Vec<TermLine> = Vec::with_capacity(50);
    let t1 = Instant::now();
    for _ in 0..snap_iters {
        last_frame.clear();
        for r in 0..50i32 {
            last_frame.push(extract_line_for_bench(&term, Line(r), 160));
        }
        black_box(&last_frame);
    }
    let snap_us = t1.elapsed().as_secs_f64() * 1_000_000.0 / snap_iters as f64;
    println!(
        "  2. Snapshot extract (50x160 grid):  {:8.1} µs/frame  ({:.0} fps budget)",
        snap_us,
        1_000_000.0 / snap_us
    );

    // 3. Canvas TextRun + highlight build (50x160 colored grid)
    let theme = THEMES[0];
    let base_font = font(SharedString::from("monospace"));
    let run_iters = 1000usize;
    let t2 = Instant::now();
    for _ in 0..run_iters {
        for (idx, line) in last_frame.iter().enumerate() {
            let cursor = (idx == 49).then_some(12);
            let res = build_line_text_and_runs(line, cursor, None, &[], None, &base_font, theme);
            black_box(res);
        }
    }
    let run_us = t2.elapsed().as_secs_f64() * 1_000_000.0 / run_iters as f64;
    println!(
        "  3. Canvas TextRuns (50x160 frame):  {:8.1} µs/frame  ({:.0} fps budget)",
        run_us,
        1_000_000.0 / run_us
    );

    // 4. Kitty Keyboard Protocol encoding latency
    let flags = KittyKeyboardFlags(
        KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES | KittyKeyboardFlags::REPORT_EVENT_TYPES,
    );
    let ev = KeyDownEvent {
        keystroke: Keystroke {
            modifiers: Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
            key: "i".to_owned(),
            key_char: Some("I".to_owned()),
        },
        is_held: false,
        prefer_character_input: false,
    };
    let key_iters = 200_000usize;
    let t3 = Instant::now();
    for _ in 0..key_iters {
        black_box(key_event_to_bytes_with_kitty(&ev, flags));
    }
    let key_ns = t3.elapsed().as_secs_f64() * 1_000_000_000.0 / key_iters as f64;
    println!(
        "  4. Kitty CSI u key encode:          {:8.1} ns/key",
        key_ns
    );

    0
}
