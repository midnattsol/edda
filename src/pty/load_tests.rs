//! Opt-in load checks. Run with cargo test pty::load_tests -- --ignored --nocapture --test-threads=1
use super::PtySession;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[test]
#[ignore = "opens up to 50 PTYs and waits for delayed readers"]
fn paste_to_slow_readers() {
    fn wait_until(mut ready: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    let text = "a".repeat(65536);
    for count in [1, 10, 25, 50] {
        let (wake, _) = async_channel::bounded(1);
        let args = ["-c".into(), "stty raw -echo; printf READY; sleep 1; dd bs=65536 count=1 iflag=fullblock status=none | wc -c".into()];
        let sessions: Vec<_> = (0..count)
            .map(|_| {
                PtySession::spawn_with_shell_integration(
                    &std::env::temp_dir(),
                    crate::pty::TerminalSize {
                        cols: 80,
                        rows: 24,
                        cell_w: 8,
                        cell_h: 16,
                    },
                    100,
                    crate::pty::ShellOptions {
                        shell_override: None,
                        command: Some(("/bin/sh", &args)),
                        extra_env: &[],
                        shell_integration: false,
                        wsl_cwd: None,
                    },
                    wake.clone(),
                )
                .unwrap()
            })
            .collect();
        wait_until(|| {
            sessions
                .iter()
                .all(|s| s.visible_plain_text().contains("READY"))
        });
        let start = Instant::now();
        PtySession::paste_to(&sessions, &text);
        let queued = start.elapsed();
        wait_until(|| sessions.iter().all(PtySession::is_exited));
        eprintln!(
            "{count} PTYs: queued {queued:?}, completed {:?}",
            start.elapsed()
        );
        for session in sessions {
            assert!(session.visible_plain_text().contains("65536"));
            assert!(!session.take_input_failure());
        }
    }
}

#[test]
#[ignore = "allocates a 100,000-line terminal history"]
fn history_scans() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "history".into(),
        crate::pty::TerminalSize {
            cols: 160,
            rows: 50,
            cell_w: 8,
            cell_h: 16,
        },
        100_000,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    let line = format!("{}\r\n", "a".repeat(150));
    let request = Arc::new(());
    let handle = session.term_handle(&request);
    for (added, total) in [(5000, 5000), (95000, 100000)] {
        session.feed_output(line.repeat(added).as_bytes());
        let start = Instant::now();
        assert!(handle.search_all("missing", false, None).is_empty());
        let search = start.elapsed();
        let start = Instant::now();
        let mut cache = super::FilterCache::default();
        assert_eq!(
            handle.update_filter(&mut cache, "missing", None, 400).1,
            total
        );
        eprintln!(
            "{total} lines: search {search:?}, filter {:?}",
            start.elapsed()
        );
        let start = Instant::now();
        for _ in 0..100 {
            session.feed_output(b"\r");
            assert_eq!(
                handle.update_filter(&mut cache, "missing", None, 400).1,
                total
            );
        }
        eprintln!("incremental filter per update: {:?}", start.elapsed() / 100);
        // Probe contention independently of the elapsed time for a complete scan.
        let mut waits = Vec::new();
        std::thread::scope(|scope| {
            let scan = scope.spawn(|| handle.search_all("missing", false, None));
            while !scan.is_finished() {
                let start = Instant::now();
                drop(session.lock_term());
                waits.push(start.elapsed());
                std::thread::sleep(Duration::from_micros(100));
            }
        });
        waits.sort_unstable();
        if !waits.is_empty() {
            eprintln!(
                "{} lock samples, p95 {:?}, max {:?}",
                waits.len(),
                waits[waits.len() * 95 / 100],
                waits.last().unwrap()
            );
        }
    }
}
