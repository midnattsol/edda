# Tieline 0.3.1 verification in Edda

The benchmark in [interop.rs](../../src/control/server/interop.rs) starts at the observed pane status. It uses synthetic observations and Edda’s actual title fallback, JSON payload, redaction, window and grant tags, event history and socket path. It excludes PTY parsing and GUI rendering. Both implementations ran against Tieline 0.3.1 so the comparison isolates the change detector. The old map exists only in this test.

## Publication cost

Each run alternated both implementations, discarded one warm-up pair and took the median of 11 pairs. Each sample included 100,000 observations, 10,000 transitions and exactly 10,000 title builds. With a subscriber, the reader checked each status and sequence number. Unpinned socket results varied considerably (+2.79% and +22.49% for the new path). Three repeat runs restricted the benchmark to two separate performance cores on this Linux host.

| Run | Map, offline (ms) | Tieline, offline (ms) | Map, one socket (ms) | Tieline, one socket (ms) |
| --- | ---: | ---: | ---: | ---: |
| 1 | 45.092 | 45.888 | 94.324 | 92.850 |
| 2 | 44.978 | 44.929 | 88.481 | 90.625 |
| 3 | 44.969 | 45.065 | 91.598 | 89.663 |

The differences changed sign. The benefit is bounded, shared change detection and simpler ownership. There is no consistent speedup. To repeat on Linux, select cores appropriate to the host.

```sh
taskset -c 6,8 cargo test --locked --bin edda event_transition_cost -- --ignored --nocapture --test-threads=1
```

A separate test disconnected before each series of 2,000 observations and resumed after 200 transitions. All 10,000 transitions arrived in sequence across 50 reconnects. A client disconnected for more than 256 global events can still exceed retention.

## Queries and inspector

The test server used a deterministic window responder and real IPC. A status response with a synthetic 2,000-byte redacted tail shrank from 2,074 bytes to 39 when selecting only `status`. Projection reduces wire cost. Edda still computes and authorizes the full result first.

The 0.3.1 inspector verified the manifest, IDs, persistent session, description size, cancellation of an unknown target, rejection of an oversized request, subscription lifecycle and replay from the head. `doctor` returned 12 operations. `watch` received a live `pane.done` event.

## Upstream finding

Tieline 0.3.1 propagates `Interrupted` from `read_bounded_line` after consuming the first part of a frame. A reproducer used a buffered reader returning the bytes `{"ok":`, then `ErrorKind::Interrupted`, then `true}\n`. The first call returned an I/O error and the second returned only `true}`. Retry `fill_buf` inside the library loop on `Interrupted`, retaining the accumulated bytes and size check. A regression test should also inject an interruption before exceeding the configured limit. Retrying the whole operation in Edda could repeat a write.
