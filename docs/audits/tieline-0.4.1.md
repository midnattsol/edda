# Tieline 0.4.1 in Edda

## Dependency comparison

Both binaries used Edda revision `cc514fc` and the registry package with
`mcp-bridge`. Only Tieline and its lockfile entry changed. Run the following
command on Linux for each version, substituting two available CPU cores.
Run the versions in reverse order for the second pair.

```sh
taskset -c 6,8 cargo test --offline --locked --bin edda event_transition_cost -- --ignored --nocapture --test-threads=1
```

These are the medians in milliseconds of 11 timed rounds per run for
`ChangePublisher`, after one warm-up. Each round observes 100,000 samples
and publishes 10,000 transitions. The socket case includes a concurrent
reader validating every transition. See the [original benchmark](tieline-0.3.1.md)
for workload details.

| Run order | Tieline | No subscriber | One subscriber |
|---|---|---:|---:|
| 1 | 0.4.1 | 45.632 | 84.947 |
| 2 | 0.3.2 | 57.826 | 110.681 |
| 3 | 0.3.2 | 54.757 | 97.708 |
| 4 | 0.4.1 | 46.924 | 84.298 |

The newer version took less time in both pairs. This measures synchronous
delivery on one Linux host. The benchmark explicitly keeps that mode for
comparability. Production now queues live frames and carries turn IDs.
These figures do not measure GUI frame time, idle CPU or model token usage.

## Integration checks

Run `cargo test --locked --bin edda control:: -- --test-threads=1` on a
host with local sockets. The following tests cover the integration.

- `stalled_receiver_is_disconnected_and_can_replay` stops reading a socket,
  fills the delivery queue and checks ordered recovery from retained history.
- `wait_skips_previous_turn_without_polling_the_window` returns the old
  completion, simulates a redraw, checks for zero extra window requests over
  350 ms and signals the next completion.
- `scoped_turns_reach_pane_and_tieline_without_terminal_output` exercises
  adapter reports including blocked, resumed and subsequent turns.
- `private_inbox_replay_and_revision_bound_access` checks authentication,
  duplicate pings, filtered wake, restart recovery, acknowledgement and
  revision-bound permissions on a redacted report.

The coordinator runs only on explicit invocation. See the
[agent guide](../agents.md#optional-agent-coordination) for operating details.

The Linux validation run passed 529 tests. Five manual tests were skipped
by default. Both Tieline manual tests passed separately, including
`doctor`, `check` and `watch` with the 0.4.1 CLI. A separate CLI smoke check
used a simulated pane control socket and a real coordinator process.
It rejected a stale completion, delivered a ping for a newer turn, recovered
the pending message after process restart and denied a second report page
after revocation.

## Mission Control coordination

The window and CLI share `edda-coordination`. The library owns local transport,
identity checks, subscriptions, pagination and lease renewal. GPUI holds the
draft, selected participant, launch bindings and explicit approval actions.
The PTY daemon has no coordinator credentials. A local project runs a child
service only after the user opens a board project.

Reproduce the Linux checks with the Tieline 0.4.1 CLI installed.

```sh
TIELINE_BIN="$(command -v tieline)" cargo test --locked -p edda-terminal -p edda-coordination -- --include-ignored --test-threads=1
cargo test --locked --test coordination board_load -- --ignored --nocapture --test-threads=1
```

- The integration test kills a separate service, restarts it from its store
  and verifies that the board receives exactly the two expected messages.
- The worker test checks role selection, blocked claims, explicit completion,
  context transfer, grant expiration and reopening against a new epoch.
- A CLI smoke test used two credentials and a persistent coordinator. The
  reviewer could claim the dependent job after the builder renewed and
  completed its claim. The reviewer then accepted ownership of the context.
- In an isolated 800 × 600 Wayland session, the operator delegated, claimed
  and validated a job. Opening the named project after replacing the running
  binary recovered the job, context and expired grant. Page Down reached
  the end of the board.
- Two runs with two participants took 35.1 and 37.8 ms to send 250 persistent
  pings and reconcile the cursor and first 24 messages. This includes the
  30 ms event coalescing interval. In each 12-second idle sample, the
  combined client and service CPU counters advanced by zero observable
  ticks in Linux procfs. This is a measurement resolution limit. The test
  excludes rendering, model inference and active claim renewal.

## Follow-up audit

The command worker pins mutations to the epoch of the board that produced
them. After reconnecting it verifies the epoch on the command socket before
issuing a write. Replacing the store discards old claim renewals and clears
links, drafts and report references. The integration tests exercise both
reopening the same store and replacing it behind the same socket.

The audit also checks private profile ownership and duplicate credentials,
shutdown with a full UI queue, one-shot notifications, expiration without
a manual refresh, and invalidating displayed reports and attachments after
revocation. The burst test checks the exact pending count across Tieline's
100-item page boundary in addition to the 24-item display page.

### Function complexity

Lizard 1.26.2 measured the following cyclomatic complexity numbers before
and after splitting the coordinator, view and control wait logic. Each
number describes the named function. The last column includes the new
helpers in that file.

| Function | Before | After | File maximum after |
|---|---:|---:|---:|
| Board view `render` | 62 | 5 | 9 |
| CLI `request` | 38 | 6 | 9 |
| Worker `run` | 33 | 10 | 10 |
| Workspace `open` | 29 | 3 | 10 |
| `execute_wait_loop` | 22 | 10 | 10 |
| `receive_coordination` | 20 | 9 | 9 |

Reproduce the scope with the following command. This is a local audit
threshold for the integration. Existing dispatchers elsewhere in Edda can
exceed it. The tool analyzes source syntax, including Rust error propagation.

```sh
lizard -l rust -C 10 crates/edda-coordination/src src/app/coordination.rs \
  src/ui/mission_control/coordination.rs src/control/coord.rs \
  src/control/server/wait.rs tests/coordination.rs
```

The follow-up run on Linux passed 543 terminal and coordination tests,
including the optional load and interoperability checks, plus 38 plugin
host tests. Five additional runs of the coordination library and restart
checks passed. In Wayland, a new five-minute report disappeared from the
board when the operator revoked access. The complexity command above
reported 135 functions, a mean of 4.7 and a maximum of 10.
