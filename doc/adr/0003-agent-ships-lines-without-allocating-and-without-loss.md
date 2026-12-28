# ADR 0003: The agent ships lines without allocating and without loss

Status: accepted, 2026-12-28

## Context

Phase 1 of ADR 0001: the agent follows log files and the systemd journal
and ships to the hub; the hub takes events from agents and from Gateon.
The agent runs on every protected host, beside the workload it protects,
so its cost is paid everywhere: it must use almost no CPU when idle, add no
allocation per line, ship a line as soon as it is written, and lose nothing
when the hub restarts.

## Decision

- **One wire format, read as bytes.** `IngestService.Push` carries a
  `PushRequest` of events (`proto/wardeon/v1/ingest.proto`). Both ends
  handle it as the bytes it travels as (`wardeon_core::wire::Batch`):
  the agent appends each event to one reused buffer, and the hub decodes
  each event into one reused `Event`. Tests check the encoding against the
  generated types in both directions. Binary protobuf only for this call.
- **Files** are followed in a fixed buffer per file (`tail.rs`), like
  `tail -F`: rotation by rename reads the old file to its end first, while
  truncation starts again from the beginning, and an over-long line is cut
  once and the rest skipped.
- **The journal** is read through `journalctl --output=export` (a stable,
  documented format), so the agent needs no libsystemd, no C and no unsafe
  code, and stays one static binary.
- **No delay, no idle cost.** The pending batch is sent as soon as nothing
  is in flight: a quiet host sends each line at once, and under load lines
  gather into the next batch while one is sent. Files are checked again at
  once after any activity, backing off to every 100 ms when quiet; a quiet
  check is one `read` and one `stat` per file.
- **No loss.** Two batches alternate: one filling, one in flight. A batch
  the hub did not take is sent again with backoff (1 s to 30 s). Sources
  stop reading while the next batch is full (768 KiB), so memory is
  bounded and nothing is dropped. File positions and the journal cursor are
  saved, by an atomic rename, only after the hub has taken what came before
  them, so a restart neither skips nor re-reads (a crash can resend a
  batch).
- **The hub keeps recent events in fixed memory** until TalusDB takes over:
  a ring of 16 segments, 16 MiB by default (`WARDEON_HUB_RECENT_MIB`).

## Measured (release build, one core)

- A line written to a quiet file reaches the hub in 3.8 ms p50, 5.4 ms max.
- An idle agent used one 10 ms CPU tick in 10 s, at 3.4 MiB resident.
- 200,000 lines shipped with 60 ms of agent CPU; resident memory peaked
  at 6.8 MiB.
- With the hub stopped, 1,000 lines written arrived after it came back. With
  the agent stopped, 500 lines written arrived after it restarted, none twice.

## Consequences

- inotify would let an idle agent wait without the 100 ms checks. It needs
  a system call that kinetio does not wrap yet; when it does, the polling
  can go without changing anything else.
- JSON clients cannot push; they read through `HubService` instead.
