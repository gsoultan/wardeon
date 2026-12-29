# ADR 0003: The agent ships lines without allocating and without loss

Status: accepted, 2026-12-28; how it waits and saves changed 2026-12-29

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
- **No delay, no idle cost.** The agent sleeps until the kernel says a file
  has changed (`watch.rs`, inotify through kinetio's `fs::Watcher`). Each
  path has a watch on the file and one on its folder, for the file that takes
  its place after a rotation. Every 2 s it also looks at each file, for what
  the kernel cannot report: network file systems and folders that come
  later. Where no more watches are to be had, it says so and looks every 100
  ms, as it did for all files before.
- **Lines gather only while there are many.** A line after a quiet moment is
  sent at once. Lines that follow within 10 ms of a batch go with the next
  one, or a log written line by line would cost a call and several wakes for
  each.
- **No loss.** Two batches alternate: one filling, one in flight. A batch
  the hub did not take is sent again with backoff (1 s to 30 s). Sources
  stop reading while the next batch is full (768 KiB), so memory is
  bounded and nothing is dropped. File positions and the journal cursor are
  saved, by an atomic rename, only after the hub has taken what came before
  them: once a second while lines are shipped, and at the end. A restart
  neither skips nor re-reads. After a crash the last second may be sent
  again. A file that was rotated away while the agent was down is found by
  its inode in the same folder and read to its end first; one that was
  compressed or moved elsewhere meanwhile is not.

## Measured (release build, one core)

- A line written to a quiet file reaches the hub in 0.4 ms at the median, 0.8
  ms at worst (3.8 and 5.4 ms when it looked every 100 ms).
- An idle agent uses 0.6 ms of CPU in 10 s (0.006% of a core) and wakes about
  once a second, at 3.5 MiB resident.
- A log written line by line: 1,000 lines a second take 1.3% of a core and
  10,000 take 1.6% (15% and 25% when each line was sent by itself).
- 200,000 lines at once are shipped with 72 ms of agent CPU, at 5.7 MiB
  resident.
- With the hub stopped, 1,000 lines written arrived after it came back. With
  the agent stopped, 500 lines written arrived after it restarted, none twice.

## Consequences

- The watcher is on kinetio's main and not in a release yet, so the workspace
  patches kinetio to that commit. Once it is released the patch goes.
- On systems without inotify the agent looks every 100 ms.
- JSON clients cannot push; they read through `HubService` instead.
