# ADR 0005: Events and alerts in TalusDB, written by one thread

Status: accepted, 2026-12-29

## Context

Until now the hub kept the newest 16 MiB of events in memory. A SIEM is asked
about last week, so events must be on disk, small enough for months of them
on a small host, and searchable. ADR 0001 chose TalusDB for that.

## Decision

- **TalusDB in the hub's process** (`events.rs`), without its `tls` feature,
  which only ships logs to a TalusDB server. Alerts are in a second one,
  kept for a year in at most 256 MiB, so that events cannot push them out.
- **One thread takes every batch** (`ingest.rs`): it names fields, matches
  rules, writes events, then follows what matched. An alert therefore
  never points to an event that was not stored, and nothing on this path
  takes a lock. Up to eight batches that wait together share one write. The
  queue before it holds sixteen; when it is full, senders wait.
- **A batch is answered once its events are written to the log file.** They
  survive a crash of the hub. A power loss can take those of the last
  moments, as with other log stores.
- **Refused whole or taken whole.** A malformed batch, one of more than
  16,384 events or one without a sender is refused as `INVALID_ARGUMENT`.
  If the hub cannot store now it answers `UNAVAILABLE`, and the agent keeps
  the batch and sends it again.
- **A full disk is said, not hidden.** The hub keeps answering, the console
  shows the problem, agents wait, and it goes on by itself once there is
  room. A batch that was partly written when the disk filled up may then
  appear twice. Any other failure of the store stops the hub with an error,
  so that systemd starts it again and nobody takes silence for safety.
- **Bounds.** `WARDEON_HUB_DISK_MIB` (5 GiB) and `WARDEON_HUB_KEEP_DAYS` (90):
  whichever comes first, the oldest are deleted. At most four searches run at
  once, each for at most 3 s on a page, on one thread, so a search cannot take
  the gateway's core.
- **The hub's time counts** when an event has none or claims to be more than
  5 minutes ahead; the time it claimed is kept as `wardeon.time`.

TalusDB is tuned for a small host rather than for a server: blocks of 4,096
rows, eight small files before merging, and files of at most 64 MiB instead of
its defaults. A merge holds the words of the whole new file, and a block of each
file that goes into it. The hub runs with `MALLOC_MMAP_THRESHOLD_` and
`MALLOC_TRIM_THRESHOLD_` set by its systemd unit, because the C library would
otherwise keep what a merge has freed.

## Measured (release build, this container, one worker)

- About 500,000 events a second, detection included; a push of 500 events is
  answered in 0.7 ms at the median and 1.4 ms at p99.
- 1,000 events a second take 0.3% of a core in batches of 500.
- An idle hub uses less than 0.1% of a core.
- 14 MiB resident at start. At full speed about 80 MiB after a million events
  and at most 120 MiB after 12 million, when stored files are merged while
  more come. What merging took is given back.
- 25 to 30 bytes on disk for an event of about 140 bytes. The events are
  made up and alike; real logs take more.
- On a disk that filled up, senders got `UNAVAILABLE`, and the hub went on by
  itself once there was room.

## Consequences

- TalusDB is not on crates.io, so it is pinned to a commit. It must be one
  with TalusDB PR 25, which fixes a crash found here: more field names than a
  block holds stopped the database for good.
- Its compression (zstd) builds C code, so building the hub needs a C
  compiler. (Since ADR 0006 the agent needs one too.)
- Text in a search matches capitals as written.
