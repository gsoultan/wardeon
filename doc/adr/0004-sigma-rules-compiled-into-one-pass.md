# ADR 0004: Sigma rules, compiled into one pass over each event

Status: accepted, 2026-12-29

## Context

Detection is what makes a store of logs a SIEM. Wazuh and most others keep
rules in a format of their own and try them one after another, so each rule
added costs every event a little more. Sigma is an open format with
thousands of public rules and tools that people already know. The hub has
one core to work with and events must not wait, so the number of rules must
not decide what an event costs.

## Decision

- **Rules are Sigma**, detection rules and the `event_count`,
  `value_count`, `temporal` and `temporal_ordered` correlations. They are
  read by a small YAML reader of our own (`yaml.rs`), which takes the part
  of YAML that Sigma uses.
- **One pass** (`engine.rs`). Every text that rules look for goes into one
  index, each field of an event is read once, and only rules whose needed
  texts were found are looked at. What cannot be indexed (regular
  expressions, networks, numbers) is worked out only for those rules.
- **A rule runs only if its tests pass.** A rule file carries test events: each
  `attack` must match and each `benign` must not. A rule that fails, or
  asks for something the hub cannot do, does not run, and the console says
  why. The other rules run. Every rule we ship has both kinds.
- **A sub-rule is quiet.** As in Sigma, a rule that a correlation follows
  raises no alert itself unless it says `generate: true`.
- **Lines are read from the side an attacker does not control**
  (`decode.rs`). A login name may be `x from 10.0.0.1 port 22 ssh2`, so
  `sshd`'s address is taken from the end of its sentence, and only if it is
  an address.
- **Counting is bounded** (`correlate.rs`). Groups are chosen by attackers
  (a new address per attempt is a new group), so each correlation has a table
  of a fixed size, at most 1 MiB, and the group unused longest makes room.
  Groups thrown out while they still counted are themselves counted. Times
  are the events' own, so a host that was offline is judged by when things
  happened.
- **One alert per thing it is about.** A rule that fires again about the same
  group adds to the open alert, which counts each event once and points to
  the latest ten. After 10 quiet minutes it is closed. Over 100 open alerts
  of one rule, the rest go into one alert that says so.
- **Regular expressions** run on kinex, the project's own engine, with a
  limit on the work for each value: no pattern can stall the hub.

## Measured (release build, this container)

- Matching costs about 1.3 µs an event, the same with 38 rules as with
  3,038.
- It allocates nothing once warm (`crates/wardeon-detect/tests/alloc.rs`),
  and neither does following a correlation.

## Consequences

- What correlations have counted is in memory only. After a restart of the
  hub a slow attack is counted again from nothing; open alerts are read back
  from the store and go on.
- Log sources nothing collects yet (Windows, process creation) make a rule
  "cannot run", not silently useless.
- kinex is not on crates.io, so it is pinned to a commit.
