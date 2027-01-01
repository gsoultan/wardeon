# ADR 0007: One package each, run by systemd, with the console in the hub

Status: accepted, 2026-12-29

## Context

Two Rust binaries and a folder of console files are not something a person can
run on a server. They need users, folders, a start order and limits, and the
PRD promises that all of it fits beside Gateon on 2 cores and 2 GB. A console
served by a separate web server can also be of another version than its hub.

## Decision

- **The console is compiled into the hub.** With `WARDEON_CONSOLE=ui/dist` the
  hub's build takes every file of the built console, compresses the ones that
  gain by it once, and serves them from memory with a policy that lets a page
  run our own scripts and talk to this hub only. It adds 0.3 MB. A build
  without it says so and serves the API only, so working on the hub does not
  need Bun.
- **Two `.deb` packages**, made by `packaging/deb.sh` with `dpkg-deb` and
  nothing else. The hub's is 2.4 MB, the agent's 1.2 MB. They ask for the C
  library they were built against or later, so CI builds them on the oldest
  system they are for, Ubuntu 22.04, and installs them there as a person
  would (`packaging/smoke.sh`).
- **The C library is glibc**, linked as usual. A static build with musl would
  run anywhere, but took twice the CPU for each event (320,000 events a second
  against 620,000 on the same machine), and CPU is what this product promises
  to save.
- **systemd runs them.** Both tell it when they are up, so `systemctl restart`
  fails in front of whoever made a mistake in a setting. A wrong setting ends
  them with code 78, for which they are not started again; anything else is
  tried again after 5 seconds.
- **Each has a user of its own.** The hub's may do nothing but keep
  `/var/lib/wardeon` and use the network. The agent's may also read every
  file (`CAP_DAC_READ_SEARCH`), since logs and the journal are not for
  everyone, but it cannot write one: root is not needed.
- **They come after the gateway.** The hub has half the default weight for CPU
  and disk and the agent a fifth, both have a ceiling on memory (512 MB, as ADR
  0001 set, and 128 MB), and when a host runs out of memory the hub goes
  before Gateon does.
- **The agent does not start until it has a key**, and says where to get one.
- **Removing the hub keeps the events**, even on purge: they may be the reason
  that somebody is taking the machine apart.

## Licences

Each package lists what is compiled into its program, with the texts of the
licences, in `/usr/share/doc/<package>/copyright`. `packaging/licences.py`
writes it from the sources that were just built: what cargo resolved, Rust's
standard library, C code that crates bring along, and the packages the console's
build says it took code from. A part without the text of its licence, or under
one that nobody has looked at, stops the build, so a new dependency cannot slip
in without one.

## What it costs

Measured in a virtual machine with Ubuntu 24.04, 2 cores and 2 GB, with
Gateon, its WAF and a small site behind it, all logging to the journal:

| | Memory (resident) |
| :--- | :--- |
| Gateon | 127 MB |
| `wardeon-hub` | 17 MB |
| `wardeon-agent` | 4 MB |
| `journalctl`, run by the agent | 10 MB, of which 0.9 MB is its own |
| Free for others | 1.6 GB of 2 GB |

The machine was emulated, so its times say nothing about a real one. With both
cores kept full of requests, each written to the journal and sent to the hub,
the gateway served 7 to 12% fewer than without Wardeon.

## Not yet

- Packages for arm64 and for systems without `dpkg`. Nothing in the code is in
  the way.
- kinetio-http has no ceiling on connections. Until it has, the hub's is the
  number of files it may open (4096, about 120 MB of memory); while they are
  all taken by somebody, it cannot open the files it stores events in either.
  On `127.0.0.1` behind Gateon, as it is installed, only the host itself could
  do that.
