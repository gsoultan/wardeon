# Wardeon

A self-hosted SIEM with the feature set of Wazuh (agents, log collection,
detection, file integrity, inventory, vulnerability detection, configuration
checks, active response, compliance) that runs in full on a 2 core / 2 GB
host.

Status: pre-alpha. Working today: agents that ship log files and the systemd
journal, storage and search in TalusDB, detection with Sigma rules (38 come
with it), alerts that show what they are based on, and a console for all of
it. There is no sign-in yet, so keep the hub on loopback or a private
network.

## Parts

| Crate | What it is |
| :--- | :--- |
| `wardeon-core` | The event model every part shares: ECS-named fields, severity, and the bounds that keep hostile input from growing memory |
| `wardeon-detect` | Detection: names what is in a log line, and runs Sigma rules on each event in one pass |
| `wardeon-hub` | The server: takes events from agents and Gateon, runs the rules, stores events and alerts in TalusDB, serves the API |
| `wardeon-agent` | Runs on each monitored host: ships its log files and its journal. File integrity, inventory and responses are to come |

The rules are in [rules](rules), each with the events that test it. The
console is in [ui](ui) (Bun, Vite, React, Mantine). Decisions live in
[doc/adr](doc/adr). Start with
[ADR 0001](doc/adr/0001-two-rust-binaries-on-talusdb-within-2-cores-2-gb.md).

## Build

    cargo build --workspace
    cargo test --workspace
    cargo clippy --workspace --all-targets -- -D warnings
    cd ui && bun install && bun run build && bun test

The hub needs a C compiler, for TalusDB's compression.

## Settings

A value that makes no sense stops the program and names the setting.

| Hub | Default | |
| :--- | :--- | :--- |
| `WARDEON_HUB_LISTEN` | `127.0.0.1:7880` | Where it listens |
| `WARDEON_HUB_DATA` | `/var/lib/wardeon` | The folder for events and alerts |
| `WARDEON_HUB_DISK_MIB` | `5120` | The most disk events may take; the oldest are deleted first |
| `WARDEON_HUB_KEEP_DAYS` | `90` | How long events are kept |
| `WARDEON_HUB_RULES` | none | A folder with Sigma rules of your own. One with the id of a built-in rule takes its place |
| `WARDEON_HUB_WORKERS` | `1` | Threads that answer requests |

| Agent | Default | |
| :--- | :--- | :--- |
| `WARDEON_AGENT_HUB` | `http://127.0.0.1:7880` | The hub |
| `WARDEON_AGENT_NAME` | the host's name | The name its events carry |
| `WARDEON_AGENT_FILES` | none | Log files to follow: absolute paths with commas between them, at most 256 |
| `WARDEON_AGENT_JOURNALD` | on where systemd runs | Whether to read the journal |
| `WARDEON_AGENT_START` | `end` | Where to begin a file it has not seen: `end` or `beginning` |
| `WARDEON_AGENT_MAX_LINE` | `16384` | The longest line kept, in bytes; longer ones are cut |
| `WARDEON_AGENT_STATE` | `/var/lib/wardeon-agent/positions` | Where it saves how far it has read, or `off` |

## License

MIT. See [LICENSE](LICENSE).
