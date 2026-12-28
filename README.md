# Wardeon

A self-hosted SIEM with the feature set of Wazuh (agents, log collection,
detection, file integrity, inventory, vulnerability detection, configuration
checks, active response, compliance) that runs in full on a 2 core / 2 GB
host.

Status: pre-alpha. This repository holds the workspace, the shared event
model and the design decisions. Nothing here collects or stores events yet.

## Parts

| Crate | What it is |
| :--- | :--- |
| `wardeon-core` | The event model every part shares: ECS-named fields, severity, and the bounds that keep hostile input from growing memory |
| `wardeon-hub` | The server: receives events from agents, syslog and Gateon, stores them in TalusDB, runs detections, serves the console and API |
| `wardeon-agent` | Runs on each monitored host: tails logs, watches files, reports inventory, carries out responses |

The console is in [ui](ui) (Bun, Vite, React, Mantine). Decisions live in [doc/adr](doc/adr). Start with
[ADR 0001](doc/adr/0001-two-rust-binaries-on-talusdb-within-2-cores-2-gb.md).

## Build

    cargo build --workspace
    cargo test --workspace
    cargo clippy --workspace --all-targets -- -D warnings
    cd ui && bun install && bun run build && bun test

## License

MIT. See [LICENSE](LICENSE).
