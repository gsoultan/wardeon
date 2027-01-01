# 0001. Two Rust binaries on TalusDB, within 2 cores and 2 GB

Status: accepted, 2026-12-28

## Context

Wardeon is meant to give the feature set of Wazuh (agents, log collection,
detection, file integrity, inventory, vulnerability detection, configuration
checks, active response, compliance) to teams that run on small hosts.
Wazuh asks for 4 vCPU and 8 GB for 1 to 25 agents, most of it for
OpenSearch; Elastic Security, Graylog and Security Onion are heavier still.
The deployment target here is one 2 core / 2 GB host that may also run
Gateon.

The project already owns the pieces such a system needs: kinetio (a
thread-per-core runtime), kinetio-http (HTTP/1.1, HTTP/2, HTTP/3, WebSocket,
gRPC), TalusDB (an embedded store for append-only, time-ordered logs, with
agent-to-hub shipping in `talus-ship` and `talus-hub`), and dbio (Postgres
and Redis drivers).

## Decision

1. **Two binaries.** `wardeon-hub` receives, stores, detects and serves the
   console and API. `wardeon-agent` runs on each host. Both are Rust, with
   `unsafe` forbidden and panics denied in library code.
2. **The project's own stack only.** kinetio for the runtime, kinetio-http
   for every HTTP and gRPC listener and client, TalusDB for events, dbio for
   Postgres or Redis where a relational store or cache is needed. No tokio,
   hyper or serde. A third-party crate other than cryptography and TLS needs
   its own ADR.
3. **Events are ECS-named and bounded.** `wardeon-core` holds the event
   model shared by hub and agent. Field names follow the Elastic Common
   Schema so Sigma rules work unchanged. Every part of an event has a
   ceiling, and what is cut is counted on the event.
4. **Budgets are defaults, not hopes.** The hub starts with one worker and
   is capped at 512 MB of memory when it shares a host with Gateon; every
   queue, cache and per-key rule state has a stated bound. When ingest is
   over budget the hub drops the lowest retention class first and shows it.
5. **Detections are Sigma, compiled.** Rules are written in Sigma (plus
   threshold and sequence forms) and compiled to TalusDB standing queries
   evaluated as each batch lands, so a rule costs no re-scan. Each rule
   carries attack and benign test events.
6. **The console is a React app served by the hub**, on the same stack as
   Gateon's dashboard (TypeScript 7, React 19, Mantine 9, Vite, TanStack,
   Zustand, Tailwind CSS 4, Bun), installable as a PWA. Its service worker
   caches the app shell only.

## Consequences

- Wardeon depends on TalusDB features that are planned but not built:
  standing queries and the SIEM extensions (hash chain, WORM, encryption).
  Phases 2 and 3 of the PRD wait on them, so the two roadmaps are planned
  together.
- A missing feature in kinetio, kinetio-http or TalusDB is fixed there, not
  worked around with another crate.
- The 2 core / 2 GB claim must be proved by a published load test before
  release 0.1, with Gateon's p99 measured during a log flood. It is in
  [load-test.md](../load-test.md).

## Phases

| Phase | Ships |
| :--- | :--- |
| 0 | This workspace, the event model, the console shell, CI |
| 1 | Linux agent (files, journald, file integrity), hub ingest into TalusDB, search, Gateon feed |
| 2 | Sigma compiler, threshold and sequence rules, MITRE mapping, alerts and notifications |
| 3 | Cases, active response, Argus feed, tamper verifier |
| 4 | Inventory, vulnerability detection, CIS checks |
| 5 | Windows and macOS agents, compliance reports, multi-tenant, HA hub |
