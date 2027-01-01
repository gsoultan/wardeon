# Wardeon: rules for every change

Wardeon is a self-hosted SIEM with the feature set of Wazuh that runs in full
on a 2 core / 2 GB host. It is two Rust binaries, `wardeon-hub` and
`wardeon-agent`, storing events in TalusDB, with a React console. It works
alone and integrates with Gateon (gateway and WAF) and Argus (privileged
access). The product requirements are in the Wardeon PRD; decisions live in
`doc/adr/`, starting with ADR 0001.

## The stack is fixed

| Layer | Use | Never |
| :--- | :--- | :--- |
| Async runtime | [kinetio](https://github.com/gsoultan/kinetio) | tokio, async-std, smol |
| HTTP, gRPC, WebSocket | [kinetio-http](https://github.com/gsoultan/kinetio-http) | hyper, axum, tonic, reqwest |
| API | Connect RPC v2 from `proto/`: kinetio-http-build for the hub, protoc-gen-es with `@connectrpc/connect` v2 for the console (`bun run proto`) | REST handlers written by hand, a proxy in between. What programs send events to in formats fixed by others (`intake.rs`, ADR 0018) is no API |
| Event storage | [TalusDB](https://github.com/gsoultan/talusdb) | OpenSearch, Elasticsearch, ClickHouse |
| Postgres and Redis | [dbio](https://github.com/gsoultan/dbio) | sqlx, tokio-postgres, redis-rs |
| Console | TypeScript 7, React 19, Mantine 9, Vite, TanStack Query, Form and Router, Zustand, Tailwind CSS 4, Bun | another UI kit, npm or yarn |

No third-party crate beyond cryptography and TLS (rustls and what it needs)
without an ADR that says why the project's own crates cannot do it.

## Standing rules, each with the check that enforces it

| Rule | Check |
| :--- | :--- |
| **No unsafe, no panic, no crash** | `#![forbid(unsafe_code)]` at the root of every library and binary (the workspace denies it, so only the counting allocator in a `tests/alloc.rs` and `wardeon-windows`, which makes the calls of Windows and nothing else, may opt out), and the clippy `deny` list in the workspace `Cargo.toml` (`unwrap`, `expect`, `panic!`, unchecked indexing...). What can fail returns an error. Release builds abort on panic, so a missed one is a visible crash, never a half-run state. |
| **Zero allocation on the event path** | Once warm, building, parsing, matching and storing an event allocates nothing (a push costs the same few allocations however many events are in it): buffers are reused (`Event::reset`, `wire::Batch`, the agent's file and journal readers and its integrity checker) and bounded by `Limits`, so keeping them is not a leak. `tests/alloc.rs` in `wardeon-core`, `wardeon-detect`, `wardeon-hub` and `wardeon-agent` counts with a global allocator and a new hot path gets a case there. Control calls from the console (`GetStatus`) may allocate their few response bytes. |
| **No hang** | Every wait has a bound set explicitly, never inherited: the hub's `config()` sets request, keep-alive and shutdown timeouts, and a test proves a stalled client cannot stop shutdown. Tests wait with a timeout, so a hang fails them instead of freezing CI. |
| **No memory leak** | A test makes thousands of calls and fails if resident memory grows past 1 MiB once warm; it fails with a 256-byte leak per call. |
| **Very low CPU** | An idle hub polls nothing (`idle_spin` zero) and uses no CPU ticks while idle; the console polls at most every 30 s and only while visible. Measure before and after a change to anything on the event path. |
| **Very low storage and memory** | No dependency without the ADR the stack table asks for. Wire format is binary protobuf. The hub starts at about 14 MiB resident, console and rules included, is at about 80 MiB after a million events at full speed and stays under 120 MiB through 12 million, the agent under 6 MiB, and under 8 MiB with TLS; a change that raises one says by how much in its PR. |
| **Bounded everything** | Every buffer, queue, cache, table and per-key state has a named ceiling, set in one place and tested (see `wardeon_core::Limits`). Everything in an event comes from a machine an attacker may control. Input over a ceiling is cut or refused and counted, never stored whole. |
| **The hub never starves the gateway** | On a shared host the hub runs one worker by default and below Gateon in CPU priority. A change that raises a default budget says so in its PR with a measurement. |
| **Every alert explains itself** | An alert carries the rule, the matched fields and the events behind it. A rule ships with attack and benign test events, and cannot be enabled while either set fails. |
| **Nothing is open by accident** | `access::need` lists what each method asks of its caller; one that is not listed needs an administrator, and `every_method_but_two_asks_who_is_calling` reads the methods from `proto/`. Passwords, sessions and keys are kept as hashes only and never logged. An agent's key is good for its own name. |
| **Hostile text stays text** | The console renders event content as escaped text only: never HTML, never markdown. No session token in `localStorage` or `sessionStorage`: the session is an HttpOnly cookie. The service worker caches the app shell only, never `/api` or a Connect call. |
| **Every source file carries the header** | `// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.` and `// SPDX-License-Identifier: MIT`. |
| **Console builds clean** | `cd ui && bun run build` with no chunk-size warning, and every page lazy-loaded. Every view has loading, empty and error states. Every interval, subscription and worker is torn down on unmount. |

## Definition of done

- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- `cd ui && bun install --frozen-lockfile && bun run build && bun test`.
- What changes how it is installed or started: `packaging/deb.sh`, then `packaging/smoke.sh` in a virtual machine (CI does both). On Windows CI installs, updates and removes the agent (`packaging/windows`, `tests/install.rs`).
- A bug fix ships a test that fails before and passes after, with the root cause in one sentence. Check that a new test cannot pass vacuously by breaking the code and watching it fail.
- Anything structural has an ADR in `doc/adr/NNNN-*.md`.

## Commits and pull requests

- Subjects are full sentences that say why. A body that only restates the diff is not worth writing.
- **No AI attribution of any kind**: no `Co-Authored-By` lines, no "Generated with" lines, no session links, in commits, PR bodies, tags or comments.
- Work on a branch and open a PR to `main`. Never tag or publish a release from a cloud session.
