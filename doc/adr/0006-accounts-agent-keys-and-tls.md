# ADR 0006: Accounts for people, a key for each agent, and TLS

Status: accepted, 2026-12-29

## Context

Anybody who could reach the hub could read every event and send events as any
host. That is acceptable on loopback and nowhere else. A SIEM knows who logs
in where, so it has to be harder to get into than what it watches. The PRD
asks for sign-in with roles (U4), agents that are enrolled and revoked (A2)
and an audit of what people do in the console (C3).

## Decision

- **Every call is checked in one place.** `Guard` stands in front of every
  service and `need` lists what each method asks for. A method that is not
  listed needs an administrator, so forgetting one closes it. A test reads
  the methods from the proto files and calls each one without a session.
- **People sign in with a password and get a session cookie**: 256 random
  bits, `HttpOnly`, `SameSite=Strict`, and `Secure` whenever the browser
  speaks TLS, to the hub or to a proxy in front. No script can read it and no
  other site can use it. A session lasts 12 hours, or 2 hours unused, and is
  in memory only: a hub that restarts asks people to sign in again.
- **Two roles**: a viewer sees everything, an administrator can also change it.
- **The first account is made on the hub's host**, with `wardeon-hub account
  add NAME`. There is no page on which whoever finds a new hub first takes it
  over, and no password it starts with.
- **Passwords** have at least 15 characters and no other rules, and are kept
  as PBKDF2-HMAC-SHA256 with 600,000 rounds, which are the figures of NIST
  and OWASP. A check takes 70 ms of one core. One is done at a time, so a
  flood of sign-ins cannot take the gateway's core. Argon2 would be
  stronger, but needs memory for each attempt and another crate.
- **Guessing is slowed down by address**: after five failures the next try
  waits 5 s, then twice as long each time, up to 5 minutes. An account is
  never locked, because then anybody could lock the administrator out. The
  address comes from `X-Forwarded-For` only when the proxy is on this host.
- **Each agent and gateway has a key of its own**, sent as `Authorization:
  Bearer`. It is good for one sender's name, so one stolen key cannot forge
  the events of another host. It can be replaced or removed at any time, and
  the old one stops at once. The hub keeps only a hash.
- **An agent with nothing to send calls every minute.** One that has not for
  three minutes is shown as silent, which is how a stopped agent and a cut
  cable are told from a quiet host.
- **What people do is an event** with the source `wardeon.hub`: signing in,
  failing to, changing a password, adding, removing and re-keying agents.
  Rules watch them like any other. Nobody else can send that source: a log
  line that claims it gets the source `not-wardeon`, and an alert.
- **TLS is in both programs**, by rustls. The agent refuses to send its key to
  another machine without it. The hub warns when it listens beyond loopback
  without it, and does not refuse: the network may have its own encryption.
- **Accounts and keys are in one small text file** in the hub's folder, which
  only its owner can read. The hub and the command line both change it,
  behind a lock and by replacing it whole. A database for a few hundred lines
  would be more code and more memory.

The PRD said mutual TLS for agents. A key does the same work here and also
passes through a proxy that ends TLS, which is how Gateon in front of a hub
works; it needs no certificate authority to run and no renewal to forget. It
is what Gateon's exporter already sends.

## Not yet

- A second factor for people. Until then, let only your own network reach the
  console.
- A limit on open connections in kinetio-http. A flood of them is bounded by
  the service's file limit and memory limit.

## Measured (release build, this container)

- Checking a key costs under 1 µs and no allocation for each event.
- The agent's file grew from 0.8 MB to 4.4 MB with TLS. It uses 4.2 MB
  resident without TLS and 6.9 MB with it, of which 1.0 and 1.2 MB are its
  own; the rest are pages of the program that the system can drop.

## Consequences

- Building the agent now needs a C compiler, for the cryptography library of
  rustls (`aws-lc-rs`). It is no new crate: rustls already uses it.
- Everything that sends events needs a key from the day this ships.
