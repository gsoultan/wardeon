# ADR 0010: The hub refuses connections past a limit and holds little for strangers

Status: accepted, 2026-12-29

## Context

A connection takes a file and memory from the moment it is made, and a request
takes more until it is whole, before anybody has signed in. The hub is what an
intruder would silence first. Measured on a release build, with one client on
one host:

| What the client does | What the hub took |
| :--- | :--- |
| 5,000 connections that send nothing | all files it may have; nobody else got in |
| 900 connections, each with 1 MiB of a request that never ends | 1.1 GiB |
| 900 HTTP/2 connections, each with 32 such sign-ins | 1.9 GiB |

The package gives the hub 512 MiB, so the last two would have it killed.

## Decision

- **500 connections in all and 100 from one address**, both settings. One more
  is closed as it is accepted, before a TLS handshake. In IPv6 an address is a
  /64. Connections from the hub's own host count only in all: that is Gateon,
  which speaks for everybody behind it.
- **Never more than there are files for.** If the process may have fewer files
  open than that takes, the hub says so at start and takes fewer.
- **Whom it refused is an event**, `connections-refused` with the address, or
  `connections-used-up` if everybody was refused, and two rules make alerts of
  them. The first is told at once and then at most one a minute, with how many
  there were, so an attacker cannot fill the store with them.
- **A stranger may send 4 KiB.** That is the limit for what can be called
  without having signed in and for paths that take no body. What needs a
  session or a key is refused before its body is read, and a batch from an
  agent may still have 1 MiB.
- **8 KiB of headers and 16 requests at once on an HTTP/2 connection**, instead
  of 16 KiB and 32, since a connection can hold the product of the two.
- **The limits are in kinetio-http**, where connections are accepted, and not
  in the hub. Until they are in a release the workspace takes kinetio-http, and
  the kinetio it needs, from their repositories.

## Consequences

- The worst found now takes 196 MiB at 490 connections, 381 MiB at 990: 16
  sign-ins at once on each, all with as many headers and as much of a body as
  they may have. Such a request ends after ten seconds.
- Whoever has five addresses can still use up all connections and keep others
  out for as long as they go on. The hub survives and says so, and agents lose
  nothing. Only a network that lets nobody but your own hosts reach the hub
  prevents it.
- More than 100 agents behind one address need
  `WARDEON_HUB_CONNECTIONS_EACH`. The alert says so.
- Of agents, about twice as many fit as there are connections: each calls once
  a minute and its connection is closed after 30 idle seconds.
