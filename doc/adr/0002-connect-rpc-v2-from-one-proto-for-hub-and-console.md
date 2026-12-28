# ADR 0002: Connect RPC v2 from one proto for the hub and the console

Status: accepted, 2026-12-28

## Context

The console needs an API to the hub, and so will agents, Gateon and anyone
scripting Wardeon. Hand-written JSON handlers on both sides drift apart,
and every field is parsed twice by code nobody generated. kinetio-http's
`grpc::Routes` already speak gRPC, gRPC-Web and the Connect protocol from
one set of services, and Connect is the one a browser calls with plain
`fetch` and no proxy.

## Decision

- Every hub API is a service in `proto/wardeon/v1/`. The first is
  `HubService.GetStatus`.
- The hub generates its side with `kinetio-http-build` in
  `crates/wardeon-hub/build.rs`: its own parser, so no `protoc` on the build
  machine. Services sit in a `Routes` with the plain router (`/healthz`,
  `/version`) as its fallback.
- The console generates its side with `protoc-gen-es` v2 through `buf`
  (`bun run proto`), and calls through `@connectrpc/connect` v2 and
  `@connectrpc/connect-web`. Connect-ES v2 needs no separate service plugin.
  The generated `ui/src/gen/` is committed and CI fails if regenerating it
  changes anything.
- The console uses the binary protobuf format: smaller on the wire and
  cheaper for the hub to decode than JSON. The hub answers JSON too, for
  `curl` and scripts.
- Errors reach an analyst as worded messages by Connect code, never the
  server's text (`ui/src/lib/hub.ts`).
- `buf lint` (STANDARD) runs on every generation; `buf breaking` (WIRE_JSON)
  guards released versions once there is one.

## Consequences

- One `.proto` change updates both sides; a field the console reads but the
  hub never sets is a compile error in TypeScript, not a blank on a page.
- The Connect and protobuf runtime adds a 126 kB (34 kB gzip) chunk, loaded
  with the first page that calls the hub, not with the shell.
- Limits on calls are the hub's: a 64 KiB message cap applied to both the
  HTTP body and the decompressed message, set in `config()`.
