// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Wardeon hub.
//!
//! Today it answers `/healthz` and `/version` only; ingest, storage and
//! detection follow ADR 0001's phases. It already runs on the runtime and
//! HTTP stack every later part will use, with the worker count it gets on a
//! host it shares with Gateon.

use std::io;

use kinetio_http::{Request, Router, Server, routing::get};

/// Where the hub listens unless `WARDEON_HUB_LISTEN` says otherwise. Loopback
/// by default: nothing is exposed until an operator chooses to.
const DEFAULT_LISTEN: &str = "127.0.0.1:7880";

/// Worker threads unless `WARDEON_HUB_WORKERS` says otherwise. One, so on a
/// 2 core host shared with Gateon the gateway keeps a core to itself.
const DEFAULT_WORKERS: usize = 1;

/// The most workers the setting accepts. A typo such as `100` would
/// otherwise start a thread per value on a small host.
const MAX_WORKERS: usize = 64;

fn main() -> io::Result<()> {
    if std::env::args().any(|a| a == "--version") {
        println!("wardeon-hub {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let listen = std::env::var("WARDEON_HUB_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN.to_owned());
    let workers = workers_from(std::env::var("WARDEON_HUB_WORKERS").ok().as_deref())?;
    eprintln!(
        "wardeon-hub {} listening on {listen} with {workers} worker(s)",
        env!("CARGO_PKG_VERSION")
    );
    Server::bind(listen.as_str())?
        .workers(workers)
        .serve(|_core| {
            Router::new()
                .route("/healthz", get(healthz))
                .route("/version", get(version))
        })
}

/// Reads the worker setting: unset means the default, and anything that is
/// not a whole number from 1 to [`MAX_WORKERS`] is refused at start rather
/// than quietly replaced.
fn workers_from(value: Option<&str>) -> io::Result<usize> {
    let Some(v) = value else {
        return Ok(DEFAULT_WORKERS);
    };
    match v.trim().parse::<usize>() {
        Ok(n) if (1..=MAX_WORKERS).contains(&n) => Ok(n),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "WARDEON_HUB_WORKERS must be a whole number from 1 to {MAX_WORKERS}, got {v:?}"
            ),
        )),
    }
}

async fn healthz(_req: Request<'_>) -> &'static str {
    "ok"
}

async fn version(_req: Request<'_>) -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_workers_uses_one() {
        assert_eq!(workers_from(None).ok(), Some(1));
    }

    #[test]
    fn workers_in_range_are_taken() {
        assert_eq!(workers_from(Some(" 2 ")).ok(), Some(2));
    }

    #[test]
    fn workers_out_of_range_or_not_a_number_are_refused() {
        for v in ["0", "65", "-1", "two", ""] {
            assert!(workers_from(Some(v)).is_err(), "{v:?} was accepted");
        }
    }
}
