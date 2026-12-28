// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Wardeon hub.
//!
//! Today it answers `/healthz`, `/version` and `wardeon.v1.HubService`;
//! ingest, storage and detection follow ADR 0001's phases. Services are
//! served over Connect (the console), gRPC and gRPC-Web from one set of
//! routes, on the runtime and HTTP stack every later part will use, with the
//! worker count it gets on a host it shares with Gateon.

#![forbid(unsafe_code)]

use std::io;
use std::time::Duration;

use kinetio::signal::{self, Signal, Signals};
use kinetio_http::grpc::{Context, Routes, Status};
use kinetio_http::{Config, Request, Router, Server, Shutdown, routing::get};

use proto::wardeon::v1::{GetStatusRequest, GetStatusResponse, HubService, HubServiceServer};

/// The code `build.rs` generates from `proto/`. Generated, so the
/// workspace's documentation and style lints do not apply to it.
#[allow(missing_docs, dead_code, clippy::all, clippy::pedantic)]
mod proto {
    kinetio_http::include_protos!();
}

/// Where the hub listens unless `WARDEON_HUB_LISTEN` says otherwise. Loopback
/// by default: nothing is exposed until an operator chooses to.
const DEFAULT_LISTEN: &str = "127.0.0.1:7880";

/// Worker threads unless `WARDEON_HUB_WORKERS` says otherwise. One, so on a
/// 2 core host shared with Gateon the gateway keeps a core to itself.
const DEFAULT_WORKERS: usize = 1;

/// The most workers the setting accepts. A typo such as `100` would
/// otherwise start a thread per value on a small host.
const MAX_WORKERS: usize = 64;

/// The largest Connect, gRPC or gRPC-Web message the hub accepts, after
/// decompression. Today's calls carry a few bytes; ingest will set its own.
const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Every limit and timeout the hub's HTTP server runs with, set here rather
/// than inherited, so a change in kinetio-http's defaults cannot loosen one.
fn config() -> Config {
    let mut c = Config::default();
    // A browser's cookies and headers fit; a slow-loris head does not.
    c.max_head_size = 16 * 1024;
    // Bodies past what any call needs are refused before they are read.
    c.max_body_size = MAX_MESSAGE_BYTES;
    c.keep_alive_timeout = Duration::from_secs(30);
    // A client that sends a request slower than this is cut off, so a
    // stalled peer cannot hold a connection open: no hang.
    c.request_timeout = Duration::from_secs(10);
    c.shutdown_grace = Duration::from_secs(5);
    c.read_buffer_size = 8 * 1024;
    // Bounds the work one HTTP/2 connection can start (Rapid Reset).
    c.max_concurrent_streams = 32;
    // An idle hub sleeps instead of polling, so it costs no CPU while
    // the console is not looking, on a host whose cores belong to Gateon.
    c.idle_spin = Duration::ZERO;
    c
}

fn main() -> io::Result<()> {
    if std::env::args().any(|a| a == "--version") {
        println!("wardeon-hub {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let listen = std::env::var("WARDEON_HUB_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN.to_owned());
    let workers = workers_from(std::env::var("WARDEON_HUB_WORKERS").ok().as_deref())?;
    // Blocked before any other thread starts, so a stop signal reaches the
    // listener below and not a worker that ignores it.
    signal::block(&[Signal::Interrupt, Signal::Terminate])?;
    let shutdown = Shutdown::new();
    let stop = shutdown.clone();
    std::thread::Builder::new()
        .name("wardeon-signals".into())
        .spawn(move || {
            let got = kinetio::try_block_on(async {
                Signals::new(&[Signal::Interrupt, Signal::Terminate])?
                    .recv()
                    .await
            });
            eprintln!("wardeon-hub stopping on {got:?}");
            stop.shutdown();
        })?;
    eprintln!(
        "wardeon-hub {} listening on {listen} with {workers} worker(s)",
        env!("CARGO_PKG_VERSION")
    );
    serve(&listen, workers, shutdown)
}

/// Serves the hub on `listen` until `shutdown` is triggered, then lets
/// requests in flight finish within the configured grace and returns.
fn serve(listen: &str, workers: usize, shutdown: Shutdown) -> io::Result<()> {
    Server::bind(listen)?
        .workers(workers)
        .config(config())
        .with_shutdown(shutdown)
        .serve(move |_core| {
            let plain = Router::new()
                .route("/healthz", get(healthz))
                .route("/version", get(version));
            Routes::new()
                .max_message_size(MAX_MESSAGE_BYTES)
                .add_service(HubServiceServer(Hub { workers }))
                .fallback(plain)
        })
}

/// `wardeon.v1.HubService`, served over Connect, gRPC and gRPC-Web.
struct Hub {
    workers: usize,
}

impl HubService for Hub {
    async fn get_status(
        &self,
        _ctx: Context<'_>,
        _req: GetStatusRequest,
    ) -> Result<GetStatusResponse, Status> {
        Ok(status(self.workers))
    }
}

/// What `GetStatus` answers for a hub running on `workers` threads.
fn status(workers: usize) -> GetStatusResponse {
    GetStatusResponse {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        healthy: true,
        workers: u32::try_from(workers).unwrap_or(u32::MAX),
    }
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

    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Instant;

    /// A hub on a free loopback port, stopped and joined when dropped.
    struct Running {
        addr: String,
        shutdown: Shutdown,
        stopped: std::sync::mpsc::Receiver<()>,
    }

    impl Running {
        fn start() -> Running {
            let port = TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap_or(0);
            let addr = format!("127.0.0.1:{port}");
            let shutdown = Shutdown::new();
            let (a, s) = (addr.clone(), shutdown.clone());
            let (tx, stopped) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = serve(&a, 1, s);
                let _ = tx.send(());
            });
            // Waits for the listener, bounded so a broken start fails the
            // test instead of hanging it.
            let deadline = Instant::now() + Duration::from_secs(5);
            while TcpStream::connect(&addr).is_err() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            Running {
                addr,
                shutdown,
                stopped,
            }
        }

        /// Sends one HTTP/1.1 request and returns the whole response.
        fn send(&self, request: &[u8]) -> String {
            let Ok(mut c) = TcpStream::connect(&self.addr) else {
                return String::new();
            };
            let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = c.write_all(request);
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            String::from_utf8_lossy(&out).into_owned()
        }

        fn connect_post(&self, path: &str, body: &[u8]) -> String {
            let mut req = format!(
                "POST {path} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n\
                 connect-protocol-version: 1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            req.extend_from_slice(body);
            self.send(&req)
        }
    }

    impl Running {
        /// Asks the hub to stop and says whether it did within `bound`. A
        /// hub that hangs fails the test rather than hanging it.
        fn stop(&self, bound: Duration) -> bool {
            self.shutdown.shutdown();
            self.stopped.recv_timeout(bound).is_ok()
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.stop(Duration::from_secs(8));
        }
    }

    #[test]
    fn get_status_answers_over_connect_json() {
        let hub = Running::start();
        let res = hub.connect_post("/wardeon.v1.HubService/GetStatus", b"{}");
        assert!(res.starts_with("HTTP/1.1 200"), "{res}");
        assert!(
            res.ends_with(r#"{"version":"0.0.1","healthy":true,"workers":1}"#),
            "{res}"
        );
    }

    #[test]
    fn plain_routes_still_answer_behind_the_services() {
        let hub = Running::start();
        let res = hub.send(b"GET /healthz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
        assert!(
            res.starts_with("HTTP/1.1 200") && res.ends_with("ok"),
            "{res}"
        );
    }

    #[test]
    fn a_body_over_the_limit_is_refused_unread() {
        let hub = Running::start();
        // Valid JSON, so only the size can be the reason it is refused.
        let mut big = b"{}".to_vec();
        big.resize(MAX_MESSAGE_BYTES + 1, b' ');
        let res = hub.connect_post("/wardeon.v1.HubService/GetStatus", &big);
        assert!(!res.starts_with("HTTP/1.1 200"), "{res}");
        assert!(!res.is_empty(), "the hub closed without answering");
    }

    #[test]
    fn a_stalled_client_does_not_stop_shutdown() {
        let hub = Running::start();
        // A client that opens a request and never finishes it.
        let mut stalled = TcpStream::connect(&hub.addr).ok();
        if let Some(c) = stalled.as_mut() {
            let _ = c.write_all(b"POST /wardeon.v1.HubService/GetStatus HTTP/1.1\r\n");
        }
        assert!(
            hub.stop(Duration::from_secs(8)),
            "a stalled client kept the hub from stopping"
        );
        drop(stalled);
    }

    #[test]
    fn every_limit_is_set_explicitly() {
        let c = config();
        assert_eq!(c.max_body_size, MAX_MESSAGE_BYTES);
        assert_eq!(c.idle_spin, Duration::ZERO);
        assert!(c.request_timeout <= Duration::from_secs(10));
        assert!(c.max_concurrent_streams <= 32);
    }

    /// This process's resident memory in KiB, from Linux's own accounting.
    fn rss_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("VmRSS:"))
                    .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            })
            .unwrap_or(0)
    }

    #[test]
    fn memory_stays_flat_across_thousands_of_calls() {
        let hub = Running::start();
        let call = || hub.connect_post("/wardeon.v1.HubService/GetStatus", b"{}");
        for _ in 0..500 {
            call();
        }
        let warm = rss_kib();
        for _ in 0..5_000 {
            call();
        }
        let after = rss_kib();
        // A leak of even 200 bytes a call would add about 1 MiB here.
        assert!(
            after.saturating_sub(warm) < 1024,
            "resident memory grew from {warm} KiB to {after} KiB"
        );
    }
}
