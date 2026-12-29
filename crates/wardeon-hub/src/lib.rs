// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Wardeon hub.
//!
//! It takes events from agents and from Gateon, runs every detection rule on
//! each as it arrives, stores events and alerts in TalusDB, and answers the
//! console and API. Services are served over Connect (the console), gRPC and
//! gRPC-Web from one set of routes, with the worker count it gets on a host
//! it shares with Gateon.

#![forbid(unsafe_code)]

mod alerts;
mod api;
mod config;
mod events;
mod ingest;
mod state;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use kinetio_http::grpc::Routes;
use kinetio_http::{Config, Request, Router, Server, Shutdown, routing::get};

use api::Api;
pub use config::Settings;
use proto::wardeon::v1::{DetectionServiceServer, HubServiceServer};
use state::Shared;

/// The code `build.rs` generates from `proto/`. Generated, so the
/// workspace's documentation and style lints do not apply to it.
#[allow(missing_docs, dead_code, clippy::all, clippy::pedantic)]
mod proto {
    kinetio_http::include_protos!();
}

/// The largest Connect, gRPC or gRPC-Web message the hub accepts, after
/// decompression: one ingest batch. Senders split anything larger.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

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

/// Serves the hub until `shutdown` is triggered, then lets requests in
/// flight finish within the configured grace, stores what is in memory and
/// returns.
///
/// # Errors
/// If a folder or the address cannot be used, or a store failed while the
/// hub ran.
pub fn serve(settings: Settings, shutdown: Shutdown) -> io::Result<()> {
    // TalusDB reads and compacts on this pool. One thread, so a long search
    // or a compaction leaves the other core to the gateway. Fails only if
    // the pool is already set, as in the second of two tests.
    let _ = looma::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global();
    let (listen, workers) = (settings.listen.clone(), settings.workers);
    let shared = Arc::new(Shared::open(settings, state::now())?);
    let server = Server::bind(&listen)?
        .workers(workers)
        .config(config())
        .with_shutdown(shutdown.clone());
    let (ingest, taker) = ingest::start(Arc::clone(&shared), shutdown)?;
    eprintln!(
        "wardeon-hub {} listening on {listen} with {workers} worker(s), {} rules and {} events in {}",
        env!("CARGO_PKG_VERSION"),
        shared.rules.running(),
        shared.events.stats().file_rows + shared.events.stats().memory_rows,
        shared.settings.data.display(),
    );
    let api = Api::new(Arc::clone(&shared));
    let served = server.serve(move |_core| {
        let plain = Router::new()
            .route("/healthz", get(healthz))
            .route("/version", get(version));
        Routes::new()
            .max_message_size(MAX_MESSAGE_BYTES)
            .add_service(HubServiceServer(api.clone()))
            .add_service(DetectionServiceServer(api.clone()))
            .add_service(ingest.clone())
            .fallback(plain)
    });
    taker.stop();
    served?;
    if shared.counts.broken.load(Relaxed) {
        return Err(io::Error::other(shared.problem().unwrap_or_default()));
    }
    Ok(())
}

async fn healthz(_req: Request<'_>) -> &'static str {
    "ok"
}

async fn version(_req: Request<'_>) -> &'static str {
    env!("CARGO_PKG_VERSION")
}
