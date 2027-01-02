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
// The routes of the services are one type inside the other, which is deeper
// than the compiler goes by itself.
#![recursion_limit = "256"]

mod access;
mod access_api;
mod accounts;
mod actions;
mod actions_api;
mod alerts;
mod api;
mod book;
mod cli;
mod clouds;
mod clouds_api;
mod compliance;
mod compliance_api;
mod config;
mod configuration;
mod configuration_api;
mod console;
mod countries;
mod dashboards;
mod dashboards_api;
mod devices;
mod devices_api;
mod door;
mod events;
mod exceptions;
mod exceptions_api;
mod factor;
mod habits;
mod incidents;
mod ingest;
mod intake;
mod inventory;
mod inventory_api;
mod notify;
mod notify_api;
mod outside;
mod playbooks;
mod playbooks_api;
mod reports;
mod reports_api;
mod risk;
mod risk_api;
mod rules;
mod rules_api;
mod secret;
mod silence;
mod state;
mod syslog;
mod techniques;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod threats;
mod threats_api;
mod update;
mod update_api;
mod vulnerabilities;
mod vulnerabilities_api;

use std::io;
use std::net::ToSocketAddrs as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use kinetio_http::grpc::Routes;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, Request, Router, Server, Shutdown, routing::get};

use access::{Access, Guard, MAX_STRANGERS_BYTES};
use api::Api;
pub use cli::{HELP, run as command};
pub use config::{Settings, TlsFiles};
use door::Door;
use ingest::Trusted;
use intake::Intake;
use proto::wardeon::v1::{
    AccessServiceServer, AgentServiceServer, CloudServiceServer, ComplianceServiceServer,
    ConfigurationServiceServer, DashboardServiceServer, DetectionServiceServer,
    DeviceServiceServer, ExceptionServiceServer, HubServiceServer, InventoryServiceServer,
    NotificationServiceServer, PackageServiceServer, PlaybookServiceServer, ReportServiceServer,
    ResponseServiceServer, RiskServiceServer, RuleServiceServer, ThreatServiceServer,
    UpdateServiceServer, VulnerabilityServiceServer,
};
use state::Shared;
pub use update::{HUB, Mode as Updating, by_hand as update_by_hand};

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
    // A browser's cookies and headers fit; a slow-loris head does not. One
    // HTTP/2 connection can hold this for each of its streams.
    c.max_head_size = 8 * 1024;
    // For the console's files and what is not there, which take no body.
    // Anybody may ask for them, and the server keeps a body until it is
    // whole. Calls have a limit of their own, once it is known who calls.
    c.max_body_size = MAX_STRANGERS_BYTES;
    c.keep_alive_timeout = Duration::from_secs(30);
    // A client that sends a request slower than this is cut off, so a
    // stalled peer cannot hold a connection open: no hang.
    c.request_timeout = Duration::from_secs(10);
    c.shutdown_grace = Duration::from_secs(5);
    c.read_buffer_size = 8 * 1024;
    // Bounds the work one HTTP/2 connection can start (Rapid Reset) and
    // what it can make the hub hold. The console never has as many; more
    // wait in the browser.
    c.max_concurrent_streams = 16;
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
    let access = Arc::new(Access::open(&settings.data)?);
    run(settings, access, Trusted::built_in(), shutdown)
}

/// The hub in `settings`, for those `access` knows, which believes what those
/// in `trusted` signed.
fn run(
    settings: Settings,
    access: Arc<Access>,
    trusted: Trusted,
    shutdown: Shutdown,
) -> io::Result<()> {
    // TalusDB reads and compacts on this pool. One thread, so a long search
    // or a compaction leaves the other core to the gateway. Fails only if
    // the pool is already set, as in the second of two tests.
    let _ = looma::ThreadPoolBuilder::new()
        .num_threads(1)
        .build_global();
    let (listen, workers) = (settings.listen.clone(), settings.workers);
    let shared = Arc::new(Shared::open(settings, state::now())?);
    shared.actions.desk.stop_on(shutdown.clone());
    let door = Door::new(&shared.settings);
    let mut server = Server::bind(&listen)?
        .workers(workers)
        .config(config())
        .limit_connections(door.limit())
        .with_shutdown(shutdown.clone());
    if let Some(t) = &shared.settings.tls {
        server = server.with_tls(Arc::new(tls(t, &[b"h2", b"http/1.1"])?));
    } else if !loopback(&listen) {
        eprintln!(
            "wardeon-hub: listening on {listen} without TLS, so passwords and keys cross the \
             network as they are; set WARDEON_HUB_TLS_CERT and WARDEON_HUB_TLS_KEY, or keep the \
             hub on 127.0.0.1 behind Gateon"
        );
    }
    if !console::is_built_in() {
        eprintln!("wardeon-hub: this build has no console in it; it serves the API only");
    }
    if !access.has_accounts() {
        eprintln!("wardeon-hub: nobody can sign in yet; run `wardeon-hub account add NAME`");
    }
    let (ingest, taker) = ingest::start(
        Arc::clone(&shared),
        Arc::clone(&access),
        door,
        trusted,
        shutdown,
    )?;
    eprintln!(
        "wardeon-hub {} listening on {listen} with {workers} worker(s), {} rules and {} events in {}",
        wardeon_core::VERSION,
        shared.rules.now().running(),
        shared.events.stats().file_rows + shared.events.stats().memory_rows,
        shared.settings.data.display(),
    );
    let devices = match syslog::start(&shared, &shared.devices, &ingest) {
        Ok(d) => d,
        Err(e) => {
            taker.stop();
            return Err(e);
        }
    };
    let api = Api::new(Arc::clone(&shared), Arc::clone(&access), ingest.clone());
    let intake = Intake::new(&ingest, &access);
    let served = server.serve(move |core| {
        // Called once the core listens.
        if core == 0
            && let Err(e) = wardeon_core::service::ready()
        {
            eprintln!("wardeon-hub: cannot tell systemd that the hub is up: {e}");
        }
        let plain = Router::new()
            .route("/healthz", get(healthz))
            .fallback(console::serve);
        let services = Routes::new()
            .max_message_size(MAX_MESSAGE_BYTES)
            .add_service(Guard::new(HubServiceServer(api.clone()), &access))
            .add_service(Guard::new(DetectionServiceServer(api.clone()), &access))
            .add_service(Guard::new(DashboardServiceServer(api.clone()), &access))
            .add_service(Guard::new(AgentServiceServer(api.clone()), &access))
            .add_service(Guard::new(AccessServiceServer(api.clone()), &access))
            .add_service(Guard::new(UpdateServiceServer(api.clone()), &access))
            .add_service(Guard::new(PackageServiceServer(api.clone()), &access))
            .add_service(Guard::new(NotificationServiceServer(api.clone()), &access))
            .add_service(Guard::new(ReportServiceServer(api.clone()), &access))
            .add_service(Guard::new(ExceptionServiceServer(api.clone()), &access))
            .add_service(Guard::new(DeviceServiceServer(api.clone()), &access))
            .add_service(Guard::new(InventoryServiceServer(api.clone()), &access))
            .add_service(Guard::new(VulnerabilityServiceServer(api.clone()), &access))
            .add_service(Guard::new(ConfigurationServiceServer(api.clone()), &access))
            .add_service(Guard::new(CloudServiceServer(api.clone()), &access))
            .add_service(Guard::new(ComplianceServiceServer(api.clone()), &access))
            .add_service(Guard::new(RiskServiceServer(api.clone()), &access))
            .add_service(Guard::new(ResponseServiceServer(api.clone()), &access))
            .add_service(Guard::new(PlaybookServiceServer(api.clone()), &access))
            .add_service(Guard::new(RuleServiceServer(api.clone()), &access))
            .add_service(Guard::new(ThreatServiceServer(api.clone()), &access))
            .add_service(Guard::new(ingest.clone(), &access))
            .fallback(plain);
        intake.before(services)
    });
    // The lines that wait are stored before the thread that stores ends.
    if let Some(d) = devices {
        d.stop();
    }
    taker.stop();
    served?;
    if shared.counts.broken.load(Relaxed) {
        return Err(io::Error::other(shared.problem().unwrap_or_default()));
    }
    Ok(())
}

/// The certificate and key to serve with, and what is spoken over it. Names
/// the file if one is no good.
fn tls(files: &TlsFiles, protocols: &[&[u8]]) -> io::Result<ServerConfig> {
    let read = |p: &Path| {
        std::fs::read_to_string(p)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", p.display())))
    };
    let (cert, key) = (read(&files.cert)?, read(&files.key)?);
    ServerConfig::from_pem(&cert, &key)
        .and_then(|c| c.alpn(protocols))
        .map_err(|e| {
            let (cert, key) = (files.cert.display(), files.key.display());
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot serve with {cert} and {key}: {e}"),
            )
        })
}

/// Whether only this host can reach `listen`.
fn loopback(listen: &str) -> bool {
    listen
        .to_socket_addrs()
        .is_ok_and(|mut a| a.all(|a| a.ip().is_loopback()))
}

async fn healthz(_req: Request<'_>) -> &'static str {
    "ok"
}
