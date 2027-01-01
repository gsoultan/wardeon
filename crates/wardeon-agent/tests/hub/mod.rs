// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A hub for the agent's tests, that only takes note of what it gets.

// Each test uses what it needs of it.
#![allow(dead_code, clippy::unwrap_used)]

use std::net::TcpStream;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

use kinetio::net::TcpListener;
use kinetio_http::grpc::{Call, Code, GrpcService, Routes, Status};
use kinetio_http::protobuf::Message;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, CoreServer, Shutdown};
use wardeon_core::wire::{Batch, decode_event};
use wardeon_core::{Event, Limits};

pub const KEY: &str = "wardeon_agent_1";

/// The longest a test waits for anything.
pub const LONG: Duration = Duration::from_secs(20);

#[derive(Message, Default)]
struct PushResponse {
    #[proto(1)]
    accepted: u32,
    #[proto(3)]
    update: bool,
}

#[derive(Message, Default)]
struct GetOfferRequest {
    #[proto(2)]
    attempt: u64,
    #[proto(3)]
    problem: String,
}

#[derive(Message, Default)]
struct GetOfferResponse {
    #[proto(1)]
    attempt: u64,
    #[proto(2)]
    release: Vec<u8>,
    #[proto(3)]
    signature: Vec<u8>,
}

#[derive(Message, Default)]
struct ReadPackageRequest {
    #[proto(3)]
    offset: u64,
}

#[derive(Message, Default)]
struct ReadPackageResponse {
    #[proto(1)]
    data: Vec<u8>,
}

/// A version that the hub has for agents, and what it heard of it.
#[derive(Default)]
pub struct Offer {
    /// 0 for none.
    pub attempt: u64,
    pub version: String,
    /// The release and its signature.
    pub signed: (Vec<u8>, Vec<u8>),
    pub package: Vec<u8>,
    /// Why it was not taken.
    pub problem: Option<String>,
    /// Who sent something last: its key, and the program with its version.
    pub heard: String,
    /// The number of each part of the inventory that came, and what is in it.
    pub inventory: Vec<(u32, Vec<u8>)>,
    /// What a host is to do or to undo, until it has asked.
    pub asks: TakeActionsResponse,
    /// What a host said last of what was done there.
    pub acts: Option<TakeActionsRequest>,
}

/// Something a host is to do.
#[derive(Message, Default, Clone)]
pub struct HostAction {
    #[proto(1)]
    pub id: u64,
    #[proto(2)]
    pub kind: u32,
    #[proto(3)]
    pub target: String,
    #[proto(4)]
    pub pid: u32,
    #[proto(5)]
    pub started: i64,
    #[proto(6)]
    pub seconds: u64,
}

#[derive(Message, Default, Clone)]
pub struct Standing {
    #[proto(1)]
    pub id: u64,
}

#[derive(Message, Default, Clone)]
pub struct Outcome {
    #[proto(1)]
    pub id: u64,
    #[proto(2)]
    pub problem: String,
}

/// What an agent says of what was done on its host.
#[derive(Message, Default, Clone)]
pub struct TakeActionsRequest {
    #[proto(2)]
    pub able: Vec<u32>,
    #[proto(3)]
    pub standing: Vec<Standing>,
    #[proto(4)]
    pub outcomes: Vec<Outcome>,
}

#[derive(Message, Default)]
pub struct TakeActionsResponse {
    #[proto(1)]
    pub begin: Vec<HostAction>,
    #[proto(2)]
    pub end: Vec<u64>,
}

#[derive(Clone)]
struct Responses(Offers);

impl GrpcService for Responses {
    const NAME: &'static str = "wardeon.v1.ResponseService";

    async fn call(&self, _: &str, call: Call<'_>) -> Result<(), Status> {
        call.unary(async |req: TakeActionsRequest| {
            self.0.lock().unwrap().acts = Some(req);
            // As long as the real one waits is longer than any test.
            for _ in 0..100 {
                let next = std::mem::take(&mut self.0.lock().unwrap().asks);
                if !(next.begin.is_empty() && next.end.is_empty()) {
                    return Ok(next);
                }
                kinetio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(TakeActionsResponse::default())
        })
        .await
    }
}

/// The same, for the hub and the test.
pub type Offers = Arc<Mutex<Offer>>;

#[derive(Clone, Default)]
struct Packages(Offers);

impl GrpcService for Packages {
    const NAME: &'static str = "wardeon.v1.PackageService";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        if method == "GetOffer" {
            return call
                .unary(async |req: GetOfferRequest| {
                    let mut offer = self.0.lock().unwrap();
                    if req.attempt == offer.attempt && !req.problem.is_empty() {
                        offer.problem = Some(req.problem);
                        offer.attempt = 0;
                    }
                    let (release, signature) = offer.signed.clone();
                    Ok(GetOfferResponse {
                        attempt: offer.attempt,
                        release,
                        signature,
                    })
                })
                .await;
        }
        call.unary(async |req: ReadPackageRequest| {
            let from = usize::try_from(req.offset).unwrap();
            let offer = self.0.lock().unwrap();
            let rest = offer.package.get(from..).unwrap_or_default();
            let data = rest.get(..256 * 1024).unwrap_or(rest).to_vec();
            Ok(ReadPackageResponse { data })
        })
        .await
    }
}

#[derive(Message, Default)]
struct ReportInventoryRequest {
    #[proto(2)]
    part: u32,
    #[proto(3)]
    inventory: Vec<u8>,
}

#[derive(Message, Default)]
struct ReportInventoryResponse {}

/// Where they go, or none for a hub that is older than they are.
struct Inventories(Option<Offers>);

impl GrpcService for Inventories {
    const NAME: &'static str = "wardeon.v1.InventoryService";

    async fn call(&self, _: &str, call: Call<'_>) -> Result<(), Status> {
        call.unary(async |req: ReportInventoryRequest| {
            let none = || Status::new(Code::Unimplemented, "no such service");
            let mut offer = self.0.as_ref().ok_or_else(none)?.lock().unwrap();
            offer.inventory.push((req.part, req.inventory));
            Ok(ReportInventoryResponse {})
        })
        .await
    }
}

/// What a test gets of what an agent sends.
#[derive(Clone)]
struct Ingest {
    /// What each event says, and when it came.
    to: Sender<(Instant, String)>,
    /// Each as it is.
    whole: Option<Sender<Event>>,
    offers: Offers,
    /// Whether it takes the inventory, which an older hub does not.
    inventory: bool,
}

impl GrpcService for Ingest {
    const NAME: &'static str = "wardeon.v1.IngestService";

    async fn call(&self, _: &str, call: Call<'_>) -> Result<(), Status> {
        let req = call.request();
        let header = |n| req.header(n).unwrap_or_default().to_owned();
        let who = [header("authorization"), header("user-agent")].join(", ");
        call.unary(async |batch: Batch| {
            if batch.is_empty() {
                let text = format!("(nothing from {}, {who})", batch.sender());
                let _ = self.to.send((Instant::now(), text));
            }
            let mut e = Event::new(0, "", Limits::DEFAULT);
            for bytes in batch.events() {
                decode_event(bytes.unwrap(), &mut e).unwrap();
                let _ = self.to.send((Instant::now(), e.message().to_owned()));
                if let Some(whole) = &self.whole {
                    let _ = whole.send(e.clone());
                }
            }
            let mut offer = self.offers.lock().unwrap();
            offer.heard.clone_from(&who);
            let has = who.contains(&format!("wardeon-agent/{} ", offer.version));
            Ok(PushResponse {
                accepted: batch.len(),
                update: offer.attempt != 0 && !has,
            })
        })
        .await
    }
}

/// A hub that says what it gets.
pub struct Hub {
    stop: Shutdown,
    thread: Option<JoinHandle<()>>,
}

impl Hub {
    pub fn start(addr: &str, to: &Sender<(Instant, String)>) -> Hub {
        Hub::with(addr, to, None)
    }

    pub fn with(addr: &str, to: &Sender<(Instant, String)>, tls: Option<ServerConfig>) -> Hub {
        let ingest = Ingest {
            to: to.clone(),
            whole: None,
            offers: Offers::default(),
            inventory: false,
        };
        Hub::taking(addr, ingest, tls)
    }

    /// One that has a version for agents to update to, and keeps what is on
    /// their hosts.
    pub fn offering(addr: &str, to: &Sender<(Instant, String)>, offers: &Offers) -> Hub {
        let ingest = Ingest {
            to: to.clone(),
            whole: None,
            offers: Arc::clone(offers),
            inventory: true,
        };
        Hub::taking(addr, ingest, None)
    }

    /// One that gives each event as it is.
    pub fn watching(addr: &str, to: &Sender<Event>) -> Hub {
        let whole = Some(to.clone());
        let (to, _) = channel();
        let ingest = Ingest {
            to,
            whole,
            offers: Offers::default(),
            inventory: false,
        };
        Hub::taking(addr, ingest, None)
    }

    fn taking(addr: &str, ingest: Ingest, tls: Option<ServerConfig>) -> Hub {
        let stop = Shutdown::new();
        let (at, ended) = (addr.to_owned(), stop.clone());
        let thread = std::thread::spawn(move || {
            let serve = async {
                let on = TcpListener::bind(at.as_str())?;
                let packages = Packages(Arc::clone(&ingest.offers));
                let responses = Responses(Arc::clone(&ingest.offers));
                let keeps = ingest.inventory.then(|| Arc::clone(&ingest.offers));
                let routes = Routes::new()
                    .add_service(ingest)
                    .add_service(packages)
                    .add_service(responses)
                    .add_service(Inventories(keeps));
                let server = CoreServer::new(routes, Config::default()).with_shutdown(ended);
                let server = match tls {
                    Some(tls) => server.listen_tls(on, Arc::new(tls)),
                    None => server.listen(on),
                };
                server.serve().await
            };
            kinetio::block_on(serve).unwrap();
        });
        let deadline = Instant::now() + LONG;
        while TcpStream::connect(addr).is_err() {
            assert!(Instant::now() < deadline, "the hub did not start");
            sleep(Duration::from_millis(5));
        }
        Hub {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.stop.shutdown();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
