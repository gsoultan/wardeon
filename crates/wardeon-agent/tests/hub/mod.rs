// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A hub for the agent's tests, that only takes note of what it gets.

// Each test uses what it needs of it.
#![allow(dead_code)]

use std::net::TcpStream;
use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

use kinetio::net::TcpListener;
use kinetio_http::grpc::{Call, GrpcService, Routes, Status};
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
}

/// What a test gets of what an agent sends.
#[derive(Clone)]
struct Ingest {
    /// What each event says, and when it came.
    to: Sender<(Instant, String)>,
    /// Each as it is.
    whole: Option<Sender<Event>>,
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
            Ok(PushResponse {
                accepted: batch.len(),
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
        let to = to.clone();
        Hub::taking(addr, Ingest { to, whole: None }, tls)
    }

    /// One that gives each event as it is.
    pub fn watching(addr: &str, to: &Sender<Event>) -> Hub {
        let whole = Some(to.clone());
        let (to, _) = channel();
        Hub::taking(addr, Ingest { to, whole }, None)
    }

    fn taking(addr: &str, ingest: Ingest, tls: Option<ServerConfig>) -> Hub {
        let stop = Shutdown::new();
        let (at, ended) = (addr.to_owned(), stop.clone());
        let thread = std::thread::spawn(move || {
            let serve = async {
                let on = TcpListener::bind(at.as_str())?;
                let routes = Routes::new().add_service(ingest);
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
