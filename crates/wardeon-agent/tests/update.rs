// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How the agent takes a new version from a hub: what it believes, what it
//! leaves for the service that installs, and what it tells of the attempt
//! before.

#![allow(clippy::unwrap_used)]

use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kinetio::net::TcpListener;
use kinetio_http::grpc::{Call, Channel, GrpcService, Routes, Status};
use kinetio_http::protobuf::Message;
use kinetio_http::{Config, CoreServer, Shutdown};
use wardeon_agent::update::{AGENT, Settings, Updates};
use wardeon_update::testing::{Dir, Signer, release};
use wardeon_update::{ENDING, Outcome, Report, Signed, Version, arch};

use ports::free_address;

#[path = "../../wardeon-hub/tests/ports/mod.rs"]
mod ports;

const LONG: Duration = Duration::from_secs(20);

#[derive(Message, Default, Clone, Debug, PartialEq)]
struct Asked {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    attempt: u64,
    #[proto(3)]
    problem: String,
}

#[derive(Message, Default, Clone)]
struct Offer {
    #[proto(1)]
    attempt: u64,
    #[proto(2)]
    release: Vec<u8>,
    #[proto(3)]
    signature: Vec<u8>,
}

#[derive(Message, Default)]
struct Read {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    name: String,
    #[proto(3)]
    offset: u64,
}

#[derive(Message, Default)]
struct Part {
    #[proto(1)]
    data: Vec<u8>,
}

/// A hub that offers one release.
#[derive(Clone)]
struct Packages {
    offer: Offer,
    package: Arc<Vec<u8>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl GrpcService for Packages {
    const NAME: &'static str = "wardeon.v1.PackageService";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        if method == "GetOffer" {
            return call
                .unary(async |req: Asked| {
                    let failed = !req.problem.is_empty();
                    self.asked.lock().unwrap().push(req);
                    let none = Offer::default();
                    Ok(if failed { none } else { self.offer.clone() })
                })
                .await;
        }
        call.unary(async |req: Read| {
            assert_eq!(req.sender, "web-01");
            assert_eq!(req.name, format!("{AGENT}_0.2.0_{}{ENDING}", arch()));
            let from = usize::try_from(req.offset).unwrap();
            let rest = self.package.get(from..).unwrap_or_default();
            let data = rest.get(..100_000).unwrap_or(rest).to_vec();
            Ok(Part { data })
        })
        .await
    }
}

/// Runs an agent of 0.1.0 against a hub that says `offer` and has `package`,
/// until the hub was asked `n` times. Gives what it was asked.
fn update(dir: &Dir, offer: Offer, package: Vec<u8>, n: usize) -> Vec<Asked> {
    let (addr, stop) = (free_address(), Shutdown::new());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let packages = Packages {
        offer,
        package: Arc::new(package),
        asked: Arc::clone(&asked),
    };
    let (at, ended) = (addr.clone(), stop.clone());
    let hub = std::thread::spawn(move || {
        let serve = async {
            let on = TcpListener::bind(at.as_str())?;
            let routes = Routes::new().add_service(packages);
            let server = CoreServer::new(routes, Config::default()).with_shutdown(ended);
            server.listen(on).serve().await
        };
        kinetio::block_on(serve).unwrap();
    });
    let deadline = Instant::now() + LONG;
    while TcpStream::connect(&addr).is_err() {
        assert!(Instant::now() < deadline, "the hub did not start");
        std::thread::sleep(Duration::from_millis(5));
    }
    let settings = Settings {
        name: "web-01".into(),
        own: Version::parse("0.1.0").unwrap(),
        dir: dir.path().join("update"),
        report: dir.path().join("report"),
        keys: Signer::new(1).keys(),
        install: wardeon_update::ask,
    };
    let ask = settings.dir.join("ask");
    kinetio::block_on(async {
        let channel = Channel::lazy(&format!("http://{addr}"), None);
        let updates = Updates::new(channel.with_timeout(LONG), settings);
        // As often as a busy host's answers say so. It is asked once.
        let done = || asked.lock().unwrap().len() >= n && (n != 1 || ask.exists());
        while !done() {
            assert!(Instant::now() < deadline, "{:?}", asked.lock().unwrap());
            updates.begin();
            kinetio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    stop.shutdown();
    hub.join().unwrap();
    asked.lock().unwrap().clone()
}

fn package() -> Vec<u8> {
    (0..250_001_u32)
        .map(|n| u8::try_from(n % 251).unwrap())
        .collect()
}

/// `version` for this host, signed by `signer`.
fn offer(version: &str, signer: &Signer) -> Offer {
    let text = release(version, &[(AGENT, arch(), &package())]).to_string();
    Offer {
        attempt: 7,
        signature: signer.sign(&text).into_bytes(),
        release: text.into_bytes(),
    }
}

fn asked(attempt: u64, problem: &str) -> Asked {
    Asked {
        sender: "web-01".into(),
        attempt,
        problem: problem.into(),
    }
}

#[test]
fn it_leaves_a_release_for_the_service_and_waits_for_what_comes_of_it() {
    let (dir, signer) = (Dir::new(), Signer::new(1));
    let all = update(&dir, offer("0.2.0", &signer), package(), 1);
    assert_eq!(all, [asked(0, "")]);
    let left = dir.path().join("update");
    let signed = Signed::read(&left, &signer.keys()).unwrap();
    let file = signed.release.package(AGENT, arch()).unwrap();
    assert_eq!(std::fs::read(left.join(&file.name)).unwrap(), package());
    assert!(left.join("ask").exists());

    // It did not work here, so the old one is back and runs again.
    let report = |at| Report {
        outcome: Outcome::Undone,
        from: Version::parse("0.1.0"),
        to: Version::parse("0.2.0"),
        at,
        why: "it did not stay up".into(),
    };
    report(i64::MAX).write(&dir.path().join("report")).unwrap();
    let all = update(&dir, offer("0.2.0", &signer), package(), 1);
    assert_eq!(all, [asked(7, "it did not stay up")]);
}

#[test]
fn it_believes_no_hub_that_was_broken_into() {
    let good = Signer::new(1);
    let mut changed = package();
    *changed.last_mut().unwrap() ^= 1;
    let short = package().into_iter().take(1000).collect();
    let cases = [
        (offer("0.2.0", &Signer::new(2)), package(), "not signed"),
        (offer("0.2.0", &good), changed, "is not what was signed"),
        (offer("0.2.0", &good), short, "is not what was signed"),
        // One with a hole that was closed since.
        (offer("0.0.9", &good), package(), "is not later than 0.1.0"),
    ];
    for (offer, package, why) in cases {
        let dir = Dir::new();
        let all = update(&dir, offer, package, 2);
        assert_eq!(all.first(), Some(&asked(0, "")), "{why}");
        let told = all.get(1).unwrap();
        assert!(told.attempt == 7 && told.problem.contains(why), "{told:?}");
        assert!(!dir.path().join("update/ask").exists(), "{why}");
    }
}
