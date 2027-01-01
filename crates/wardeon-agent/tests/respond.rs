// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the agent passes between the hub and its helper: what the hub asks
//! for is done at once, and what came of it is told until the hub has heard.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use kinetio::net::TcpListener;
use kinetio_http::grpc::{Call, Channel, Code, GrpcService, Routes, Status};
use kinetio_http::protobuf::Message;
use kinetio_http::{Config, CoreServer, Shutdown};
use wardeon_agent::respond::{self, Answer, Ask, Kind};

/// The longest a test waits for anything.
const LONG: Duration = Duration::from_secs(20);

#[derive(Message, Default, Clone)]
struct Standing {
    #[proto(1)]
    id: u64,
    #[proto(2)]
    seconds: u64,
}

#[derive(Message, Default, Clone)]
struct Outcome {
    #[proto(1)]
    id: u64,
    #[proto(2)]
    problem: String,
}

#[derive(Message, Default)]
struct Request {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    able: Vec<u32>,
    #[proto(3)]
    standing: Vec<Standing>,
    #[proto(4)]
    outcomes: Vec<Outcome>,
}

#[derive(Message, Default, Clone)]
struct HostAction {
    #[proto(1)]
    id: u64,
    #[proto(2)]
    kind: u32,
    #[proto(3)]
    target: String,
    #[proto(6)]
    seconds: u64,
}

#[derive(Message, Default, Clone)]
struct Response {
    #[proto(1)]
    begin: Vec<HostAction>,
    #[proto(2)]
    end: Vec<u64>,
}

/// What the hub says to the next calls: an answer, or none for one that
/// fails. With nothing left it says nothing, as one with nothing to be done.
type Says = Arc<Mutex<VecDeque<Option<Response>>>>;

#[derive(Clone)]
struct Hub {
    says: Says,
    heard: Sender<String>,
}

/// What an agent said, in a line: `able | standing | outcomes`.
fn line(r: &Request) -> String {
    let stands: Vec<String> = r.standing.iter().map(|s| s.id.to_string()).collect();
    let came = |o: &Outcome| format!("{} {}", o.id, o.problem);
    let came: Vec<String> = r.outcomes.iter().map(came).collect();
    let (from, able) = (&r.sender, &r.able);
    format!(
        "{from} {able:?} | {} | {}",
        stands.join(","),
        came.join(",")
    )
}

impl GrpcService for Hub {
    const NAME: &'static str = "wardeon.v1.ResponseService";

    async fn call(&self, _: &str, call: Call<'_>) -> Result<(), Status> {
        call.unary(async |req: Request| {
            let _ = self.heard.send(line(&req));
            let next = self.says.lock().unwrap().pop_front();
            match next {
                Some(Some(said)) => Ok(said),
                Some(None) => Err(Status::new(Code::Unavailable, "away")),
                None => {
                    std::future::pending::<()>().await;
                    Ok(Response::default())
                }
            }
        })
        .await
    }
}

/// An agent between a hub and a helper that only take note.
struct Between {
    /// What the agent told the hub.
    hub: Receiver<String>,
    /// What it asked of the helper.
    helper: Receiver<String>,
    stop: Shutdown,
    socket: PathBuf,
}

impl Between {
    /// `does` is what the helper answers.
    fn start(
        name: &str,
        says: impl IntoIterator<Item = Option<Response>>,
        mut does: impl FnMut(&Ask) -> Answer + Send + 'static,
    ) -> Between {
        let socket =
            std::env::temp_dir().join(format!("wardeon-{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let on = UnixListener::bind(&socket).unwrap();
        let (asked, helper) = channel();
        std::thread::spawn(move || {
            for to in on.incoming() {
                let mut to = to.unwrap();
                let mut ask = String::new();
                BufReader::new(&to).read_line(&mut ask).unwrap();
                let parsed = Ask::parse(ask.trim_end()).unwrap();
                write!(to, "{}", does(&parsed)).unwrap();
                if asked.send(ask.trim_end().to_owned()).is_err() {
                    return;
                }
            }
        });
        let (heard, hub) = channel();
        let says = Arc::new(Mutex::new(says.into_iter().collect()));
        let (stop, path) = (Shutdown::new(), socket.clone());
        let ended = stop.clone();
        std::thread::spawn(move || {
            kinetio::block_on(async {
                let on = TcpListener::bind("127.0.0.1:0").unwrap();
                let at = on.local_addr().unwrap();
                let routes = Routes::new().add_service(Hub { says, heard });
                let to = Channel::lazy(&format!("http://{at}"), None);
                drop(kinetio::spawn(respond::run(
                    to,
                    "web-01".into(),
                    respond::linux::at(path),
                )));
                let server = CoreServer::new(routes, Config::default()).with_shutdown(ended);
                server.listen(on).serve().await
            })
            .unwrap();
        });
        Between {
            hub,
            helper,
            stop,
            socket,
        }
    }

    fn told(&self) -> String {
        self.hub.recv_timeout(LONG).unwrap()
    }

    fn asked(&self) -> String {
        self.helper.recv_timeout(LONG).unwrap()
    }
}

impl Drop for Between {
    fn drop(&mut self) {
        self.stop.shutdown();
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn block(id: u64) -> Option<Response> {
    Some(Response {
        begin: vec![HostAction {
            id,
            kind: 1,
            target: "203.0.113.9".into(),
            seconds: 600,
        }],
        end: Vec::new(),
    })
}

fn able(stands: &[(u64, u64)]) -> Answer {
    Answer {
        able: vec![Kind::Block],
        stands: stands.to_vec(),
        ..Answer::default()
    }
}

#[test]
fn what_the_hub_asks_for_is_done_and_told_until_it_has_heard() {
    let end = Some(Response {
        begin: Vec::new(),
        end: vec![7],
    });
    let mut stands = Vec::new();
    let it = Between::start("told", [block(7), None, end], move |ask| {
        match ask {
            Ask::Do { id, seconds, .. } => stands.push((*id, *seconds)),
            Ask::End(id) => stands.retain(|(i, _)| i != id),
            Ask::Look => {}
        }
        able(&stands)
    });
    assert_eq!(it.asked(), "look");
    assert_eq!(it.told(), "web-01 [1] |  | ");
    assert_eq!(it.asked(), "do 7 600 block 203.0.113.9");
    assert_eq!(it.told(), "web-01 [1] | 7 | 7 ");
    // That call failed, so the hub may not know.
    assert_eq!(it.told(), "web-01 [1] | 7 | 7 ");
    assert_eq!(it.asked(), "end 7");
    assert_eq!(it.told(), "web-01 [1] |  | ");
}

#[test]
fn what_was_not_done_says_why() {
    let unknown = Response {
        begin: vec![HostAction {
            id: 9,
            kind: 77,
            ..HostAction::default()
        }],
        end: Vec::new(),
    };
    let it = Between::start("why", [block(8), Some(unknown)], |ask| Answer {
        problem: matches!(ask, Ask::Do { .. }).then(|| "nft failed: no".to_owned()),
        ..able(&[])
    });
    assert_eq!(it.told(), "web-01 [1] |  | ");
    assert_eq!(it.told(), "web-01 [1] |  | 8 nft failed: no");
    let told = it.told();
    assert!(
        told.ends_with("9 this agent does not know what that is; a newer one may"),
        "{told}"
    );
    assert_eq!(it.asked(), "look");
    assert_eq!(it.asked(), "do 8 600 block 203.0.113.9");
}

#[test]
fn the_helper_is_asked_again_only_when_something_ends() {
    let began = Instant::now();
    let it = Between::start("ends", [], move |_| {
        if began.elapsed() < Duration::from_secs(1) {
            able(&[(7, 1)])
        } else {
            able(&[])
        }
    });
    assert_eq!(it.told(), "web-01 [1] | 7 | ");
    assert_eq!(it.told(), "web-01 [1] |  | ");
    assert!(began.elapsed() >= Duration::from_secs(1));
    assert_eq!((it.asked(), it.asked()), ("look".into(), "look".into()));
    // With nothing in force nobody is asked anything.
    sleep(Duration::from_millis(1500));
    assert!(it.helper.try_recv().is_err());
    assert!(it.hub.try_recv().is_err());
}

#[test]
fn what_stands_ends_although_nothing_is_allowed_any_more() {
    let (began, (asked, heard)) = (Instant::now(), channel());
    let asks: respond::Asks = Arc::new(move |ask| {
        asked.send(ask.to_string()).unwrap();
        Ok(if began.elapsed() < Duration::from_secs(1) {
            able(&[(7, 1)])
        } else {
            able(&[])
        })
    });
    kinetio::block_on(respond::leave(asks));
    assert!(began.elapsed() >= Duration::from_secs(1));
    assert_eq!(heard.iter().collect::<Vec<_>>(), ["look", "look"]);
    // Nobody is there to ask.
    let none: respond::Asks = Arc::new(|_| Err(std::io::ErrorKind::NotFound.into()));
    kinetio::block_on(respond::leave(none));
}
