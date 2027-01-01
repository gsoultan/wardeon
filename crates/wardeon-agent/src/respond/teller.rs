// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asks the hub what is to be done here, and tells it what came of that.
//!
//! The call stays open until there is something, so a block is in force
//! a moment after somebody asked for it, and an agent with nothing to do
//! wakes up once in five minutes for it. Each call says how things are on this
//! host, so what the hub shows is what the host says and not what somebody
//! once asked for.

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Channel, Code, Status};
use kinetio_http::protobuf::Message;

use super::{Answer, Ask, Kind, What};
use crate::say;

/// Where systemd listens for it and starts the helper.
pub const SOCKET: &str = "/run/wardeon-respond.sock";

/// The hub answers within five minutes, whether there is something or not.
const ANSWERS: Duration = Duration::from_secs(330);
/// Waits after the hub could not be reached.
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);
/// The wait after something went wrong here.
const AGAIN: Duration = Duration::from_secs(10);
/// How often an older hub is asked whether it is a newer one by now, and a
/// helper that is not there whether it is.
const LATER: Duration = Duration::from_secs(600);
/// A little longer than systemd lets the helper live.
const HELPS: Duration = Duration::from_secs(65);
/// More than all it says.
const MAX_ANSWER_BYTES: u64 = 256 * 1024;

const TAKE: &str = "/wardeon.v1.ResponseService/TakeActions";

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
struct TakeActionsRequest {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    able: Vec<u32>,
    #[proto(3)]
    standing: Vec<Standing>,
    #[proto(4)]
    outcomes: Vec<Outcome>,
}

#[derive(Message, Default)]
struct HostAction {
    #[proto(1)]
    id: u64,
    #[proto(2)]
    kind: u32,
    #[proto(3)]
    target: String,
    #[proto(4)]
    pid: u32,
    #[proto(5)]
    started_unix_nanos: i64,
    #[proto(6)]
    seconds: u64,
}

#[derive(Message, Default)]
struct TakeActionsResponse {
    #[proto(1)]
    begin: Vec<HostAction>,
    #[proto(2)]
    end: Vec<u64>,
}

/// Asks the helper at `socket`. Waits for it.
///
/// # Errors
/// If it is not there or says nothing that makes sense.
fn ask(socket: &Path, ask: &Ask) -> io::Result<Answer> {
    let mut to = UnixStream::connect(socket)?;
    to.set_read_timeout(Some(HELPS))?;
    to.set_write_timeout(Some(HELPS))?;
    to.write_all(format!("{ask}\n").as_bytes())?;
    let mut text = String::new();
    to.take(MAX_ANSWER_BYTES).read_to_string(&mut text)?;
    Answer::parse(&text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "it ended without an answer; see journalctl -t wardeon-agent",
        )
    })
}

/// The helper, and what it said last.
struct Helper {
    socket: PathBuf,
    answer: Answer,
    at: Instant,
    /// What was said of what is missing.
    said: String,
}

impl Helper {
    async fn ask(&mut self, what: Ask) -> io::Result<Option<String>> {
        let socket = self.socket.clone();
        let answer = kinetio::spawn_blocking(move || ask(&socket, &what)).await?;
        (self.answer, self.at) = (answer, Instant::now());
        if self.answer.lacks != self.said {
            self.said.clone_from(&self.answer.lacks);
            if !self.said.is_empty() {
                say!("not all that is allowed can be done: {}", self.said);
            }
        }
        Ok(self.answer.problem.take())
    }

    /// When the first of what is in force ends.
    fn next_end(&self) -> Option<Instant> {
        let first = self.answer.stands.iter().map(|(_, left)| *left).min()?;
        self.at.checked_add(Duration::from_secs(first + 1))
    }

    /// Does what the hub asked for. Says what came of it.
    async fn act(&mut self, a: HostAction) -> Outcome {
        let kind = Kind::ALL.into_iter().find(|k| *k as u32 == a.kind);
        let what = kind.and_then(|k| What::new(k, &a.target, a.pid, a.started_unix_nanos));
        let problem = match what {
            None => Some("this agent does not know what that is; a newer one may".to_owned()),
            Some(what) => {
                let (id, seconds) = (a.id, a.seconds);
                let done = self.ask(Ask::Do { id, seconds, what }).await;
                done.unwrap_or_else(|e| Some(format!("the helper on that host failed: {e}")))
            }
        };
        Outcome {
            id: a.id,
            problem: problem.unwrap_or_default(),
        }
    }
}

/// Does what the hub at the other end of `channel` asks for, through the
/// helper at `socket`, for as long as it runs. This host is called `sender`
/// there.
pub async fn run(channel: Channel, sender: String, socket: PathBuf) {
    let channel = channel.with_timeout(ANSWERS);
    let mut helper = Helper {
        socket,
        answer: Answer::default(),
        at: Instant::now(),
        said: String::new(),
    };
    // What the hub may not have heard of.
    let mut outcomes: Vec<Outcome> = Vec::new();
    let mut wait = RETRY_MIN;
    let mut failing = false;
    loop {
        if let Err(e) = helper.ask(Ask::Look).await {
            if !std::mem::replace(&mut failing, true) {
                say!(
                    "the hub may act on this host, and what does that cannot be reached: {e}; \
                     see systemctl status wardeon-agent-respond.socket"
                );
            }
            kinetio::time::sleep(LATER).await;
            continue;
        }
        failing = false;
        // Until something ends, which the helper has to see to.
        loop {
            let of = |(id, seconds): &(u64, u64)| Standing {
                id: *id,
                seconds: seconds.saturating_sub(helper.at.elapsed().as_secs()),
            };
            let did = helper.answer.did.iter().map(|id| Outcome {
                id: *id,
                problem: String::new(),
            });
            let request = TakeActionsRequest {
                sender: sender.clone(),
                able: helper.answer.able.iter().map(|k| *k as u32).collect(),
                standing: helper.answer.stands.iter().map(of).collect(),
                outcomes: did.chain(outcomes.iter().cloned()).collect(),
            };
            let end = helper.next_end();
            let over = async {
                match end {
                    Some(at) => kinetio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let called = Instant::now();
            let mut got: Option<Result<TakeActionsResponse, Status>> = None;
            kinetio::select! {
                r = channel.unary(TAKE, &request) => { got = Some(r); },
                () = over => {},
            }
            match got {
                None => break,
                Some(Ok(asked)) => {
                    wait = RETRY_MIN;
                    outcomes.clear();
                    let mut trouble = false;
                    for id in asked.end {
                        let done = helper.ask(Ask::End(id)).await;
                        if let Some(why) = done.unwrap_or_else(|e| Some(e.to_string())) {
                            say!("cannot undo what the hub asked for: {why}; trying again");
                            trouble = true;
                        }
                    }
                    for a in asked.begin {
                        let outcome = helper.act(a).await;
                        outcomes.push(outcome);
                    }
                    if trouble {
                        kinetio::time::sleep(AGAIN).await;
                    }
                }
                Some(Err(e)) => {
                    let older = e.code() == Code::Unimplemented;
                    // A proxy that gives up on a call that waits is no hub
                    // that is away.
                    if called.elapsed() >= RETRY_MAX {
                        wait = RETRY_MIN;
                    }
                    // Whoever sends the events says that the hub is away.
                    kinetio::time::sleep(if older { LATER } else { wait }).await;
                    wait = (wait * 2).min(RETRY_MAX);
                }
            }
        }
    }
}
