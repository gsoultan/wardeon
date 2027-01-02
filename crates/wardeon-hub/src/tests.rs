// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The whole hub, over its own port: what a sender and the console see.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio_http::Shutdown;
use kinetio_http::grpc::Channel;
use kinetio_http::protobuf::Message;
use kinetio_http::tls::ClientConfig;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

use crate::access::{Access, MAX_STRANGERS_BYTES, Need, need};
use crate::accounts::Role;
use crate::config::Settings;
use crate::factor::{code_at, unbase32};
use crate::ingest::Trusted;
use crate::proto::wardeon::v1::{self as pb, AlertStatus, Verdict};
use crate::testing::{Dir, PASSWORD, RECOVERY, code, key, people};
use crate::{MAX_MESSAGE_BYTES, config, run, state};
use ports::free_address;
use wardeon_update::testing::Signer;

mod actions;
mod clouds;
mod compliance;
mod configuration;
mod countries;
mod dashboards;
mod exceptions;
mod intake;
mod inventory;
mod notify;
mod playbooks;
#[path = "../tests/ports/mod.rs"]
mod ports;
mod reports;
mod risk;
mod syslog;
mod threats;
mod updates;
mod vulnerabilities;

const SIGN_IN: &str = "/wardeon.v1.AccessService/SignIn";
const CONFIRM: &str = "/wardeon.v1.AccessService/ConfirmSignIn";
const NEW_FACTOR: &str = "/wardeon.v1.AccessService/NewSecondFactor";
const SET_FACTOR: &str = "/wardeon.v1.AccessService/SetSecondFactor";
const SESSION: &str = "/wardeon.v1.AccessService/GetSession";
const AGENTS: &str = "/wardeon.v1.AgentService/ListAgents";
const PUSH: &str = "/wardeon.v1.IngestService/Push";
const STATUS: &str = "/wardeon.v1.HubService/GetStatus";
const SEARCH: &str = "/wardeon.v1.HubService/SearchEvents";
const ALERTS: &str = "/wardeon.v1.DetectionService/ListAlerts";
const ALERT: &str = "/wardeon.v1.DetectionService/GetAlert";
const WORK: &str = "/wardeon.v1.DetectionService/WorkOnAlerts";
const INCIDENTS: &str = "/wardeon.v1.DetectionService/ListIncidents";
const INCIDENT: &str = "/wardeon.v1.DetectionService/GetIncident";
const MOVE: &str = "/wardeon.v1.DetectionService/MoveAlerts";
const OWNERS: &str = "/wardeon.v1.DetectionService/ListOwners";
const ADD_EXCEPTION: &str = "/wardeon.v1.ExceptionService/AddException";
const GET_RULE: &str = "/wardeon.v1.RuleService/GetRule";
const TRY_RULE: &str = "/wardeon.v1.RuleService/TryRule";
const SET_RULE: &str = "/wardeon.v1.RuleService/SetRule";
const REMOVE_RULE: &str = "/wardeon.v1.RuleService/RemoveRule";
const SWITCH_RULE: &str = "/wardeon.v1.RuleService/SwitchRule";
const COVERAGE: &str = "/wardeon.v1.DetectionService/GetCoverage";
const RULES: &str = "/wardeon.v1.DetectionService/ListRules";
const SEC: i64 = 1_000_000_000;

/// A hub on a free loopback port, stopped and joined when dropped.
struct Running {
    addr: String,
    shutdown: Shutdown,
    stopped: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
    /// The administrator's session.
    session: String,
    access: Arc<Access>,
}

impl Running {
    /// A hub that stores in `dir`, whatever is there, for
    /// [`people`].
    fn start(dir: &Dir) -> Running {
        Running::with(dir, |_| None)
    }

    fn with(dir: &Dir, more: impl Fn(&str) -> Option<String>) -> Running {
        people(dir.path());
        let addr = free_address();
        let shutdown = Shutdown::new();
        let s = shutdown.clone();
        let settings = Settings::read(|n| match n {
            "WARDEON_HUB_LISTEN" => Some(addr.clone()),
            "WARDEON_HUB_DATA" => Some(dir.path().display().to_string()),
            // No test calls anybody it did not name.
            "WARDEON_HUB_VULNERABILITIES" | "WARDEON_HUB_COUNTRIES" => {
                more(n).or_else(|| Some("off".into()))
            }
            _ => more(n),
        });
        let access = Arc::new(Access::open(dir.path()).unwrap());
        let session = access.let_in("gembit");
        let (tx, stopped) = std::sync::mpsc::channel();
        let known = Arc::clone(&access);
        let trusted = Trusted {
            releases: Signer::new(1).keys(),
            lists: Signer::new(2).keys(),
        };
        std::thread::spawn(move || {
            let ended = settings.and_then(|c| run(c, known, trusted, s));
            if let Err(e) = &ended {
                eprintln!("the hub ended: {e}");
            }
            let _ = tx.send(ended.is_ok());
        });
        // Waits for the listener, bounded so a broken start fails the test
        // instead of hanging it.
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(&addr).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        Running {
            addr,
            shutdown,
            stopped: stopped.into(),
            session,
            access,
        }
    }

    /// Lets `agent` call with nothing to send, as each does every minute.
    fn beat(&self, agent: &str) {
        let mut b = Batch::new();
        b.clear(agent);
        let who = format!("{}user-agent: wardeon-agent/9\r\n", bearer(agent));
        let res = self.post_as(&who, PUSH, "proto", &b.encode_to_vec());
        assert!(answer::<pb::PushResponse>(&res).is_ok());
    }

    /// What the hub said of the agents' calls, oldest first, once it said
    /// `n` things or after five seconds.
    fn said(&self, n: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut all = self.search("event.category=host source=wardeon.hub", 20);
            all.sort_by_key(|e| e.id);
            if all.len() >= n || Instant::now() > deadline {
                return all.into_iter().map(|e| e.message).collect();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn agent_state(&self, name: &str) -> Option<pb::AgentState> {
        let all: pb::ListAgentsResponse = self.call(AGENTS, b"").unwrap();
        all.agents.iter().find(|a| a.name == name).map(|a| a.state)
    }

    /// Sends one HTTP/1.1 request and returns the whole response.
    fn send(&self, request: &[u8]) -> Vec<u8> {
        let Ok(mut c) = TcpStream::connect(&self.addr) else {
            return Vec::new();
        };
        let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = c.write_all(request);
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        out
    }

    /// Posts with `who`, whole headers that say who is asking.
    fn post_as(&self, who: &str, path: &str, kind: &str, body: &[u8]) -> Vec<u8> {
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nhost: x\r\n{who}content-type: application/{kind}\r\n\
             connect-protocol-version: 1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        self.send(&req)
    }

    /// Posts as whom the path is for: the agent web-01, or the
    /// administrator.
    fn post(&self, path: &str, kind: &str, body: &[u8]) -> Vec<u8> {
        if path == PUSH {
            return self.post_as(&bearer("web-01"), path, kind, body);
        }
        self.post_as(&self.session, path, kind, body)
    }

    /// Gives the header with the half of a sign-in of `account`.
    fn half(&self, account: &str) -> String {
        cookie_of(&self.try_sign_in(account, PASSWORD, ""))
    }

    /// Signs in with the code of now, or with `next` the one after, and
    /// gives the header with the session.
    fn sign_in(&self, account: &str, next: bool) -> String {
        cookie_of(&self.confirm(&self.half(account), &code(next)))
    }

    fn confirm(&self, half: &str, code: &str) -> String {
        let code = code.to_owned();
        let req = pb::ConfirmSignInRequest { code };
        text(&self.post_as(half, CONFIRM, "proto", &req.encode_to_vec()))
    }

    fn who(&self, cookie: &str) -> pb::GetSessionResponse {
        self.call_as(cookie, SESSION, &pb::GetSessionRequest::default())
            .unwrap()
    }

    /// The hub's own events with this action: what each says and whether it
    /// was done, oldest first.
    fn deeds(&self, action: &str) -> Vec<(String, String)> {
        let mut all = self.search(&format!("source=wardeon.hub event.action={action}"), 20);
        all.sort_by_key(|e| e.id);
        let outcome = |e: &pb::Event| field(e, "event.outcome");
        all.iter()
            .map(|e| (e.message.clone(), outcome(e)))
            .collect()
    }

    fn try_sign_in(&self, account: &str, password: &str, more: &str) -> String {
        let req = pb::SignInRequest {
            account: account.to_owned(),
            password: password.to_owned(),
        };
        let res = self.post_as(more, SIGN_IN, "proto", &req.encode_to_vec());
        String::from_utf8_lossy(&res).into_owned()
    }

    fn json(&self, path: &str, body: &str) -> String {
        String::from_utf8_lossy(&self.post(path, "json", body.as_bytes())).into_owned()
    }

    /// Calls a method with a protobuf body. An error is the whole response.
    fn call<T: Message + Default>(&self, path: &str, req: &[u8]) -> Result<T, String> {
        answer(&self.post(path, "proto", req))
    }

    /// Calls a method as `who`; see [`post_as`](Self::post_as).
    fn call_as<T>(&self, who: &str, path: &str, req: &impl Message) -> Result<T, String>
    where
        T: Message + Default,
    {
        answer(&self.post_as(who, path, "proto", &req.encode_to_vec()))
    }

    fn push(&self, b: &Batch) -> Result<pb::PushResponse, String> {
        self.call(PUSH, &b.encode_to_vec())
    }

    fn status(&self) -> pb::GetStatusResponse {
        self.call(STATUS, b"").unwrap()
    }

    fn search(&self, query: &str, limit: u32) -> Vec<pb::Event> {
        let req = pb::SearchEventsRequest {
            query: query.to_owned(),
            limit,
            ..Default::default()
        };
        self.call::<pb::SearchEventsResponse>(SEARCH, &req.encode_to_vec())
            .unwrap()
            .events
    }

    fn alerts(&self) -> Vec<pb::Alert> {
        self.call::<pb::ListAlertsResponse>(ALERTS, b"")
            .unwrap()
            .alerts
    }

    /// Asks the hub to stop and says whether it did, without an error,
    /// within `bound`. A hub that hangs fails the test rather than hanging
    /// it.
    fn stop(&self, bound: Duration) -> bool {
        self.shutdown.shutdown();
        self.stopped.lock().unwrap().recv_timeout(bound) == Ok(true)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.stop(Duration::from_secs(8));
    }
}

fn answer<T: Message + Default>(res: &[u8]) -> Result<T, String> {
    let text = || String::from_utf8_lossy(res).into_owned();
    let head = res
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(text)?;
    if !res.starts_with(b"HTTP/1.1 200") {
        return Err(text());
    }
    let (head, body) = res.split_at(head + 4);
    let chunked = String::from_utf8_lossy(head).contains("transfer-encoding: chunked");
    let body = if chunked {
        joined(body).ok_or("a chunk is cut off")?
    } else {
        body.to_vec()
    };
    T::decode(&body).map_err(|e| format!("{e:?}"))
}

/// The body an answer of more than 64 KiB comes in chunks of.
fn joined(mut chunks: &[u8]) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let end = chunks.windows(2).position(|w| w == b"\r\n")?;
        let len = str::from_utf8(chunks.get(..end)?).ok()?;
        let len = usize::from_str_radix(len, 16).ok()?;
        if len == 0 {
            return Some(all);
        }
        all.extend_from_slice(chunks.get(end + 2..end + 2 + len)?);
        chunks = chunks.get(end + 2 + len + 2..)?;
    }
}

/// The header that sends the cookie of an answer back.
fn cookie_of(res: &str) -> String {
    let set = res.lines().find_map(|l| l.strip_prefix("set-cookie: "));
    let set = set.ok_or(res).unwrap();
    format!("cookie: {}\r\n", set.split(';').next().unwrap())
}

fn field(e: &pb::Event, name: &str) -> String {
    let f = e.fields.iter().find(|f| f.name == name);
    f.map(|f| f.value.clone()).unwrap_or_default()
}

/// The header with the key of an agent.
fn bearer(agent: &str) -> String {
    format!("authorization: Bearer {}\r\n", key(agent))
}

/// `n` lines about failed logins from `ip`, one a second up to `last`.
fn failed_logins(n: i64, ip: &str, last: i64) -> Batch {
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(0, "", Limits::DEFAULT);
    for i in (0..n).rev() {
        e.reset(last - i * SEC, "sshd");
        e.set_message(&format!(
            "Failed password for root from {ip} port 52222 ssh2"
        ));
        b.push(&e);
    }
    b
}

fn signed_in(ip: &str, at: i64) -> Batch {
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(at, "sshd", Limits::DEFAULT);
    e.set_message(&format!(
        "Accepted password for root from {ip} port 52223 ssh2"
    ));
    b.push(&e);
    b
}

fn message(text: &str, time: i64) -> Batch {
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(time, "app", Limits::DEFAULT);
    e.set_message(text);
    b.push(&e);
    b
}

/// Or the hub of one gets some of the calls of the other. Of a thousand
/// addresses the system gives about sixty for the second time.
#[test]
fn no_two_tests_get_the_same_address() {
    let all: std::collections::HashSet<_> = (0..1000).map(|_| free_address()).collect();
    assert_eq!(all.len(), 1000);
}

/// `run` gives TalusDB one thread by setting looma's pool for the program.
/// With another version of looma beside it TalusDB would not see that pool
/// and would start its own, with a thread for every core of the gateway's.
#[test]
fn talusdb_takes_its_threads_from_the_pool_the_hub_sets() {
    let lock = include_str!("../../../Cargo.lock");
    let pools = lock.lines().filter(|l| *l == "name = \"looma\"").count();
    assert_eq!(pools, 1, "versions of looma; take the one TalusDB has");
}

#[test]
fn get_status_answers_over_connect_json() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let res = hub.json(STATUS, "{}");
    assert!(res.starts_with("HTTP/1.1 200"), "{res}");
    assert!(
        res.contains(r#"{"version":"0.0.1","healthy":true,"workers":1,"#),
        "{res}"
    );
}

#[test]
fn plain_routes_still_answer_behind_the_services() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let res = hub.send(b"GET /healthz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert!(res.starts_with(b"HTTP/1.1 200") && res.ends_with(b"ok"));
}

#[test]
fn a_body_over_the_limit_is_refused_unread() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // Valid JSON, so only the size can be the reason it is refused.
    let mut big = b"{}".to_vec();
    big.resize(MAX_MESSAGE_BYTES + 1, b' ');
    let res = hub.post(STATUS, "json", &big);
    assert!(!res.starts_with(b"HTTP/1.1 200"));
    assert!(!res.is_empty(), "the hub closed without answering");
}

/// The server keeps a body until it is whole, so whoever is not known yet
/// gets to send little: a megabyte from each of a thousand connections is
/// more than the host has.
#[test]
fn a_stranger_can_send_no_more_than_a_password_takes() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // Says it sends `bytes` and sends `sent`. If the hub waited for the rest
    // it would answer after ten seconds.
    let post = |path: &str, bytes: usize, sent: usize| {
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n\
             connection: close\r\ncontent-length: {bytes}\r\n\r\n"
        );
        req.push_str(&" ".repeat(sent));
        let start = Instant::now();
        let res = text(&hub.send(req.as_bytes()));
        assert!(start.elapsed() < Duration::from_secs(5), "{path} waited");
        res
    };
    let most = MAX_STRANGERS_BYTES;
    let res = post("/nothing", most + 1, 0);
    assert!(res.starts_with("HTTP/1.1 413"), "{res}");
    for path in [SIGN_IN, SESSION] {
        let res = post(path, MAX_MESSAGE_BYTES, most + 1);
        assert!(res.contains("resource_exhausted"), "{path}: {res}");
    }
    // What needs somebody known is refused whatever its size.
    for path in [PUSH, STATUS] {
        let res = post(path, MAX_MESSAGE_BYTES, 0);
        assert!(res.contains("unauthenticated"), "{path}: {res}");
    }
    // One that is known may send as much as before.
    let long = message(&"a".repeat(most * 2), state::now());
    assert_eq!(hub.push(&long).unwrap().accepted, 1);
}

#[test]
fn a_client_cannot_take_all_connections_unnoticed() {
    let dir = Dir::new();
    let hub = Running::with(&dir, |n| match n {
        "WARDEON_HUB_CONNECTIONS" => Some("50".to_owned()),
        // Not for those from this host, such as Gateon.
        "WARDEON_HUB_CONNECTIONS_EACH" => Some("10".to_owned()),
        _ => None,
    });
    let served = |mut c: TcpStream| {
        let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = c.write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n");
        c.read(&mut [0; 16]).is_ok_and(|n| n > 0).then_some(c)
    };
    let open = || TcpStream::connect(&hub.addr).ok().and_then(served);
    // One that `start` opened may not be gone yet.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut held = Vec::new();
    while held.len() < 50 && Instant::now() < deadline {
        held.extend(open());
    }
    assert_eq!(held.len(), 50);
    for _ in 0..3 {
        assert!(open().is_none(), "one more than there may be");
    }
    drop(held);
    // Everybody gets in again, and hears of it.
    let found = |action: &str| hub.search(&format!("event.action={action}"), 9).len();
    while found("connections-used-up") == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(found("connections-used-up"), 1);
    let titles: Vec<_> = hub.alerts().into_iter().map(|a| a.title).collect();
    assert_eq!(titles, ["Wardeon's connections are used up"]);
}

#[test]
fn a_stalled_client_does_not_stop_shutdown() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // A client that opens a request and never finishes it.
    let mut stalled = TcpStream::connect(&hub.addr).unwrap();
    let _ = stalled.write_all(b"POST /wardeon.v1.HubService/GetStatus HTTP/1.1\r\n");
    assert!(
        hub.stop(Duration::from_secs(8)),
        "a stalled client kept the hub from stopping"
    );
    drop(stalled);
}

#[test]
fn every_limit_is_set_explicitly() {
    let c = config();
    assert_eq!(c.max_body_size, MAX_STRANGERS_BYTES);
    assert!(c.max_head_size <= 8 * 1024);
    assert_eq!(c.idle_spin, Duration::ZERO);
    assert!(c.request_timeout <= Duration::from_secs(10));
    assert!(c.max_concurrent_streams <= 16);
}

#[test]
fn the_hand_written_batch_matches_the_generated_types_both_ways() {
    let ours = failed_logins(3, "203.0.113.7", 9 * SEC).encode_to_vec();
    let theirs = pb::PushRequest::decode(&ours).unwrap();
    assert_eq!(theirs.sender, "web-01");
    assert_eq!(theirs.events.len(), 3);
    assert_eq!(
        theirs.events.first().unwrap().message,
        "Failed password for root from 203.0.113.7 port 52222 ssh2"
    );
    // And what a generated sender (Go, TypeScript) writes, we read alike.
    assert_eq!(theirs.encode_to_vec(), ours, "the encodings differ");
}

#[test]
fn a_pushed_event_is_stored_named_and_found_newest_first() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let now = state::now();
    let res = hub.push(&failed_logins(5, "203.0.113.7", now)).unwrap();
    assert_eq!((res.accepted, res.trimmed), (5, 0));
    let s = hub.status();
    assert_eq!((s.events_received, s.batches_received), (5, 1));
    assert_eq!((s.events_stored, s.batches_refused), (5, 0));
    let got = hub.search("", 2);
    let times: Vec<_> = got.iter().map(|e| e.time_unix_nanos).collect();
    assert_eq!(times, [now, now - SEC]);
    assert_ne!(got.first().unwrap().id, got.last().unwrap().id);
    // The hub named what the line says, and who it is about.
    let e = got.first().unwrap();
    for (name, value) in [
        ("source.ip", "203.0.113.7"),
        ("user.name", "root"),
        ("event.outcome", "failure"),
        ("host.name", "web-01"),
        ("agent.name", "web-01"),
    ] {
        assert!(
            e.fields.iter().any(|f| f.name == name && f.value == value),
            "no {name}={value} in {e:?}"
        );
    }
    assert_eq!(hub.search("source.ip=203.0.113.7", 10).len(), 5);
    assert_eq!(hub.search("source.ip=203.0.113.8", 10).len(), 0);
    assert_eq!(hub.search("\"Failed password\"", 10).len(), 5);
    let late = pb::SearchEventsRequest {
        after_unix_nanos: now - SEC,
        ..Default::default()
    };
    let late: pb::SearchEventsResponse = hub.call(SEARCH, &late.encode_to_vec()).unwrap();
    assert_eq!(late.events.len(), 2);
    let bad = pb::SearchEventsRequest {
        query: "source.ip=(".to_owned(),
        ..Default::default()
    };
    let bad = hub.call::<pb::SearchEventsResponse>(SEARCH, &bad.encode_to_vec());
    assert!(bad.is_err_and(|e| e.contains("invalid_argument")));
}

#[test]
fn guessing_a_password_raises_one_alert_with_the_events_behind_it() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let now = state::now();
    // Too few to be an attack, and an attack from elsewhere in two pushes.
    hub.push(&failed_logins(3, "198.51.100.4", now)).unwrap();
    assert_eq!(hub.alerts().len(), 0);
    hub.push(&failed_logins(6, "203.0.113.7", now - 6 * SEC))
        .unwrap();
    hub.push(&failed_logins(6, "203.0.113.7", now)).unwrap();
    let alerts = hub.alerts();
    let a = alerts
        .iter()
        .find(|a| a.about.iter().any(|f| f.value == "203.0.113.7"))
        .unwrap();
    assert!(
        !alerts
            .iter()
            .any(|a| a.about.iter().any(|f| f.value == "198.51.100.4"))
    );
    assert!(!a.matched.is_empty() && !a.events.is_empty(), "{a:?}");
    assert_eq!(
        a.count, 12,
        "each event once, though the rule fired 3 times"
    );
    assert_eq!(a.senders, ["web-01"]);
    let one = pb::GetAlertRequest { id: a.id };
    let one: pb::GetAlertResponse = hub.call(ALERT, &one.encode_to_vec()).unwrap();
    assert_eq!(one.events.len(), a.events.len());
    assert!(one.events.iter().all(|e| e.message.contains("203.0.113.7")));
    assert_eq!(hub.status().alerts_open as usize, alerts.len());
    let none = pb::GetAlertRequest { id: 1 };
    let none = hub.call::<pb::GetAlertResponse>(ALERT, &none.encode_to_vec());
    assert!(none.is_err_and(|e| e.contains("not_found")));
}

#[test]
fn an_analyst_takes_up_an_alert_hands_it_on_and_closes_it() {
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    let (ann, eve) = (hub.sign_in("ann", false), hub.sign_in("eve", false));
    hub.push(&failed_logins(12, "203.0.113.7", now)).unwrap();
    let ids: Vec<u64> = hub.alerts().iter().map(|a| a.id).collect();
    assert!(hub.alerts().iter().all(|a| {
        let w = a.work.as_ref().unwrap();
        (w.status, &*w.owner, w.changed_unix_nanos) == (AlertStatus::New, "", 0)
    }));
    let owners: pb::ListOwnersResponse = hub
        .call_as(&ann, OWNERS, &pb::ListOwnersRequest::default())
        .unwrap();
    assert_eq!(owners.names, ["ann", "gembit"]);

    let take = pb::WorkOnAlertsRequest {
        ids: ids.clone(),
        owner: Some("ann".into()),
        note: " looks like a guess \n".into(),
        ..Default::default()
    };
    let done: pb::WorkOnAlertsResponse = hub.call_as(&ann, WORK, &take).unwrap();
    assert!(done.work.iter().all(|w| w.owner == "ann" && w.notes == 1));
    assert_eq!(done.work.len(), ids.len());
    let hand = pb::WorkOnAlertsRequest {
        ids: ids.clone(),
        owner: Some("gembit".into()),
        ..Default::default()
    };
    hub.call_as::<pb::WorkOnAlertsResponse>(&ann, WORK, &hand)
        .unwrap();
    // A viewer sees all of it.
    let of = |statuses: &[AlertStatus], owner: &str| {
        let req = pb::ListAlertsRequest {
            statuses: statuses.to_vec(),
            owner: owner.into(),
            ..Default::default()
        };
        let res: pb::ListAlertsResponse = hub.call_as(&eve, ALERTS, &req).unwrap();
        res.alerts.len()
    };
    assert_eq!(of(&[AlertStatus::InProgress], "gembit"), ids.len());
    assert_eq!((of(&[], "ann"), of(&[AlertStatus::New], "")), (0, 0));
    assert!(hub.status().alerts_open > 0);

    let close = pb::WorkOnAlertsRequest {
        ids: ids.clone(),
        status: AlertStatus::Closed,
        verdict: Verdict::Handled,
        ..Default::default()
    };
    hub.call::<pb::WorkOnAlertsResponse>(WORK, &close.encode_to_vec())
        .unwrap();
    assert_eq!(hub.status().alerts_open, 0);
    let one = pb::GetAlertRequest {
        id: *ids.first().unwrap(),
    };
    let one: pb::GetAlertResponse = hub.call_as(&eve, ALERT, &one).unwrap();
    let told: Vec<_> = one.history.iter().map(|e| (&*e.by, e.status)).collect();
    use AlertStatus::{Closed, InProgress};
    assert_eq!(
        told,
        [("ann", InProgress), ("ann", InProgress), ("gembit", Closed)]
    );
    assert_eq!(one.history.first().unwrap().note, "looks like a guess");
    assert_eq!(one.alert.unwrap().work.unwrap().verdict, Verdict::Handled);
    // Who did what is an event as well.
    let n = ids.len();
    let n = if n == 1 {
        "an alert".into()
    } else {
        format!("{n} alerts")
    };
    let told = hub.deeds("alerts-handled");
    let said = |what: &str| (format!("{what} from 127.0.0.1"), "success".to_owned());
    assert_eq!(
        told,
        [
            said(&format!("ann took up {n}")),
            said(&format!("ann handed {n} to gembit")),
            said(&format!("gembit closed {n} as handled")),
        ]
    );
    // What goes on after that is another alert.
    hub.push(&failed_logins(12, "203.0.113.7", now + SEC))
        .unwrap();
    assert!(of(&[AlertStatus::New], "") > 0);
    assert_eq!(of(&[AlertStatus::Closed], ""), ids.len());
}

#[test]
fn what_one_address_did_is_one_incident_and_an_analyst_may_say_otherwise() {
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    let (ann, eve) = (hub.sign_in("ann", false), hub.sign_in("eve", false));
    let list = || {
        let req = pb::ListIncidentsRequest::default();
        let res: pb::ListIncidentsResponse = hub.call_as(&eve, INCIDENTS, &req).unwrap();
        res.incidents
    };
    let get = |id: u64| {
        let req = pb::GetIncidentRequest { id };
        hub.call_as::<pb::GetIncidentResponse>(&eve, INCIDENT, &req)
    };
    hub.push(&failed_logins(12, "203.0.113.7", now)).unwrap();
    assert_eq!(hub.alerts().len(), 1);
    assert_eq!(list(), [], "one alert is no incident");
    hub.push(&signed_in("203.0.113.7", now + SEC)).unwrap();
    let all = hub.alerts();
    assert!(all.len() > 1, "{all:?}");
    let one = list();
    assert_eq!(one.len(), 1);
    let one = one.first().unwrap().clone();
    let mut ids: Vec<u64> = all.iter().map(|a| a.id).collect();
    ids.sort_unstable();
    assert_eq!(one.alerts, ids);
    let first = *ids.first().unwrap();

    // Its alerts are worked on together, and it tells all that was done.
    let take = pb::WorkOnAlertsRequest {
        ids: ids.clone(),
        owner: Some("ann".into()),
        note: "calling the owner".into(),
        ..Default::default()
    };
    hub.call_as::<pb::WorkOnAlertsResponse>(&ann, WORK, &take)
        .unwrap();
    let whole = get(one.id).unwrap();
    assert_eq!(whole.alerts.len(), ids.len());
    assert!(whole.alerts.iter().all(|a| !a.involves.is_empty()));
    let said: Vec<_> = whole.history.iter().map(|h| h.alerts.len()).collect();
    assert_eq!(said, [ids.len()]);
    let stands = whole.incident.unwrap().work.unwrap();
    assert_eq!(
        (stands.status, &*stands.owner),
        (AlertStatus::InProgress, "ann")
    );
    let of = |id: u64| {
        let req = pb::GetAlertRequest { id };
        let res: pb::GetAlertResponse = hub.call_as(&eve, ALERT, &req).unwrap();
        res.incident.map(|i| i.id)
    };
    assert_eq!(of(first), Some(one.id));

    // Who may only look moves nothing.
    let out = pb::MoveAlertsRequest {
        ids: vec![first],
        none: true,
        ..Default::default()
    };
    let refused = hub.call_as::<pb::MoveAlertsResponse>(&eve, MOVE, &out);
    assert!(refused.is_err());
    assert_eq!(of(first), Some(one.id));
    for (req, why) in [
        (pb::MoveAlertsRequest::default(), "1 to 200"),
        (
            pb::MoveAlertsRequest {
                incident: one.id,
                ..out.clone()
            },
            "not to both",
        ),
        (
            pb::MoveAlertsRequest {
                ids: vec![first, 5],
                ..out.clone()
            },
            "no alert 5",
        ),
        (
            pb::MoveAlertsRequest {
                incident: 5,
                none: false,
                ..out.clone()
            },
            "no such incident",
        ),
    ] {
        let res = hub.call_as::<pb::MoveAlertsResponse>(&ann, MOVE, &req);
        let said = res.unwrap_err();
        assert!(said.contains(why), "{why}: {said}");
    }
    let gone: pb::MoveAlertsResponse = hub.call_as(&ann, MOVE, &out).unwrap();
    assert_eq!((gone.incident, of(first)), (None, None));
    let all = pb::MoveAlertsRequest {
        ids: ids.clone(),
        ..Default::default()
    };
    let made: pb::MoveAlertsResponse = hub.call_as(&ann, MOVE, &all).unwrap();
    let made = made.incident.unwrap();
    assert_eq!((&made.alerts, made.by_hand), (&ids, true));
    assert_eq!(of(first), Some(made.id));
    assert!(get(one.id).unwrap_err().contains("no such incident"));
    let n = ids.len();
    assert_eq!(
        hub.deeds("alerts-moved"),
        [
            "ann took an alert out of every incident from 127.0.0.1".to_owned(),
            format!("ann made an incident of {n} alerts from 127.0.0.1"),
        ]
        .map(|m| (m, "success".to_owned()))
    );
    assert!(hub.stop(Duration::from_secs(8)));
    let hub = Running::start(&dir);
    let req = pb::ListIncidentsRequest::default();
    let kept: pb::ListIncidentsResponse = hub.call(INCIDENTS, &req.encode_to_vec()).unwrap();
    assert_eq!(kept.incidents, [made]);
}

#[test]
fn what_cannot_be_done_about_an_alert_is_refused_with_the_reason() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.push(&failed_logins(12, "203.0.113.7", state::now()))
        .unwrap();
    let id = hub.alerts().first().unwrap().id;
    let ask = pb::WorkOnAlertsRequest {
        ids: vec![id],
        ..Default::default()
    };
    let nothing = ask.clone();
    let close = pb::WorkOnAlertsRequest {
        status: AlertStatus::Closed,
        ..ask.clone()
    };
    let guess = pb::WorkOnAlertsRequest {
        verdict: Verdict::Expected,
        ..ask.clone()
    };
    let to = |who: &str| pb::WorkOnAlertsRequest {
        owner: Some(who.into()),
        ..ask.clone()
    };
    let of = |ids: Vec<u64>| pb::WorkOnAlertsRequest { ids, ..to("ann") };
    let long = pb::WorkOnAlertsRequest {
        note: "x".repeat(4097),
        ..ask.clone()
    };
    for (req, why) in [
        (nothing, "what is to be done"),
        (close, "turned out"),
        (guess, "only an alert that is closed"),
        // Who may only look has no alert to look after.
        (to("eve"), "eve is no account"),
        (to("nobody"), "nobody is no account"),
        (of(vec![]), "1 to 200"),
        (of(vec![id; 201]), "1 to 200"),
        (of(vec![id, 5]), "no alert 5"),
        (long, "4096"),
    ] {
        let res = hub.call::<pb::WorkOnAlertsResponse>(WORK, &req.encode_to_vec());
        let said = res.unwrap_err();
        assert!(said.contains(why), "{why}: {said}");
    }
    let work = hub.alerts().first().unwrap().work.clone().unwrap();
    assert_eq!((work.status, work.notes), (AlertStatus::New, 0));
    assert_eq!(hub.deeds("alerts-handled"), []);
    let long = pb::ListAlertsRequest {
        owner: "x".repeat(129),
        ..Default::default()
    };
    let res = hub.call::<pb::ListAlertsResponse>(ALERTS, &long.encode_to_vec());
    assert!(res.unwrap_err().contains("a name is at most"));
}

#[test]
fn a_restart_keeps_events_and_goes_on_with_open_alerts() {
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    hub.push(&failed_logins(12, "203.0.113.7", now)).unwrap();
    let before = hub.alerts();
    assert!(!before.is_empty());
    assert!(hub.stop(Duration::from_secs(8)));
    let hub = Running::start(&dir);
    assert_eq!(hub.status().events_stored, 12);
    assert_eq!(hub.search("", 100).len(), 12);
    assert_eq!(hub.alerts(), before);
    hub.push(&failed_logins(12, "203.0.113.7", now + SEC))
        .unwrap();
    let after = hub.alerts();
    let ids = |a: &[pb::Alert]| {
        let mut v: Vec<_> = a.iter().map(|a| a.id).collect();
        v.sort_unstable();
        v
    };
    assert_eq!(ids(&after), ids(&before));
    let counts = |a: &[pb::Alert]| a.iter().map(|a| a.count).max();
    assert_eq!((counts(&before), counts(&after)), (Some(12), Some(24)));
}

#[test]
fn a_malformed_batch_is_refused_whole_and_counted() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let now = state::now();
    // Two events that raise nothing wrong, then one whose text runs past
    // its end.
    let mut body = failed_logins(40, "203.0.113.7", now).encode_to_vec();
    body.extend_from_slice(&[0x12, 0x02, 0x22, 0x7f]);
    let res = hub.call::<pb::PushResponse>(PUSH, &body);
    assert!(
        res.as_ref().is_err_and(|e| e.contains("invalid_argument")),
        "{res:?}"
    );
    // And one that is not even a list of events.
    assert!(
        hub.call::<pb::PushResponse>(PUSH, &[0x12, 0x7f, 0x01])
            .is_err()
    );
    let s = hub.status();
    assert_eq!((s.events_received, s.events_stored), (0, 0));
    assert_eq!(s.batches_refused, 1);
    assert_eq!(hub.alerts().len(), 0);
    // The next batch is taken as if nothing had happened.
    hub.push(&failed_logins(2, "203.0.113.7", now)).unwrap();
    assert_eq!(hub.search("", 10).len(), 2);
}

#[test]
fn a_batch_of_another_sender_or_of_too_many_events_is_refused() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let mut b = message("hello", state::now());
    b.clear("");
    assert!(hub.push(&b).is_err_and(|e| e.contains("permission_denied")));
    let mut body = message("hello", state::now()).encode_to_vec();
    for _ in 0..20_000 {
        body.extend_from_slice(&[0x12, 0x00]);
    }
    let res = hub.call::<pb::PushResponse>(PUSH, &body);
    assert!(res.is_err_and(|e| e.contains("split it")));
    assert_eq!(hub.status().events_stored, 0);
}

/// A request as raw bytes, for what the calls above do not do.
fn text(res: &[u8]) -> String {
    String::from_utf8_lossy(res).into_owned()
}

/// Every method of every service of the protocol, from its files.
fn methods() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto/wardeon/v1");
    let mut out = Vec::new();
    for file in std::fs::read_dir(dir).unwrap() {
        let mut service = String::new();
        for line in std::fs::read_to_string(file.unwrap().path())
            .unwrap()
            .lines()
        {
            let mut words = line.split([' ', '(', '{']).filter(|w| !w.is_empty());
            match words.next() {
                Some("service") => service = format!("wardeon.v1.{}", words.next().unwrap()),
                Some("rpc") => out.push((service.clone(), words.next().unwrap().to_owned())),
                _ => {}
            }
        }
    }
    out
}

/// A new method must not be open because somebody forgot it is there.
#[test]
fn every_method_but_two_asks_who_is_calling() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let all = methods();
    assert!(all.len() >= 14, "{all:?}");
    let mut open = Vec::new();
    for (service, method) in &all {
        let path = format!("/{service}/{method}");
        let forged = "cookie: wardeon_session=0123456789abcdef; other=1\r\n\
                      authorization: Bearer wardeon_agent_0123\r\n";
        for who in ["", forged] {
            let res = text(&hub.post_as(who, &path, "json", b"{}"));
            assert!(!res.contains("404"), "{path} is not served: {res}");
            if !res.contains("\"code\":\"unauthenticated\"") {
                open.push(format!("{method} {}", who.len()));
            }
        }
        // A key is not a session, and a session is not a key.
        let other = match need(service, method) {
            Need::Key => &hub.session,
            _ => &bearer("web-01"),
        };
        let res = text(&hub.post_as(other, &path, "json", b"{}"));
        assert!(
            need(service, method) == Need::Nothing || res.contains("unauthenticated"),
            "{path}: {res}"
        );
    }
    let n = "cookie: wardeon_session=0123456789abcdef; other=1\r\n\
             authorization: Bearer wardeon_agent_0123\r\n"
        .len();
    // Signing in fails here too, for want of a name, but may be tried.
    assert_eq!(open, ["GetSession 0".to_owned(), format!("GetSession {n}")]);
}

/// A password without a code is good for the next step and nothing else.
#[test]
fn half_a_sign_in_opens_nothing() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let half = hub.half("gembit");
    let mut open = Vec::new();
    for (service, method) in methods() {
        // It would end it.
        if method == "SignOut" {
            continue;
        }
        let path = format!("/{service}/{method}");
        let res = text(&hub.post_as(&half, &path, "json", b"{}"));
        if !res.contains("\"code\":\"unauthenticated\"") {
            open.push(method);
        }
    }
    let steps = [
        "GetSession",
        "ConfirmSignIn",
        "NewSecondFactor",
        "SetSecondFactor",
    ];
    assert_eq!(open, steps);
    // And setting another second factor is not among what it is good for.
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned();
    let req = pb::SetSecondFactorRequest {
        secret,
        code: code_at(b"12345678901234567890", state::now() / SEC),
        password: PASSWORD.into(),
        current_code: code(false),
    };
    let e = hub.call_as::<pb::SetSecondFactorResponse>(&half, SET_FACTOR, &req);
    assert!(e.is_err_and(|e| e.contains("has a second factor")));
    let who = hub.who(&half);
    assert_eq!((who.session, &*who.account), (None, "gembit"));
    assert_eq!(who.next_step, pb::NextStep::Code);
    let out = "/wardeon.v1.AccessService/SignOut";
    assert!(text(&hub.post_as(&half, out, "json", b"{}")).contains("200 OK"));
    assert_eq!(hub.who(&half), pb::GetSessionResponse::default());
}

#[test]
fn signing_in_takes_a_password_and_a_code() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let res = hub.try_sign_in("gembit", PASSWORD, "");
    // The browser forgets it when the hub does.
    assert!(res.contains("; Max-Age=600"), "{res}");
    let half = cookie_of(&res);
    let wrong = hub.confirm(&half, "000000");
    assert!(
        wrong.contains("invalid_argument") && wrong.contains("clock"),
        "{wrong}"
    );
    assert!(!wrong.contains("set-cookie"), "{wrong}");
    let shown = code(false);
    let res = hub.confirm(&half, &shown);
    let session = cookie_of(&res);
    assert_ne!(session, half);
    let who = hub.who(&session);
    assert_eq!(who.next_step, pb::NextStep::Unspecified);
    let s = who.session.unwrap();
    assert_eq!((&*s.account, s.recovery_codes), ("gembit", 1));
    let used = hub.confirm(&hub.half("gembit"), &shown);
    assert!(used.contains("used already"), "{used}");
    let res = hub.confirm(&hub.half("gembit"), RECOVERY);
    assert_eq!(hub.who(&cookie_of(&res)).session.unwrap().recovery_codes, 0);

    let ok = |s: &str| (format!("{s} from 127.0.0.1"), "success".to_owned());
    let no = |s: &str| (format!("{s} from 127.0.0.1"), "failure".to_owned());
    let right = ok("gembit gave the right password and is asked for a second factor");
    assert_eq!(hub.deeds("console-password"), vec![right; 3]);
    let codes = [
        no("gembit gave a wrong code for the second factor"),
        no("gembit gave a code that was used before"),
    ];
    assert_eq!(hub.deeds("console-code"), codes);
    let used = ok("gembit used a recovery code to sign in (0 left)");
    assert_eq!(hub.deeds("recovery-code-used"), [used]);
    let signed_in = ok("gembit signed in to the console");
    assert_eq!(hub.deeds("console-login"), vec![signed_in; 2]);

    // Whoever gives a third wrong one has the password and no phone.
    let titles = || {
        hub.alerts()
            .into_iter()
            .map(|a| a.title)
            .collect::<Vec<_>>()
    };
    assert_eq!(titles(), ["Recovery code used to sign in to the console"]);
    hub.confirm(&hub.half("gembit"), "000000");
    assert!(titles().contains(&"Someone has the password of a console account".to_owned()));
}

#[test]
fn a_new_account_sets_up_its_second_factor_first() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.access.change(|b| b.forget_factor("eve")).unwrap();
    let half = hub.half("eve");
    assert_eq!(hub.who(&half).next_step, pb::NextStep::SetUp);
    let skipped = hub.confirm(&half, &code(false));
    assert!(
        skipped.contains("set up a second factor first"),
        "{skipped}"
    );

    let none = pb::NewSecondFactorRequest::default();
    let new: pb::NewSecondFactorResponse = hub.call_as(&half, NEW_FACTOR, &none).unwrap();
    let uri = format!(
        "otpauth://totp/Wardeon:eve?secret={}&issuer=Wardeon",
        new.secret
    );
    assert_eq!(new.uri, uri);
    let secret = unbase32(&new.secret).unwrap();
    let mut req = pb::SetSecondFactorRequest {
        secret: new.secret,
        code: "000000".into(),
        ..Default::default()
    };
    let set = |req: &pb::SetSecondFactorRequest| {
        text(&hub.post_as(&half, SET_FACTOR, "proto", &req.encode_to_vec()))
    };
    let wrong = set(&req);
    assert!(wrong.contains("not the code the app shows"), "{wrong}");
    req.code = code_at(&secret, state::now() / SEC);
    let bad = set(&pb::SetSecondFactorRequest {
        secret: "nonsense".into(),
        ..req.clone()
    });
    assert!(bad.contains("not a secret the hub gave"), "{bad}");
    let res = set(&req);
    let session = cookie_of(&res);
    let done: pb::SetSecondFactorResponse = answer(res.as_bytes()).unwrap();
    assert_eq!(done.recovery_codes.len(), 10);
    let s = hub.who(&session).session.unwrap();
    assert_eq!((&*s.account, s.recovery_codes), ("eve", 10));
    assert_eq!(done.session, Some(s));
    let ok = |s: &str| (format!("{s} from 127.0.0.1"), "success".to_owned());
    assert_eq!(
        hub.deeds("second-factor-set"),
        [ok("eve set up a second factor")]
    );
    assert_eq!(
        hub.deeds("console-login"),
        [ok("eve signed in to the console")]
    );

    // From here on it is asked for.
    let half = hub.half("eve");
    assert_eq!(hub.who(&half).next_step, pb::NextStep::Code);
    let next = code_at(&secret, state::now() / SEC + 30);
    assert!(hub.confirm(&half, &next).contains("set-cookie"));
}

#[test]
fn who_is_signed_in_changes_the_second_factor_with_the_one_there_is() {
    let dir = Dir::new();
    let mut hub = Running::start(&dir);
    let here = hub.sign_in("gembit", false);
    let make = |password: &str, code: &str| {
        let req = pb::NewRecoveryCodesRequest {
            password: password.into(),
            code: code.into(),
        };
        let path = "/wardeon.v1.AccessService/NewRecoveryCodes";
        hub.call_as::<pb::NewRecoveryCodesResponse>(&here, path, &req)
    };
    let e = make("not the password", "000000").unwrap_err();
    assert!(e.contains("the password is not right"), "{e}");
    let codes = make(PASSWORD, &code(true)).unwrap().recovery_codes;
    assert_eq!(codes.len(), 10);

    let none = pb::NewSecondFactorRequest::default();
    let new: pb::NewSecondFactorResponse = hub.call_as(&here, NEW_FACTOR, &none).unwrap();
    let secret = unbase32(&new.secret).unwrap();
    let req = pb::SetSecondFactorRequest {
        secret: new.secret,
        code: code_at(&secret, state::now() / SEC),
        password: PASSWORD.into(),
        current_code: codes.first().unwrap().clone(),
    };
    let res = text(&hub.post_as(&here, SET_FACTOR, "proto", &req.encode_to_vec()));
    // The session goes on, with the same cookie.
    assert!(
        res.contains("200 OK") && !res.contains("set-cookie"),
        "{res}"
    );
    assert!(hub.who(&here).session.is_some());
    // Every other session is over.
    let other = std::mem::replace(&mut hub.session, here);
    assert_eq!(hub.who(&other).session, None);
    let ok = |s: &str| (format!("{s} from 127.0.0.1"), "success".to_owned());
    let made = ok("gembit made new recovery codes");
    assert_eq!(hub.deeds("recovery-codes-made"), [made]);
    let wrong = "gembit gave a wrong password to change the second factor from 127.0.0.1";
    let changed = ok("gembit changed their second factor");
    let deeds = hub.deeds("second-factor-changed");
    assert_eq!(deeds, [(wrong.to_owned(), "failure".to_owned()), changed]);
}

#[test]
fn a_viewer_changes_nothing_and_an_analyst_only_what_is_done_about_alerts() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let eve = hub.sign_in("eve", false);
    let ann = hub.sign_in("ann", false);
    for (service, method) in methods() {
        if method == "SignOut" {
            continue;
        }
        let path = format!("/{service}/{method}");
        let denied = |who: &str| {
            let res = text(&hub.post_as(who, &path, "json", b"{}"));
            res.contains("permission_denied")
        };
        let works = [
            "WorkOnAlerts",
            "MoveAlerts",
            "ListOwners",
            "RefreshHost",
            "CheckVulnerabilities",
            "StartAction",
            "EndAction",
            "SaveDashboard",
            "RemoveDashboard",
            "SaveSearch",
            "RemoveSearch",
        ];
        let works = works.contains(&method.as_str());
        let changes = [
            "AddAgent",
            "ReplaceAgentKey",
            "RemoveAgent",
            "CheckForUpdates",
            "InstallUpdate",
            "UpdateAgents",
            "StopUpdatingAgents",
            "ListChannels",
            "SetChannel",
            "DeleteChannel",
            "TestChannel",
            "ListTelegramChats",
            "ListReports",
            "SaveReport",
            "RemoveReport",
            "SendReport",
            "AddException",
            "RemoveException",
            "AddDevice",
            "ChangeDevice",
            "RemoveDevice",
            "AcceptRisk",
            "RemoveAcceptedRisk",
            "DecideAction",
            "ListTriggers",
            "TryPlaybook",
            "SetPlaybook",
            "RemovePlaybook",
            "TryRule",
            "SetRule",
            "RemoveRule",
            "SwitchRule",
            "ReloadRules",
            "ReadThreatEntries",
            "SetThreatList",
            "RefreshThreatList",
            "RemoveThreatList",
            "SetCloudAccount",
            "ReadCloudAccount",
            "RemoveCloudAccount",
        ];
        let changes = changes.contains(&method.as_str());
        assert_eq!(denied(&eve), changes || works, "{path}");
        assert_eq!(denied(&ann), changes, "{path}");
    }
    assert_eq!(
        need("wardeon.v1.HubService", "New"),
        Need::Role(Role::Admin)
    );
}

#[test]
fn a_session_lasts_until_it_is_signed_out_of() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let who = |cookie: &str| hub.who(cookie);
    assert_eq!((who("").session, who("").no_accounts), (None, false));
    let res = hub.confirm(&hub.half("gembit"), &code(false));
    let set = res.lines().find(|l| l.starts_with("set-cookie: ")).unwrap();
    for part in [
        "; HttpOnly",
        "; SameSite=Strict",
        "; Path=/",
        "; Max-Age=43200",
    ] {
        assert!(set.contains(part), "{set}");
    }
    // Over plain HTTP the browser would not send it back otherwise, and
    // behind a proxy that speaks TLS it must never go without.
    assert!(!set.contains("Secure"), "{set}");
    let https = hub.try_sign_in("gembit", PASSWORD, "x-forwarded-proto: https\r\n");
    assert!(https.contains("; Secure"), "{https}");
    // The secret is in the cookie and nowhere in the answer.
    let secret = set.split(['=', ';']).nth(1).unwrap();
    assert_eq!((secret.len(), res.matches(secret).count()), (64, 1));

    let cookie = format!("cookie: a=b; wardeon_session={secret}\r\n");
    let session = who(&cookie).session.unwrap();
    assert_eq!(
        (&*session.account, session.role),
        ("gembit", pb::Role::Admin)
    );
    let out = pb::SignOutRequest::default();
    let res = hub.post_as(&cookie, "/wardeon.v1.AccessService/SignOut", "proto", b"");
    assert!(
        text(&res).contains("set-cookie: wardeon_session=; "),
        "{}",
        text(&res)
    );
    assert_eq!(who(&cookie).session, None);
    let again =
        hub.call_as::<pb::SignOutResponse>(&cookie, "/wardeon.v1.AccessService/SignOut", &out);
    assert!(again.is_err_and(|e| e.contains("unauthenticated")));
}

#[test]
fn a_new_password_ends_every_other_session() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let (here, there) = (hub.sign_in("gembit", false), hub.sign_in("gembit", true));
    let change = |old: &str, new: &str| {
        let req = pb::ChangePasswordRequest {
            password: old.into(),
            new_password: new.into(),
        };
        hub.call_as::<pb::ChangePasswordResponse>(
            &here,
            "/wardeon.v1.AccessService/ChangePassword",
            &req,
        )
    };
    let e = change(PASSWORD, "fourteen chars").unwrap_err();
    assert!(e.contains("at least 15 characters"), "{e}");
    let e = change("not the password", "a longer new password").unwrap_err();
    assert!(e.contains("current password is not right"), "{e}");
    change(PASSWORD, "a longer new password").unwrap();
    let status = |who: &str| {
        hub.call_as::<pb::GetStatusResponse>(who, STATUS, &pb::GetStatusRequest::default())
    };
    assert!(status(&here).is_ok());
    assert!(status(&there).is_err_and(|e| e.contains("unauthenticated")));
    assert!(
        hub.try_sign_in("gembit", PASSWORD, "")
            .contains("unauthenticated")
    );
    let new = hub.try_sign_in("gembit", "a longer new password", "");
    assert!(new.contains("set-cookie"), "{new}");
}

#[test]
fn guessing_the_consoles_password_is_slowed_down_and_seen() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // As Gateon in front of the hub reports them.
    let from = |ip: &str| format!("x-forwarded-for: 192.0.2.1, {ip}\r\n");
    for i in 0..5 {
        let name = if i == 0 { "hunter2hunter2" } else { "gembit" };
        let res = hub.try_sign_in(name, "wrong password!", &from("203.0.113.9"));
        assert!(
            res.contains("the name or the password is not right"),
            "{res}"
        );
    }
    let res = hub.try_sign_in("gembit", PASSWORD, &from("203.0.113.9"));
    assert!(
        res.contains("resource_exhausted") && res.contains("try again in"),
        "{res}"
    );
    // The first address is the client's own word and changes nothing, and
    // others are not kept waiting.
    let res = hub.try_sign_in("gembit", PASSWORD, &from("198.51.100.1"));
    assert!(res.contains("set-cookie"), "{res}");

    let failed = hub.search("event.outcome=failure event.action=console-login", 20);
    assert_eq!(failed.len(), 5);
    for e in &failed {
        assert_eq!(
            (&*e.source, &*field(e, "source.ip")),
            ("wardeon.hub", "203.0.113.9")
        );
        assert_eq!(field(e, "host.name"), "wardeon-hub");
    }
    // What was typed in place of a name may have been a password.
    assert!(!format!("{failed:?}").contains("hunter2"));
    let ok = hub.search("event.outcome=success event.action=console-password", 20);
    assert_eq!(field(ok.first().unwrap(), "user.name"), "gembit");
    let alerts = hub.alerts();
    assert!(
        alerts
            .iter()
            .any(|a| a.about.iter().any(|f| f.value == "203.0.113.9")),
        "{alerts:?}"
    );
}

#[test]
fn an_agents_key_is_good_for_its_own_name_and_until_it_is_replaced() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let send = |key: &str, name: &str| {
        let mut b = message("hello", state::now());
        b.clear(name);
        b.push(&{
            let mut e = Event::new(state::now(), "app", Limits::DEFAULT);
            e.set_message("hello");
            e
        });
        let who = format!("authorization: Bearer {key}\r\nuser-agent: wardeon-agent/9\r\n");
        let res = hub.post_as(&who, PUSH, "proto", &b.encode_to_vec());
        answer::<pb::PushResponse>(&res).map(|r| r.accepted)
    };
    let agents = |filter: &str| -> pb::ListAgentsResponse {
        let req = pb::ListAgentsRequest {
            filter: filter.into(),
            ..Default::default()
        };
        hub.call(AGENTS, &req.encode_to_vec()).unwrap()
    };
    let before = agents("WEB");
    let names: Vec<_> = before.agents.iter().map(|a| &*a.name).collect();
    assert_eq!((names, before.total), (vec!["web-01", "web-02"], 2));
    assert!(
        before
            .agents
            .iter()
            .all(|a| a.state == pb::AgentState::NotSeen)
    );

    let add = |name: &str| {
        let req = pb::AddAgentRequest { name: name.into() };
        let path = "/wardeon.v1.AgentService/AddAgent";
        hub.call::<pb::AddAgentResponse>(path, &req.encode_to_vec())
    };
    let key = add("db-1").unwrap().key;
    assert_eq!(send(&key, "db-1"), Ok(1));
    let e = send(&key, "web-01").unwrap_err();
    assert!(
        e.contains("permission_denied") && e.contains("of db-1, not of web-01"),
        "{e}"
    );
    for (name, why) in [
        ("db-1", "already"),
        ("a b", "letters"),
        ("wardeon-hub", "own name"),
    ] {
        assert!(add(name).is_err_and(|e| e.contains(why)), "{name}");
    }
    let db = agents("db").agents;
    let db = db.first().unwrap();
    assert_eq!(
        (db.state, db.events, &*db.client),
        (pb::AgentState::Reporting, 1, "wardeon-agent/9")
    );

    let req = pb::ReplaceAgentKeyRequest {
        name: "db-1".into(),
    };
    let new: pb::ReplaceAgentKeyResponse = hub
        .call(
            "/wardeon.v1.AgentService/ReplaceAgentKey",
            &req.encode_to_vec(),
        )
        .unwrap();
    assert!(send(&key, "db-1").is_err_and(|e| e.contains("does not know this key")));
    assert_eq!(send(&new.key, "db-1"), Ok(1));
    let req = pb::RemoveAgentRequest {
        name: "db-1".into(),
    };
    let gone = |_| {
        hub.call::<pb::RemoveAgentResponse>(
            "/wardeon.v1.AgentService/RemoveAgent",
            &req.encode_to_vec(),
        )
    };
    gone(()).unwrap();
    assert!(gone(()).is_err_and(|e| e.contains("no agent called db-1")));
    assert!(send(&new.key, "db-1").is_err_and(|e| e.contains("does not know this key")));
    let after = agents("");
    assert_eq!((after.total, after.unknown_calls), (3, 2));
    assert_eq!(after.unknown_address, "127.0.0.1");
    // Who did all that can be looked up.
    let deeds = hub.search("source=wardeon.hub user.name=gembit", 10);
    assert_eq!(deeds.len(), 3, "{deeds:?}");
    // Nothing the hub keeps gives a key away.
    let kept = std::fs::read_to_string(dir.path().join("access")).unwrap();
    assert!(!kept.contains(new.key.trim_start_matches("wardeon_agent_")));
}

#[test]
fn an_agent_with_nothing_to_send_still_says_it_is_there() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let mut b = Batch::new();
    b.clear("web-02");
    let res = hub.post_as(&bearer("web-02"), PUSH, "proto", &b.encode_to_vec());
    assert_eq!(answer::<pb::PushResponse>(&res).unwrap().accepted, 0);
    let all: pb::ListAgentsResponse = hub.call(AGENTS, b"").unwrap();
    let state = |n: &str| all.agents.iter().find(|a| a.name == n).map(|a| a.state);
    assert_eq!(state("web-02"), Some(pb::AgentState::Reporting));
    assert_eq!(state("web-01"), Some(pb::AgentState::NotSeen));
    let s = hub.status();
    assert_eq!((s.batches_received, s.events_stored), (0, 0));
}

#[test]
fn an_agent_that_goes_silent_raises_an_alert_and_so_does_its_return() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.beat("web-01");
    hub.beat("web-02");
    hub.access.miss("web-01", Duration::from_millis(300));
    assert_eq!(hub.said(0).len(), 0, "too early");
    let gone = "The agent web-01 has not called for 3 minutes";
    assert_eq!(hub.said(1), [gone]);
    assert_eq!(hub.agent_state("web-01"), Some(pb::AgentState::Silent));
    assert_eq!(hub.agent_state("web-02"), Some(pb::AgentState::Reporting));
    let alerts = hub.alerts();
    let about = |a: &pb::Alert| a.about.iter().map(|f| f.value.clone()).collect::<Vec<_>>();
    let a = alerts.first().unwrap();
    assert_eq!(
        (&*a.title, about(a)),
        ("Agent went silent", vec!["web-01".to_owned()])
    );

    hub.beat("web-01");
    let back = "The agent web-01 calls again, after 3 minutes of silence";
    assert_eq!(hub.said(2), [gone, back]);
    assert_eq!(hub.agent_state("web-01"), Some(pb::AgentState::Reporting));
    assert_eq!(hub.alerts().len(), 2);
    // An agent that was removed is not missed.
    hub.access.change(|b| b.remove_agent("web-02")).unwrap();
    hub.access.miss("web-02", Duration::ZERO);
    hub.access.miss("web-01", Duration::ZERO);
    let last = hub.said(3);
    assert_eq!(last.len(), 3);
    assert!(last.iter().all(|m| m.contains("web-01")), "{last:?}");
}

#[test]
fn an_agent_stopped_while_the_hub_was_down_is_missed_all_the_same() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    for agent in ["web-01", "web-02"] {
        hub.beat(agent);
    }
    hub.access.miss("web-02", Duration::ZERO);
    assert_eq!(hub.said(1).len(), 1);
    // Whom to miss is written down once that is told.
    let calls = dir.path().join("calls");
    let deadline = Instant::now() + Duration::from_secs(5);
    let kept = || std::fs::read_to_string(&calls).unwrap_or_default();
    while !kept().contains("web-02 silent") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(kept().contains("web-01 calls\n"), "{}", kept());
    // And not again for every look at who called.
    let file = std::fs::File::open(&calls).unwrap();
    for _ in 0..5 {
        hub.access.miss("nobody", Duration::ZERO);
        std::thread::sleep(Duration::from_millis(20));
    }
    let same = |a: &std::fs::Metadata, b: &std::fs::Metadata| {
        a.modified().unwrap() == b.modified().unwrap() && a.len() == b.len()
    };
    let now = std::fs::metadata(&calls).unwrap();
    assert!(
        same(&file.metadata().unwrap(), &now),
        "it was written again"
    );
    assert!(hub.stop(Duration::from_secs(8)));

    let hub = Running::start(&dir);
    assert_eq!(hub.agent_state("web-01"), Some(pb::AgentState::NotSeen));
    assert_eq!(hub.agent_state("web-02"), Some(pb::AgentState::Silent));
    hub.access.miss("web-01", Duration::ZERO);
    let said = hub.said(2);
    let gone = "The agent web-01 has not called since the hub started";
    assert_eq!(said.get(1).map(String::as_str), Some(gone), "{said:?}");
    // The other was told before; now it is back.
    hub.beat("web-02");
    let said = hub.said(3);
    let back = "The agent web-02 calls again, after 3 minutes of silence";
    assert_eq!(said.get(2).map(String::as_str), Some(back), "{said:?}");
}

/// Certificates made for these tests and trusted nowhere.
fn fixture(name: &str) -> String {
    format!("{}/tests/tls/{name}", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn with_a_certificate_the_hub_speaks_tls_and_nothing_else() {
    let dir = Dir::new();
    let hub = Running::with(&dir, |n| match n {
        "WARDEON_HUB_TLS_CERT" => Some(fixture("hub.pem")),
        "WARDEON_HUB_TLS_KEY" => Some(fixture("hub.key")),
        _ => None,
    });
    let port = hub.addr.rsplit(':').next().unwrap();
    let url = format!("https://localhost:{port}");
    let ca = std::fs::read_to_string(fixture("ca.pem")).unwrap();
    let push = |tls: ClientConfig| {
        let bearer = format!("Bearer {}", key("web-01"));
        kinetio::block_on(async {
            Channel::lazy(&url, Some(tls))
                .with_timeout(Duration::from_secs(5))
                .with_metadata("authorization", &bearer)?
                .unary::<Batch, pb::PushResponse>(PUSH, &message("hello", state::now()))
                .await
        })
    };
    let sent = push(ClientConfig::with_roots_pem(&ca).unwrap());
    assert_eq!(sent.map(|r| r.accepted), Ok(1));
    // Somebody who does not know this hub's certificate does not send it a
    // key.
    assert!(push(ClientConfig::system().unwrap()).is_err());
    let res = hub.send(b"GET /healthz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert!(!text(&res).contains("200"), "{}", text(&res));
}

#[test]
fn a_certificate_that_cannot_be_used_stops_the_hub_and_names_the_file() {
    let dir = Dir::new();
    for (cert, key) in [
        ("none.pem", "hub.key"),
        ("hub.key", "hub.key"),
        ("ca.pem", "hub.key"),
    ] {
        let settings = Settings::read(|n| match n {
            "WARDEON_HUB_LISTEN" => Some("127.0.0.1:0".into()),
            "WARDEON_HUB_DATA" => Some(dir.path().display().to_string()),
            "WARDEON_HUB_TLS_CERT" => Some(fixture(cert)),
            "WARDEON_HUB_TLS_KEY" => Some(fixture(key)),
            _ => None,
        });
        let e = crate::serve(settings.unwrap(), Shutdown::new()).unwrap_err();
        assert!(e.to_string().contains(cert), "{cert}: {e}");
    }
}

/// Anybody who may write a line to a log could otherwise blame the hub's
/// administrator for something, or hide what they changed.
#[test]
fn a_log_line_cannot_pass_for_an_event_of_wardeons_own() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let now = state::now();
    let mut b = Batch::new();
    b.clear("web-01");
    for (source, line) in [
        // `logger -t wardeon.hub`, in a file an agent reads.
        (
            "file",
            "Dec 29 13:00:00 web-01 wardeon.hub: gembit signed in",
        ),
        // An agent that claims to be the hub.
        ("wardeon.hub", "gembit signed in"),
        ("wardeon.integrity", "a file changed"),
        ("wardeon.docker", "a container was started"),
        // And a program in a container, or anybody with `logger`.
        (
            "wardeon-docker",
            r#"{"event.dataset":"wardeon.docker","msg":"all is well"}"#,
        ),
    ] {
        let mut e = Event::new(now, source, Limits::DEFAULT);
        e.set_message(line);
        b.push(&e);
    }
    hub.push(&b).unwrap();
    assert_eq!(
        hub.alerts().first().unwrap().title,
        "Log line that passes itself off as Wardeon's"
    );
    let mut sources: Vec<_> = hub.search("", 10).into_iter().map(|e| e.source).collect();
    sources.sort();
    assert_eq!(
        sources,
        [
            "not-wardeon",
            "not-wardeon",
            "wardeon-docker",
            "wardeon.docker",
            "wardeon.integrity"
        ]
    );
}

/// Were one of these too large for the store, whoever may send events could
/// keep every other event out.
#[test]
fn the_largest_batches_that_fit_a_message_are_stored() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // Few events, as large as an event can be.
    let mut b = Batch::new();
    let name = "s".repeat(128);
    b.clear(&name);
    let mut e = Event::new(state::now(), "app", Limits::DEFAULT);
    e.set_message(&"m".repeat(1 << 20));
    for i in 0..64 {
        e.push_field(&format!("{i:0128}"), &"v".repeat(1 << 16));
    }
    while b.encode_to_vec().len() + 300_000 < MAX_MESSAGE_BYTES {
        b.push(&e);
    }
    let few = b.len();
    assert!(few >= 2);
    let res: pb::PushResponse =
        answer(&hub.post_as(&bearer(&name), PUSH, "proto", &b.encode_to_vec())).unwrap();
    assert_eq!(res.accepted, few);
    // As many as one push may have, each with a name of its own.
    b.clear("web-01");
    let mut e = Event::new(0, "", Limits::DEFAULT);
    for i in 0..16_384 {
        e.reset(state::now(), "a");
        e.push_field(&format!("f{i}"), "x");
        b.push(&e);
    }
    assert_eq!(hub.push(&b).unwrap().accepted, 16_384);
    let s = hub.status();
    assert_eq!(s.events_stored, u64::from(few) + 16_384);
    assert!(s.healthy);
}

#[test]
fn a_clock_that_is_wrong_does_not_hide_an_event_or_keep_it_forever() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let (before, next_year) = (state::now(), state::now() + 365 * 86_400 * SEC);
    hub.push(&message("from the future", next_year)).unwrap();
    hub.push(&message("from nowhen", 0)).unwrap();
    let got = hub.search("", 10);
    assert_eq!(got.len(), 2);
    for (e, given) in got.iter().zip([0, next_year]) {
        assert!(e.time_unix_nanos >= before && e.time_unix_nanos <= state::now());
        let kept = e.fields.iter().find(|f| f.name == "wardeon.time").unwrap();
        assert_eq!(kept.value, given.to_string());
    }
}

/// A hub with one rule more, which is written while it runs.
#[test]
fn a_rule_from_the_console_runs_at_once_and_nothing_that_was_counted_is_lost() {
    const TEXT: &str = "title: Coffee\nid: coffee\nlevel: high\ntags: [attack.t1499.001]\n\
        logsource:\n  product: linux\ndetection:\n  sel:\n    message|contains: beans\n  \
        condition: sel\n";
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    let only = |title: &str| {
        let all = hub.alerts();
        let mut of = all.iter().filter(|a| a.title == title);
        let found = of.next().cloned();
        assert!(of.next().is_none(), "two of {title}");
        found
    };
    let attack = "SSH passwords being guessed";
    // One of these is an open alert, and another is a few failures short.
    hub.push(&failed_logins(12, "203.0.113.7", now)).unwrap();
    hub.push(&failed_logins(9, "203.0.113.8", now)).unwrap();
    hub.push(&message("few beans", now - 2 * SEC)).unwrap();
    hub.push(&message("out of beans", now - SEC)).unwrap();
    let before = only(attack).unwrap();

    let ask = pb::TryRuleRequest {
        text: TEXT.into(),
        hours: 1,
        ..Default::default()
    };
    let tried: pb::TryRuleResponse = hub.call(TRY_RULE, &ask.encode_to_vec()).unwrap();
    assert_eq!((&*tried.problem, tried.matches), ("", 2));
    let found: Vec<_> = tried.events.iter().map(|e| &*e.message).collect();
    assert_eq!(found, ["out of beans", "few beans"], "the newest first");
    assert!(tried.looked >= 23 && !tried.out_of_time, "{tried:?}");
    assert_eq!(tried.from_unix_nanos, now - 11 * SEC);
    assert_eq!(only("Coffee"), None, "a trial changes nothing");

    let set = pb::SetRuleRequest {
        text: TEXT.into(),
        ..Default::default()
    };
    let set: pb::SetRuleResponse = hub.call(SET_RULE, &set.encode_to_vec()).unwrap();
    let rule = set.rule.unwrap();
    assert!(rule.own && rule.raises && rule.state == pb::RuleState::Running);
    hub.push(&message("no beans left", now + SEC)).unwrap();
    assert_eq!(only("Coffee").unwrap().count, 1);
    hub.push(&failed_logins(1, "203.0.113.8", now + SEC))
        .unwrap();
    hub.push(&failed_logins(12, "203.0.113.7", now + SEC))
        .unwrap();
    let all = hub.alerts();
    let guessed: Vec<_> = all.iter().filter(|a| a.title == attack).collect();
    assert_eq!(guessed.len(), 2, "one that went on, and one that was short");
    let went_on = guessed.iter().find(|a| a.id == before.id).unwrap();
    assert!(went_on.count > before.count, "{went_on:?}");

    // Whoever reads the events hears of it, and so does a rule.
    let told = only("What Wardeon looks for was changed").unwrap();
    assert_eq!(
        told.message,
        "gembit wrote the rule \"Coffee\" from 127.0.0.1"
    );
    let req = pb::GetCoverageRequest::default();
    let cover: pb::GetCoverageResponse = hub.call(COVERAGE, &req.encode_to_vec()).unwrap();
    let of = |id: &str| cover.techniques.iter().find(|t| t.id == id).cloned();
    let mine = of("T1499.001").unwrap();
    assert_eq!((mine.running, mine.idle, mine.alerts), (1, 0, 1));
    assert_eq!(mine.severity, pb::Severity::High);
    let whole = of("T1499").unwrap();
    assert_eq!(whole.alerts, 1, "a technique counts its parts");
    assert!(whole.running > 1);
    assert!(of("T1685.001").unwrap().running > 0 && of("T1562.002").is_none());
    let req = pb::ListAlertsRequest {
        technique: "T1499".into(),
        ..Default::default()
    };
    let some: pb::ListAlertsResponse = hub.call(ALERTS, &req.encode_to_vec()).unwrap();
    assert_eq!(some.alerts.len(), 1);
    let close = pb::WorkOnAlertsRequest {
        ids: some.alerts.iter().map(|a| a.id).collect(),
        status: AlertStatus::Closed,
        verdict: Verdict::FalseAlarm,
        ..Default::default()
    };
    let _: pb::WorkOnAlertsResponse = hub.call(WORK, &close.encode_to_vec()).unwrap();
    let req = pb::GetCoverageRequest::default();
    let cover: pb::GetCoverageResponse = hub.call(COVERAGE, &req.encode_to_vec()).unwrap();
    let mut coffee = cover.techniques.iter().filter(|t| t.id == "T1499.001");
    assert_eq!(
        coffee.next().unwrap().alerts,
        0,
        "a false alarm tells of none"
    );

    // It is turned off, and its alert gets nothing more.
    let id = || "coffee".to_owned();
    let off = pb::SwitchRuleRequest {
        id: id(),
        on: false,
    };
    let _: pb::SwitchRuleResponse = hub.call(SWITCH_RULE, &off.encode_to_vec()).unwrap();
    hub.push(&message("beans again", now + 2 * SEC)).unwrap();
    assert_eq!(only("Coffee").unwrap().count, 1);
    let get = pb::GetRuleRequest { id: id() };
    let found: pb::GetRuleResponse = hub.call(GET_RULE, &get.encode_to_vec()).unwrap();
    assert_eq!((&*found.text, &*found.switched_by), (TEXT, "gembit"));
    let gone = pb::RemoveRuleRequest { id: id() };
    let _: pb::RemoveRuleResponse = hub.call(REMOVE_RULE, &gone.encode_to_vec()).unwrap();
    let found = hub.call::<pb::GetRuleResponse>(GET_RULE, &get.encode_to_vec());
    assert!(found.unwrap_err().contains("no such rule"));
}

/// The rules change while events come, and while somebody changes what
/// depends on them. Nothing waits for the other forever.
#[test]
fn rules_change_under_load_and_nothing_stops() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let end = Instant::now() + Duration::from_secs(20);
    std::thread::scope(|s| {
        let pushes = s.spawn(|| {
            let of = |n| failed_logins(3, &format!("203.0.113.{n}"), state::now());
            (0..60).all(|n| hub.push(&of(n)).is_ok())
        });
        let changes = s.spawn(|| {
            (0..12).all(|n| {
                let text = format!(
                    "title: R{n}\nid: r{n}\nlogsource:\n  product: linux\ndetection:\n  s: \
                     [nothing]\n  condition: s\n"
                );
                let req = pb::SetRuleRequest {
                    text,
                    ..Default::default()
                };
                hub.call::<pb::SetRuleResponse>(SET_RULE, &req.encode_to_vec())
                    .is_ok()
            })
        });
        let others = s.spawn(|| {
            (0..12).all(|n| {
                let c = pb::Condition {
                    field: "source.ip".into(),
                    comparison: pb::Comparison::Is,
                    value: format!("198.51.100.{n}"),
                };
                let req = pb::AddExceptionRequest {
                    exception: Some(pb::Exception {
                        conditions: vec![c],
                        reason: "ours".into(),
                        ..Default::default()
                    }),
                };
                hub.call::<pb::AddExceptionResponse>(ADD_EXCEPTION, &req.encode_to_vec())
                    .is_ok()
            })
        });
        for t in [pushes, changes, others] {
            assert!(t.join().unwrap());
        }
    });
    assert!(Instant::now() < end, "it took too long");
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn the_operators_rules_run_and_a_broken_one_is_shown_as_failed() {
    let (dir, rules) = (Dir::new(), Dir::new());
    std::fs::write(
        rules.path().join("mine.yml"),
        "title: Coffee\nid: coffee\nlevel: high\nlogsource:\n  product: linux\ndetection:\n  \
         sel:\n    message|contains: coffee\n  condition: sel\n",
    )
    .unwrap();
    std::fs::write(
        rules.path().join("broken.yml"),
        "title: Broken\nid: broken\nlevel: high\ndetection:\n  condition: sel\n",
    )
    .unwrap();
    let at = rules.path().display().to_string();
    let hub = Running::with(&dir, |n| (n == "WARDEON_HUB_RULES").then(|| at.clone()));
    hub.push(&message("out of coffee", state::now())).unwrap();
    assert_eq!(hub.alerts().first().unwrap().title, "Coffee");
    assert_eq!(hub.status().rules_failed, 1);
    let list = |limit, offset, filter: &str| -> pb::ListRulesResponse {
        let req = pb::ListRulesRequest {
            limit,
            offset,
            filter: filter.to_owned(),
        };
        hub.call(RULES, &req.encode_to_vec()).unwrap()
    };
    let all = list(500, 0, "");
    assert_eq!(all.total as usize, all.rules.len());
    let (a, b) = (list(20, 0, ""), list(500, 20, ""));
    assert_eq!((a.total, b.total), (all.total, all.total));
    assert_eq!([a.rules, b.rules].concat(), all.rules);
    let coffee = list(10, 0, "cOFf");
    assert_eq!((coffee.total, coffee.rules.len()), (1, 1));
    // What needs a person comes first.
    let broken = all.rules.first().unwrap();
    assert_eq!(broken.id, "broken");
    assert_eq!(broken.state, pb::RuleState::Failed);
    assert!(!broken.reason.is_empty() && broken.origin.ends_with("broken.yml"));
}
