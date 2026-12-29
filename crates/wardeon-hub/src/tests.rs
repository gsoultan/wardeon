// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The whole hub, over its own port: what a sender and the console see.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use kinetio_http::Shutdown;
use kinetio_http::protobuf::Message;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

use crate::config::Settings;
use crate::proto::wardeon::v1 as pb;
use crate::testing::Dir;
use crate::{MAX_MESSAGE_BYTES, config, serve, state};

const PUSH: &str = "/wardeon.v1.IngestService/Push";
const STATUS: &str = "/wardeon.v1.HubService/GetStatus";
const SEARCH: &str = "/wardeon.v1.HubService/SearchEvents";
const ALERTS: &str = "/wardeon.v1.DetectionService/ListAlerts";
const ALERT: &str = "/wardeon.v1.DetectionService/GetAlert";
const RULES: &str = "/wardeon.v1.DetectionService/ListRules";
const SEC: i64 = 1_000_000_000;

/// A hub on a free loopback port, stopped and joined when dropped.
struct Running {
    addr: String,
    shutdown: Shutdown,
    stopped: std::sync::mpsc::Receiver<bool>,
}

impl Running {
    /// A hub that stores in `dir`, whatever is there.
    fn start(dir: &Dir) -> Running {
        Running::with(dir, |_| None)
    }

    fn with(dir: &Dir, more: impl Fn(&str) -> Option<String>) -> Running {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap();
        let addr = format!("127.0.0.1:{port}");
        let shutdown = Shutdown::new();
        let s = shutdown.clone();
        let settings = Settings::read(|n| match n {
            "WARDEON_HUB_LISTEN" => Some(addr.clone()),
            "WARDEON_HUB_DATA" => Some(dir.path().display().to_string()),
            _ => more(n),
        });
        let (tx, stopped) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let ended = settings.and_then(|c| serve(c, s));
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
            stopped,
        }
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

    fn post(&self, path: &str, kind: &str, body: &[u8]) -> Vec<u8> {
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nhost: x\r\ncontent-type: application/{kind}\r\n\
             connect-protocol-version: 1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        self.send(&req)
    }

    fn json(&self, path: &str, body: &str) -> String {
        String::from_utf8_lossy(&self.post(path, "json", body.as_bytes())).into_owned()
    }

    /// Calls a method with a protobuf body. An error is the whole response.
    fn call<T: Message + Default>(&self, path: &str, req: &[u8]) -> Result<T, String> {
        let res = self.post(path, "proto", req);
        let text = || String::from_utf8_lossy(&res).into_owned();
        let head = res
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(text)?;
        if !res.starts_with(b"HTTP/1.1 200") {
            return Err(text());
        }
        T::decode(res.get(head + 4..).unwrap_or_default()).map_err(|e| format!("{e:?}"))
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
        self.stopped.recv_timeout(bound) == Ok(true)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.stop(Duration::from_secs(8));
    }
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

fn message(text: &str, time: i64) -> Batch {
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(time, "app", Limits::DEFAULT);
    e.set_message(text);
    b.push(&e);
    b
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
    assert_eq!(c.max_body_size, MAX_MESSAGE_BYTES);
    assert_eq!(c.idle_spin, Duration::ZERO);
    assert!(c.request_timeout <= Duration::from_secs(10));
    assert!(c.max_concurrent_streams <= 32);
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
fn a_batch_that_names_no_sender_or_too_many_events_is_refused() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let mut b = message("hello", state::now());
    b.clear("");
    assert!(hub.push(&b).is_err_and(|e| e.contains("sender")));
    let mut body = message("hello", state::now()).encode_to_vec();
    for _ in 0..20_000 {
        body.extend_from_slice(&[0x12, 0x00]);
    }
    let res = hub.call::<pb::PushResponse>(PUSH, &body);
    assert!(res.is_err_and(|e| e.contains("split it")));
    assert_eq!(hub.status().events_stored, 0);
}

/// Were one of these too large for the store, whoever may send events could
/// keep every other event out.
#[test]
fn the_largest_batches_that_fit_a_message_are_stored() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // Few events, as large as an event can be.
    let mut b = Batch::new();
    b.clear(&"s".repeat(4096));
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
    assert_eq!(hub.push(&b).unwrap().accepted, few);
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
