// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent as a process of its own, shipping to a hub that only takes
//! note: how soon a line arrives, what waiting costs, and that none is lost.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Call, GrpcService, Routes, Status};
use kinetio_http::protobuf::Message;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Server, Shutdown};
use wardeon_core::wire::{Batch, decode_event};
use wardeon_core::{Event, Limits};

const KEY: &str = "wardeon_agent_1";

/// The longest a test waits for anything.
const LONG: Duration = Duration::from_secs(20);

#[derive(Message, Default)]
struct PushResponse {
    #[proto(1)]
    accepted: u32,
}

#[derive(Clone)]
struct Ingest(Sender<(Instant, String)>);

/// What the hub says of an agent with nothing to send: who it is.
fn beat(name: &str) -> String {
    let version = env!("CARGO_PKG_VERSION");
    format!("(nothing from {name}, Bearer {KEY}, wardeon-agent/{version})")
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
                let _ = self.0.send((Instant::now(), text));
            }
            let mut e = Event::new(0, "", Limits::DEFAULT);
            for bytes in batch.events() {
                decode_event(bytes.unwrap(), &mut e).unwrap();
                let _ = self.0.send((Instant::now(), e.message().to_owned()));
            }
            Ok(PushResponse {
                accepted: batch.len(),
            })
        })
        .await
    }
}

/// A hub that says what it gets.
struct Hub {
    stop: Shutdown,
    thread: Option<JoinHandle<()>>,
}

impl Hub {
    fn start(addr: &str, to: &Sender<(Instant, String)>) -> Hub {
        Hub::with(addr, to, None)
    }

    fn with(addr: &str, to: &Sender<(Instant, String)>, tls: Option<ServerConfig>) -> Hub {
        let stop = Shutdown::new();
        let ingest = Ingest(to.clone());
        let mut server = Server::bind(addr)
            .unwrap()
            .workers(1)
            .with_shutdown(stop.clone());
        if let Some(tls) = tls {
            server = server.with_tls(Arc::new(tls));
        }
        let thread = std::thread::spawn(move || {
            server
                .serve(move |_| Routes::new().add_service(ingest.clone()))
                .unwrap();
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

/// Certificates made for tests and trusted nowhere.
fn fixture(name: &str) -> String {
    let at = env!("CARGO_MANIFEST_DIR");
    format!("{at}/../wardeon-hub/tests/tls/{name}")
}

/// An agent that follows `app.log` in a folder of its own.
struct Agent {
    child: Child,
    dir: PathBuf,
    url: String,
}

fn spawn(dir: &Path, url: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_wardeon-agent"))
        .env("WARDEON_AGENT_HUB", url)
        .env("WARDEON_AGENT_CA", fixture("ca.pem"))
        .env("WARDEON_AGENT_NAME", "web-01")
        .env("WARDEON_AGENT_KEY", KEY)
        .env("WARDEON_AGENT_FILES", dir.join("app.log"))
        .env("WARDEON_AGENT_JOURNALD", "off")
        // The file may be there before the agent looks.
        .env("WARDEON_AGENT_START", "beginning")
        .env("WARDEON_AGENT_STATE", dir.join("positions"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

impl Agent {
    fn start(name: &str, addr: &str) -> Agent {
        Agent::with(name, &format!("http://{addr}"))
    }

    fn with(name: &str, url: &str) -> Agent {
        let dir = std::env::temp_dir().join(format!("wardeon-ship-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Agent {
            child: spawn(&dir, url),
            dir,
            url: url.to_owned(),
        }
    }

    /// Ends it as a crash would.
    fn crash(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    fn start_again(&mut self) {
        self.child = spawn(&self.dir, &self.url);
    }

    fn log(&self) -> PathBuf {
        self.dir.join("app.log")
    }

    /// How often it has woken, and the CPU it has used, in 10 ms ticks.
    fn cost(&self) -> (u64, u64) {
        let read = |f: &str| std::fs::read_to_string(format!("/proc/{}/{f}", self.child.id()));
        let mut wakes = 0;
        for t in std::fs::read_dir(format!("/proc/{}/task", self.child.id())).unwrap() {
            let status = std::fs::read_to_string(t.unwrap().path().join("status")).unwrap();
            let line = status
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"));
            wakes += line.unwrap().trim().parse::<u64>().unwrap();
        }
        let stat = read("stat").unwrap();
        let after_name = stat.rsplit(") ").next().unwrap();
        let ticks = after_name.split(' ').skip(11).take(2);
        (wakes, ticks.map(|t| t.parse::<u64>().unwrap()).sum())
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn address() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn append(path: &Path, line: &str) {
    let f = OpenOptions::new().create(true).append(true).open(path);
    f.unwrap()
        .write_all(format!("{line}\n").as_bytes())
        .unwrap();
}

/// The next line the hub got, and when. That the agent said it is there is
/// not one.
fn line(from: &Receiver<(Instant, String)>, wait: Duration) -> Option<(Instant, String)> {
    let got = || from.recv_timeout(wait).ok();
    std::iter::from_fn(got).find(|(_, l)| *l != beat("web-01"))
}

/// The next `n` lines the hub got.
fn lines(from: &Receiver<(Instant, String)>, n: usize) -> Vec<String> {
    let line = |_| line(from, LONG).expect("a line did not arrive").1;
    (0..n).map(line).collect()
}

#[test]
fn an_agent_says_who_it_is_before_it_has_anything_to_send() {
    let addr = address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::start("beat", &addr);
    let (_, first) = got.recv_timeout(LONG).unwrap();
    assert_eq!(first, beat("web-01"));
    append(&agent.log(), "line");
    let (_, second) = got.recv_timeout(LONG).unwrap();
    assert_eq!(second, "line");
}

#[test]
fn over_tls_an_agent_ships_to_the_hub_it_was_told_to_trust_and_to_no_other() {
    let addr = address();
    let (to, got) = channel();
    let read = |n| std::fs::read_to_string(fixture(n)).unwrap();
    let tls = ServerConfig::from_pem(&read("hub.pem"), &read("hub.key"))
        .and_then(|c| c.alpn(&[b"h2"]))
        .unwrap();
    let _hub = Hub::with(&addr, &to, Some(tls));
    let port = addr.rsplit(':').next().unwrap();
    let agent = Agent::with("tls", &format!("https://localhost:{port}"));
    append(&agent.log(), "over tls");
    assert_eq!(lines(&got, 1), ["over tls"]);
    drop(agent);
    while got.try_recv().is_ok() {}
    // The certificate is of localhost and 127.0.0.1, not of this name for
    // the same address.
    let agent = Agent::with("other", &format!("https://127.0.0.2:{port}"));
    append(&agent.log(), "not for you");
    let any = got.recv_timeout(Duration::from_secs(2));
    assert!(any.is_err(), "{any:?}");
}

#[test]
fn a_quiet_agent_sleeps_and_still_ships_a_line_at_once() {
    let addr = address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::start("quiet", &addr);
    append(&agent.log(), "first");
    assert_eq!(lines(&got, 1), ["first"]);

    sleep(Duration::from_millis(200));
    let before = agent.cost();
    sleep(Duration::from_secs(3));
    let after = agent.cost();
    let (wakes, ticks) = (after.0 - before.0, after.1 - before.1);
    assert!(wakes <= 8, "woke {wakes} times in 3 s with nothing to do");
    assert!(ticks <= 1, "used {ticks} ticks of CPU doing nothing");

    let mut delays: Vec<_> = (0..20u64)
        .map(|i| {
            sleep(Duration::from_millis(40 + i * 7));
            let written = Instant::now();
            append(&agent.log(), "line");
            let (at, line) = line(&got, LONG).unwrap();
            assert_eq!(line, "line");
            at - written
        })
        .collect();
    delays.sort_unstable();
    println!("a line took {:?}, {:?} at worst", delays[10], delays[19]);
    // Looking every 100 ms would make it about 50 ms.
    assert!(delays[10] < Duration::from_millis(15), "{delays:?}");
}

#[test]
fn no_line_is_lost_or_sent_twice_while_the_file_rotates_and_the_hub_is_away() {
    let addr = address();
    let (to, got) = channel();
    let hub = Hub::start(&addr, &to);
    let agent = Agent::start("lossless", &addr);
    let log = agent.log();
    append(&log, "start");
    assert_eq!(lines(&got, 1), ["start"]);
    let mut sent = 0;
    let mut write = |n: usize| {
        for _ in 0..n {
            append(&log, &format!("line {sent}"));
            sent += 1;
        }
    };
    // Written line by line, and moved away while more are on their way.
    for i in 0..5 {
        write(200);
        std::fs::rename(&log, agent.dir.join(format!("app.log.{i}"))).unwrap();
        write(200);
        // Each of these files is there long enough to be seen.
        sleep(Duration::from_millis(50));
    }
    drop(hub);
    write(500);
    sleep(Duration::from_millis(300));
    write(500);
    let _hub = Hub::start(&addr, &to);
    write(10);
    let want: Vec<_> = (0..sent).map(|i| format!("line {i}")).collect();
    assert_eq!(lines(&got, sent), want);
    let more = line(&got, Duration::from_millis(300));
    assert!(more.is_none(), "sent twice: {more:?}");
}

#[test]
fn a_crash_and_a_rotation_together_skip_no_line() {
    let addr = address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::start("crash", &addr);
    let log = agent.log();
    let mut sent = 0;
    let mut write = |n: usize| {
        for _ in 0..n {
            append(&log, &format!("line {sent}"));
            sent += 1;
        }
    };
    write(100);
    let mut all = lines(&got, 100);
    // Time for a save, and then lines whose positions are not saved.
    sleep(Duration::from_millis(1300));
    write(100);
    all.extend(lines(&got, 50));
    agent.crash();
    write(100);
    std::fs::rename(&log, agent.dir.join("app.log.1")).unwrap();
    write(100);
    agent.start_again();
    let last = format!("line {}", sent - 1);
    while all.last() != Some(&last) {
        all.extend(lines(&got, 1));
    }
    for i in 0..sent {
        assert!(all.contains(&format!("line {i}")), "line {i} was skipped");
    }
    // Only what was sent after the last save comes twice.
    assert!(all.len() <= sent + 100, "{} for {sent}", all.len());
}

#[test]
fn a_stop_signal_ends_a_quiet_agent_at_once() {
    let addr = address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::start("stop", &addr);
    File::create(agent.log()).unwrap();
    append(&agent.log(), "ready");
    assert_eq!(lines(&got, 1), ["ready"]);
    sleep(Duration::from_millis(100));
    let pid = agent.child.id().to_string();
    let asked = Instant::now();
    let kill = Command::new("kill").args(["-TERM", &pid]).status();
    assert!(kill.unwrap().success());
    let status = loop {
        if let Some(s) = agent.child.try_wait().unwrap() {
            break s;
        }
        assert!(asked.elapsed() < LONG, "it did not stop");
        sleep(Duration::from_millis(5));
    };
    assert!(status.success(), "{status}");
    let took = asked.elapsed();
    assert!(took < Duration::from_millis(500), "took {took:?} to stop");
}

/// The hub may be away when a host starts, so systemd is not made to wait
/// for it. A key that cannot be one is another matter.
#[test]
fn systemd_hears_when_the_agent_is_up_and_that_a_wrong_setting_is_for_good() {
    let dir = std::env::temp_dir().join(format!("wardeon-ready-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let on = std::os::unix::net::UnixDatagram::bind(dir.join("notify")).unwrap();
    on.set_read_timeout(Some(LONG)).unwrap();
    let agent = |key: &str, ca: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wardeon-agent"));
        c.env("WARDEON_AGENT_HUB", format!("https://{}", address()))
            .env("WARDEON_AGENT_KEY", key)
            .env("WARDEON_AGENT_CA", fixture(ca))
            .env("WARDEON_AGENT_JOURNALD", "off")
            .env("WARDEON_AGENT_STATE", "off")
            .env("NOTIFY_SOCKET", dir.join("notify"));
        c
    };
    for (key, ca, names) in [
        ("", "ca.pem", "WARDEON_AGENT_KEY"),
        (KEY, "none.pem", "none.pem"),
    ] {
        let wrong = agent(key, ca).output().unwrap();
        assert_eq!(wrong.status.code(), Some(78), "{names}");
        let said = String::from_utf8(wrong.stderr).unwrap();
        assert!(said.contains(names), "{said}");
    }
    let mut child = agent(KEY, "ca.pem").stderr(Stdio::null()).spawn().unwrap();
    let mut buf = [0; 64];
    let heard = on.recv(&mut buf).map(|n| buf.get(..n));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(heard.unwrap(), Some(&b"READY=1"[..]));
}
