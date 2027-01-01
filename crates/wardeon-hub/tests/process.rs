// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The hub as a process of its own: what it costs the host, and how it
//! starts and stops.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use kinetio_http::protobuf::Message as _;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

use ports::free_address;

mod ports;

struct Hub {
    child: Child,
    addr: String,
    data: PathBuf,
    /// The headers of the agent web-01 and of someone signed in.
    who: String,
}

/// Runs a command of the hub's and gives what it printed.
fn command(data: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_wardeon-hub"))
        .args(args)
        .env("WARDEON_HUB_DATA", data)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
}

/// The header that sends the cookie of an answer back.
fn cookie(answer: &str) -> String {
    let set = answer.lines().find_map(|l| l.strip_prefix("set-cookie: "));
    let cookie = set.ok_or(answer).unwrap().split(';').next();
    format!("cookie: {}\r\n", cookie.unwrap())
}

/// What an app shows now for a secret.
fn shown(secret: &str) -> String {
    use aws_lc_rs::hmac;
    let mut key = Vec::new();
    let (mut bits, mut have) = (0_u32, 0);
    for b in secret.bytes() {
        let value = if b.is_ascii_digit() {
            b - b'2' + 26
        } else {
            b - b'A'
        };
        (bits, have) = (bits << 5 | u32::from(value), have + 5);
        if have >= 8 {
            have -= 8;
            key.push((bits >> have & 255) as u8);
        }
    }
    let now = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_secs();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let tag = hmac::sign(&key, &(now / 30).to_be_bytes());
    let tag = tag.as_ref();
    let at = usize::from(tag.last().unwrap() & 15);
    let number = u32::from_be_bytes(tag.get(at..at + 4).unwrap().try_into().unwrap());
    format!("{:06}", (number & 0x7fff_ffff) % 1_000_000)
}

impl Hub {
    fn start(name: &str) -> Hub {
        let data = std::env::temp_dir().join(format!("wardeon-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let key = command(&data, &["agent", "add", "web-01"]);
        let addr = free_address();
        let child = Command::new(env!("CARGO_BIN_EXE_wardeon-hub"))
            .env("WARDEON_HUB_LISTEN", &addr)
            .env("WARDEON_HUB_DATA", &data)
            .env("WARDEON_HUB_DISK_MIB", "64")
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut hub = Hub {
            child,
            addr,
            data,
            who: format!("authorization: Bearer {key}\r\n"),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(&hub.addr).is_err() {
            assert!(Instant::now() < deadline, "the hub did not start");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Added while the hub runs: it notices.
        let password = command(&hub.data, &["account", "add", "gembit"]);
        std::thread::sleep(Duration::from_millis(1100));
        let body = format!(r#"{{"account":"gembit","password":"{password}"}}"#);
        let half = cookie(&hub.ask("", "SignIn", &body));
        // And the second factor it sets up, as an app would.
        let answer = hub.ask(&half, "NewSecondFactor", "{}");
        let secret = answer.split(r#""secret":""#).nth(1).unwrap();
        let secret = secret.split('"').next().unwrap();
        let body = format!(r#"{{"secret":"{secret}","code":"{}"}}"#, shown(secret));
        hub.who += &cookie(&hub.ask(&half, "SetSecondFactor", &body));
        hub
    }

    /// Calls a method of `AccessService` and gives the whole answer.
    fn ask(&self, who: &str, method: &str, body: &str) -> String {
        self.ask_of("AccessService", who, method, body)
    }

    fn ask_of(&self, service: &str, who: &str, method: &str, body: &str) -> String {
        let path = format!("/wardeon.v1.{service}/{method}");
        let mut answer = Vec::new();
        let c = &mut self.connect();
        post(c, who, &path, "json", body.as_bytes(), &mut answer);
        String::from_utf8(answer).unwrap()
    }

    /// Sends one request on a connection that stays open, and reads the
    /// answer.
    fn call(&self, c: &mut TcpStream, path: &str, body: &[u8], answer: &mut Vec<u8>) {
        post(c, &self.who, path, "proto", body, answer);
    }

    /// Its resident memory in KiB.
    fn rss(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"));
        let kib = line.unwrap().trim().trim_end_matches("kB").trim();
        kib.parse().unwrap()
    }

    fn connect(&self) -> TcpStream {
        let c = TcpStream::connect(&self.addr).unwrap();
        c.set_nodelay(true).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c
    }

    fn disk(&self) -> u64 {
        fn size(p: &std::path::Path) -> u64 {
            let entries = std::fs::read_dir(p).into_iter().flatten().flatten();
            entries
                .map(|e| match e.metadata() {
                    Ok(m) if m.is_dir() => size(&e.path()),
                    Ok(m) => m.len(),
                    Err(_) => 0,
                })
                .sum()
        }
        size(&self.data)
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

fn post(c: &mut TcpStream, who: &str, path: &str, kind: &str, body: &[u8], answer: &mut Vec<u8>) {
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: x\r\n{who}content-type: application/{kind}\r\n\
         content-length: {}\r\n\r\n",
        body.len()
    );
    c.write_all(head.as_bytes()).unwrap();
    c.write_all(body).unwrap();
    answer.clear();
    let mut buf = [0; 4096];
    loop {
        let n = c.read(&mut buf).unwrap();
        assert!(n > 0, "the hub hung up");
        answer.extend_from_slice(buf.get(..n).unwrap());
        let text = String::from_utf8_lossy(answer).to_ascii_lowercase();
        let Some((head, _)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        assert!(head.starts_with("http/1.1 200"), "{text}");
        let length: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().unwrap());
        if answer.len() >= head.len() + 4 + length {
            return;
        }
    }
}

/// A batch like an agent's: lines of a web server and of sshd, no two the
/// same.
fn batch(b: &mut Batch, e: &mut Event, from: u64, events: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = i64::try_from(now.as_nanos()).unwrap();
    b.clear("web-01");
    for i in from..from + events {
        let ip = format!("10.{}.{}.{}", i / 65536 % 256, i / 256 % 256, i % 256);
        if i.is_multiple_of(5) {
            e.reset(now, "sshd");
            e.set_message(&format!(
                "Failed password for root from {ip} port {} ssh2",
                i % 60_000
            ));
        } else {
            e.reset(now, "nginx");
            e.set_message(&format!(
                "{ip} - - [29/Dec/2026:12:00:00 +0000] \"GET /item/{i} HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\""
            ));
        }
        b.push(e);
    }
}

#[test]
fn memory_stays_flat_across_thousands_of_calls() {
    let hub = Hub::start("calls");
    let (mut c, mut answer) = (hub.connect(), Vec::new());
    let mut calls = |n: u32| {
        for i in 0..n {
            // A new connection now and then, for what one leaks.
            if i.is_multiple_of(50) {
                c = hub.connect();
            }
            hub.call(&mut c, "/wardeon.v1.HubService/GetStatus", b"", &mut answer);
        }
        hub.rss()
    };
    let warm = calls(1_000);
    let after = calls(8_000);
    // A leak of even 150 bytes a call would add more than this.
    assert!(
        after.saturating_sub(warm) < 1024,
        "resident memory grew from {warm} KiB to {after} KiB"
    );
}

#[test]
fn memory_and_disk_stay_bounded_while_events_pour_in() {
    const EVENTS: u64 = 500;
    let hub = Hub::start("events");
    let (mut c, mut answer) = (hub.connect(), Vec::new());
    let (mut b, mut e) = (Batch::new(), Event::new(0, "", Limits::DEFAULT));
    let mut sent = 0;
    let mut pour = |batches: u64| {
        let mut most = 0;
        for i in 0..batches {
            batch(&mut b, &mut e, sent, EVENTS);
            sent += EVENTS;
            let body = b.encode_to_vec();
            hub.call(&mut c, "/wardeon.v1.IngestService/Push", &body, &mut answer);
            if i.is_multiple_of(10) {
                most = hub.rss().max(most);
            }
        }
        most
    };
    // Enough to fill the buffers, and to write and merge files, many times
    // over.
    pour(300);
    let most = pour(500);
    // Measured at 80 MiB; the rest is room for another allocator or kernel.
    assert!(most < 128 * 1024, "{most} KiB resident");
    // 25 bytes an event, the log and what is not merged yet included.
    let disk = hub.disk();
    assert!(disk < 64 << 20, "{disk} bytes on disk for {sent} events");
}

/// Tells the hub to stop, as systemd does, and waits for it.
fn stop(hub: &mut Hub) {
    let pid = hub.child.id().to_string();
    let mut kill = Command::new("kill");
    assert!(kill.args(["-TERM", &pid]).status().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let ended = loop {
        if let Some(s) = hub.child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "the hub did not stop");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(ended.success(), "{ended}");
}

#[test]
fn a_stop_signal_ends_the_hub_without_an_error() {
    stop(&mut Hub::start("stop"));
}

/// The thread that sends a message waits for the other side for up to a
/// minute; the hub does not wait for that thread.
#[test]
fn a_stop_signal_ends_the_hub_while_a_message_is_not_taken() {
    let mut hub = Hub::start("stop-sending");
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let to = silent.local_addr().unwrap();
    let (tell, asked) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut c, _) = silent.accept().unwrap();
        assert!(c.read(&mut [0; 64]).unwrap() > 0);
        // Kept open, and never answered.
        tell.send(c)
    });
    let ask = |method, body: &str| hub.ask_of("NotificationService", &hub.who, method, body);
    let channel = format!(
        r#"{{"channel":{{"name":"x","enabled":true,"webhook":{{"url":"http://{to}/"}}}}}}"#
    );
    let answer = ask("SetChannel", &channel);
    let id = answer.split(r#""id":""#).nth(1).unwrap();
    let id = id.split('"').next().unwrap();
    let mut asking = hub.connect();
    let body = format!(r#"{{"id":"{id}"}}"#);
    let head = format!(
        "POST /wardeon.v1.NotificationService/TestChannel HTTP/1.1\r\nhost: x\r\n{}\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        hub.who,
        body.len()
    );
    asking.write_all(head.as_bytes()).unwrap();
    let _open = asked.recv_timeout(Duration::from_secs(20)).unwrap();
    stop(&mut hub);
}

/// What systemd is told, and what it hears in return when a setting cannot
/// work: a code it does not start the hub again for.
#[test]
fn systemd_hears_when_the_hub_is_up_and_that_a_wrong_setting_is_for_good() {
    let dir = std::env::temp_dir().join(format!("wardeon-notify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let on = std::os::unix::net::UnixDatagram::bind(dir.join("notify")).unwrap();
    on.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let addr = free_address();
    let hub = |workers: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wardeon-hub"));
        c.env("WARDEON_HUB_LISTEN", &addr)
            .env("WARDEON_HUB_DATA", dir.join("data"))
            .env("WARDEON_HUB_WORKERS", workers)
            .env("NOTIFY_SOCKET", dir.join("notify"));
        c
    };
    let wrong = hub("many").output().unwrap();
    assert_eq!(wrong.status.code(), Some(78));
    let said = String::from_utf8(wrong.stderr).unwrap();
    assert!(said.contains("WARDEON_HUB_WORKERS"), "{said}");

    let mut child = hub("2").stderr(Stdio::null()).spawn().unwrap();
    let mut buf = [0; 64];
    let heard = on.recv(&mut buf).map(|n| buf.get(..n));
    // It listens by then: no second try.
    let up = TcpStream::connect(&addr);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(heard.unwrap(), Some(&b"READY=1"[..]));
    up.unwrap();
}
