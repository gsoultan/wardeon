// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An event costs the hub no allocation, from the socket to the log: read,
//! named, matched against every rule, held against the exceptions, followed
//! and stored. Counted over every thread of a hub that serves its own port, so nothing can hide.
//!
//! A push itself allocates a little (the request, the answer), so two
//! pushes of one size in bytes are compared, one of few long events and one
//! of many short ones.

#![allow(unsafe_code, missing_docs, clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use kinetio_http::Shutdown;
use kinetio_http::protobuf::Message as _;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};
use wardeon_hub::{Settings, command, serve};

/// One covers every second event, the other is looked at for all of them.
const EXCEPTIONS: &str = "\
wardeon-exceptions 1
exception 1
rule 8551fb23-7ee8-4d3a-91bb-96c589c6a42d
by gembit
made 1
until 0
reason our own scanner
in-network source.ip 198.51.100.0/24
exception 2
rule 
by gembit
made 1
until 0
reason nobody
contains source.ip 9.9.9
";

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, SeqCst);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, SeqCst);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// A request that pushes `events` failed logins, each line `pad` longer
/// than it need be.
fn request(key: &str, events: i64, pad: usize) -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = i64::try_from(now.as_nanos()).unwrap();
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(0, "", Limits::DEFAULT);
    for i in 0..events {
        e.reset(now + i, "sshd");
        // A correlation follows these, and an alert is open for them.
        e.set_message(&format!(
            "Failed password for root from {} port {} ssh2{}",
            ["203.0.113.7", "198.51.100.9"]
                .get(usize::from(i % 2 == 1))
                .unwrap(),
            1000 + i,
            " ".repeat(pad)
        ));
        b.push(&e);
    }
    let body = b.encode_to_vec();
    let mut req = format!(
        "POST /wardeon.v1.IngestService/Push HTTP/1.1\r\nhost: x\r\n\
         authorization: Bearer {}\r\nuser-agent: wardeon-agent/0.0.1\r\n\
         content-type: application/proto\r\ncontent-length: {}\r\n\r\n",
        key.trim_end(),
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    req
}

#[test]
fn an_event_allocates_nothing_from_the_socket_to_the_log() {
    let dir = std::env::temp_dir().join(format!("wardeon-hub-alloc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("exceptions"), EXCEPTIONS).unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .to_string();
    let settings = Settings::read(|n| match n {
        "WARDEON_HUB_LISTEN" => Some(addr.clone()),
        "WARDEON_HUB_DATA" => Some(dir.display().to_string()),
        _ => None,
    })
    .unwrap();
    let (mut key, args) = (Vec::new(), ["agent", "add", "web-01"]);
    command(
        &args,
        &settings,
        &mut std::io::empty(),
        &mut key,
        &mut std::io::sink(),
    )
    .unwrap();
    let key = String::from_utf8(key).unwrap();
    let stop = Shutdown::new();
    let hub = std::thread::spawn({
        let stop = stop.clone();
        move || serve(settings, stop).is_ok()
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut c = loop {
        match TcpStream::connect(&addr) {
            Ok(c) => break c,
            Err(e) => assert!(Instant::now() < deadline, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    c.set_nodelay(true).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();

    let (few, many) = (request(&key, 8, 8000), request(&key, 500, 40));
    assert!(few.len().abs_diff(many.len()) < 8000);
    let mut answer = [0; 4096];
    // The fewest that one push allocated in many: now and then a table
    // elsewhere grows, but what an event allocates it allocates every time.
    let mut least = |req: &[u8], times: usize| {
        let mut least = u64::MAX;
        for _ in 0..times {
            let before = ALLOCS.load(SeqCst);
            c.write_all(req).unwrap();
            let n = c.read(&mut answer).unwrap();
            assert!(answer.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
            least = least.min(ALLOCS.load(SeqCst) - before);
        }
        least
    };
    // Both of the store's buffers filled once: they are reused from then on.
    least(&many, 600);
    let (few, many) = (least(&few, 40), least(&many, 40));
    assert!(
        many <= few,
        "a push of 8 events allocated {few} times, one of 500 events {many} times"
    );
    assert!(few < 10, "a push allocated {few} times");
    println!("{few} allocations a push, whatever is in it");

    stop.shutdown();
    assert!(hub.join().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}
