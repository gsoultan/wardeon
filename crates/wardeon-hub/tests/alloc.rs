// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An event costs the hub no allocation, from the socket to the log: read,
//! named, said where it is from, held against the lists of what is bad and
//! against what is usual, matched against every rule, held against the exceptions, followed and stored. Counted over every thread of a hub that serves its own port, so nothing can hide.
//!
//! A push itself allocates a little (the request, the answer), so two
//! pushes of one size in bytes are compared, one of few long events and one
//! of many short ones.

#![allow(unsafe_code, missing_docs, clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use kinetio_http::Shutdown;
use kinetio_http::compress::{Deflater, gzip};
use kinetio_http::protobuf::Message as _;
use talus::Talus;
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

/// Half of the events name an address on this list.
const LISTS: &str = "\
wardeon-threat-lists 1
list 1
name Guessers
on yes
by gembit
changed 1
";
const LISTED: &str = "198.51.100.9\n192.0.2.0/24\nbad.example.com\n";

/// And most of their addresses are in a country.
const PLACES: &str = "198.51.100.0,198.51.100.255,US\n203.0.113.0,203.0.113.255,NL\n";

/// What sends its log as syslog, from this computer.
const DEVICES: &str = "\
wardeon-devices 1
device 1
name fw-1
by gembit
made 1
silent 60
from 127.0.0.1
";

/// How often lines are written in each of so many runs.
const WRITES: u64 = 20;
const RUNS: u64 = 5;
/// How often a program sends the same.
const SENT: u64 = 40;

/// IPFIX that says what is in its records, and such records.
fn connections() -> (Vec<u8>, Vec<u8>) {
    let packet = |id: u16, set: &[u8]| {
        let length = u16::try_from(set.len() + 20).unwrap();
        let mut p = [[0, 10], length.to_be_bytes()].concat();
        p.extend([0; 12]);
        p.extend(id.to_be_bytes());
        p.extend((length - 16).to_be_bytes());
        p.extend(set);
        p
    };
    let fields = [256_u16, 8, 8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 6, 1, 1, 8, 2, 8];
    let template: Vec<u8> = fields.iter().flat_map(|f| f.to_be_bytes()).collect();
    let record = |n: u8| {
        let (from, to) = ([10, 0, 0, n], [198, 51, 100, n]);
        let ends = [200, 34, 1, 187, 6, 27];
        let counts = [[0, 0, 0, 0, 0, 0, 20, n], [0, 0, 0, 0, 0, 0, 0, 9]].concat();
        [&from[..], &to, &ends, &counts].concat()
    };
    let records: Vec<u8> = (1..=25).flat_map(record).collect();
    (packet(2, &template), packet(256, &records))
}

/// The fewest allocations in several runs of `send`. Nobody answers a line, so
/// each run ends when nothing has allocated for a while; and the store writes
/// a file now and then, which is no line's.
fn fewest(mut send: impl FnMut()) -> u64 {
    let run = |_| {
        let before = ALLOCS.load(SeqCst);
        send();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let now = ALLOCS.load(SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            if ALLOCS.load(SeqCst) == now || Instant::now() > deadline {
                return now - before;
            }
        }
    };
    (0..RUNS).map(run).min().unwrap_or(u64::MAX)
}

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
        // A correlation follows the failed ones, and an alert is open for
        // them. Of the others the hub learns what is usual.
        let how = if i % 8 == 3 { "Accepted" } else { "Failed" };
        if i % 8 == 5 {
            e.push_field("process.executable", "/usr/bin/ls");
            e.push_field("process.command_line", "ls -l");
        }
        e.set_message(&format!(
            "{how} password for root from {} port {} ssh2{}",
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

/// The same as a program sends it, as JSON.
fn sent(key: &str, events: u32, pad: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for i in 0..events {
        let ip = ["203.0.113.7", "198.51.100.9"]
            .get(usize::from(i % 2 == 1))
            .unwrap();
        let _ = writeln!(
            body,
            "{{\"ident\":\"sshd\",\"level\":\"info\",\"n\":{i},\"log\":\"Failed password for root \
             from {ip} port {} ssh2{}\"}}",
            1000 + i,
            " ".repeat(pad)
        );
    }
    let mut req = format!(
        "POST /intake HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n",
        key.trim_end(),
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    req
}

/// A free address to listen at.
fn free() -> String {
    let l = TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr());
    l.unwrap().to_string()
}

/// `n` lines of a firewall, each `pad` longer than it need be.
fn lines(n: u32, pad: usize) -> Vec<u8> {
    let mut all = Vec::new();
    for i in 0..n {
        let ip = ["203.0.113.7", "198.51.100.9"]
            .get(usize::from(i % 2 == 1))
            .unwrap();
        let _ = writeln!(
            all,
            "<190>date=2027-01-01 time=10:11:12 devname=\"fw\" logid=\"0000000013\" \
             type=\"traffic\" srcip={ip} srcport={} dstip=10.0.0.1 action=\"deny\"{}",
            1000 + i,
            " ".repeat(pad)
        );
    }
    all
}

/// What Docker sends of a container.
fn gelf() -> Vec<u8> {
    br#"{"version":"1.1","host":"docker-1","short_message":"GET /index.html 200","level":6,"_command":"nginx -g","_container_id":"5b6e0a4f9c1d","_container_name":"shop","_image_name":"nginx:1","_tag":"5b6e"}"#.to_vec()
}

/// `message` in two pieces.
fn pieces(message: &[u8]) -> [Vec<u8>; 2] {
    let (a, b) = message.split_at(message.len() / 2);
    let piece = |which, part| [b"\x1e\x0f12345678", &[which, 2][..], part].concat();
    [piece(0, a), piece(1, b)]
}

#[test]
fn an_event_allocates_nothing_from_the_socket_to_the_log() {
    let dir = std::env::temp_dir().join(format!("wardeon-hub-alloc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("exceptions"), EXCEPTIONS).unwrap();
    std::fs::write(dir.join("devices"), DEVICES).unwrap();
    std::fs::write(dir.join("threat-lists"), LISTS).unwrap();
    std::fs::create_dir(dir.join("threats")).unwrap();
    std::fs::write(dir.join("threats/1.list"), LISTED).unwrap();
    let (addr, syslog, netflow) = (free(), free(), free());
    let places = dir.join("places.csv");
    std::fs::write(&places, PLACES).unwrap();
    let places = places.display().to_string();
    let settings = Settings::read(|n| match n {
        "WARDEON_HUB_LISTEN" => Some(addr.clone()),
        "WARDEON_HUB_DATA" => Some(dir.display().to_string()),
        "WARDEON_HUB_SYSLOG" => Some(syslog.clone()),
        "WARDEON_HUB_NETFLOW" => Some(netflow.clone()),
        "WARDEON_HUB_COUNTRIES" => Some(places.clone()),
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

    // The same for what programs send. It is read a few times, so what it
    // allocates depends on how much it is, and not on how many events.
    let (few, many) = (sent(&key, 5, 8000), sent(&key, 400, 0));
    assert!(few.len().abs_diff(many.len()) < 8000);
    let mut least = |req: &[u8]| {
        let mut least = u64::MAX;
        for _ in 0..SENT {
            let before = ALLOCS.load(SeqCst);
            c.write_all(req).unwrap();
            let mut n = 0;
            while !answer.get(..n).unwrap().ends_with(b"}") {
                n += c.read(answer.get_mut(n..).unwrap()).unwrap();
            }
            assert!(answer.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
            least = least.min(ALLOCS.load(SeqCst) - before);
        }
        least
    };
    least(&many);
    let (few, many) = (least(&few), least(&many));
    println!("{few} allocations for 5 events of a program, {many} for 400");
    assert!(
        many <= few + 10,
        "5 events of a program allocated {few} times, 400 events {many} times"
    );
    assert!(few < 60, "5 events of a program allocated {few} times");

    // The same for the lines of devices. They come in one read, so they are
    // stored in one write, if the machine has time for it.
    let mut device = TcpStream::connect(&syslog).unwrap();
    device.set_nodelay(true).unwrap();
    let mut writes = |bytes: &[u8]| {
        fewest(|| {
            for _ in 0..WRITES {
                device.write_all(bytes).unwrap();
                std::thread::sleep(Duration::from_millis(15));
            }
        })
    };
    let (few, many) = (lines(2, 3000), lines(40, 0));
    assert!(few.len().abs_diff(many.len()) < 1000 && many.len() < 8000);
    writes(&many);
    let (few, many) = (writes(&few), writes(&many));
    println!("{few} allocations for {WRITES} times 2 lines, {many} for as many times 40");
    assert!(
        many <= few + WRITES * 4,
        "{WRITES} times 2 lines allocated {few} times, 40 lines {many} times"
    );
    assert!(few < WRITES * 20, "{WRITES} writes allocated {few} times");
    // And as datagrams, of which each may be stored by itself.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(&syslog).unwrap();
    let line = lines(1, 0);
    let all = fewest(|| {
        for _ in 0..1000 {
            udp.send(&line).unwrap();
        }
    });
    println!("{all} allocations for 1000 datagrams");
    assert!(all < 500, "{all}");
    // What passes through a device, 25 connections in each packet, which says
    // now and then what is in them.
    let (template, records) = connections();
    let all = fewest(|| {
        for n in 0..500 {
            if n % 20 == 0 {
                udp.send_to(&template, &netflow).unwrap();
            }
            udp.send_to(&records, &netflow).unwrap();
        }
    });
    println!("{all} allocations for 500 packets with 25 connections each");
    // A buffer that grew large for what waited is not kept.
    assert!(all < 500 * 25 / 10, "{all}");
    // A message of a container in two pieces, and packed. Unpacking makes a
    // few tables for each, whatever is in it.
    let pieces = pieces(&gelf());
    let all = fewest(|| {
        for _ in 0..500 {
            for piece in &pieces {
                udp.send(piece).unwrap();
            }
        }
    });
    println!("{all} allocations for 500 messages in two pieces");
    assert!(all < 500, "{all}");
    let mut packed = Vec::new();
    gzip(&mut Deflater::new(), &gelf(), &mut packed);
    let all = fewest(|| {
        for _ in 0..500 {
            udp.send(&packed).unwrap();
        }
    });
    println!("{all} allocations for 500 messages that are packed");
    assert!(all < 500 * 12, "{all}");

    stop.shutdown();
    assert!(hub.join().unwrap());
    // All of it was stored: 680 pushes, what programs sent, and what came
    // over TCP of the lines.
    let pushed = 600 * 500 + 40 * 8 + 40 * 500 + SENT * (400 + 5 + 400);
    let stats = Talus::open(dir.join("events"));
    let stats = stats.unwrap().stats();
    let of_device = stats.memory_rows + stats.file_rows - pushed;
    let sent = WRITES * RUNS * (40 + 2 + 40);
    assert!(of_device > sent, "{of_device} of {sent}");
    println!("{of_device} lines of devices");
    let _ = std::fs::remove_dir_all(&dir);
}
