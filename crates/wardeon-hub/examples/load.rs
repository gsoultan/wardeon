// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Pours made-up events into a hub and says how fast it took them:
//!
//! ```text
//! export WARDEON_HUB_DATA=/tmp/hub
//! export WARDEON_AGENT_KEY=$(cargo run --release -p wardeon-hub -- agent add web-01)
//! cargo run --release -p wardeon-hub &
//! cargo run --release -p wardeon-hub --example load -- 127.0.0.1:7880 1000000 [per second]
//! ```
//!
//! Instead of a number of events, `15s` goes on for 15 seconds.
//! `packaging/load-test.py` uses it next to a gateway.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use kinetio_http::protobuf::Message as _;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

/// Events in one push, as an agent with much to say sends them.
const BATCH: u64 = 500;

fn main() {
    let mut args = std::env::args().skip(1);
    let addr = args.next().expect("the hub's address");
    let amount = args.next().unwrap_or_else(|| "1000000".to_owned());
    let (most, until) = amount.strip_suffix('s').map_or_else(
        || (amount.parse().unwrap(), Duration::MAX),
        |s| (u64::MAX, Duration::from_secs(s.parse().unwrap())),
    );
    let rate: Option<f64> = args.next().map(|n| n.parse().unwrap());
    let key = std::env::var("WARDEON_AGENT_KEY").expect("WARDEON_AGENT_KEY of the agent web-01");
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_nodelay(true).unwrap();
    let mut b = Batch::new();
    let mut e = Event::new(0, "", Limits::DEFAULT);
    let mut answer = vec![0; 64 * 1024];
    let mut waits = Vec::new();
    let (mut bytes, mut events) = (0, 0);
    let start = Instant::now();
    for n in 0..most / BATCH {
        if start.elapsed() >= until {
            break;
        }
        if let Some(rate) = rate {
            let due = Duration::from_secs_f64((n * BATCH) as f64 / rate);
            std::thread::sleep(due.saturating_sub(start.elapsed()));
        }
        b.clear("web-01");
        for i in n * BATCH..(n + 1) * BATCH {
            fill(&mut e, i);
            bytes += e.message().len();
            b.push(&e);
        }
        let body = b.encode_to_vec();
        let mut req = format!(
            "POST /wardeon.v1.IngestService/Push HTTP/1.1\r\nhost: x\r\n\
             authorization: Bearer {key}\r\ncontent-type: application/proto\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(&body);
        let sent = Instant::now();
        c.write_all(&req).unwrap();
        let got = c.read(&mut answer).unwrap();
        waits.push(sent.elapsed());
        let answer = answer.get(..got).unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(answer)
        );
        events += BATCH;
    }
    let took = start.elapsed();
    waits.sort_unstable();
    let at = |p: usize| {
        waits
            .get((waits.len() * p / 100).min(waits.len() - 1))
            .unwrap()
    };
    println!(
        "{events} events, {} MiB of messages, in {took:.1?}: {:.0} a second; a push of {BATCH} took \
         {:.1?} at the median, {:.1?} at p99, {:.1?} at most",
        bytes >> 20,
        events as f64 / took.as_secs_f64(),
        at(50),
        at(99),
        at(100)
    );
}

/// Event number `i`: four of five are requests, the rest failed logins.
fn fill(e: &mut Event, i: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    // Spread out, so that values differ as they do on a real host.
    let r = i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    let ip = format!("10.{}.{}.{}", r % 8, r / 8 % 256, r / 2048 % 256);
    e.reset(i64::try_from(now.as_nanos()).unwrap(), "nginx");
    if i.is_multiple_of(5) {
        e.reset(e.time_unix_nanos(), "sshd");
        let port = r % 60_000;
        e.set_message(&format!(
            "Failed password for root from {ip} port {port} ssh2"
        ));
    } else {
        let (status, size) = (if r.is_multiple_of(4) { 404 } else { 200 }, r % 9000);
        e.set_message(&format!(
            "{ip} - - [29/Dec/2026:12:00:00 +0000] \"GET /item/{} HTTP/1.1\" {status} {size} \
             \"-\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36\"",
            r % 5000
        ));
    }
}
