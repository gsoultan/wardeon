// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sends the log of a made-up firewall, to see how fast a hub takes it. The
//! console says how many lines came and how many were lost.
//!
//! ```text
//! WARDEON_HUB_SYSLOG=127.0.0.1:5514 cargo run --release -p wardeon-hub &
//! cargo run --release -p wardeon-hub --example syslog -- udp 127.0.0.1:5514 1000000 20000
//! ```
//!
//! The last number is how many lines a second; without it, as many as go.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufWriter, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// Sends one line.
type Send = Box<dyn FnMut(&[u8])>;

/// Lines between two looks at the clock.
const BURST: u64 = 20;

fn main() {
    let mut args = std::env::args().skip(1);
    let over = args.next().expect("udp or tcp");
    let to = args.next().expect("where the hub listens");
    let lines: u64 = args.next().expect("how many lines").parse().unwrap();
    let rate: Option<f64> = args.next().map(|n| n.parse().unwrap());
    let mut send: Send = if over == "udp" {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.connect(&to).unwrap();
        Box::new(move |line| {
            s.send(line).unwrap();
        })
    } else {
        let mut s = BufWriter::with_capacity(16 * 1024, TcpStream::connect(&to).unwrap());
        Box::new(move |line| {
            s.write_all(line).unwrap();
            s.write_all(b"\n").unwrap();
        })
    };
    let (start, mut line, mut bytes) = (Instant::now(), Vec::new(), 0);
    for n in 0..lines {
        if n.is_multiple_of(BURST)
            && let Some(rate) = rate
        {
            let due = Duration::from_secs_f64(n as f64 / rate);
            std::thread::sleep(due.saturating_sub(start.elapsed()));
        }
        line.clear();
        let denied = n.is_multiple_of(4);
        write!(
            line,
            "<190>date=2027-01-01 time=10:11:12 devname=\"fw\" devid=\"FG100F\" \
             logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" \
             vd=\"root\" srcip=10.1.{}.{} srcport={} srcintf=\"lan\" dstip=203.0.113.{} \
             dstport=443 dstintf=\"wan1\" sessionid={n} proto=6 action=\"{}\" policyid=7 \
             service=\"HTTPS\" duration=12 sentbyte=4521 rcvdbyte=88123",
            n / 251 % 64,
            n % 251,
            1024 + n % 60_000,
            n % 97,
            if denied { "deny" } else { "close" },
        )
        .unwrap();
        bytes += line.len() as u64;
        send(&line);
    }
    drop(send);
    let took = start.elapsed().as_secs_f64();
    println!(
        "{lines} lines of {} bytes in {took:.2} s, {:.0} a second",
        bytes / lines.max(1),
        lines as f64 / took
    );
}
