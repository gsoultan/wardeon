// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Time per event, for the built-in rules and with thousands more:
//! `cargo run --release -p wardeon-detect --example speed`.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::time::Instant;

use wardeon_core::{Event, Limits, ecs};
use wardeon_detect::builtin;
use wardeon_detect::decode::decode;
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::{Ruleset, Source};

const LINES: &[(&str, &str)] = &[
    (
        "app",
        "level=info method=GET path=/api/v1/orders/48213 status=200 duration=12.4ms request_id=8f3a77c1 user=4412",
    ),
    (
        "file",
        "Dec 29 12:00:01 web-1 sshd[812]: Failed password for invalid user admin from 203.0.113.7 port 52144 ssh2",
    ),
    (
        "file",
        "198.51.100.4 - - [29/Dec/2026:12:00:01 +0700] \"GET /products?colour=red&size=42 HTTP/1.1\" 200 51234 \"https://example.com/\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\"",
    ),
    (
        "systemd",
        "Started session-4412.scope - Session 4412 of User deploy.",
    ),
    (
        "file",
        "Dec 29 12:00:01 web-1 CRON[4412]: (root) CMD (/usr/lib/apt/apt.systemd.daily install)",
    ),
];

/// `n` rules shaped like Sigma's public ones for commands and web requests.
fn more(n: usize) -> String {
    let mut out = String::new();
    for i in 0..n {
        let _ = write!(
            out,
            "title: Synthetic {i}\nid: s{i}\nlevel: low\nlogsource:\n  product: linux\n  category: process_creation\n\
             detection:\n  image:\n    Image|endswith: ['/tool{i}', '/tool{i}.bin']\n  args:\n    CommandLine|contains|all: ['--flag-{i}', ' -x{i}']\n\
             \x20 any:\n    CommandLine|contains: ['evil-{i}.example', 'drop{i}.sh', '/tmp/.{i}x']\n  filter:\n    user.name: svc{i}\n\
             \x20 condition: (image and args or any) and not filter\n---\n"
        );
    }
    out
}

fn main() {
    let mut events = Vec::new();
    for (source, text) in LINES {
        let mut e = Event::new(1, source, Limits::DEFAULT);
        e.set_message(text);
        e.push_field(ecs::HOST_NAME, "web-1");
        events.push(e);
    }
    const ROUNDS: usize = 200_000;
    let mut e = Event::new(0, "", Limits::DEFAULT);
    let start = Instant::now();
    for _ in 0..ROUNDS {
        for src in &events {
            e.clone_from(src);
            decode(&mut e);
        }
    }
    let each = start.elapsed().as_nanos() as f64 / (ROUNDS * events.len()) as f64;
    println!("copying an event and naming its fields, in all below: {each:.0} ns");
    for extra in [0, 500, 3_000] {
        // Under the size one file may have.
        let files: Vec<String> = (0..extra / 250).map(|_| more(250)).collect();
        let files: Vec<String> = files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                f.replace("id: s", &format!("id: s{i}-"))
                    .replace("tool", &format!("tool{i}-"))
            })
            .collect();
        let mut sources: Vec<Source<'_>> = builtin::sources().collect();
        sources.extend(files.iter().map(|text| Source {
            origin: "synthetic",
            text,
        }));
        let start = Instant::now();
        let set = Ruleset::load(&sources);
        let loaded = start.elapsed();
        let mut scratch = Scratch::new();
        let (mut e, mut hits) = (Event::new(0, "", Limits::DEFAULT), 0);
        let start = Instant::now();
        for _ in 0..ROUNDS {
            for src in &events {
                e.clone_from(src);
                decode(&mut e);
                hits += set.matches(&e, &mut scratch).len();
            }
        }
        let each = start.elapsed().as_nanos() as f64 / (ROUNDS * events.len()) as f64;
        println!(
            "{} rules running of {}: loaded in {loaded:.0?}, {each:.0} ns per event, {hits} matches",
            set.running(),
            set.infos().len(),
        );
    }
}
