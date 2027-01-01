// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A small website for a gateway to stand in front of, in
//! `packaging/load-test.py`: answers every request with the same 1 KiB.
//!
//! ```text
//! cargo run --release -p wardeon-hub --example site -- 127.0.0.1:9001
//! ```

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

fn main() {
    let addr = std::env::args().nth(1).expect("the address to listen on");
    for c in TcpListener::bind(addr).unwrap().incoming() {
        std::thread::spawn(|| serve(c.unwrap()));
    }
}

/// Answers each request on a connection. None may have a body.
fn serve(mut c: TcpStream) {
    c.set_nodelay(true).unwrap();
    let answer = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 1024\r\n\r\n{}",
        "x".repeat(1024)
    );
    let mut from = BufReader::new(c.try_clone().unwrap());
    let mut line = String::new();
    while from.read_line(&mut line).is_ok_and(|n| n > 0) {
        if line == "\r\n" && c.write_all(answer.as_bytes()).is_err() {
            return;
        }
        line.clear();
    }
}
