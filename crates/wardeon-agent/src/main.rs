// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Wardeon agent.
//!
//! Today it starts, reports its version and waits for a stop signal; log
//! collection, file integrity and inventory follow ADR 0001's phases. It
//! runs on one kinetio core, the budget every later part has to fit in.

#![forbid(unsafe_code)]

use std::io;

use kinetio::signal::{self, Signal, Signals};

fn main() -> io::Result<()> {
    if std::env::args().any(|a| a == "--version") {
        println!("wardeon-agent {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // Blocked before any other thread starts, so the signal reaches the
    // runtime's listener and not a thread that ignores it.
    signal::block(&[Signal::Interrupt, Signal::Terminate])?;
    eprintln!("wardeon-agent {} started", env!("CARGO_PKG_VERSION"));
    let stopped = kinetio::try_block_on(async {
        let mut signals = Signals::new(&[Signal::Interrupt, Signal::Terminate])?;
        signals.recv().await
    })??;
    eprintln!("wardeon-agent stopping on {stopped:?}");
    Ok(())
}
