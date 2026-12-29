// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The `wardeon-hub` process: settings from the environment, and stopping
//! on a signal. Everything else is the library.

#![forbid(unsafe_code)]

use std::io;

use kinetio::signal::{self, Signal, Signals};
use kinetio_http::Shutdown;
use wardeon_hub::{Settings, serve};

fn main() -> io::Result<()> {
    if std::env::args().any(|a| a == "--version") {
        println!("wardeon-hub {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let settings = Settings::read(|name| std::env::var(name).ok())?;
    // Blocked before any other thread starts, so a stop signal reaches the
    // listener below and not a worker that ignores it.
    signal::block(&[Signal::Interrupt, Signal::Terminate])?;
    let shutdown = Shutdown::new();
    let stop = shutdown.clone();
    std::thread::Builder::new()
        .name("wardeon-signals".into())
        .spawn(move || {
            let got = kinetio::try_block_on(async {
                Signals::new(&[Signal::Interrupt, Signal::Terminate])?
                    .recv()
                    .await
            });
            eprintln!("wardeon-hub stopping on {got:?}");
            stop.shutdown();
        })?;
    serve(settings, shutdown)
}
