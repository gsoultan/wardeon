// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The `wardeon-hub` process: settings from the environment, commands, and
//! stopping on a signal. Everything else is the library.

#![forbid(unsafe_code)]

use std::io;
use std::path::Path;
use std::process::ExitCode;

use kinetio::signal::{self, Signal, Signals};
use kinetio_http::Shutdown;
use wardeon_core::service::BAD_SETTINGS;
use wardeon_hub::{HELP, HUB, Settings, serve, update_by_hand};
use wardeon_update::command;

fn main() -> ExitCode {
    let settings = Settings::read(|name| std::env::var(name).ok());
    let wrong = settings.is_err();
    match run(settings) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wardeon-hub: {e}");
            if wrong {
                ExitCode::from(BAD_SETTINGS)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run(settings: io::Result<Settings>) -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => {}
        ["--version"] => {
            println!("wardeon-hub {}", wardeon_core::VERSION);
            return Ok(());
        }
        // Run by the service that installs what the hub fetched, which has to
        // work whatever the settings are.
        ["apply-update"] => {
            let dir = std::env::var_os(command::FOLDER).unwrap_or_default();
            println!("{}", command::apply(HUB, Some(Path::new(&dir)))?);
            return Ok(());
        }
        ["update", "--undo"] => {
            println!("{}", command::apply(HUB, None)?);
            return Ok(());
        }
        ["update"] => {
            println!("{}", update_by_hand(&settings?)?);
            return Ok(());
        }
        ["--help" | "-h" | "help"] => {
            print!("{HELP}");
            return Ok(());
        }
        args => {
            return wardeon_hub::command(
                args,
                &settings?,
                &mut io::stdin().lock(),
                &mut io::stdout().lock(),
                &mut io::stderr().lock(),
            );
        }
    }
    let settings = settings?;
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
