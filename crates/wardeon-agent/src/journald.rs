// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The thread that runs `journalctl` and feeds the pending batch.

use std::io::{self, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use wardeon_agent::journal::Reader;
use wardeon_agent::say;

use crate::Shared;
use crate::config::Config;

/// Starts a thread that reads the journal from after `cursor` (or from now,
/// with none) into the pending batch, until the agent stops. `journalctl`
/// is started again if it exits, from the last entry read.
///
/// # Errors
/// If the thread cannot be started.
pub fn spawn(shared: Arc<Shared>, config: &Config, cursor: Option<&str>) -> io::Result<()> {
    let mut cursor = cursor.unwrap_or_default().to_owned();
    let (name, max) = (config.name.clone(), config.max_line);
    std::thread::Builder::new()
        .name("wardeon-journal".into())
        .spawn(move || {
            let mut warned = false;
            while !shared.stop.load(Ordering::Acquire) {
                if let Err(e) = follow(&shared, &name, max, &mut cursor)
                    && !warned
                {
                    say!("reading the journal failed ({e}); trying again");
                    warned = true;
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        })?;
    Ok(())
}

/// Runs one `journalctl` until it exits or the agent stops.
fn follow(shared: &Shared, host: &str, max: usize, cursor: &mut String) -> io::Result<()> {
    let mut cmd = Command::new("journalctl");
    cmd.args(["--follow", "--output=export", "--no-pager", "--quiet"]);
    if cursor.is_empty() {
        cmd.arg("--lines=0");
    } else {
        cmd.arg(format!("--after-cursor={cursor}"));
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let Some(out) = child.stdout.take() else {
        let _ = child.kill();
        return Err(io::Error::other("journalctl has no output"));
    };
    let mut reader = Reader::new(
        BufReader::with_capacity(64 * 1024, out),
        max,
        wardeon_core::Limits::DEFAULT,
    );
    let result = (|| {
        while let Some((event, at)) = reader.next_entry()? {
            // While this waits for room, journalctl does for its pipe.
            let pushed = shared.push(host, event, |p| {
                p.cursor.clear();
                p.cursor.push_str(at);
            });
            if !pushed {
                return Ok(());
            }
            cursor.clear();
            cursor.push_str(at);
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}
