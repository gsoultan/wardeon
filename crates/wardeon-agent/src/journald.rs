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

use crate::config::Config;
use crate::{MAX_BATCH_BYTES, Shared, lock};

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
            let mut p = lock(&shared.pending);
            // Wait for room rather than drop: journalctl blocks on its pipe
            // meanwhile and the journal itself holds the entries.
            while p.batch.encoded_len() >= MAX_BATCH_BYTES && !shared.stop.load(Ordering::Acquire) {
                p = shared
                    .room
                    .wait(p)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if shared.stop.load(Ordering::Acquire) {
                return Ok(());
            }
            if p.batch.is_empty() {
                p.batch.clear(host);
            }
            p.batch.push(event);
            p.cursor.clear();
            p.cursor.push_str(at);
            drop(p);
            let _ = shared.wake.try_send(());
            cursor.clear();
            cursor.push_str(at);
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}
