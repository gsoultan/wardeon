// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Stopping a process, and no other one.

use std::path::Path;
use std::time::{Duration, Instant};

use super::tools::Tools;
use crate::inventory::{Running, running};

/// How far apart two times may be that are of the same beginning. The clock
/// of the host may have been set right in between.
const ABOUT: u64 = 5 * 1_000_000_000;
/// How long it is waited for its end.
const ENDS: Duration = Duration::from_secs(3);

/// Ends the process `pid` if it is called `name` and began at `started`.
///
/// # Errors
/// If it is another one, may not be ended or does not end, in words.
pub fn stop(
    root: &Path,
    tools: &impl Tools,
    pid: u32,
    started: i64,
    name: &str,
) -> Result<(), String> {
    let is = |r: &Running| r.name == name && r.started.abs_diff(started) <= ABOUT;
    let gone = || format!("the process {pid}, {name}, has ended already");
    let found = running(root, pid).filter(is).ok_or_else(gone)?;
    if pid <= 1 {
        return Err("without this process the host does not run".into());
    }
    if found.kernel {
        return Err("it is a part of the kernel".into());
    }
    if found.name == "wardeon-agent" {
        return Err("it is the agent, and nobody could say what came of it".into());
    }
    // Held, it cannot end and leave its number to another one.
    tools.signal(pid, "STOP")?;
    if running(root, pid).filter(is).is_none() {
        tools.signal(pid, "CONT")?;
        return Err(gone());
    }
    tools.signal(pid, "KILL")?;
    let until = Instant::now() + ENDS;
    while running(root, pid).filter(is).is_some_and(|r| !r.dead) {
        if Instant::now() >= until {
            return Err("it was told to end and waits for a disk or a device".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}
