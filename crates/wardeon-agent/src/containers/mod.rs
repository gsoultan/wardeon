// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Tells what Docker does on this host (ADR 0036).
//!
//! Whoever may use Docker's socket is root on the host, so the agent, which
//! talks to the network, may not. This runs by itself: it has the socket, no
//! network and nobody who talks to it. It asks Docker what happens, and how a
//! container is set up that begins, and writes that to the journal a line at a
//! time. The agent reads the journal anyway, and loses nothing of it.
//!
//! It asks Docker for three things and has no words for any other.

mod ask;
mod tell;
#[cfg(test)]
mod tests;

use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::path::{Path, PathBuf};

pub use ask::Docker;
pub use tell::Teller;

pub use crate::container_setup::Ask;

/// Where Docker listens.
pub const SOCKET: &str = "/run/docker.sock";
/// The setting for it.
pub const SETTING: &str = "WARDEON_AGENT_CONTAINERS";

/// The longest thing Docker may say of one event. The labels of a container
/// are in it, and whoever makes one chooses them.
const MAX_EVENT_BYTES: usize = 1024 * 1024;
/// What is kept of that room afterwards.
const KEPT_BYTES: usize = 64 * 1024;

/// Where to ask, by what the setting says. `None` if nobody is to.
///
/// # Errors
/// If it makes no sense.
pub fn socket(setting: Option<&str>) -> Result<Option<PathBuf>, String> {
    match setting.map(str::trim) {
        None | Some("" | "on") => Ok(Some(SOCKET.into())),
        Some("off") => Ok(None),
        Some(path) if Path::new(path).is_absolute() => Ok(Some(path.into())),
        Some(other) => Err(format!(
            "must be on, off or the absolute path of Docker's socket, got {other:?}"
        )),
    }
}

/// Writes to `out` what Docker tells until it ends. How far that is stands in
/// the file `seen`, so that what happens while this is not running is told
/// when it is again: Docker keeps the last 256 events for that.
///
/// # Errors
/// When Docker ends, or something cannot be read or written.
pub fn run(docker: &Docker, seen: Option<&Path>, out: &mut impl Write) -> io::Result<()> {
    let told = seen.and_then(|f| std::fs::read_to_string(f).ok());
    // Without one it is told all that Docker still knows: those that began
    // with the host did so before this.
    let mut last: i64 = told.and_then(|t| t.trim().parse().ok()).unwrap_or(1);
    let mut events = BufReader::new(docker.events(last)?);
    let mut teller = Teller::default();
    let mut line = Vec::new();
    while let Some(whole) = next(&mut events, &mut line)? {
        let said = match std::str::from_utf8(&line) {
            Ok(text) if whole => teller.tell(text, last, docker),
            _ => teller.unread(),
        };
        if let Some(said) = said {
            out.write_all(said.as_bytes())?;
            out.flush()?;
        }
        if teller.time() > last {
            last = teller.time();
            // Only what could happen twice depends on it.
            if let Some(Err(e)) = seen.map(|f| std::fs::write(f, last.to_string())) {
                eprintln!("wardeon-agent: cannot say how far Docker's events were read: {e}");
            }
        }
        line.shrink_to(KEPT_BYTES);
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "Docker has stopped telling what it does",
    ))
}

/// Reads the next line into `line`, and says whether it is all there. `None`
/// at the end.
fn next(from: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Option<bool>> {
    line.clear();
    let most = MAX_EVENT_BYTES as u64;
    if from.by_ref().take(most).read_until(b'\n', line)? == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        return Ok(Some(true));
    }
    // The rest of one that is too long, or the last one without an end.
    loop {
        let some = from.fill_buf()?;
        let end = some.iter().position(|b| *b == b'\n');
        let n = end.map_or(some.len(), |at| at + 1);
        from.consume(n);
        if end.is_some() || n == 0 {
            return Ok(Some(false));
        }
    }
}
