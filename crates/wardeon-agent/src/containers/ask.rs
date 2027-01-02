// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Asks Docker.
//!
//! This speaks HTTP 1.0, in which an answer ends where the connection does and
//! comes as it is. That leaves so little of HTTP that no library is needed,
//! and nothing that runs while nobody asks.

use std::io::{self, BufRead, BufReader, Read, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use crate::container_setup::Ask;

/// How long Docker may take to answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// The most lines before an answer, and the longest of them.
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: u64 = 8 * 1024;
/// The longest answer about one container.
const MAX_ANSWER_BYTES: u64 = 4 * 1024 * 1024;
/// How much of its reason is repeated when it refuses.
const MAX_REASON_BYTES: u64 = 300;

/// Docker on this host.
#[derive(Debug)]
pub struct Docker {
    socket: PathBuf,
    patience: Duration,
}

impl Docker {
    /// The one that listens at `socket`.
    #[must_use]
    pub fn new(socket: PathBuf) -> Docker {
        let patience = PATIENCE;
        Docker { socket, patience }
    }

    /// The same, for which is waited as long as `patience`.
    #[cfg(test)]
    pub fn patient(self, patience: Duration) -> Docker {
        Docker { patience, ..self }
    }

    /// What happens from `since` on, in nanoseconds since 1970, a line each.
    ///
    /// # Errors
    /// If Docker is not there or refuses.
    pub fn events(&self, since: i64) -> io::Result<BufReader<UnixStream>> {
        let (s, n) = (
            since.div_euclid(1_000_000_000),
            since.rem_euclid(1_000_000_000),
        );
        let from = self.get(&format!("/events?since={s}.{n:09}"))?;
        // Nothing may happen for days. The socket ends with Docker.
        from.get_ref().set_read_timeout(None)?;
        Ok(from)
    }

    fn get(&self, what: &str) -> io::Result<BufReader<UnixStream>> {
        let named = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("Docker at {}: {e}", self.socket.display()),
            )
        };
        let mut to = UnixStream::connect(&self.socket).map_err(named)?;
        to.set_read_timeout(Some(self.patience))?;
        to.set_write_timeout(Some(self.patience))?;
        to.write_all(format!("GET {what} HTTP/1.0\r\n\r\n").as_bytes())
            .map_err(named)?;
        let mut from = BufReader::new(to);
        let status = header(&mut from).map_err(named)?;
        let mut left = MAX_HEADERS;
        while !header(&mut from).map_err(named)?.is_empty() {
            left = left
                .checked_sub(1)
                .ok_or_else(|| named(io::Error::other("no end to its headers")))?;
        }
        if status.split(' ').nth(1) == Some("200") {
            return Ok(from);
        }
        let mut why = Vec::new();
        from.take(MAX_REASON_BYTES).read_to_end(&mut why)?;
        let why = String::from_utf8_lossy(&why);
        Err(named(io::Error::other(format!("{status}: {}", why.trim()))))
    }
}

impl Ask for Docker {
    fn ask(&self, what: &str) -> Option<String> {
        let mut text = String::new();
        let from = self.get(what).ok()?;
        from.take(MAX_ANSWER_BYTES).read_to_string(&mut text).ok()?;
        Some(text)
    }
}

/// One line of what comes before an answer, without its end.
fn header(from: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    from.by_ref().take(MAX_HEADER_BYTES).read_line(&mut line)?;
    if line.ends_with('\n') {
        line.truncate(line.trim_end().len());
        return Ok(line);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "what it says is not HTTP",
    ))
}
