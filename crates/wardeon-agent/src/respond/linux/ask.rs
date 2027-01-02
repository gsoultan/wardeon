// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's end of the line to its helper.

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::respond::{Answer, Ask, Asks};

/// Where systemd listens for it and starts the helper.
pub const SOCKET: &str = "/run/wardeon-respond.sock";

/// A little longer than systemd lets the helper live.
const HELPS: Duration = Duration::from_secs(65);
/// More than all it says.
const MAX_ANSWER_BYTES: u64 = 256 * 1024;

/// The helper that systemd starts for whoever connects to `socket`.
#[must_use]
pub fn at(socket: PathBuf) -> Asks {
    Arc::new(move |what| {
        ask(&socket, what).map_err(|e| {
            let see = "see systemctl status wardeon-agent-respond.socket";
            io::Error::new(e.kind(), format!("{e}; {see}"))
        })
    })
}

/// Asks the helper at `socket`. Waits for it.
///
/// # Errors
/// If it is not there or says nothing that makes sense.
fn ask(socket: &Path, ask: &Ask) -> io::Result<Answer> {
    let mut to = UnixStream::connect(socket)?;
    to.set_read_timeout(Some(HELPS))?;
    to.set_write_timeout(Some(HELPS))?;
    to.write_all(format!("{ask}\n").as_bytes())?;
    let mut text = String::new();
    to.take(MAX_ANSWER_BYTES).read_to_string(&mut text)?;
    Answer::parse(&text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "it ended without an answer; see journalctl -t wardeon-agent",
        )
    })
}
