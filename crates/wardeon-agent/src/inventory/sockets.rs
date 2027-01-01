// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who listens on this host, as far as two looks can tell.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

/// How long a socket over UDP must be there to be one that somebody listens
/// on. Nothing in it says so, and whoever asks something has one for as long
/// as the answer takes.
const STAYS: Duration = Duration::from_secs(2);

pub const TCP: &str = "tcp";
pub const UDP: &str = "udp";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Socket {
    pub transport: &'static str,
    pub port: u16,
    pub address: IpAddr,
    /// Whose it is: the number of an account on Linux, and of a process on
    /// Windows.
    pub owner: u64,
    /// Tells it from others, before it and beside it.
    pub id: u64,
}

/// Who listens as far as two looks can tell. Over TCP that is who did in
/// either: a service that starts again is gone for a moment, and nobody wants
/// to hear of that. Over UDP it is who did in both, see [`STAYS`].
fn of_both(before: &[Socket], now: &[Socket], all: &mut Vec<Socket>) {
    let was = |s: &&Socket| before.binary_search(s).is_ok();
    let is = |s: &&Socket| now.binary_search(s).is_ok();
    all.clear();
    all.extend(now.iter().filter(|s| s.transport == TCP || was(s)));
    all.extend(before.iter().filter(|s| s.transport == TCP && !is(s)));
    all.sort_unstable();
}

/// What is known of who listens between two looks.
#[derive(Debug, Default)]
pub struct Sockets {
    now: Vec<Socket>,
    before: Vec<Socket>,
    here: Vec<Socket>,
    /// What was told last, which is then told again only if it changed.
    told: Vec<Socket>,
    looked: bool,
}

impl Sockets {
    /// Looks again: `read` puts all there are in place of what it is given.
    /// Gives who listens, if that changed or with `all`.
    ///
    /// # Errors
    /// If they cannot be read. What is missing then is not closed.
    pub fn look(
        &mut self,
        all: bool,
        mut read: impl FnMut(&mut Vec<Socket>) -> io::Result<()>,
    ) -> io::Result<Option<&[Socket]>> {
        if !self.looked {
            self.looked = true;
            if read(&mut self.now).is_err() {
                self.now.clear();
            }
            self.now.sort_unstable();
            std::thread::sleep(STAYS);
        }
        // Into the place of the one before the last.
        if let Err(e) = read(&mut self.before) {
            self.before.clone_from(&self.now);
            return Err(e);
        }
        self.before.sort_unstable();
        std::mem::swap(&mut self.now, &mut self.before);
        of_both(&self.before, &self.now, &mut self.here);
        if !all && self.here == self.told {
            return Ok(None);
        }
        std::mem::swap(&mut self.here, &mut self.told);
        Ok(Some(&self.told))
    }
}
