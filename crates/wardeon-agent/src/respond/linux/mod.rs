// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The helper: what acts on a host with Linux, as root.
//!
//! systemd starts one for each request and connects it with the agent. It
//! lives for a moment, so nothing that runs all the time has these rights.
//!
//! A block and a cut end by themselves in the kernel, whatever happens to
//! Wardeon. The end of a lock is noticed the next time a helper runs; the
//! agent sees to that.

mod account;
mod ask;
mod process;
#[cfg(test)]
mod tests;
mod tools;
mod wall;

use std::io::{self, BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

use super::helper::{Helper, Host, Rules};
use super::standing::Stand;
use super::{Answer, Ask, Kind, MAX_LINE_BYTES};
use crate::inventory::{Around, around};
pub use ask::{SOCKET, at};
pub use tools::{System, Tools};

/// A host with Linux.
#[derive(Debug)]
pub struct Linux<T> {
    root: PathBuf,
    tools: T,
}

impl<T: Tools> Linux<T> {
    /// The one whose files are below `root`.
    pub fn new(root: &Path, tools: T) -> Linux<T> {
        let root = root.to_owned();
        Linux { root, tools }
    }
}

impl<T: Tools> Host for Linux<T> {
    fn lacks(&self, kind: Kind) -> Option<&'static str> {
        self.tools.lacks(kind)
    }

    fn around(&self) -> Around {
        around(&self.root)
    }

    fn wall(&self, all: &[Stand], rules: &Rules, now: i64) -> Result<(), String> {
        self.tools
            .wall(&wall::script(all, rules, &self.around(), now))
    }

    fn stop(&self, pid: u32, started: i64, name: &str) -> Result<(), String> {
        process::stop(&self.root, &self.tools, pid, started, name)
    }

    fn may_lock(&self, name: &str) -> Result<(String, String), String> {
        account::may_lock(&self.root, name).map(|was| (name.to_owned(), was))
    }

    fn lock(&self, name: &str) -> Result<(), String> {
        account::lock(&self.tools, name)
    }

    fn open(&self, name: &str, was: &str) -> Result<(), String> {
        account::open(&self.root, &self.tools, name, was)
    }
}

/// Does what is asked for on the other end of the line that began this
/// program.
///
/// # Errors
/// If nothing can be read or written there.
pub fn serve<H: Host>(helper: &Helper<H>, now: i64) -> io::Result<()> {
    let mut line = String::new();
    let most = u64::try_from(MAX_LINE_BYTES).unwrap_or(0);
    io::stdin().lock().take(most).read_line(&mut line)?;
    let answer = match line.strip_suffix('\n').and_then(Ask::parse) {
        Some(ask) => helper.answer(&ask, now),
        None => Answer {
            problem: Some("this is nothing the helper knows".into()),
            ..Answer::default()
        },
    };
    io::stdout().lock().write_all(answer.to_string().as_bytes())
}
