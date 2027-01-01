// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is on this host: packages, ports, processes, accounts, the system and
//! its network, for the hub's inventory (ADR 0020).
//!
//! Once a minute the agent asks the kernel who listens, and looks whether the
//! files have changed in which accounts and packages are kept. That costs less
//! than half a millisecond. All of it is read once an hour, when the agent
//! starts and when somebody asks for it. A part is sent only if it is not what
//! the hub has already, so a host on which nothing changes sends nothing but
//! its processes, once an hour.

mod accounts;
mod body;
mod network;
mod packages;
mod ports;
mod processes;
mod read;
mod system;
mod teller;
#[cfg(test)]
mod tests;

use std::hash::{DefaultHasher, Hasher as _};
use std::io;
use std::path::{Path, PathBuf};

use accounts::Names;
use body::Body;
use ports::Ports;
use read::{Reader, Stamp};
pub use teller::run;

use crate::say;

// Field numbers in `Inventory`.
const SYSTEM: u32 = 3;
const NETWORK: u32 = 4;
const PACKAGES: u32 = 5;
const PORTS: u32 = 6;
const PROCESSES: u32 = 7;
const ACCOUNTS: u32 = 8;

/// A part of the inventory, numbered as in `InventoryPart`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Part {
    /// The system and the machine.
    System = 1,
    /// Its network.
    Network,
    /// What is installed.
    Packages,
    /// Who listens.
    Ports,
    /// What runs.
    Processes,
    /// Who can sign in.
    Accounts,
}

const PARTS: usize = 6;

impl Part {
    fn at(self) -> usize {
        self as usize - 1
    }

    /// What it is called in a sentence.
    fn word(self) -> &'static str {
        match self {
            Part::System => "system",
            Part::Network => "network",
            Part::Packages => "packages",
            Part::Ports => "open ports",
            Part::Processes => "processes",
            Part::Accounts => "accounts",
        }
    }
}

/// A part that the hub does not have like this.
#[derive(Debug)]
pub struct Found {
    /// Which.
    pub part: Part,
    /// `Inventory` as protobuf.
    pub bytes: Vec<u8>,
    /// Stands for those bytes.
    sum: u64,
}

/// The files in which accounts are kept.
const ACCOUNT_FILES: [&str; 3] = ["etc/passwd", "etc/group", "etc/shadow"];

/// Looks at this host, and knows what the hub has of it.
#[derive(Debug)]
pub struct Look {
    root: PathBuf,
    reader: Reader,
    body: Body,
    names: Names,
    ports: Ports,
    /// What stands for what the hub has of each part.
    has: [Option<u64>; PARTS],
    accounts: Option<[Stamp; 3]>,
    packages: Option<[Stamp; 6]>,
    /// What could not be read the last time.
    failing: [bool; PARTS],
}

impl Look {
    /// At the host whose files are below `root`.
    #[must_use]
    pub fn new(root: &Path) -> Look {
        Look {
            root: root.to_owned(),
            reader: Reader::default(),
            body: Body::default(),
            names: Names::default(),
            ports: Ports::default(),
            has: [None; PARTS],
            accounts: None,
            packages: None,
            failing: [false; PARTS],
        }
    }

    /// Looks at what may have changed, or with `all` at everything, and gives
    /// `each` part of which the hub has something else.
    pub fn look(&mut self, all: bool, mut each: impl FnMut(Found)) {
        // Who owns a port or a process is told by name.
        let stamps = ACCOUNT_FILES.map(|f| Stamp::of(&self.root.join(f)));
        let accounts = all || self.accounts != Some(stamps) || !self.knows(Part::Accounts);
        if accounts {
            self.names.read(&self.root, &mut self.reader);
            self.body.clear();
            let read = accounts::write(&self.root, &mut self.reader, &mut self.body);
            if self.works(Part::Accounts, &read) {
                self.accounts = Some(stamps);
                self.found(Part::Accounts, &mut each);
            }
        }
        let stamps = packages::stamp(&self.root);
        if all || self.packages != Some(stamps) || !self.knows(Part::Packages) {
            self.body.clear();
            let read = packages::write(&self.root, &mut self.reader, &mut self.body);
            if self.works(Part::Packages, &read) {
                self.packages = Some(stamps);
                self.found(Part::Packages, &mut each);
            }
        }
        self.body.clear();
        let fresh = all || accounts || !self.knows(Part::Ports);
        let Look {
            root,
            names,
            reader,
            body,
            ..
        } = self;
        if self.ports.write(root, names, fresh, reader, body) {
            self.found(Part::Ports, &mut each);
        }
        if !all {
            return;
        }
        self.body.clear();
        system::write(&self.root, &mut self.reader, &mut self.body);
        self.found(Part::System, &mut each);
        self.body.clear();
        network::write(&self.root, &mut self.reader, &mut self.body);
        self.found(Part::Network, &mut each);
        self.body.clear();
        processes::write(&self.root, &self.names, &mut self.reader, &mut self.body);
        self.found(Part::Processes, &mut each);
        // Of a large host these are large, and not needed for an hour.
        self.body = Body::default();
    }

    /// The hub has taken `found`.
    pub fn took(&mut self, found: &Found) {
        if let Some(h) = self.has.get_mut(found.part.at()) {
            *h = Some(found.sum);
        }
    }

    /// The hub has nothing of this host, or is to have all of it again.
    pub fn forget(&mut self) {
        self.has = [None; PARTS];
    }

    /// Whether `part` could be `read`. Says so once if not.
    fn works(&mut self, part: Part, read: &io::Result<()>) -> bool {
        let failing = self.failing.get_mut(part.at());
        let before = failing.map(|f| std::mem::replace(f, read.is_err()));
        if let (Err(e), Some(false)) = (read, before) {
            say!(
                "cannot read the {} of this host: {e}; trying again",
                part.word()
            );
        }
        read.is_ok()
    }

    fn knows(&self, part: Part) -> bool {
        self.has.get(part.at()).is_some_and(Option::is_some)
    }

    /// Gives what was written to `each` if it is not what the hub has.
    fn found(&mut self, part: Part, each: &mut impl FnMut(Found)) {
        let bytes = self.body.done();
        let mut hasher = DefaultHasher::new();
        hasher.write(bytes);
        let sum = hasher.finish();
        if let Some(has) = self.has.get_mut(part.at())
            && *has != Some(sum)
        {
            // Until it is taken nobody knows what the hub has, so it is looked
            // at again.
            *has = None;
            let bytes = bytes.to_vec();
            each(Found { part, bytes, sum });
        }
    }
}
