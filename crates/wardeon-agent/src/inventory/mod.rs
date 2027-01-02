// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is on this host: packages, ports, processes, accounts, containers, the
//! system and its network, for the hub's inventory (ADR 0020).
//!
//! Once a minute the agent asks the kernel who listens, and looks whether the
//! files have changed in which accounts and packages are kept. That costs less
//! than half a millisecond. All of it is read once an hour, when the agent
//! starts and when somebody asks for it. A part is sent only if it is not what
//! the hub has already, so a host on which nothing changes sends nothing but
//! its processes, once an hour.

mod body;
mod command;
mod containers;
#[cfg(unix)]
mod linux;
mod setting;
mod sockets;
mod teller;
#[cfg(windows)]
mod windows;

use std::hash::{DefaultHasher, Hasher as _};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

use body::Body;
use containers::Containers;
#[cfg(unix)]
pub use linux::{Host, Running, around, running};
pub use teller::run;
#[cfg(windows)]
pub use windows::{Host, around};

use crate::say;

/// The addresses that something has to get through to or this host is lost.
#[derive(Clone, Debug, Default)]
pub struct Around {
    /// Those of this host.
    pub own: Vec<IpAddr>,
    /// Where it sends what is for other networks.
    pub gateways: Vec<IpAddr>,
    /// Whom it asks for names.
    pub resolvers: Vec<IpAddr>,
}

// Field numbers in `Inventory`.
const SYSTEM: u32 = 3;
const NETWORK: u32 = 4;
const PACKAGES: u32 = 5;
const PORTS: u32 = 6;
const PROCESSES: u32 = 7;
const ACCOUNTS: u32 = 8;
const CONTAINERS: u32 = 10;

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
    /// How it is set up.
    Settings,
    /// The containers of Docker.
    Containers,
}

const PARTS: usize = 8;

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
            Part::Settings => "settings",
            Part::Containers => "containers",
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

/// What is looked at every time.
const OFTEN: [Part; 5] = [
    Part::Accounts,
    Part::Packages,
    Part::Ports,
    Part::Settings,
    Part::Containers,
];
/// What only is when everything is.
const SELDOM: [Part; 3] = [Part::System, Part::Network, Part::Processes];

/// What is known of this host without looking at it.
#[derive(Clone, Debug)]
pub struct Known {
    /// Whether its files are watched, which is told beside how it is set up.
    pub integrity: bool,
    /// The folder in which Docker keeps its containers, if it is there.
    pub containers: PathBuf,
}

/// Looks at this host, and knows what the hub has of it.
#[derive(Debug)]
pub struct Look {
    host: Host,
    integrity: bool,
    containers: Containers,
    body: Body,
    /// What stands for what the hub has of each part.
    has: [Option<u64>; PARTS],
    /// What could not be read the last time.
    failing: [bool; PARTS],
}

impl Look {
    /// At `host`, of which so much is `known`.
    #[must_use]
    pub fn new(host: Host, known: Known) -> Look {
        Look {
            host,
            integrity: known.integrity,
            containers: Containers::new(known.containers),
            body: Body::default(),
            has: [None; PARTS],
            failing: [false; PARTS],
        }
    }

    /// Looks at what may have changed, or with `all` at everything, and gives
    /// `each` part of which the hub has something else.
    pub fn look(&mut self, all: bool, mut each: impl FnMut(Found)) {
        let seldom: &[Part] = if all { &SELDOM } else { &[] };
        for part in OFTEN.iter().chain(seldom) {
            self.one(*part, all, &mut each);
        }
        if all {
            // Of a large host these are large, and not needed for an hour.
            self.body = Body::default();
        }
    }

    fn one(&mut self, part: Part, all: bool, each: &mut impl FnMut(Found)) {
        let again = all || !self.knows(part);
        self.body.clear();
        if part == Part::Settings {
            let setting = setting::Setting {
                name: "wardeon.integrity",
                value: if self.integrity { b"on" } else { b"off" },
                ..setting::Setting::default()
            };
            setting.tell(&mut self.body);
        }
        let read = match part {
            // Docker keeps them the same way everywhere.
            Part::Containers => self.containers.write(again, &mut self.body),
            _ => self.host.write(part, again, &mut self.body),
        };
        if self.works(part, read.as_ref().err()) && read.is_ok_and(|wrote| wrote) {
            self.found(part, each);
        }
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

    /// Whether `part` could be read. Says so once if not, and why.
    fn works(&mut self, part: Part, wrong: Option<&io::Error>) -> bool {
        let failing = self.failing.get_mut(part.at());
        let before = failing.map(|f| std::mem::replace(f, wrong.is_some()));
        if let (Some(e), Some(false)) = (wrong, before) {
            say!(
                "cannot read the {} of this host: {e}; trying again",
                part.word()
            );
        }
        wrong.is_none()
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

/// `text`, unless it is what makers leave there who have nothing to say.
fn said(text: &[u8]) -> &[u8] {
    const NOTHING: &[&[u8]] = &[
        b"to be filled by o.e.m.",
        b"system manufacturer",
        b"system product name",
        b"system serial number",
        b"default string",
        b"not specified",
        b"none",
        b"0",
    ];
    if NOTHING.iter().any(|n| n.eq_ignore_ascii_case(text)) {
        return b"";
    }
    text
}
