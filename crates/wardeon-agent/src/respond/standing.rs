// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is in force on this host, in a file of root's.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::os;

const FILE: &str = "standing";
/// Held by the one that reads and changes it.
const LOCK: &str = "lock";
const HEAD: &str = "wardeon-standing 1";

/// The most there may be.
pub const MAX: usize = 2000;
const MAX_FILE_BYTES: u64 = 1 << 20;

/// How long it is remembered that a process was stopped, in seconds: until
/// the hub has heard of it.
pub const KNOWN: u64 = 24 * 3600;

/// Something that was done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stand {
    /// The hub's number for it.
    pub id: u64,
    /// When it ends, in nanoseconds since 1970.
    pub until: i64,
    /// What it is.
    pub way: Way,
}

/// What is done to whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    /// Nothing comes from this address, and nothing goes there.
    Blocked(IpAddr),
    /// But for these addresses and ports of the hub.
    Alone(Vec<(IpAddr, u16)>),
    /// Nobody can sign in to an account.
    Locked {
        /// What it is called.
        name: String,
        /// How it was before, in one word of the system's.
        was: String,
    },
    /// A process was ended.
    Stopped,
}

impl Way {
    /// Whether the kernel holds back what is sent.
    pub fn is_wall(&self) -> bool {
        matches!(self, Way::Blocked(_) | Way::Alone(_))
    }

    /// It in words; `None` if it is nothing that lasts.
    pub fn say(&self) -> Option<String> {
        match self {
            Way::Blocked(ip) => Some(format!("{ip} is blocked")),
            Way::Alone(_) => Some("this host is cut off from all but the hub".into()),
            Way::Locked { name, .. } => Some(format!("nobody can sign in as {name}")),
            Way::Stopped => None,
        }
    }

    fn write(&self, to: &mut String) {
        let _ = match self {
            Way::Blocked(ip) => write!(to, "blocked {ip}"),
            Way::Alone(hub) => {
                to.push_str("alone");
                hub.iter()
                    .try_for_each(|(ip, port)| write!(to, " {}", SocketAddr::new(*ip, *port)))
            }
            Way::Locked { name, was } => write!(to, "locked {was} {name}"),
            Way::Stopped => write!(to, "stopped"),
        };
    }

    fn read(text: &str) -> Option<Way> {
        let (word, rest) = text.split_once(' ').unwrap_or((text, ""));
        match word {
            "blocked" => rest.parse().ok().map(Way::Blocked),
            "alone" => {
                let hub = rest.split(' ').map(|a| a.parse::<SocketAddr>().ok());
                let hub = hub.map(|a| a.map(|a| (a.ip(), a.port())));
                hub.collect::<Option<Vec<_>>>().map(Way::Alone)
            }
            "locked" => {
                let (was, name) = rest.split_once(' ')?;
                Some(Way::Locked {
                    name: name.to_owned(),
                    was: was.to_owned(),
                })
            }
            "stopped" => Some(Way::Stopped),
            _ => None,
        }
    }
}

/// What is held back at a moment.
#[derive(Debug, Default)]
pub struct Wall {
    /// Whom nothing comes from or goes to, and until when.
    pub blocked: BTreeMap<IpAddr, i64>,
    /// Until when this host is cut off, and from all but whom.
    pub alone: Option<(i64, Vec<(IpAddr, u16)>)>,
}

impl Wall {
    /// What `all` comes to at `now`. Of what is there twice, the last end.
    pub fn of(all: &[Stand], now: i64) -> Wall {
        let mut wall = Wall::default();
        for s in all.iter().filter(|s| s.until > now) {
            match &s.way {
                Way::Blocked(ip) => {
                    let until = wall.blocked.entry(*ip).or_default();
                    *until = s.until.max(*until);
                }
                Way::Alone(hub) => {
                    let (until, hubs) = wall.alone.get_or_insert_default();
                    *until = s.until.max(*until);
                    for h in hub {
                        if !hubs.contains(h) {
                            hubs.push(*h);
                        }
                    }
                }
                Way::Locked { .. } | Way::Stopped => {}
            }
        }
        wall
    }
}

/// All that is in force. While there is one, no other helper has it.
pub struct Standing {
    dir: PathBuf,
    all: Vec<Stand>,
    _held: File,
}

impl Standing {
    /// Reads it from `dir`, once no other helper is at it.
    ///
    /// # Errors
    /// If it is there and cannot be read.
    pub fn open(dir: &Path) -> io::Result<Standing> {
        // Windows locks nothing for whoever can only add to it.
        let mut open = OpenOptions::new();
        open.create(true).read(true).append(true);
        let held = os::private(&mut open).open(dir.join(LOCK))?;
        held.lock()?;
        let mut text = String::new();
        match File::open(dir.join(FILE)) {
            Ok(f) => {
                f.take(MAX_FILE_BYTES).read_to_string(&mut text)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => text.push_str(HEAD),
            Err(e) => return Err(e),
        }
        let mut lines = text.lines();
        let stand = |line: &str| {
            let mut parts = line.splitn(3, ' ');
            Some(Stand {
                id: parts.next()?.parse().ok()?,
                until: parts.next()?.parse().ok()?,
                way: Way::read(parts.next()?)?,
            })
        };
        let wrong = || io::Error::new(io::ErrorKind::InvalidData, format!("{FILE} is damaged"));
        // Not a line less: what it says would never be undone.
        let all = lines
            .next()
            .filter(|l| *l == HEAD)
            .and_then(|_| lines.map(stand).collect::<Option<Vec<_>>>())
            .ok_or_else(wrong)?;
        Ok(Standing {
            dir: dir.to_owned(),
            all,
            _held: held,
        })
    }

    pub fn list(&self) -> &[Stand] {
        &self.all
    }

    pub fn is_full(&self) -> bool {
        self.all.len() >= MAX
    }

    pub fn add(&mut self, s: Stand) {
        self.all.push(s);
    }

    /// Removes those that `which` is true of.
    pub fn take(&mut self, which: impl Fn(&Stand) -> bool) -> Vec<Stand> {
        self.all.extract_if(.., |s| which(s)).collect()
    }

    /// Writes it, so that after a crash either is there, whole.
    ///
    /// # Errors
    /// If that fails.
    pub fn save(&self) -> io::Result<()> {
        let mut text = format!("{HEAD}\n");
        for s in &self.all {
            let _ = write!(text, "{} {} ", s.id, s.until);
            s.way.write(&mut text);
            text.push('\n');
        }
        let new = self.dir.join(format!("{FILE}.new"));
        let mut file =
            os::private(OpenOptions::new().create(true).write(true).truncate(true)).open(&new)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        os::replace(file, &new, &self.dir.join(FILE))?;
        os::sync_dir(&self.dir)
    }
}
