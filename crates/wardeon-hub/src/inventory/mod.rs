// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is on each host: a file for each part of each, as the agent told it
//! last (ADR 0020).
//!
//! They are read when somebody asks and not kept in memory, where a hundred
//! hosts would take more than all the rest of the hub. Only which hosts there
//! are is known without looking.

mod change;
mod item;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use kinetio_http::protobuf::Message;
use wardeon_core::wire::Batch;

use crate::accounts::replace;
use crate::configuration::Configuration;
use crate::proto::wardeon::v1::{
    Container, Inventory, InventoryItem, InventoryList, InventoryPart, LocalAccount, Network,
    Package, Port, Process, Setting, System,
};
use item::Item;
pub use item::within;

/// The folder they are in, below the hub's own.
const FOLDER: &str = "inventory";
/// What each file's name ends with, so that an agent called `..` has one too.
const END: &str = ".pb";
/// A file of the hub's own is never larger than the message it was made of.
const MAX_FILE_BYTES: u64 = 4 << 20;
/// Parts taken at once. Each may be ten thousand packages, twice: as they are
/// and as they were.
const AT_ONCE: usize = 2;

/// The parts, and the folder of each.
const PARTS: [(InventoryPart, &str); 8] = [
    (InventoryPart::System, "system"),
    (InventoryPart::Network, "network"),
    (InventoryPart::Packages, "packages"),
    (InventoryPart::Ports, "ports"),
    (InventoryPart::Processes, "processes"),
    (InventoryPart::Accounts, "accounts"),
    (InventoryPart::Settings, "settings"),
    (InventoryPart::Containers, "containers"),
];

#[derive(Default)]
struct State {
    /// The hosts there is a system of.
    hosts: HashSet<String>,
    /// Those somebody wants to know all of again.
    asked: HashSet<String>,
    /// What is being taken.
    busy: Vec<(String, InventoryPart)>,
}

/// The inventories of all hosts.
pub struct Inventories {
    dir: PathBuf,
    state: Mutex<State>,
}

/// A page of a list.
#[derive(Default)]
pub struct Page {
    pub items: Vec<InventoryItem>,
    pub total: usize,
    /// Whether there was no time to look at every host.
    pub partial: bool,
}

/// What somebody looks for in a list.
pub struct Ask<'a> {
    pub part: InventoryPart,
    /// The hosts to look on.
    pub hosts: &'a [String],
    /// Words that must all be there.
    pub words: &'a [&'a str],
    pub skip: usize,
    pub most: usize,
    /// When to stop looking.
    pub until: Instant,
}

impl Inventories {
    /// Those in `dir`. What is left of hosts that are no agents any more is
    /// deleted.
    ///
    /// # Errors
    /// If the folder cannot be used.
    pub fn open(dir: &Path, is_agent: impl Fn(&str) -> bool) -> io::Result<Inventories> {
        let dir = dir.join(FOLDER);
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
        let mut state = State::default();
        for (part, folder) in PARTS {
            let folder = dir.join(folder);
            std::fs::create_dir_all(&folder).map_err(named)?;
            for file in std::fs::read_dir(&folder).map_err(named)? {
                let file = file.map_err(named)?;
                let name = file.file_name().into_string().unwrap_or_default();
                match name.strip_suffix(END).filter(|n| is_agent(n)) {
                    Some(host) if part == InventoryPart::System => {
                        state.hosts.insert(host.to_owned());
                    }
                    Some(_) => {}
                    None => std::fs::remove_file(file.path()).map_err(named)?,
                }
            }
        }
        Ok(Inventories {
            dir,
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the agent `name` is to tell all of its host: because there is
    /// nothing of it here, or because somebody asked.
    pub fn wants(&self, name: &str) -> bool {
        let state = self.state();
        !state.hosts.contains(name) || state.asked.contains(name)
    }

    /// Whether there is something of the host `name`.
    pub fn knows(&self, name: &str) -> bool {
        self.state().hosts.contains(name)
    }

    /// The hosts there is something of.
    pub fn names(&self) -> Vec<String> {
        self.state().hosts.iter().cloned().collect()
    }

    /// When `part` of `host` was written here last, in nanoseconds since
    /// 1970. 0 if it never was.
    ///
    /// # Errors
    /// If that cannot be found out.
    pub fn written(&self, host: &str, part: InventoryPart) -> io::Result<i64> {
        let when = match std::fs::metadata(self.path(host, part)) {
            Ok(m) => m.modified()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let since = when.duration_since(std::time::UNIX_EPOCH);
        Ok(since.map_or(1, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)))
    }

    /// Has the agent of `name` tell all of it again. Says whether there is
    /// such a host.
    pub fn ask(&self, name: &str) -> bool {
        let mut state = self.state();
        let known = state.hosts.contains(name);
        if known {
            state.asked.insert(name.to_owned());
        }
        known
    }

    /// Forgets the host `name`.
    ///
    /// # Errors
    /// If a file of it cannot be deleted.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        {
            let mut state = self.state();
            state.hosts.remove(name);
            state.asked.remove(name);
        }
        for (part, _) in PARTS {
            match std::fs::remove_file(self.path(name, part)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    fn folder(&self, part: InventoryPart) -> PathBuf {
        let of = PARTS.iter().find(|(p, _)| *p == part);
        self.dir.join(of.map_or("", |(_, folder)| folder))
    }

    fn path(&self, host: &str, part: InventoryPart) -> PathBuf {
        self.folder(part).join(format!("{host}{END}"))
    }

    /// Begins to take `part` of `host`, unless that is being done already or
    /// too much else is.
    pub fn begin(self: &Arc<Self>, host: &str, part: InventoryPart) -> Option<Taking> {
        let mut state = self.state();
        let same = |(h, p): &(String, InventoryPart)| h == host && *p == part;
        if state.busy.len() >= AT_ONCE || state.busy.iter().any(same) {
            return None;
        }
        state.busy.push((host.to_owned(), part));
        Some(Taking {
            all: Arc::clone(self),
            host: host.to_owned(),
            part,
        })
    }

    /// What is in the file of `part` of `host`. Nothing if there is none.
    fn bytes(&self, host: &str, part: InventoryPart) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        match std::fs::File::open(self.path(host, part)) {
            Ok(f) => f.take(MAX_FILE_BYTES).read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        Ok(bytes)
    }

    /// `part` of `host` as it was told last. A file that says something else,
    /// as after a power cut, is as good as none: the agent tells it again.
    fn read(&self, host: &str, part: InventoryPart) -> io::Result<Option<Inventory>> {
        let bytes = self.bytes(host, part)?;
        let all = Inventory::decode(&bytes).ok();
        Ok(all.filter(|i| i.told_unix_nanos != 0))
    }

    /// What the host `name` is, and how it is connected.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn system(&self, name: &str) -> io::Result<Option<System>> {
        Ok(self
            .read(name, InventoryPart::System)?
            .and_then(|i| i.system))
    }

    /// What is installed on the host `name`.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn packages(&self, name: &str) -> io::Result<Option<Vec<Package>>> {
        let all = self.read(name, InventoryPart::Packages)?;
        Ok(all.map(|i| i.packages))
    }

    /// How the host `name` is connected.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn network(&self, name: &str) -> io::Result<Option<Network>> {
        Ok(self
            .read(name, InventoryPart::Network)?
            .and_then(|i| i.network))
    }

    /// How the host `name` is set up, in an inventory of nothing else.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn settings(&self, name: &str) -> io::Result<Option<Inventory>> {
        self.read(name, InventoryPart::Settings)
    }

    /// What there is of each part of the host `name`.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn lists(&self, name: &str) -> io::Result<Vec<InventoryList>> {
        let mut all = Vec::with_capacity(PARTS.len());
        for (part, _) in PARTS {
            let bytes = self.bytes(name, part)?;
            let counted = match part {
                InventoryPart::Ports => item::count::<Port>(&bytes),
                InventoryPart::Processes => item::count::<Process>(&bytes),
                InventoryPart::Accounts => item::count::<LocalAccount>(&bytes),
                InventoryPart::Settings => item::count::<Setting>(&bytes),
                InventoryPart::Containers => item::count::<Container>(&bytes),
                _ => item::count::<Package>(&bytes),
            };
            let Some((n, head)) = counted.ok().filter(|(_, h)| h.told != 0) else {
                continue;
            };
            all.push(InventoryList {
                part,
                told_unix_nanos: head.told,
                count: crate::api::count(n),
                left_out: head.left_out,
            });
        }
        Ok(all)
    }

    /// What is asked for in one of the long lists.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn search(&self, ask: &Ask<'_>) -> io::Result<Page> {
        match ask.part {
            InventoryPart::Ports => self.search_in::<Port>(ask),
            InventoryPart::Processes => self.search_in::<Process>(ask),
            InventoryPart::Accounts => self.search_in::<LocalAccount>(ask),
            InventoryPart::Settings => self.search_in::<Setting>(ask),
            InventoryPart::Containers => self.search_in::<Container>(ask),
            _ => self.search_in::<Package>(ask),
        }
    }

    fn search_in<T: Item>(&self, ask: &Ask<'_>) -> io::Result<Page> {
        let mut page = Page::default();
        for host in ask.hosts {
            if Instant::now() >= ask.until {
                page.partial = true;
                break;
            }
            let bytes = self.bytes(host, ask.part)?;
            // A word may be the host's name and another what is on it.
            let words = ask.words.iter().filter(|w| !within(host, w));
            let words: Vec<&str> = words.copied().collect();
            // One that cannot be read is as good as none.
            let _ = item::each::<T>(&bytes, |item| {
                if words.iter().all(|w| item.has(w)) {
                    if page.total >= ask.skip && page.items.len() < ask.most {
                        page.items.push(item.on(host));
                    }
                    page.total += 1;
                }
            });
        }
        Ok(page)
    }
}

/// A part that is being taken.
pub struct Taking {
    all: Arc<Inventories>,
    host: String,
    part: InventoryPart,
}

impl Drop for Taking {
    fn drop(&mut self) {
        let mut state = self.all.state();
        state
            .busy
            .retain(|(h, p)| (h, *p) != (&self.host, self.part));
    }
}

/// Why it was not taken.
#[derive(Debug)]
pub enum Refused {
    /// It is no inventory.
    Bad(String),
    /// A file could not be read or written.
    File(io::Error),
}

impl Taking {
    /// Reads what the agent sent, and finds out what is new in it. Gives what
    /// is to be [kept](Self::keep) once the events about that are stored.
    ///
    /// # Errors
    /// See [`Refused`].
    pub fn compare(
        &self,
        bytes: &[u8],
        checks: &Configuration,
        now: i64,
    ) -> Result<(Inventory, Batch), Refused> {
        let mut new = item::take(self.part, bytes).map_err(Refused::Bad)?;
        new.told_unix_nanos = now;
        let old = self
            .all
            .read(&self.host, self.part)
            .map_err(Refused::File)?;
        let events = match (self.part, &old) {
            (InventoryPart::Settings, Some(old)) => checks.changes(&self.host, old, &new, now),
            _ => change::events(&self.host, old, &new, now),
        };
        Ok((new, events))
    }

    /// Keeps `new` in place of what there was.
    ///
    /// # Errors
    /// If it cannot be written. Then there is what there was.
    pub fn keep(&self, new: &Inventory) -> io::Result<()> {
        let folder = self.all.folder(self.part);
        replace(
            &folder,
            &format!("{}{END}", self.host),
            &new.encode_to_vec(),
        )?;
        if self.part == InventoryPart::System {
            let mut state = self.all.state();
            state.asked.remove(&self.host);
            state.hosts.insert(self.host.clone());
        }
        Ok(())
    }
}
