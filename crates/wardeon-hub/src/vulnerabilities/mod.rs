// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known to be wrong with what is installed on each host (ADR 0022).
//!
//! One task gets the lists once a day and compares a host with them when its
//! packages or the lists changed. What it finds is a file for each host. Of
//! all that only the totals are in memory.

mod ask;
mod found;
mod keeper;
mod lists;
mod look;
#[cfg(test)]
pub mod testing;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kinetio::sync::mpsc;
use wardeon_update::Keys;
use wardeon_vuln::{Index, System};

use crate::accounts::replace;
use crate::inventory::Inventories;
use crate::proto::wardeon::v1::InventoryPart;
pub use ask::{Ask, On, Sum};
pub use found::Fix;
use found::{Found, Head};
pub use keeper::Keeper;
use lists::Folder;
pub use lists::Source;

/// The folder all of it is in, below the hub's own, and those in it.
const FOLDER: &str = "vulnerabilities";
const LISTS: &str = "lists";
const HOSTS: &str = "hosts";
/// What the name of each host's file ends with.
const END: &str = ".found";

/// What is known of a host that was looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Compared(Head),
    /// Its system is not in the lists.
    NotListed,
}

#[derive(Default)]
struct Live {
    /// Which lists the hub has.
    index: Arc<Index>,
    /// Whether somebody wants to know now if there is a newer one.
    asked: bool,
    checking: bool,
    /// When that was last looked for, in nanoseconds since 1970.
    checked: i64,
    problem: String,
    /// The hosts to be compared.
    due: BTreeSet<String>,
    hosts: HashMap<String, Seen>,
}

/// How far the hub is.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct View {
    pub on: bool,
    pub from: String,
    /// When the lists were made, in seconds since 1970.
    pub made: u64,
    pub checked: i64,
    pub checking: bool,
    pub problem: String,
}

/// The vulnerabilities of all hosts: one for all that ask.
pub struct Vulnerabilities {
    from: Source,
    /// Who signs the lists.
    keys: Keys,
    folder: Folder,
    hosts: PathBuf,
    inventory: Arc<Inventories>,
    live: Mutex<Live>,
    /// Wakes the task, which then looks into `live`.
    wake: mpsc::Sender<()>,
}

impl Vulnerabilities {
    /// Those in `dir`, and the end of the task's queue. What is left of hosts
    /// there is no inventory of any more is deleted.
    ///
    /// # Errors
    /// If the folder cannot be used.
    pub fn open(
        dir: &Path,
        from: Source,
        keys: Keys,
        inventory: Arc<Inventories>,
    ) -> io::Result<(Arc<Vulnerabilities>, mpsc::Receiver<()>)> {
        let dir = dir.join(FOLDER);
        let folder = Folder::open(dir.join(LISTS))?;
        let hosts = dir.join(HOSTS);
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", hosts.display()));
        std::fs::create_dir_all(&hosts).map_err(named)?;
        for file in std::fs::read_dir(&hosts).map_err(named)? {
            let file = file.map_err(named)?;
            let name = file.file_name().into_string().unwrap_or_default();
            if !name.strip_suffix(END).is_some_and(|h| inventory.knows(h)) {
                std::fs::remove_file(file.path()).map_err(named)?;
            }
        }
        // One message says all there is to say.
        let (wake, woken) = mpsc::channel(1);
        let live = Live {
            index: Arc::new(folder.index().unwrap_or_default()),
            ..Live::default()
        };
        let all = Vulnerabilities {
            from,
            keys,
            folder,
            hosts,
            inventory,
            live: Mutex::new(live),
            wake,
        };
        Ok((Arc::new(all), woken))
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_on(&self) -> bool {
        self.from != Source::Off
    }

    /// Why this hub cannot tell a list from something else, if it cannot.
    fn blind(&self) -> Option<&'static str> {
        let blind = matches!(self.from, Source::Web(_)) && self.keys.is_empty();
        blind.then_some("this build knows no key that signs lists of vulnerabilities")
    }

    fn path(&self, host: &str) -> PathBuf {
        self.hosts.join(format!("{host}{END}"))
    }

    /// What there is to see of the lists.
    pub fn view(&self) -> View {
        let live = self.live();
        let blind = self.blind().filter(|_| live.problem.is_empty());
        View {
            on: self.is_on(),
            from: self.from.name(),
            made: live.index.made,
            checked: live.checked,
            checking: live.checking || live.asked,
            problem: blind.map_or_else(|| live.problem.clone(), str::to_owned),
        }
    }

    /// What is known of the host `name`. Nothing as long as it waits.
    pub fn seen(&self, name: &str) -> Option<Seen> {
        self.live().hosts.get(name).cloned()
    }

    /// Has a newer list looked for.
    ///
    /// # Errors
    /// If this hub would not know one, or is at it already.
    pub fn check(&self) -> Result<(), String> {
        if !self.is_on() {
            return Err("looking for vulnerabilities is off on this hub".into());
        }
        if let Some(why) = self.blind() {
            return Err(why.into());
        }
        {
            let mut live = self.live();
            if live.checking || live.asked {
                return Err("the hub is at it already".into());
            }
            live.asked = true;
        }
        self.wake();
        Ok(())
    }

    fn wake(&self) {
        // If it is full, the task is about to look.
        let _ = self.wake.try_send(());
    }

    /// Has `host` compared, if `part` of its inventory has to do with it.
    pub fn changed(&self, host: &str, part: InventoryPart) {
        let counts = [InventoryPart::System, InventoryPart::Packages].contains(&part);
        if counts && self.is_on() {
            self.live().due.insert(host.to_owned());
            self.wake();
        }
    }

    /// Forgets the host `name`.
    ///
    /// # Errors
    /// If its file cannot be deleted.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        {
            let mut live = self.live();
            live.due.remove(name);
            live.hosts.remove(name);
        }
        match std::fs::remove_file(self.path(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Takes up what is known of each host, and which have to be compared
    /// again: at the start, and when there are other lists.
    fn take_stock(&self) -> io::Result<()> {
        let index = Arc::clone(&self.live().index);
        for host in self.inventory.names() {
            let head = Found::head(&self.path(&host))?;
            let now = (
                self.inventory.written(&host, InventoryPart::System)?,
                self.inventory.written(&host, InventoryPart::Packages)?,
            );
            // A list that changed has another name.
            let there = |file: &str| index.lists.iter().any(|(_, f)| f.name == file);
            let fresh = head.as_ref().is_some_and(|h| {
                there(&h.list) && there(&h.about) && (h.system, h.packages) == now
            });
            let mut live = self.live();
            match head {
                Some(h) => {
                    live.hosts.insert(host.clone(), Seen::Compared(h));
                }
                // There may be a list of it now.
                None => {
                    live.hosts.remove(&host);
                }
            }
            if !fresh {
                live.due.insert(host);
            }
        }
        Ok(())
    }

    /// The lists that the hosts there are need.
    fn needed(&self) -> io::Result<BTreeSet<String>> {
        let mut all = BTreeSet::new();
        for host in self.inventory.names() {
            let system = self.inventory.system(&host)?.unwrap_or_default();
            let of = System::of(&system.os_id, &system.os_version);
            all.extend(of.map(|s| s.name));
        }
        Ok(all)
    }

    /// Keeps `found`, which was found on `host`.
    fn keep(&self, host: &str, found: &Found) -> io::Result<()> {
        replace(&self.hosts, &format!("{host}{END}"), &found.encode())
    }
}
