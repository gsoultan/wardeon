// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What each account and host does as a rule (ADR 0035), so that an event can
//! say that something in it never was before: a sign-in from another country,
//! on another host or in the middle of the night, or a program that never ran
//! on a host.
//!
//! What is kept is no more than that something was seen, when first and when
//! last. It is found by a keyed hash of what it is, so the file tells nobody
//! who signs in from where. Tables have a fixed size. One for who signs in and
//! one for programs, so that a host on which each program has another name
//! makes nobody's sign-ins forgotten.

mod hash;
mod keeper;
mod table;
#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kinetio::sync::mpsc;
use wardeon_core::{Event, ecs, source};

pub use keeper::Keeper;

use crate::accounts::replace;
use crate::secret;
use hash::Hash;
use table::{Entry, Table};

/// Says in an event what in it is new.
pub const FIRST: &str = "wardeon.first";

/// The file with all of it, in the hub's data.
const FILE: &str = "habits";
/// The first line, so that another version refuses a file it would misread.
const HEAD: &[u8] = b"wardeon-habits 1\n";
/// How much is remembered of who signs in, and of programs: a megabyte each.
const ENTRIES: usize = 64 * 1024;

/// For how many days something has to be known, and on how many of them it
/// has to have been seen, before it has habits.
const KNOWN_FOR: u16 = 14;
const SEEN_ON: u8 = 5;
/// The same for the hours somebody works at, which take longer to show.
const HOURS_SEEN_ON: u8 = 15;

const DAY: i64 = 24 * 3_600 * 1_000_000_000;
const HOUR: i64 = 3_600 * 1_000_000_000;
/// Events with something new that are remembered for the batches that are taken
/// together. Of any after that nothing is said and nothing learned.
const MAX_NEWS: usize = 4_096;

/// What is new in an event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks(u8);

impl Marks {
    const COUNTRY: Marks = Marks(1);
    const HOST: Marks = Marks(2);
    const HOUR: Marks = Marks(4);
    const PROGRAM: Marks = Marks(8);
    fn add(&mut self, one: Marks) {
        self.0 |= one.0;
    }

    /// Says so in `e`, in one field: the store keeps one of a name.
    pub fn put(self, e: &mut Event) {
        let words = match self.0 {
            0 => return,
            1 => "country",
            2 => "host",
            3 => "country, host",
            4 => "hour",
            5 => "country, hour",
            6 => "host, hour",
            7 => "country, host, hour",
            _ => "program",
        };
        e.push_field(FIRST, words);
    }
}

/// What an entry is about. Each is a hash of its own.
#[derive(Clone, Copy)]
enum Of {
    /// An account that signs in, and when.
    Account = 1,
    /// A host that somebody signs in to.
    Host,
    /// An account that signs in on a host.
    AccountOnHost,
    /// An account of which it is known from which country.
    Traveller,
    /// An account that signs in from a country.
    AccountFrom,
    /// A host that tells which programs run.
    Runner,
    /// A program on a host.
    Program,
}

/// Something new that an event was about.
struct News {
    event: u64,
    marks: Marks,
    /// What was learned from it.
    learned: [u64; 4],
}

struct All {
    key: [u8; 16],
    people: Table,
    programs: Table,
    /// Of the batches that are taken now, in the order of their events.
    news: Vec<News>,
    /// Whether something changed since it was written down.
    changed: bool,
}

/// See the module.
pub struct Habits {
    all: Mutex<All>,
    wake: mpsc::Sender<()>,
}

/// Who signed in with `e`, if somebody did.
fn who(e: &Event) -> Option<&str> {
    let user = e.field(ecs::USER_NAME)?;
    if e.field("event.provider") == Some("Microsoft-Windows-Security-Auditing") {
        // Services sign in as well, and so do computers and nobody at all.
        let kind = e.field("winlog.event_data.LogonType")?;
        let by_hand = matches!(kind, "2" | "3" | "7" | "8" | "10" | "11");
        let person = !user.ends_with('$') && !user.eq_ignore_ascii_case("ANONYMOUS LOGON");
        return (e.field(ecs::EVENT_CODE) == Some("4624") && by_hand && person).then_some(user);
    }
    let done = e.field(ecs::EVENT_OUTCOME) == Some("success");
    let signs_in = e.field(ecs::EVENT_CATEGORY) == Some("authentication")
        || e.field(ecs::EVENT_ACTION) == Some("ssh-login");
    (done && signs_in).then_some(user)
}

/// What an event says that somebody or something does as a rule.
enum Deed<'a> {
    SignIn(&'a str),
    Run(&'a str),
}

fn deed(e: &Event) -> Option<Deed<'_>> {
    if let Some(user) = who(e) {
        return Some(Deed::SignIn(user));
    }
    e.field(ecs::PROCESS_COMMAND_LINE)?;
    e.field(ecs::PROCESS_EXECUTABLE).map(Deed::Run)
}

impl All {
    fn fresh() -> io::Result<All> {
        Ok(All {
            key: secret::random()?,
            people: Table::new(ENTRIES),
            programs: Table::new(ENTRIES),
            news: Vec::new(),
            changed: false,
        })
    }

    fn hash(&self, of: Of, one: &str, other: &str) -> u64 {
        let mut h = Hash::new(&self.key);
        h.byte(of as u8);
        h.name(one);
        h.byte(0);
        if matches!(of, Of::Program) {
            h.path(other);
        } else {
            h.name(other);
        }
        h.end()
    }

    /// Learns that `hash` was seen on `day` at `hour`, and says what was known
    /// of it before.
    fn meet(&mut self, programs: bool, hash: u64, day: u16, hour: u8) -> Option<Entry> {
        let table = if programs {
            &mut self.programs
        } else {
            &mut self.people
        };
        let (before, changed) = table.meet(hash, day, hour);
        self.changed |= changed;
        before
    }

    /// Learns from `deed`, which `e` is about, and says what in it is new.
    fn learn(&mut self, deed: &Deed<'_>, e: &Event, id: u64, now: i64) -> Marks {
        let day = u16::try_from(now / DAY).unwrap_or(0);
        let hour = u8::try_from((e.time_unix_nanos() / HOUR).rem_euclid(24)).unwrap_or(0);
        let (mut marks, mut learned) = (Marks::default(), [0; 4]);
        let mut at = learned.iter_mut();
        let mut new = |mark: Marks, hash: u64| {
            marks.add(mark);
            if let Some(slot) = at.next() {
                *slot = hash;
            }
        };
        let Some(host) = e.field(ecs::HOST_NAME) else {
            return marks;
        };
        match *deed {
            Deed::SignIn(user) => {
                let account = self.hash(Of::Account, user, "");
                let knew = self.meet(false, account, day, hour);
                let has_habits = knew.is_some_and(|k| k.is_settled(day, SEEN_ON));
                if knew.is_some_and(|k| k.is_settled(day, HOURS_SEEN_ON) && !k.is_usual(hour)) {
                    // What it is about is in the entry of the account itself.
                    new(Marks::HOUR, 0);
                }
                // On a host that is new, everybody is.
                let where_to = self.hash(Of::Host, host, "");
                let knew = self.meet(false, where_to, day, hour);
                let hosts = knew.is_some_and(|k| k.is_settled(day, SEEN_ON));
                let both = self.hash(Of::AccountOnHost, user, host);
                if self.meet(false, both, day, hour).is_none() && has_habits && hosts {
                    new(Marks::HOST, both);
                }
                if let Some(country) = e.field(ecs::SOURCE_COUNTRY) {
                    let knew = self.hash(Of::Traveller, user, "");
                    let knew = self.meet(false, knew, day, hour);
                    let from = self.hash(Of::AccountFrom, user, country);
                    let is_new = self.meet(false, from, day, hour).is_none();
                    if is_new && knew.is_some_and(|k| k.is_settled(day, SEEN_ON)) {
                        new(Marks::COUNTRY, from);
                    }
                }
            }
            Deed::Run(path) => {
                let runner = self.hash(Of::Runner, host, "");
                let knew = self.meet(true, runner, day, hour);
                let one = self.hash(Of::Program, host, path);
                let is_new = self.meet(true, one, day, hour).is_none();
                if is_new && knew.is_some_and(|k| k.is_settled(day, SEEN_ON)) {
                    new(Marks::PROGRAM, one);
                }
            }
        }
        if marks != Marks::default() {
            self.news.push(News {
                event: id,
                marks,
                learned,
            });
        }
        marks
    }

    fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(HEAD);
        out.extend_from_slice(&self.key);
        for t in [&self.people, &self.programs] {
            t.write(&mut out);
        }
        out
    }

    fn read(mut b: &[u8]) -> Option<All> {
        b = b.strip_prefix(HEAD)?;
        let (key, mut b) = b.split_first_chunk::<16>()?;
        let people = Table::read(ENTRIES, &mut b)?;
        let programs = Table::read(ENTRIES, &mut b)?;
        b.is_empty().then_some(All {
            key: *key,
            people,
            programs,
            news: Vec::new(),
            changed: false,
        })
    }
}

impl Habits {
    /// Takes up what is known from the file in `data`, and gives what wakes
    /// whoever writes it down. Of a damaged file it is said that everything is
    /// learned again: no hub stays down for that.
    ///
    /// # Errors
    /// If there is no random number.
    pub fn open(data: &Path) -> io::Result<(Arc<Habits>, mpsc::Receiver<()>)> {
        let path = data.join(FILE);
        let most = 2 * table::most_bytes(ENTRIES) + HEAD.len() + 16;
        let read = match read(&path, most) {
            Ok(b) => All::read(&b).ok_or_else(|| "it is damaged".to_owned()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(String::new()),
            Err(e) => Err(e.to_string()),
        };
        let all = match read {
            Ok(all) => all,
            Err(why) => {
                if !why.is_empty() {
                    eprintln!(
                        "wardeon-hub: {}: {why}; what is usual is learned again, which takes two weeks",
                        path.display()
                    );
                }
                All::fresh()?
            }
        };
        let (wake, woken) = mpsc::channel(1);
        let all = Mutex::new(all);
        Ok((Arc::new(Habits { all, wake }), woken))
    }

    fn all(&self) -> MutexGuard<'_, All> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Before batches are taken.
    pub fn begin(&self) {
        let mut all = self.all();
        all.news.clear();
        if all.news.capacity() > MAX_NEWS / 8 {
            all.news = Vec::new();
        }
    }

    /// Learns from the event `id`, which comes after those before, and says in
    /// it what is new.
    pub fn mark(&self, e: &mut Event, id: u64, now: i64) {
        // What only says that it is from here teaches nothing.
        if e.source() == source::FORGED {
            return;
        }
        let Some(what) = deed(e) else { return };
        let mut all = self.all();
        if all.news.len() >= MAX_NEWS {
            return;
        }
        let was = all.changed;
        let marks = all.learn(&what, e, id, now);
        let wake = all.changed && !was;
        drop(all);
        marks.put(e);
        if wake {
            // If it is full, whoever is woken is so already.
            let _ = self.wake.try_send(());
        }
    }

    /// Says in the event `id`, which is read a second time, what was new in it.
    pub fn mark_again(&self, e: &mut Event, id: u64) {
        let all = self.all();
        let found = all.news.binary_search_by_key(&id, |n| n.event);
        let marks = found.ok().and_then(|i| all.news.get(i)).map(|n| n.marks);
        drop(all);
        marks.unwrap_or_default().put(e);
    }

    /// Forgets what was new since the event `id`: they were not stored, and
    /// come again. An hour stays known.
    pub fn undo(&self, id: u64) {
        let mut all = self.all();
        let all = &mut *all;
        let from = all.news.partition_point(|n| n.event < id);
        for n in all.news.drain(from..) {
            for hash in n.learned.into_iter().filter(|h| *h != 0) {
                let table = if n.marks == Marks::PROGRAM {
                    &mut all.programs
                } else {
                    &mut all.people
                };
                table.forget(hash);
            }
        }
    }

    /// Whether `user` ever signed in somewhere, as far as is remembered.
    pub fn knows(&self, user: &str) -> bool {
        let all = self.all();
        let hash = all.hash(Of::Account, user, "");
        all.people.find(hash).is_some()
    }

    /// Writes down what is known, if that changed.
    ///
    /// # Errors
    /// If the file cannot be written.
    pub fn save(&self, data: &Path) -> io::Result<()> {
        let bytes = {
            let mut all = self.all();
            if !std::mem::take(&mut all.changed) {
                return Ok(());
            }
            all.write()
        };
        let done = replace(data, FILE, &bytes);
        if done.is_err() {
            self.all().changed = true;
        }
        done
    }
}

fn read(path: &Path, most: usize) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut b = Vec::new();
    std::fs::File::open(path)?
        .take(most as u64 + 1)
        .read_to_end(&mut b)?;
    Ok(b)
}
