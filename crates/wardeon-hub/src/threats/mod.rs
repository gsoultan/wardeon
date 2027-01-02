// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Lists of addresses, names and files that are known to be bad (ADR 0027).
//!
//! An administrator says which there are: some that others publish, which one
//! task gets every now and then, and some that are written here. Each is a
//! file, and all that are on are one table in memory, which every event is
//! held against before the rules see it.

mod keeper;
mod read;
mod table;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use kinetio::sync::mpsc;
use wardeon_core::{Event, ecs};

pub use keeper::Getter;
use read::{Read, written};
pub use table::Known;
use table::{Hits, Listed, Making, Sizes};

use crate::accounts::{Failed, replace};
use crate::book::{self, Block};
use crate::notify::channel::origin;
use crate::proto::wardeon::v1::{ThreatList, ThreatListStatus};

/// Which lists there are. What is on each is in a folder.
const FILE: &str = "threat-lists";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-threat-lists 1";
const FOLDER: &str = "threats";
const END: &str = ".list";
/// What the file of a list that others publish begins with, before how many
/// of its lines are not in it.
const LEFT_OUT: &str = "# left out: ";

pub const MAX_LISTS: usize = 20;
/// The most entries on all lists together: about 5 MiB, or 16 MiB if all are
/// networks of IPv6.
pub const MAX_ENTRIES: usize = 500_000;
/// The most on one that is written here.
const MAX_WRITTEN: usize = 5_000;
const MAX_WRITTEN_BYTES: usize = 256 << 10;
const MAX_NAME_CHARS: usize = 60;
const MAX_HOURS: u32 = 7 * 24;
/// The largest file there can be: every entry as long as a name can be is
/// more than any list has.
const MAX_FILE_BYTES: u64 = 64 << 20;
/// How soon a list is asked for again that could not be had.
const AGAIN: Duration = Duration::from_secs(3600);

/// A list as an administrator set it up.
#[derive(Clone, PartialEq, Eq)]
struct Entry {
    id: u64,
    name: String,
    on: bool,
    /// Where it is published. `None` for one that is written here.
    url: Option<String>,
    hours: u32,
    by: String,
    changed: i64,
}

/// Never its address, which may have a key in it.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "list {} ({})", self.id, self.name)
    }
}

impl Entry {
    /// What was asked for as a list, with the address `old` has if it was not
    /// said again.
    fn new(given: &ThreatList, old: Option<&Entry>) -> Result<Entry, String> {
        let name = given.name.trim().to_owned();
        let chars = name.chars().count();
        if chars == 0 || chars > MAX_NAME_CHARS || name.chars().any(char::is_control) {
            return Err(format!("a name has 1 to {MAX_NAME_CHARS} characters"));
        }
        let url = if given.is_web {
            let url = match (given.url.trim(), old.and_then(|o| o.url.as_deref())) {
                ("", Some(old)) => old,
                (new, _) => new,
            };
            if origin(url).is_none() {
                return Err(
                    "the address of a list begins with https:// or http://, and has no name or \
                     password in front of the host"
                        .into(),
                );
            }
            if !(1..=MAX_HOURS).contains(&given.hours) {
                return Err("say how often, from every hour to once a week".into());
            }
            Some(url.to_owned())
        } else {
            None
        };
        Ok(Entry {
            id: given.id,
            name,
            on: given.enabled,
            hours: if url.is_some() { given.hours } else { 0 },
            url,
            by: String::new(),
            changed: 0,
        })
    }

    fn write(&self, out: &mut String) {
        let on = if self.on { "yes" } else { "no" };
        let (id, name, by) = (self.id, &self.name, &self.by);
        let _ = writeln!(out, "list {id}\nname {name}\non {on}\nby {by}");
        let _ = writeln!(out, "changed {}", self.changed);
        if let Some(url) = &self.url {
            let _ = writeln!(out, "url {url}\nhours {}", self.hours);
        }
    }

    fn read(block: &Block<'_>) -> Option<Entry> {
        const KEYS: [&str; 6] = ["name", "on", "by", "changed", "url", "hours"];
        if !block.lines.iter().all(|(k, _)| KEYS.contains(k)) {
            return None;
        }
        let url = block.get("url");
        let given = ThreatList {
            id: block.id?,
            name: block.get("name")?.to_owned(),
            enabled: block.get("on")? == "yes",
            is_web: url.is_some(),
            url: url.unwrap_or_default().to_owned(),
            hours: block.get("hours").unwrap_or("0").parse().ok()?,
            ..ThreatList::default()
        };
        let mut e = Entry::new(&given, None).ok()?;
        e.by = block.get("by")?.to_owned();
        e.changed = block.get("changed")?.parse().ok()?;
        Some(e)
    }

    fn file(&self) -> String {
        format!("{}{END}", self.id)
    }

    fn every(&self) -> Duration {
        Duration::from_secs(u64::from(self.hours) * 3600)
    }
}

/// What the file says.
#[derive(Clone, Default)]
struct Book {
    all: Vec<Arc<Entry>>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "list")? {
            match Entry::read(&block) {
                Some(e) => book.all.push(Arc::new(e)),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        self.all.iter().for_each(|e| e.write(&mut s));
        s.extend(self.unread.iter().map(String::as_str));
        s
    }
}

/// How far the hub is with a list.
#[derive(Clone, Debug, Default)]
struct Now {
    sizes: Sizes,
    left_out: u32,
    got: i64,
    /// Why there is nothing newer.
    away: String,
    /// Why what there is is not used.
    unused: String,
    /// When it is asked for next.
    next: Option<Instant>,
    getting: bool,
    hits: Arc<Hits>,
}

#[derive(Default)]
struct Live {
    book: Book,
    of: HashMap<u64, Now>,
}

/// What an administrator changed.
pub struct Change {
    pub before: Option<String>,
    pub name: String,
    pub id: u64,
    pub on: bool,
    /// Where it is from, as far as anybody may know.
    pub origin: Option<String>,
}

/// The lists, for the API, the thread that takes events and the task.
pub struct Threats {
    data: PathBuf,
    folder: PathBuf,
    live: Mutex<Live>,
    known: RwLock<Arc<Known>>,
    /// Held while files are written and read, which nobody else has to wait
    /// for.
    changing: Mutex<()>,
    wake: mpsc::Sender<()>,
}

impl Threats {
    /// Those in the hub's folder, and the end of the task's queue.
    ///
    /// # Errors
    /// If they cannot be read.
    pub fn open(data: &Path) -> io::Result<(Arc<Threats>, mpsc::Receiver<()>)> {
        let book = book::open(data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            let n = book.unread.len();
            eprintln!(
                "wardeon-hub: {n} threat list(s) are not used: this version cannot read them"
            );
        }
        let folder = data.join(FOLDER);
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", folder.display()));
        std::fs::create_dir_all(&folder).map_err(named)?;
        let (wake, woken) = mpsc::channel(1);
        let all = Threats {
            data: data.to_owned(),
            folder,
            live: Mutex::new(Live {
                book,
                of: HashMap::new(),
            }),
            known: RwLock::default(),
            changing: Mutex::default(),
            wake,
        };
        all.take_up();
        Ok((Arc::new(all), woken))
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn one(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is on the lists now.
    pub fn known(&self) -> Arc<Known> {
        Arc::clone(&self.known.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts all lists that are on into memory. Reads every file.
    fn take_up(&self) {
        let lists = self.live().book.all.clone();
        let mut making = Making::default();
        let mut left = MAX_ENTRIES;
        for l in lists {
            let (text, got) = match self.file(&l) {
                Ok(Some(found)) => found,
                Ok(None) => (String::new(), 0),
                Err(e) => {
                    let why = format!("its file cannot be read: {e}");
                    eprintln!("wardeon-hub: the threat list {:?}: {why}", l.name);
                    self.live().of.entry(l.id).or_default().unused = why;
                    continue;
                }
            };
            let sizes = Sizes::of(&text);
            let first = text.lines().next().and_then(|t| t.strip_prefix(LEFT_OUT));
            let fits = sizes.all() <= left;
            let hits = {
                let mut live = self.live();
                let now = live.of.entry(l.id).or_default();
                now.sizes = sizes;
                now.left_out = first.and_then(|n| n.parse().ok()).unwrap_or(0);
                now.got = got;
                now.unused = if fits || !l.on {
                    String::new()
                } else {
                    format!("with it there would be more than {MAX_ENTRIES} entries on all lists")
                };
                Arc::clone(&now.hits)
            };
            if l.on && fits {
                left -= sizes.all();
                let name = l.name.clone();
                making.add(Listed { name, hits }, &text);
            }
        }
        let known = Arc::new(making.done());
        *self.known.write().unwrap_or_else(PoisonError::into_inner) = known;
    }

    /// What is in the file of `l`, and when it was written.
    fn file(&self, l: &Entry) -> io::Result<Option<(String, i64)>> {
        use std::io::Read as _;
        let file = match std::fs::File::open(self.folder.join(l.file())) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let written = file.metadata()?.modified()?.duration_since(UNIX_EPOCH);
        let written = written.map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0));
        let mut text = String::new();
        file.take(MAX_FILE_BYTES).read_to_string(&mut text)?;
        Ok(Some((text, written)))
    }

    /// All of them by name, and how many more there are that cannot be read.
    pub fn all(&self) -> (Vec<ThreatListStatus>, usize) {
        let live = self.live();
        let tell = |e: &Arc<Entry>| {
            let now = live.of.get(&e.id).cloned().unwrap_or_default();
            let problem = if now.unused.is_empty() {
                now.away
            } else {
                now.unused
            };
            ThreatListStatus {
                list: Some(ThreatList {
                    id: e.id,
                    name: e.name.clone(),
                    enabled: e.on,
                    is_web: e.url.is_some(),
                    hours: e.hours,
                    ..ThreatList::default()
                }),
                origin: e.url.as_deref().and_then(origin).unwrap_or("").to_owned(),
                by: e.by.clone(),
                changed_unix_nanos: e.changed,
                networks: now.sizes.networks,
                names: now.sizes.names,
                hashes: now.sizes.hashes,
                left_out: now.left_out,
                got_unix_nanos: if e.url.is_some() { now.got } else { 0 },
                problem,
                is_getting: now.getting || now.next.is_some_and(|n| n <= Instant::now()),
                hits: now.hits.events.load(Relaxed),
                last_hit_unix_nanos: now.hits.last.load(Relaxed),
            }
        };
        let mut all: Vec<_> = live.book.all.iter().map(tell).collect();
        all.sort_by_cached_key(|s| s.list.as_ref().map(|l| l.name.to_lowercase()));
        (all, live.book.unread.len())
    }

    fn find(&self, id: u64) -> Result<Arc<Entry>, String> {
        let found = self.live().book.all.iter().find(|e| e.id == id).cloned();
        found.ok_or_else(|| "this list is gone".to_owned())
    }

    /// What was written here as the list `id`. Reads its file.
    ///
    /// # Errors
    /// If there is none, or its file cannot be read.
    pub fn entries(&self, id: u64) -> Result<String, Failed> {
        let l = self.find(id).map_err(Failed::Asked)?;
        if l.url.is_some() {
            return Err(Failed::Asked("this list is not written here".into()));
        }
        let found = self.file(&l).map_err(Failed::File)?;
        Ok(found.map(|(text, _)| text).unwrap_or_default())
    }

    /// Changes the book, in its file first.
    fn change<T>(&self, change: impl FnOnce(&mut Book) -> Result<T, String>) -> Result<T, Failed> {
        let mut book = self.live().book.clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &book.text()).map_err(Failed::File)?;
        self.live().book = book;
        Ok(done)
    }

    /// Adds a list, or changes the one with the same number, as `by` asks.
    /// Waits for the disk.
    ///
    /// # Errors
    /// If it makes no sense, or a file cannot be written.
    pub fn set(&self, given: &ThreatList, by: &str, now: i64) -> Result<Change, Failed> {
        let _one = self.one();
        let old = match given.id {
            0 => None,
            id => Some(self.find(id).map_err(Failed::Asked)?),
        };
        let mut new = Entry::new(given, old.as_deref()).map_err(Failed::Asked)?;
        // Nothing is said of the entries if only the rest is changed.
        let stays = old.as_ref().is_some_and(|o| o.url.is_none())
            && new.url.is_none()
            && given.entries.is_empty();
        if new.url.is_none() && !stays {
            if given.entries.len() > MAX_WRITTEN_BYTES {
                let most = MAX_WRITTEN_BYTES >> 10;
                return Err(Failed::Asked(format!("it is longer than {most} KiB")));
            }
            written(&given.entries, MAX_WRITTEN).map_err(Failed::Asked)?;
        }
        new.by = by.to_owned();
        new.changed = now;
        {
            let live = self.live();
            let name = new.name.to_lowercase();
            let all = &live.book.all;
            let same = |e: &Arc<Entry>| e.id != given.id && e.name.to_lowercase() == name;
            if all.iter().any(same) {
                let why = format!("there is a list {:?} already", new.name);
                return Err(Failed::Asked(why));
            }
            if old.is_none() {
                if all.len() + live.book.unread.len() >= MAX_LISTS {
                    let why = format!("there are {MAX_LISTS} lists, the most");
                    return Err(Failed::Asked(why));
                }
                let last = all.iter().map(|e| e.id).max().unwrap_or(0);
                new.id = u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1);
            }
        }
        let change = Change {
            before: old.as_ref().map(|o| o.name.clone()),
            name: new.name.clone(),
            id: new.id,
            on: new.on,
            origin: new.url.as_deref().and_then(origin).map(str::to_owned),
        };
        if new.url.is_none() && !stays {
            replace(&self.folder, &new.file(), &given.entries).map_err(Failed::File)?;
        }
        let moved = old.as_ref().is_none_or(|o| o.url != new.url);
        let (id, web, on) = (new.id, new.url.is_some(), new.on);
        if web && moved {
            // What was at the other address is another list.
            self.forget(&new).map_err(Failed::File)?;
        }
        self.change(|book| {
            let new = Arc::new(new);
            match book.all.iter_mut().find(|e| e.id == id) {
                Some(e) => *e = new,
                None => book.all.push(new),
            }
            Ok(())
        })?;
        self.take_up();
        let mut live = self.live();
        let now = live.of.entry(id).or_default();
        if moved {
            now.away.clear();
        }
        let again = web && on && (moved || now.next.is_none());
        if again {
            now.next = Some(Instant::now());
        } else if !web || !on {
            now.next = None;
        }
        drop(live);
        self.wake();
        Ok(change)
    }

    /// Deletes the file of `l`.
    fn forget(&self, l: &Entry) -> io::Result<()> {
        match std::fs::remove_file(self.folder.join(l.file())) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Removes the list `id` and gives its name. Waits for the disk.
    ///
    /// # Errors
    /// If there is none, or the files cannot be changed.
    pub fn remove(&self, id: u64) -> Result<String, Failed> {
        let _one = self.one();
        let gone = self.change(|book| {
            let at = book.all.iter().position(|e| e.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this list is gone already".to_owned())
        })?;
        self.live().of.remove(&id);
        self.take_up();
        // It is named nowhere any more, so what is left of it does nothing.
        if let Err(e) = self.forget(&gone) {
            eprintln!("wardeon-hub: {}: {e}", gone.file());
        }
        Ok(gone.name.clone())
    }

    fn wake(&self) {
        // If it is full, the task is about to look.
        let _ = self.wake.try_send(());
    }

    /// Has the list `id` got now.
    ///
    /// # Errors
    /// If nobody publishes it, it is off, or the hub is at it already.
    pub fn refresh(&self, id: u64) -> Result<(), String> {
        let l = self.find(id)?;
        if l.url.is_none() {
            return Err("this list is written here, so there is nothing to get".into());
        }
        if !l.on {
            return Err("this list is off".into());
        }
        {
            let mut live = self.live();
            let now = live.of.entry(id).or_default();
            let soon = Instant::now();
            if now.getting || now.next.is_some_and(|n| n <= soon) {
                return Err("the hub is at it already".into());
            }
            now.next = Some(soon);
        }
        self.wake();
        Ok(())
    }

    /// Says when each list is got, now that there is somebody to do it: when
    /// it is as old as it may be, and not before `first` from now.
    fn begin(&self, first: Duration) {
        let mut live = self.live();
        let clock = crate::state::now();
        let lists = live.book.all.clone();
        for l in lists.iter().filter(|l| l.on && l.url.is_some()) {
            let now = live.of.entry(l.id).or_default();
            let age = u64::try_from(clock.saturating_sub(now.got)).unwrap_or(0);
            let left = l.every().saturating_sub(Duration::from_nanos(age));
            let at = Instant::now() + first.max(left);
            now.next = Some(now.next.map_or(at, |n| n.min(at)));
        }
    }

    /// The list that is to be got now, or how long until there is one. It
    /// counts as being got from then on.
    fn due(&self) -> (Option<(u64, String)>, Option<Duration>) {
        let mut live = self.live();
        let clock = Instant::now();
        let all = live.book.all.iter();
        let all = all.filter_map(|l| {
            let next = live.of.get(&l.id)?.next?;
            Some((next, l.id, l.url.clone()?))
        });
        let Some((next, id, url)) = all.min_by_key(|(next, ..)| *next) else {
            return (None, None);
        };
        if next > clock {
            return (None, Some(next - clock));
        }
        let now = live.of.entry(id).or_default();
        now.next = None;
        now.getting = true;
        (Some((id, url)), None)
    }

    /// Takes what came of getting the list `id` from `url`. Waits for the
    /// disk.
    fn got(&self, id: u64, url: &str, got: Result<Read, String>) {
        let _one = self.one();
        let l = self.find(id).ok().filter(|l| l.url.as_deref() == Some(url));
        let Some(l) = l else {
            // It was removed or is another by now.
            if let Some(now) = self.live().of.get_mut(&id) {
                now.getting = false;
            }
            return;
        };
        let done = got.and_then(|r| {
            let text = format!("{LEFT_OUT}{}\n{}", r.left_out, r.text);
            replace(&self.folder, &l.file(), &text).map_err(|e| format!("it cannot be kept: {e}"))
        });
        let wait = match &done {
            Ok(()) => l.every(),
            Err(_) => l.every().min(AGAIN),
        };
        if done.is_ok() {
            self.take_up();
        }
        let mut live = self.live();
        let now = live.of.entry(id).or_default();
        now.getting = false;
        now.away = done.err().map(|e| without_paths(&e)).unwrap_or_default();
        if !now.away.is_empty() {
            let (name, why) = (&l.name, &now.away);
            eprintln!("wardeon-hub: no newer threat list {name:?}: {why}");
        }
        if l.on {
            // Somebody may have asked for it once more meanwhile.
            now.next.get_or_insert(Instant::now() + wait);
        }
    }
}

/// `text` with each address on the web in it cut off after its host: what
/// follows may be a key.
fn without_paths(text: &str) -> String {
    let words = text.split(' ').map(|w| {
        let end = w.trim_end_matches([':', ',', ';']);
        origin(end).map_or_else(
            || w.to_owned(),
            |o| format!("{o}{}", w.get(end.len()..).unwrap_or_default()),
        )
    });
    words.collect::<Vec<_>>().join(" ")
}

impl Known {
    /// Says in `e` which list something in it is on, if any, and gives that.
    /// `value` is a buffer.
    pub fn mark(&self, e: &mut Event, value: &mut String) -> Option<u8> {
        let found = self.find(e)?;
        value.clear();
        value.push_str(found.value);
        let (field, n) = (found.field, found.list);
        let list = self.list(n)?;
        e.push_field(ecs::THREAT_LIST, &list.name);
        e.push_field(ecs::THREAT_FIELD, field);
        e.push_field(ecs::THREAT_VALUE, value);
        Some(n)
    }
}
