// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Changes to the registry of Windows that matter: what it starts by itself,
//! and the switches that an attacker turns off.
//!
//! As with files, what was there is saved, so that a change is told of that
//! was made while the agent was not running. What is read and how is for
//! [`Source`] to say, so all of this runs anywhere.
//!
//! Some programs write to keys near these all the time, and each time all of
//! them are looked at. So a look that finds what was there before allocates
//! nothing.

mod scope;
mod store;
mod usual;
mod value;
#[cfg(windows)]
mod windows;

use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use wardeon_core::{Event, Limits, ecs, source};

pub use scope::{Area, Pattern, Scope, is_a_person, is_below, same};
use scope::{SYSTEM, order};
use store::{Entry, Known, Person, Values};
pub use usual::USUAL;
pub use value::Value;
#[cfg(windows)]
pub use windows::ThisHost;

/// Takes the name of a key, and says whether to go on.
pub type EachKey<'a> = dyn FnMut(&str) -> bool + 'a;
/// The same of a value: its name, its kind, what is in it, and how long that
/// is.
pub type EachValue<'a> = dyn FnMut(&str, u32, &[u8], usize) -> bool + 'a;

/// What reads the registry.
pub trait Source {
    /// Gives `each` the name of each key in `key`.
    ///
    /// # Errors
    /// [`NotFound`](io::ErrorKind::NotFound) if there is no such key, and
    /// another one if it cannot be read.
    fn keys(&mut self, key: &str, each: &mut EachKey<'_>) -> io::Result<()>;

    /// Gives `each` every value in `key`, or only those with one of `names`
    /// unless that is empty.
    ///
    /// # Errors
    /// As [`keys`](Self::keys).
    fn values(&mut self, key: &str, names: &[String], each: &mut EachValue<'_>) -> io::Result<()>;
}

/// How far below a key others are looked for.
const MAX_DEPTH: usize = 8;
/// Most keys found by their names in one area: Windows has some 2000 of those
/// that are checked usually. And most values in one of them, and bytes of
/// names and texts kept of them all.
const MAX_KEYS: usize = 16 * 1024;
const MAX_VALUES: usize = 4096;
const MAX_BYTES: usize = 2 * 1024 * 1024;
/// The same of what one person has in the keys of one pattern. They may be
/// hostile, and are neither to keep the agent busy nor to take the room of the
/// others.
const MAX_KEYS_OF_A_PERSON: usize = 64;
const MAX_VALUES_OF_A_PERSON: usize = 256;
const MAX_BYTES_OF_A_PERSON: usize = 64 * 1024;
/// Most people whose keys are checked.
const MAX_PEOPLE: usize = 1024;
/// As much room for the names of keys is kept until the next look.
const KEEP_NAMES: usize = 64 * 1024;
/// How much of what a value says is in the sentence about it.
const MAX_SAID: usize = 200;
/// What the value without a name is called.
const DEFAULT: &str = "(Default)";

/// Knows what is in the registry, and says what changes.
pub struct Checker {
    scope: Scope,
    known: Known,
    /// What was checked so far: what is found elsewhere is new to us and not
    /// new on this host.
    before: Vec<Pattern>,
    /// The areas that have been looked at.
    begun: Vec<Area>,
    has_people: bool,
    /// The number of the last look.
    scan: u32,
    found: Found,
    state: Option<PathBuf>,
    unsaved: bool,
    over: bool,
    said_over: bool,
    /// The name this host's events carry.
    name: String,
    event: Event,
    text: String,
}

/// A value that is not what it was.
struct Change {
    key: String,
    name: String,
    was: Option<Value>,
    is: Option<Value>,
    /// Whether there is nothing to tell of.
    is_quiet: bool,
}

/// What a look at an area finds, and the room for it.
#[derive(Default)]
struct Found {
    changes: Vec<Change>,
    keys: usize,
    bytes: usize,
    /// How many of them there may be where it is.
    most_keys: usize,
    most_bytes: usize,
    /// Keys that cannot be read, which does not mean that they are gone.
    unread: Vec<String>,
    /// Keys with more in them than there is room for. What of them was not
    /// seen is forgotten, or somebody could have ever more of it kept.
    full: Vec<String>,
    over: bool,
    /// The key it is at.
    path: String,
    value: Value,
    names: Names,
}

/// Some names, one after the other.
#[derive(Default)]
struct Names {
    text: String,
    ends: Vec<usize>,
}

impl Names {
    fn push(&mut self, name: &str) {
        self.text.push_str(name);
        self.ends.push(self.text.len());
    }

    /// Where the one with the number `i` begins.
    fn start(&self, i: usize) -> usize {
        let before = i.checked_sub(1).and_then(|i| self.ends.get(i));
        before.copied().unwrap_or(0)
    }

    fn get(&self, i: usize) -> &str {
        let end = self.ends.get(i).copied().unwrap_or(0);
        self.text.get(self.start(i)..end).unwrap_or_default()
    }

    fn truncate(&mut self, len: usize) {
        self.text.truncate(self.start(len));
        self.ends.truncate(len);
    }
}

impl Checker {
    /// For the values in `scope`, with what was saved in `state`. Without it,
    /// what changed while the agent was not running is not found.
    ///
    /// # Errors
    /// If something was saved and cannot be read.
    pub fn new(name: &str, scope: Scope, state: Option<PathBuf>) -> io::Result<Checker> {
        let mut known = match &state {
            Some(path) => store::load(path)?,
            None => Known::default(),
        };
        known.values.retain(|key, e| scope.covers(key, &e.name));
        Ok(Checker {
            before: std::mem::take(&mut known.paths),
            known,
            scope,
            begun: Vec::new(),
            has_people: false,
            scan: 0,
            found: Found::default(),
            state,
            unsaved: false,
            over: false,
            said_over: false,
            name: name.to_owned(),
            event: Event::new(0, source::INTEGRITY, Limits::DEFAULT),
            text: String::new(),
        })
    }

    /// Whether somebody is signed in whose keys are checked.
    #[must_use]
    pub fn has_people(&self) -> bool {
        self.has_people
    }

    /// The patterns of what is checked.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// How many values are known.
    #[must_use]
    pub fn len(&self) -> usize {
        self.known.values.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks at all that is checked in `area`, and has `send` take an event for
    /// each value that is not what it was. Says whether there was any.
    pub fn look(
        &mut self,
        area: Area,
        source: &mut dyn Source,
        send: &mut dyn FnMut(&Event),
    ) -> bool {
        self.scan = self.scan.wrapping_add(1).max(1);
        if area == Area::Users {
            self.who_is_here(source, false);
        }
        let mut look = Look {
            scope: &self.scope,
            known: &mut self.known,
            area,
            scan: self.scan,
            source,
            found: &mut self.found,
        };
        for pattern in self.scope.paths.iter().filter(|p| p.is_in(area)) {
            look.found.path.clear();
            (look.found.most_keys, look.found.most_bytes) = (MAX_KEYS, MAX_BYTES);
            look.step(pattern, 0);
        }
        // Somebody who signed out meanwhile took their keys along.
        if area == Area::Users {
            self.who_is_here(source, true);
            let mut people = self.known.people.iter();
            self.has_people = people.any(|p| p.is_here(self.scan));
        }
        let any = self.compare(area, send);
        for p in &mut self.known.people {
            if p.is_here(self.scan) && !p.is_known {
                p.is_known = true;
                self.unsaved = true;
            }
        }
        self.over |= self.found.clear();
        self.begun(area, send);
        any
    }

    /// Takes note of who is signed in, before they are looked at and after.
    fn who_is_here(&mut self, source: &mut dyn Source, after: bool) {
        let (people, scan) = (&mut self.known.people, self.scan);
        let over = &mut self.found.over;
        let _ = source.keys("HKU", &mut |who| {
            if !is_a_person(who) {
                return true;
            }
            if let Some(p) = people.iter_mut().find(|p| same(&p.id, who)) {
                let at = if after { &mut p.stayed } else { &mut p.came };
                *at = scan;
            } else if people.len() >= MAX_PEOPLE {
                *over = true;
            } else {
                people.push(Person {
                    id: who.to_owned(),
                    came: if after { 0 } else { scan },
                    stayed: 0,
                    is_known: false,
                });
            }
            true
        });
    }

    /// Makes what was found in `area` what is known, and tells of the
    /// difference.
    fn compare(&mut self, area: Area, send: &mut dyn FnMut(&Event)) -> bool {
        let Checker {
            known, found, scan, ..
        } = self;
        let (people, scan) = (&known.people, *scan);
        let is_here = |key: &str| {
            let of = |p: &Person| p.is_here(scan) && same(&p.id, owner(key));
            area != Area::Users || people.iter().any(of)
        };
        let mut changes = std::mem::take(&mut found.changes);
        changes.retain(|c| is_here(&c.key));
        let is_gone = |key: &str, e: &Entry| {
            let is_unread = || found.unread.iter().any(|u| is_below(key, u));
            e.seen != scan && Area::of(key) == area && is_here(key) && !is_unread()
        };
        for (key, e) in known.values.iter() {
            if is_gone(key, e) {
                changes.push(Change {
                    key: key.to_owned(),
                    name: e.name.clone(),
                    was: Some(e.value.clone()),
                    is: None,
                    is_quiet: is_copy(&known.values, key)
                        || found.full.iter().any(|f| is_below(key, f)),
                });
            }
        }
        if changes.is_empty() {
            return false;
        }
        // One that two patterns are about is there twice.
        changes.sort_by(|a, b| order(&a.key, &b.key).then_with(|| order(&a.name, &b.name)));
        changes.dedup_by(|b, a| same(&a.key, &b.key) && same(&a.name, &b.name));
        known.values.retain(|key, e| !is_gone(key, e));
        for c in &mut changes {
            if let Some(is) = &c.is {
                c.was = known.values.put(&c.key, &c.name, is.clone(), scan);
            }
        }
        for c in &mut changes {
            c.is_quiet |= (c.was.is_none() && !self.is_known(&c.key, &c.name))
                || (c.is.is_some() && is_copy(&self.known.values, &c.key));
            if !c.is_quiet {
                self.tell(c, send);
            }
        }
        self.unsaved = true;
        true
    }

    /// Whether a value would have been seen before, had it been there. If not,
    /// it is new to us and not to this host.
    fn is_known(&self, key: &str, name: &str) -> bool {
        let of = |p: &Person| p.is_known && same(&p.id, owner(key));
        (Area::of(key) != Area::Users || self.known.people.iter().any(of))
            && self.before.iter().any(|p| p.covers(key, name))
    }

    /// Says what it begins with once every area has been looked at.
    fn begun(&mut self, area: Area, send: &mut dyn FnMut(&Event)) {
        if self.begun.len() < Area::ALL.len() && !self.begun.contains(&area) {
            self.begun.push(area);
        }
        if self.begun.len() == Area::ALL.len() && self.before != self.scope.paths {
            self.before.clone_from(&self.scope.paths);
            self.unsaved = true;
            let n = self.len();
            self.begin("baseline");
            self.text.clear();
            let _ = write!(self.text, "{n}");
            self.event.push_field("registry.count", &self.text);
            self.text.clear();
            let _ = write!(
                self.text,
                "Began to check {n} value{} of the registry, in {} places",
                if n == 1 { "" } else { "s" },
                self.scope.paths.len()
            );
            self.event.set_message(&self.text);
            send(&self.event);
        }
        if self.over && !self.said_over {
            self.said_over = true;
            self.begin("not-checked");
            self.event.set_message(
                "Not all of the registry is checked: there are more values than an agent keeps \
                 track of",
            );
            send(&self.event);
        }
    }

    /// Whether there is something to [`save`](Self::save).
    #[must_use]
    pub fn unsaved(&self) -> bool {
        self.unsaved
    }

    /// Saves what is known. To be called once the hub has every event this
    /// gave: what is saved is not told again.
    ///
    /// # Errors
    /// If it cannot be written. Call it again later: nothing is forgotten.
    pub fn save(&mut self) -> io::Result<()> {
        if let Some(path) = &self.state {
            self.known.paths.clone_from(&self.before);
            store::save(path, &self.known)?;
        }
        self.unsaved = false;
        Ok(())
    }

    /// Says what became of a value.
    fn tell(&mut self, change: &Change, send: &mut dyn FnMut(&Event)) {
        let Change { key, name, .. } = change;
        let (was, is) = (change.was.as_ref(), change.is.as_ref());
        let (action, said) = match (was, is) {
            (None, _) => ("created", "created"),
            (_, None) => ("deleted", "deleted"),
            _ => ("modified", "changed"),
        };
        self.begin(action);
        let Checker { event, text, .. } = self;
        let name = if name.is_empty() { DEFAULT } else { name };
        text.clear();
        let _ = write!(text, "{key}\\{name}");
        event.push_field(ecs::REGISTRY_PATH, text);
        let (hive, below) = key.split_once('\\').unwrap_or((key, ""));
        event.push_field("registry.hive", hive);
        event.push_field("registry.key", below);
        event.push_field("registry.value", name);
        if let Some(v) = is.or(was) {
            event.push_field("registry.data.type", v.kind_name());
            event.push_field(ecs::REGISTRY_VALUE, &v.text);
        }
        if let (Some(v), Some(_)) = (was, is) {
            event.push_field("registry.previous.data.strings", &v.text);
        }
        if Area::of(key) == Area::Users {
            event.push_field(ecs::USER_ID, owner(key));
        }
        let _ = write!(text, " was {said}");
        let _ = match (was, is) {
            (None, Some(v)) => write!(text, ": {}", Short(&v.text)),
            (Some(v), None) => write!(text, "; it was {}", Short(&v.text)),
            (Some(a), Some(b)) => {
                write!(text, ", from {} to {}", Short(&a.text), Short(&b.text))
            }
            (None, None) => Ok(()),
        };
        event.set_message(text);
        send(event);
    }

    /// An event of ours about `action`, with nothing else in it yet.
    fn begin(&mut self, action: &str) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = i64::try_from(now.unwrap_or_default().as_nanos()).unwrap_or(i64::MAX);
        self.event.reset(now, source::INTEGRITY);
        self.event.push_field(ecs::HOST_NAME, &self.name);
        self.event.push_field(ecs::EVENT_ACTION, action);
    }
}

/// What a value says, or its beginning.
struct Short<'a>(&'a str);

impl std::fmt::Display for Short<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return f.write_str("nothing");
        }
        match self.0.char_indices().nth(MAX_SAID) {
            Some((end, _)) => write!(f, "{}…", self.0.get(..end).unwrap_or_default()),
            None => f.write_str(self.0),
        }
    }
}

impl Person {
    /// Whether they were signed in all through the look `scan`.
    fn is_here(&self, scan: u32) -> bool {
        self.came == scan && self.stayed == scan
    }
}

impl Found {
    /// Takes note of how it went to read the key where it is.
    fn end(&mut self, read: &io::Result<()>, too_many: bool) {
        self.over |= too_many;
        if too_many {
            self.full.push(self.path.clone());
        } else if read
            .as_ref()
            .is_err_and(|e| e.kind() != io::ErrorKind::NotFound)
        {
            self.unread.push(self.path.clone());
        }
    }

    /// Makes room for the next look. Says whether this one was too much.
    fn clear(&mut self) -> bool {
        self.changes.clear();
        self.unread.clear();
        self.full.clear();
        self.names.truncate(0);
        self.names.text.shrink_to(KEEP_NAMES);
        self.names.ends.shrink_to(KEEP_NAMES / size_of::<usize>());
        (self.keys, self.bytes) = (0, 0);
        std::mem::take(&mut self.over)
    }
}

/// Finds the keys of a pattern and reads their values.
struct Look<'a> {
    scope: &'a Scope,
    known: &'a mut Known,
    area: Area,
    scan: u32,
    source: &'a mut dyn Source,
    found: &'a mut Found,
}

impl Look<'_> {
    /// Goes on from where it is, which fits the first `depth` parts of
    /// `pattern`.
    fn step(&mut self, pattern: &Pattern, mut depth: usize) {
        let parts = pattern.parts();
        while let Some(part) = parts.get(depth) {
            if part == "*" {
                self.go_below(pattern, depth + 1);
                return;
            }
            if depth > 0 {
                self.found.path.push('\\');
            }
            self.found.path.push_str(part);
            depth += 1;
        }
        self.read(pattern.names());
        if pattern.is_deep() && depth < parts.len() + MAX_DEPTH {
            self.go_below(pattern, depth + 1);
        }
    }

    /// Goes on with each key in the one where it is.
    fn go_below(&mut self, pattern: &Pattern, depth: usize) {
        let (first, len) = (self.found.names.ends.len(), self.found.path.len());
        self.list();
        for i in first..self.found.names.ends.len() {
            let Found { path, names, .. } = &mut *self.found;
            path.push('\\');
            path.push_str(names.get(i));
            if self.area == Area::Users && len == "HKU".len() {
                self.found.most_keys = MAX_KEYS.min(self.found.keys + MAX_KEYS_OF_A_PERSON);
                self.found.most_bytes = MAX_BYTES.min(self.found.bytes + MAX_BYTES_OF_A_PERSON);
            }
            self.step(pattern, depth);
            self.found.path.truncate(len);
        }
        self.found.names.truncate(first);
    }

    /// Adds the names of the keys in the one where it is, if they are in this
    /// area.
    fn list(&mut self) {
        let Found {
            path,
            names,
            keys,
            most_keys,
            ..
        } = &mut *self.found;
        if path == "HKU" {
            if self.area == Area::Users {
                let here = self.known.people.iter().filter(|p| p.came == self.scan);
                here.for_each(|p| names.push(&p.id));
            } else {
                SYSTEM.iter().for_each(|who| names.push(who));
            }
            return;
        }
        let mut too_many = false;
        let read = self.source.keys(path, &mut |name| {
            too_many = keys >= most_keys || names.text.len() >= MAX_BYTES;
            if !too_many {
                *keys += 1;
                names.push(name);
            }
            !too_many
        });
        self.found.end(&read, too_many);
    }

    /// Reads those of the values where it is that are checked, all of them or
    /// the ones with these `names`.
    fn read(&mut self, names: &[String]) {
        let Found {
            changes,
            bytes,
            most_bytes,
            path,
            value,
            ..
        } = &mut *self.found;
        let most = match self.area {
            Area::Users => MAX_VALUES_OF_A_PERSON,
            _ => MAX_VALUES,
        };
        let (scope, scan, mut n, mut too_many) = (self.scope, self.scan, 0, false);
        let entries = self.known.values.of_mut(path);
        let each = &mut |name: &str, kind, data: &[u8], size| {
            if scope.hides(path, name) {
                return true;
            }
            value.read(kind, data, size);
            n += 1;
            *bytes += name.len() + value.text.len() + if n == 1 { path.len() } else { 0 };
            too_many = n > most || *bytes > *most_bytes;
            if too_many {
                return false;
            }
            let at = store::find(entries, name).ok();
            if let Some(e) = at.and_then(|i| entries.get_mut(i)) {
                e.seen = scan;
                if e.value == *value {
                    return true;
                }
            }
            changes.push(Change {
                key: path.clone(),
                name: name.to_owned(),
                was: None,
                is: Some(value.clone()),
                is_quiet: false,
            });
            true
        };
        let read = self.source.values(path, names, each);
        self.found.end(&read, too_many);
    }
}

/// Whose the key `key` of `HKU` is.
fn owner(key: &str) -> &str {
    key.split('\\').nth(1).unwrap_or_default()
}

/// Whether the key `key` is of the copy of a service that Windows makes for
/// somebody who signs in, `CDPUserSvc_5f1c2` of `CDPUserSvc`, and takes away
/// when they leave. One that is not the same as what it is a copy of is none.
fn is_copy(values: &Values, key: &str) -> bool {
    const SERVICES: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
    /// The bit in the type of a service that is a copy.
    const COPY: u32 = 0x80;
    let below = key
        .get(SERVICES.len() + 1..)
        .filter(|_| is_below(key, SERVICES));
    let Some(below) = below else {
        return false;
    };
    let (service, rest) = below.split_at(below.find('\\').unwrap_or(below.len()));
    let Some((of, number)) = service.rsplit_once('_') else {
        return false;
    };
    if !(4..=8).contains(&number.len()) || !number.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let is_type = |e: &&Entry| same(&e.name, "Type");
    let service = values.of(&format!("{SERVICES}\\{service}"));
    let kind = service.iter().find(is_type).and_then(|e| {
        let hex = e.value.text.strip_prefix("DWORD (0x")?.strip_suffix(')')?;
        u32::from_str_radix(hex, 16).ok()
    });
    let but_type = |entries: &'_ [Entry]| -> Vec<(String, Value)> {
        let others = entries.iter().filter(|e| !is_type(e));
        others
            .map(|e| (e.name.to_ascii_lowercase(), e.value.clone()))
            .collect()
    };
    kind.is_some_and(|k| k & COPY != 0)
        && but_type(values.of(key)) == but_type(values.of(&format!("{SERVICES}\\{of}{rest}")))
}

#[cfg(test)]
mod tests;
