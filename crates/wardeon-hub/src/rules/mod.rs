// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules the hub matches events with: those built in, those of the
//! operator's folder, and those written in the console, each of which may
//! take the place of one before it. Any may be turned off.
//!
//! They change while the hub runs. A change is read and tested whole before
//! anything is stored, and refused if a rule that runs would stop because of
//! it: a hub that quietly looks for less is the worst it can do. Then the
//! thread that takes events changes over between two batches.

mod past;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

use wardeon_detect::builtin;
use wardeon_detect::ruleset::{Info, Ruleset, Source, State};
use wardeon_detect::sigma;

pub use past::{MAX_HOURS, past};

use crate::accounts::{Failed, replace};
use crate::book::{self, Block, lines, one_line};
use crate::config::Settings;
use crate::state::folder;

const FILE: &str = "own-rules";
/// The first line, so that another version refuses a file it would misread.
const HEAD: &str = "wardeon-rules 1";
/// Where a rule written in the console says it came from.
pub const ORIGIN: &str = "the console";

/// The most rules written in the console, and the most that are turned on or
/// off there.
pub const MAX_OWN: usize = 1_000;
const MAX_SWITCHED: usize = 1_000;
/// The longest text of one.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
const MAX_ID_BYTES: usize = 128;

/// The rule that tells of changes to rules. Whoever takes over an account
/// would begin with this one.
const TELLS: &str = "a2f3c7d4-6b1e-4f58-9d0a-7e5c1b8f2a63";

/// A rule written in the console.
#[derive(Clone, Debug, PartialEq)]
pub struct Own {
    pub id: String,
    pub text: String,
    pub by: String,
    pub changed: i64,
}

/// A rule that somebody turned on or off.
#[derive(Clone, Debug, PartialEq)]
pub struct Switch {
    pub id: String,
    pub on: bool,
    pub by: String,
    pub changed: i64,
}

/// What is in the file.
#[derive(Clone, Default)]
struct Book {
    own: Vec<Arc<Own>>,
    switches: Vec<Switch>,
    /// What another version wrote, kept as it is.
    unread: Vec<String>,
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "rule")? {
            if let Some(own) = Own::read(&block) {
                book.own.push(Arc::new(own));
            } else if let Some(switch) = Switch::read(&block) {
                book.switches.push(switch);
            } else {
                book.unread.push(block.raw);
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        for (n, o) in (1..).zip(&self.own) {
            let (id, text) = (one_line(&o.id), one_line(&o.text));
            let _ = writeln!(
                s,
                "rule {n}\nid {id}\ntext {text}\nby {}\nchanged {}",
                o.by, o.changed
            );
        }
        for (n, w) in (self.own.len() + 1..).zip(&self.switches) {
            let on = if w.on { "on" } else { "off" };
            let _ = writeln!(
                s,
                "rule {n}\nid {}\nswitched {on}\nby {}\nchanged {}",
                one_line(&w.id),
                w.by,
                w.changed
            );
        }
        s.extend(self.unread.iter().map(String::as_str));
        s
    }

    fn own(&self, id: &str) -> Option<&Arc<Own>> {
        self.own.iter().find(|o| o.id == id)
    }
}

/// Whether a block has these lines and no others, which a later version
/// would mean something by.
fn is(block: &Block<'_>, known: [&str; 4]) -> bool {
    block.lines.len() == known.len() && known.iter().all(|k| block.get(k).is_some())
}

impl Own {
    fn read(block: &Block<'_>) -> Option<Own> {
        is(block, ["id", "text", "by", "changed"]).then_some(())?;
        Some(Own {
            id: lines(block.get("id")?),
            text: lines(block.get("text")?),
            by: block.get("by")?.to_owned(),
            changed: block.get("changed")?.parse().ok()?,
        })
    }
}

impl Switch {
    fn read(block: &Block<'_>) -> Option<Switch> {
        is(block, ["id", "switched", "by", "changed"]).then_some(())?;
        Some(Switch {
            id: lines(block.get("id")?),
            on: match block.get("switched")? {
                "on" => true,
                "off" => false,
                _ => return None,
            },
            by: block.get("by")?.to_owned(),
            changed: block.get("changed")?.parse().ok()?,
        })
    }
}

/// One rule, as somebody asks for it.
pub struct Found {
    pub info: Info,
    /// As its author wrote it. Empty if its file is gone.
    pub text: String,
    pub own: Option<Arc<Own>>,
    pub switch: Option<Switch>,
    /// The titles of the rules that run and count what this one matches.
    pub followed_by: Vec<String>,
}

/// The rules with one more, not in force yet.
pub struct Draft {
    pub rules: Ruleset,
    pub id: String,
    /// The titles of the rules that would raise no alert of their own any
    /// more, as the new one counts what they match.
    pub silences: Vec<String>,
}

/// What somebody wants the rules to be like.
pub enum Change<'a> {
    /// A rule with this text, in place of the one with this id if there is
    /// one. `seen` is when that was last written, as whoever asks saw it.
    Write {
        text: &'a str,
        id: &'a str,
        seen: i64,
    },
    Remove(&'a str),
    Switch(&'a str, bool),
    /// The same, with what is in the folder now.
    Reload,
}

/// What a change came to.
#[derive(Debug)]
pub struct Changed {
    /// The title of the rule it was about.
    pub title: String,
    /// How it is known now. `None` if it is gone.
    pub info: Option<Info>,
    /// Where the rule was from that it took the place of, or that runs in its
    /// place again.
    pub other: Option<String>,
    pub silences: Vec<String>,
}

/// The rules in force, and what was written about them in the console.
pub struct Rules {
    data: PathBuf,
    folder: Option<PathBuf>,
    now: RwLock<Arc<Ruleset>>,
    book: RwLock<Book>,
    /// Held for writing while the rules change, and for reading by whoever
    /// stores something that depends on them.
    changing: RwLock<()>,
}

/// The rules, which stay these while this is held.
pub struct Steady<'a> {
    _held: RwLockReadGuard<'a, ()>,
    pub rules: Arc<Ruleset>,
}

impl Rules {
    /// Reads the rules, and says in the log which do not run.
    ///
    /// # Errors
    /// If the operator's folder or the file of the console cannot be read.
    pub fn open(settings: &Settings) -> io::Result<Rules> {
        let book = book::open(&settings.data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            eprintln!(
                "wardeon-hub: {} rule(s) from the console are not used: this version cannot read \
                 them",
                book.unread.len()
            );
        }
        let set = load(settings.rules.as_deref(), &book)?;
        for i in set.infos() {
            if let State::Failed(why) = &i.state {
                eprintln!(
                    "wardeon-hub: rule {:?} from {} does not run: {why}",
                    i.title, i.origin
                );
            }
        }
        Ok(Rules {
            data: settings.data.clone(),
            folder: settings.rules.clone(),
            now: RwLock::new(Arc::new(set)),
            book: RwLock::new(book),
            changing: RwLock::default(),
        })
    }

    /// Those in force.
    pub fn now(&self) -> Arc<Ruleset> {
        Arc::clone(&self.now.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Those in force, and no others until what this gives is dropped. Waits
    /// while they change, so not for the thread that takes events.
    pub fn steady(&self) -> Steady<'_> {
        let held = self.changing.read();
        Steady {
            _held: held.unwrap_or_else(PoisonError::into_inner),
            rules: self.now(),
        }
    }

    /// Puts `rules` in force. For the thread that takes events.
    pub fn adopt(&self, rules: &Arc<Ruleset>) {
        let mut now = self.now.write().unwrap_or_else(PoisonError::into_inner);
        *now = Arc::clone(rules);
    }

    fn book(&self) -> RwLockReadGuard<'_, Book> {
        self.book.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many were written in the console and cannot be read.
    pub fn unread(&self) -> usize {
        self.book().unread.len()
    }

    /// The rule with this id.
    ///
    /// # Errors
    /// If the file it is in cannot be read.
    pub fn get(&self, id: &str) -> io::Result<Option<Found>> {
        let rules = self.now();
        let book = self.book().clone();
        let own = book.own(id).cloned();
        let mut infos = rules.infos().iter().filter(|i| i.id == id);
        // A rule from the console that cannot be read leaves the one it was
        // to replace running. Who asks wants to put it right.
        let is_own = |i: &&Info| i.origin == ORIGIN;
        let first = infos.clone().next();
        let Some(info) = infos.find(is_own).filter(|_| own.is_some()).or(first) else {
            return Ok(None);
        };
        let text = match &own {
            Some(o) => o.text.clone(),
            None => self.text(&info.origin, id)?,
        };
        Ok(Some(Found {
            info: info.clone(),
            text,
            own,
            switch: book.switches.into_iter().find(|s| s.id == id),
            followed_by: rules.followed_by(id).map(|i| i.title.clone()).collect(),
        }))
    }

    /// The text of the rule `id`, which came from `origin`.
    fn text(&self, origin: &str, id: &str) -> io::Result<String> {
        let of = |text: &str| {
            let mut all = sigma::parse_at(text).into_iter().rev();
            let (_, at) = all.find(|(r, _)| match r {
                Ok(r) => r.id == id,
                Err(e) => e.id == id,
            })?;
            text.get(at).map(str::to_owned)
        };
        let found = if origin == builtin::ORIGIN {
            builtin::sources().find_map(|s| of(s.text))
        } else {
            let files = match &self.folder {
                Some(dir) => folder(dir, "rules")?,
                None => Vec::new(),
            };
            let file = files.iter().find(|(name, _)| name == origin);
            file.and_then(|(_, text)| of(text))
        };
        Ok(found.unwrap_or_default())
    }

    /// The rules as they would be with the rule `text` in place of `id`, or
    /// beside the others if that is empty.
    ///
    /// # Errors
    /// If it cannot be: what is wrong, in words for whoever wrote it.
    pub fn draft(&self, text: &str, id: &str) -> Result<Draft, Failed> {
        let now = self.now();
        let mut book = self.book().clone();
        let own = written(&now, text, id).map_err(Failed::Asked)?;
        let id = own.id.clone();
        put(&mut book, own).map_err(Failed::Asked)?;
        let rules = load(self.folder.as_deref(), &book)?;
        runs(&rules, &id).map_err(Failed::Asked)?;
        nothing_stops(&now, &rules, &id).map_err(Failed::Asked)?;
        let silences = silenced(&now, &rules, &id);
        Ok(Draft {
            rules,
            id,
            silences,
        })
    }

    /// Changes the rules: in the file first, and then `adopt` puts them in
    /// force and waits until they are. Waits for the disk.
    ///
    /// # Errors
    /// If it makes no sense, a rule would stop that runs now, the file cannot
    /// be written, or `adopt` fails.
    pub fn change(
        &self,
        what: &Change<'_>,
        by: &str,
        at: i64,
        adopt: impl FnOnce(Arc<Ruleset>) -> Result<(), Failed>,
    ) -> Result<Changed, Failed> {
        let held = self.changing.write();
        let _held = held.unwrap_or_else(PoisonError::into_inner);
        let now = self.now();
        let mut book = self.book().clone();
        let before = |id: &str| now.infos().iter().find(|i| i.id == id);
        let id = apply(&mut book, &now, what, by, at).map_err(Failed::Asked)?;
        let rules = load(self.folder.as_deref(), &book)?;
        match what {
            Change::Write { .. } | Change::Switch(_, true) => {
                runs(&rules, &id).map_err(Failed::Asked)?;
            }
            Change::Remove(_) | Change::Switch(_, false) | Change::Reload => {}
        }
        if !matches!(what, Change::Reload) {
            nothing_stops(&now, &rules, &id).map_err(Failed::Asked)?;
            let text = book.text();
            if text.len() > book::MAX_FILE_BYTES {
                let why = "the rules from the console together are too large";
                return Err(Failed::Asked(why.into()));
            }
            replace(&self.data, FILE, &text).map_err(Failed::File)?;
        }
        let info = rules.infos().iter().find(|i| i.id == id).cloned();
        let other = match what {
            Change::Remove(_) => info.as_ref().map(|i| i.origin.clone()),
            _ => info.as_ref().and_then(|i| i.replaced.clone()),
        };
        let title = match what {
            Change::Write { .. } => info.as_ref(),
            _ => before(&id),
        };
        let changed = Changed {
            title: title.map_or_else(String::new, |i| i.title.clone()),
            other,
            silences: silenced(&now, &rules, &id),
            info,
        };
        *self.book.write().unwrap_or_else(PoisonError::into_inner) = book;
        adopt(Arc::new(rules))?;
        Ok(changed)
    }
}

/// All the rules there are: the built-in ones, those of the operator's folder
/// and those from the console.
fn load(dir: Option<&Path>, book: &Book) -> io::Result<Ruleset> {
    let files = match dir {
        Some(dir) => folder(dir, "rules")?,
        None => Vec::new(),
    };
    let mut sources: Vec<Source<'_>> = builtin::sources().collect();
    sources.extend(files.iter().map(|(origin, text)| Source { origin, text }));
    sources.extend(book.own.iter().map(|o| Source {
        origin: ORIGIN,
        text: &o.text,
    }));
    let switches: HashMap<String, bool> = { book.switches.iter() }
        .map(|s| (s.id.clone(), s.on))
        .collect();
    Ok(Ruleset::switched(&sources, &switches))
}

/// Changes `book` as `what` says. Gives the id of the rule it is about.
fn apply(
    book: &mut Book,
    now: &Ruleset,
    what: &Change<'_>,
    by: &str,
    at: i64,
) -> Result<String, String> {
    match *what {
        Change::Write { text, id, seen } => {
            if let Some(o) = book.own(id)
                && o.changed != seen
            {
                return Err(format!(
                    "{} changed this rule in the meantime; open it again to see how",
                    o.by
                ));
            }
            let own = Own {
                by: by.to_owned(),
                changed: at,
                ..written(now, text, id)?
            };
            let id = own.id.clone();
            put(book, own)?;
            Ok(id)
        }
        Change::Remove(id) => {
            let own = book.own.iter().position(|o| o.id == id);
            let own = own.ok_or("there is no rule from the console with this id any more")?;
            book.own.remove(own);
            // It was this one that was turned off, and not what comes back.
            book.switches.retain(|s| s.id != id);
            Ok(id.to_owned())
        }
        Change::Switch(id, on) => {
            if id == TELLS && !on {
                return Err(KEPT.into());
            }
            if id.is_empty() || !now.infos().iter().any(|i| i.id == id) {
                return Err("there is no such rule any more".into());
            }
            book.switches.retain(|s| s.id != id);
            if book.switches.len() >= MAX_SWITCHED {
                return Err(format!(
                    "{MAX_SWITCHED} rules are turned on or off here, the most"
                ));
            }
            book.switches.push(Switch {
                id: id.to_owned(),
                on,
                by: by.to_owned(),
                changed: at,
            });
            Ok(id.to_owned())
        }
        Change::Reload => Ok(String::new()),
    }
}

const KEPT: &str = "this rule tells of changes to the rules, so it stays as it is";

/// The one rule in `text`, to take the place of `id` or to be new.
fn written(now: &Ruleset, text: &str, id: &str) -> Result<Own, String> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!("a rule is at most {} KiB", MAX_TEXT_BYTES / 1024));
    }
    let text = text.replace("\r\n", "\n");
    let mut all = sigma::parse(&text);
    let rule = match (all.pop(), all.is_empty()) {
        (Some(rule), true) => rule.map_err(|e| e.to_string())?,
        (None, _) => return Err("there is no rule in this".into()),
        (Some(_), false) => return Err("write one rule at a time".into()),
    };
    if rule.id.len() > MAX_ID_BYTES || rule.id.chars().any(char::is_control) {
        return Err(format!("an `id` is at most {MAX_ID_BYTES} characters"));
    }
    if rule.id == TELLS {
        return Err(KEPT.into());
    }
    if id.is_empty() {
        if let Some(i) = now.infos().iter().find(|i| i.id == rule.id) {
            return Err(format!(
                "the rule {:?} has this `id`; change that one, or give this another",
                i.title
            ));
        }
    } else if rule.id != id {
        return Err(format!("the `id` of a rule stays as it is, which is {id}"));
    }
    Ok(Own {
        id: rule.id,
        text,
        by: String::new(),
        changed: 0,
    })
}

fn put(book: &mut Book, own: Own) -> Result<(), String> {
    let at = book.own.iter().position(|o| o.id == own.id);
    if at.is_none() && book.own.len() >= MAX_OWN {
        return Err(format!(
            "there are {MAX_OWN} rules from the console, the most"
        ));
    }
    let own = Arc::new(own);
    match at.and_then(|at| book.own.get_mut(at)) {
        Some(o) => *o = own,
        None => book.own.push(own),
    }
    Ok(())
}

/// Whether the rule `id` does what its author wants, which may be nothing.
fn runs(rules: &Ruleset, id: &str) -> Result<(), String> {
    for i in rules.infos().iter().filter(|i| i.id == id) {
        if let State::Failed(why) = &i.state {
            return Err(why.clone());
        }
    }
    Ok(())
}

/// Whether every rule that runs in `now` runs in `next`, the rule `id` aside.
fn nothing_stops(now: &Ruleset, next: &Ruleset, id: &str) -> Result<(), String> {
    let state = |rules: &Ruleset| -> HashMap<String, State> {
        let all = rules.infos().iter();
        all.map(|i| (i.id.clone(), i.state.clone())).collect()
    };
    let next = state(next);
    for i in now
        .infos()
        .iter()
        .filter(|i| i.state == State::Running && i.id != id)
    {
        let why = match next.get(&i.id) {
            Some(State::Running) => continue,
            Some(State::Failed(why)) => why.as_str(),
            Some(State::Off) => "its file turns it off now",
            None => "it is not in the folder of rules any more",
        };
        return Err(format!("the rule {:?} would stop: {why}", i.title));
    }
    Ok(())
}

/// The titles of the rules other than `id` that raise alerts in `now` and
/// only feed others in `next`.
fn silenced(now: &Ruleset, next: &Ruleset, id: &str) -> Vec<String> {
    let quiet = |i: &&Info| i.raises && i.id != id;
    let feeds = |i: &&Info| {
        let mut all = next.infos().iter().filter(|n| n.id == i.id);
        all.any(|n| n.state == State::Running && !n.raises)
    };
    let all = now.infos().iter().filter(quiet).filter(feeds);
    all.map(|i| i.title.clone()).collect()
}
