// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Dashboards and searches that people keep, and the dashboards that come
//! with the hub.
//!
//! They hold questions, never answers: each is asked anew when somebody
//! looks. [`count`] answers them.

pub mod count;
mod tally;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard};

use crate::accounts::{Failed, replace};
use crate::book::{self, Block, lines, one_line};
use crate::events::MAX_QUERY_BYTES;
use crate::proto::wardeon::v1::{
    Dashboard, Look, Measure, Panel, Question, SavedSearch, Severity, Subject,
};

const FILE: &str = "dashboards";
const HEAD: &str = "wardeon-dashboards 1";
const SEARCHES: &str = "searches";
const SEARCHES_HEAD: &str = "wardeon-searches 1";
/// Those that come with the hub, written as the file is.
const BUILT_IN: &str = include_str!("built_in.txt");

pub const MAX_DASHBOARDS: usize = 100;
pub const MAX_SEARCHES: usize = 200;
const MAX_PANELS: usize = 20;
const MAX_NAME_CHARS: usize = 100;
const MAX_TEXT_CHARS: usize = 500;
/// Groups or events in a panel, and groups in one over time: more lines than
/// that cannot be told apart.
const MAX_SHOWN: u32 = 50;
const MAX_LINES: u32 = 6;

/// What a change to one is called in the hub's own events.
pub const SAVED: &str = "dashboard-saved";
pub const REMOVED: &str = "dashboard-removed";
pub const SEARCH_SAVED: &str = "search-saved";
pub const SEARCH_REMOVED: &str = "search-removed";

const LOOKS: [(&str, Look); 4] = [
    ("number", Look::Number),
    ("time", Look::Time),
    ("top", Look::Top),
    ("events", Look::Events),
];
const MEASURES: [(&str, Measure); 3] = [
    ("sum", Measure::Sum),
    ("average", Measure::Average),
    ("largest", Measure::Largest),
];
const LEVELS: [(&str, Severity); 5] = [
    ("info", Severity::Info),
    ("low", Severity::Low),
    ("medium", Severity::Medium),
    ("high", Severity::High),
    ("critical", Severity::Critical),
];

fn word<T: PartialEq>(all: &[(&'static str, T)], of: &T) -> Option<&'static str> {
    all.iter().find(|(_, x)| x == of).map(|(w, _)| *w)
}

fn named<T: Copy>(all: &[(&'static str, T)], word: &str) -> Option<T> {
    all.iter().find(|(w, _)| *w == word).map(|(_, x)| *x)
}

/// A name or a title, without spaces around it.
fn name(given: &str, of: &str) -> Result<String, String> {
    let name = given.trim();
    let ok =
        (1..=MAX_NAME_CHARS).contains(&name.chars().count()) && !name.chars().any(char::is_control);
    ok.then(|| name.to_owned())
        .ok_or_else(|| format!("{of} has a name of 1 to {MAX_NAME_CHARS} characters"))
}

/// `given` as it is kept.
///
/// # Errors
/// If it cannot be shown, in words for whoever asked.
fn panel(given: &Panel, now: u64) -> Result<Panel, String> {
    let title = name(&given.title, "every panel")?;
    let wrong = |why: String| format!("the panel {title:?}: {why}");
    let mut q = given.question.clone().unwrap_or_default();
    q.search = q.search.trim().to_owned();
    q.by = q.by.trim().to_owned();
    q.field = q.field.trim().to_owned();
    if q.measure == Measure::Unspecified {
        q.measure = Measure::Count;
    }
    count::check(&q, now).map_err(wrong)?;
    let most = match given.look {
        Look::Unspecified => return Err(wrong("say how it is shown".into())),
        Look::Number if !q.by.is_empty() => {
            return Err(wrong("one number has no groups".into()));
        }
        Look::Top if q.by.is_empty() => {
            return Err(wrong("say what the largest groups are of".into()));
        }
        Look::Events if q.subject != Subject::Events || !q.by.is_empty() || !q.field.is_empty() => {
            return Err(wrong(
                "the latest events are found by a search alone".into(),
            ));
        }
        Look::Time => MAX_LINES,
        Look::Number | Look::Top | Look::Events => MAX_SHOWN,
    };
    if given.limit > most {
        return Err(wrong(format!("at most {most} are shown")));
    }
    Ok(Panel {
        title,
        look: given.look,
        question: Some(q),
        limit: given.limit,
        wide: given.wide,
    })
}

/// `given` as it is kept.
fn dashboard(given: &Dashboard, now: u64) -> Result<Dashboard, String> {
    let description = given.description.trim();
    if description.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "a description is at most {MAX_TEXT_CHARS} characters"
        ));
    }
    if !(1..=MAX_PANELS).contains(&given.panels.len()) {
        return Err(format!("a dashboard has 1 to {MAX_PANELS} panels"));
    }
    let panels = given.panels.iter().map(|p| panel(p, now));
    Ok(Dashboard {
        id: given.id.clone(),
        name: name(&given.name, "a dashboard")?,
        description: description.to_owned(),
        panels: panels.collect::<Result<_, _>>()?,
        ..Dashboard::default()
    })
}

fn write(d: &Dashboard, out: &mut String) {
    let _ = writeln!(out, "dashboard {}\nname {}", d.id, d.name);
    let _ = writeln!(out, "by {}\nchanged {}", d.changed_by, d.changed_unix_nanos);
    let _ = writeln!(out, "about {}", one_line(&d.description));
    for p in &d.panels {
        let _ = writeln!(out, "panel {}", p.title);
        let _ = writeln!(out, "look {}", word(&LOOKS, &p.look).unwrap_or_default());
        let q = p.question.clone().unwrap_or_default();
        if q.subject == Subject::Alerts {
            let level = word(&LEVELS, &q.min_severity).unwrap_or("all");
            let _ = writeln!(out, "alerts {level}");
        } else {
            let _ = writeln!(out, "events {}", one_line(&q.search));
        }
        if !q.by.is_empty() {
            let _ = writeln!(out, "of-each {}", q.by);
        }
        if let Some(m) = word(&MEASURES, &q.measure) {
            let _ = writeln!(out, "{m} {}", q.field);
        }
        if p.limit > 0 {
            let _ = writeln!(out, "most {}", p.limit);
        }
        if p.wide {
            out.push_str("wide yes\n");
        }
    }
}

/// What a file says of a dashboard. `None` if this version cannot read all of
/// it: shown without a part, it would be lost at the next change.
fn read(block: &Block<'_>, id: &str) -> Option<Dashboard> {
    let mut d = Dashboard {
        id: id.to_owned(),
        ..Dashboard::default()
    };
    for (key, value) in &block.lines {
        if *key == "panel" {
            d.panels.push(Panel {
                title: (*value).to_owned(),
                question: Some(Question::default()),
                ..Panel::default()
            });
            continue;
        }
        let Some(p) = d.panels.last_mut() else {
            match *key {
                "name" => (*value).clone_into(&mut d.name),
                "by" => (*value).clone_into(&mut d.changed_by),
                "changed" => d.changed_unix_nanos = value.parse().ok()?,
                "about" => d.description = lines(value),
                _ => return None,
            }
            continue;
        };
        let q = p.question.get_or_insert_default();
        match *key {
            "look" => p.look = named(&LOOKS, value)?,
            "events" => (q.subject, q.search) = (Subject::Events, lines(value)),
            "alerts" => {
                q.subject = Subject::Alerts;
                if *value != "all" {
                    q.min_severity = named(&LEVELS, value)?;
                }
            }
            "of-each" => (*value).clone_into(&mut q.by),
            "most" => p.limit = value.parse().ok()?,
            "wide" => p.wide = true,
            other => {
                q.measure = named(&MEASURES, other)?;
                (*value).clone_into(&mut q.field);
            }
        }
    }
    // A time that is a duration ago is measured from any time as well.
    let checked = dashboard(&d, u64::MAX / 2).ok()?;
    Some(Dashboard {
        changed_by: d.changed_by,
        changed_unix_nanos: d.changed_unix_nanos,
        ..checked
    })
}

/// What a file says. What this version cannot read is written back as it is.
#[derive(Clone)]
struct Book<T> {
    all: Vec<T>,
    unread: Vec<String>,
}

impl<T> Default for Book<T> {
    fn default() -> Book<T> {
        Book {
            all: Vec::new(),
            unread: Vec::new(),
        }
    }
}

impl<T> Book<T> {
    fn parse(
        text: &str,
        head: &str,
        word: &str,
        read: impl Fn(&Block<'_>) -> Option<T>,
    ) -> Option<Book<T>> {
        let mut book = Book::default();
        for block in book::blocks(text, head, word)? {
            match read(&block) {
                Some(x) => book.all.push(x),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self, head: &str, write: impl Fn(&T, &mut String)) -> Result<String, String> {
        let mut s = format!("{head}\n");
        self.all.iter().for_each(|x| write(x, &mut s));
        s.extend(self.unread.iter().map(String::as_str));
        if s.len() > book::MAX_FILE_BYTES {
            return Err("all of them together are too large; remove some first".to_owned());
        }
        Ok(s)
    }
}

/// The number of a dashboard that somebody made.
fn own(block: &Block<'_>) -> Option<Dashboard> {
    read(block, &block.id?.to_string())
}

fn write_search(s: &SavedSearch, out: &mut String) {
    let _ = writeln!(out, "search {}\nname {}", s.id, s.name);
    let _ = writeln!(out, "by {}\nchanged {}", s.changed_by, s.changed_unix_nanos);
    let _ = writeln!(out, "for {}", one_line(&s.search));
}

fn read_search(block: &Block<'_>) -> Option<SavedSearch> {
    let known = |(k, _): &(&str, &str)| matches!(*k, "name" | "by" | "changed" | "for");
    block.lines.iter().all(known).then_some(())?;
    Some(SavedSearch {
        id: block.id?,
        name: block.get("name")?.to_owned(),
        search: lines(block.get("for")?),
        changed_by: block.get("by")?.to_owned(),
        changed_unix_nanos: block.get("changed")?.parse().ok()?,
    })
}

/// A number no other of `all` has.
fn new_id(all: impl Iterator<Item = u64>, now: i64) -> u64 {
    let last = all.max().unwrap_or(0);
    u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1)
}

/// Whether a change that began with what was there at `seen` may be made to
/// what is there since `last`.
fn still(seen: i64, last: i64, by: &str) -> Result<(), String> {
    if seen == last {
        return Ok(());
    }
    Err(format!(
        "{by} changed it while you did; load it again, then make your change"
    ))
}

/// The dashboards and searches, for the API.
pub struct Dashboards {
    data: PathBuf,
    built_in: Vec<Dashboard>,
    all: RwLock<Book<Dashboard>>,
    searches: RwLock<Book<SavedSearch>>,
    /// Held while a file is written.
    changing: Mutex<()>,
}

impl Dashboards {
    /// Reads those in the hub's folder.
    ///
    /// # Errors
    /// If a file with them is there and cannot be read.
    pub fn open(data: &Path) -> io::Result<Dashboards> {
        let all = book::open(data, FILE, HEAD, |t| Book::parse(t, HEAD, "dashboard", own))?;
        let searches = book::open(data, SEARCHES, SEARCHES_HEAD, |t| {
            Book::parse(t, SEARCHES_HEAD, "search", read_search)
        })?;
        for (what, n) in [
            ("dashboard", all.unread.len()),
            ("search", searches.unread.len()),
        ] {
            if n > 0 {
                eprintln!("wardeon-hub: this version cannot read {n} {what}(s) that were kept");
            }
        }
        Ok(Dashboards {
            data: data.to_owned(),
            built_in: built_in(),
            all: RwLock::new(all),
            searches: RwLock::new(searches),
            changing: Mutex::default(),
        })
    }

    fn all(&self) -> RwLockReadGuard<'_, Book<Dashboard>> {
        self.all.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn kept(&self) -> RwLockReadGuard<'_, Book<SavedSearch>> {
        self.searches.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// All of them without their panels, and how many more there are that
    /// cannot be read.
    pub fn list(&self) -> (Vec<Dashboard>, usize) {
        let bare = |d: &Dashboard| Dashboard {
            panels: Vec::new(),
            ..d.clone()
        };
        let book = self.all();
        let mut own: Vec<Dashboard> = book.all.iter().map(bare).collect();
        own.sort_by_cached_key(|d| d.name.to_lowercase());
        let mut all: Vec<Dashboard> = self.built_in.iter().map(bare).collect();
        all.append(&mut own);
        (all, book.unread.len())
    }

    pub fn get(&self, id: &str) -> Option<Dashboard> {
        let of = |all: &[Dashboard]| all.iter().find(|d| d.id == id).cloned();
        of(&self.built_in).or_else(|| of(&self.all().all))
    }

    /// Adds one or changes one, as `by` asks for.
    ///
    /// # Errors
    /// If it makes no sense, somebody else changed it since, or the file
    /// cannot be written.
    pub fn save(&self, given: &Dashboard, by: &str, now: i64) -> Result<Dashboard, Failed> {
        let nanos = u64::try_from(now).unwrap_or(0);
        let mut new = dashboard(given, nanos).map_err(Failed::Asked)?;
        by.clone_into(&mut new.changed_by);
        new.changed_unix_nanos = now;
        self.change(|book| {
            if self.built_in.iter().any(|d| d.id == new.id) {
                return Err("this one comes with the hub; copy it and change the copy".into());
            }
            let other =
                |d: &&Dashboard| d.id != new.id && d.name.to_lowercase() == new.name.to_lowercase();
            if self.built_in.iter().chain(&book.all).any(|d| other(&d)) {
                return Err(format!("there is a dashboard {:?} already", new.name));
            }
            if new.id.is_empty() {
                if book.all.len() + book.unread.len() >= MAX_DASHBOARDS {
                    return Err(format!("there are {MAX_DASHBOARDS} dashboards, the most"));
                }
                let ids = book.all.iter().filter_map(|d| d.id.parse().ok());
                new.id = new_id(ids, now).to_string();
                book.all.push(new.clone());
                return Ok(());
            }
            let at = book.all.iter_mut().find(|d| d.id == new.id);
            let at = at.ok_or("this dashboard is gone")?;
            still(
                given.changed_unix_nanos,
                at.changed_unix_nanos,
                &at.changed_by,
            )?;
            new.changed_unix_nanos = now.max(at.changed_unix_nanos + 1);
            at.clone_from(&new);
            Ok(())
        })?;
        Ok(new)
    }

    /// Removes one.
    ///
    /// # Errors
    /// If there is none of its kind, or the file cannot be written.
    pub fn remove(&self, id: &str) -> Result<Dashboard, Failed> {
        self.change(|book| {
            if self.built_in.iter().any(|d| d.id == id) {
                return Err("this one comes with the hub and stays".into());
            }
            let at = book.all.iter().position(|d| d.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this dashboard is gone already".to_owned())
        })
    }

    /// Changes them, in the file first. Waits for the disk.
    fn change<T>(
        &self,
        change: impl FnOnce(&mut Book<Dashboard>) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.all().clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        let text = book.text(HEAD, write).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &text).map_err(Failed::File)?;
        *self.all.write().unwrap_or_else(PoisonError::into_inner) = book;
        Ok(done)
    }

    /// The searches that were kept, by name, and how many more there are that
    /// cannot be read.
    pub fn searches(&self) -> (Vec<SavedSearch>, usize) {
        let book = self.kept();
        let mut all = book.all.clone();
        all.sort_by_cached_key(|s| s.name.to_lowercase());
        (all, book.unread.len())
    }

    /// Keeps a search or changes one, as `by` asks for.
    ///
    /// # Errors
    /// As for [`Dashboards::save`].
    pub fn save_search(
        &self,
        given: &SavedSearch,
        by: &str,
        now: i64,
    ) -> Result<SavedSearch, Failed> {
        let asked = || -> Result<SavedSearch, String> {
            let search = given.search.trim();
            if search.is_empty() || search.len() > MAX_QUERY_BYTES {
                return Err(format!("a search is 1 to {MAX_QUERY_BYTES} bytes"));
            }
            // Its text may be one that lists events only, such as a limit.
            match crate::events::parse(search, u64::try_from(now).unwrap_or(0)) {
                Ok(_) => {}
                Err(crate::events::SearchError::Text(why)) => return Err(why),
                Err(crate::events::SearchError::Store(e)) => return Err(e.to_string()),
            }
            Ok(SavedSearch {
                id: given.id,
                name: name(&given.name, "a search")?,
                search: search.to_owned(),
                changed_by: by.to_owned(),
                changed_unix_nanos: now,
            })
        };
        let mut new = asked().map_err(Failed::Asked)?;
        self.change_searches(|book| {
            let same = |s: &&SavedSearch| {
                s.id != new.id && s.name.to_lowercase() == new.name.to_lowercase()
            };
            if book.all.iter().any(|s| same(&s)) {
                return Err(format!("there is a search {:?} already", new.name));
            }
            if new.id == 0 {
                if book.all.len() + book.unread.len() >= MAX_SEARCHES {
                    return Err(format!("there are {MAX_SEARCHES} searches, the most"));
                }
                new.id = new_id(book.all.iter().map(|s| s.id), now);
                book.all.push(new.clone());
                return Ok(());
            }
            let at = book.all.iter_mut().find(|s| s.id == new.id);
            let at = at.ok_or("this search is gone")?;
            still(
                given.changed_unix_nanos,
                at.changed_unix_nanos,
                &at.changed_by,
            )?;
            new.changed_unix_nanos = now.max(at.changed_unix_nanos + 1);
            at.clone_from(&new);
            Ok(())
        })?;
        Ok(new)
    }

    /// Removes a search.
    ///
    /// # Errors
    /// If there is none with this number, or the file cannot be written.
    pub fn remove_search(&self, id: u64) -> Result<SavedSearch, Failed> {
        self.change_searches(|book| {
            let at = book.all.iter().position(|s| s.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this search is gone already".to_owned())
        })
    }

    fn change_searches<T>(
        &self,
        change: impl FnOnce(&mut Book<SavedSearch>) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.kept().clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        let text = book
            .text(SEARCHES_HEAD, write_search)
            .map_err(Failed::Asked)?;
        replace(&self.data, SEARCHES, &text).map_err(Failed::File)?;
        *self
            .searches
            .write()
            .unwrap_or_else(PoisonError::into_inner) = book;
        Ok(done)
    }
}

/// The dashboards that come with the hub. A test reads every one.
fn built_in() -> Vec<Dashboard> {
    let mut all = Vec::new();
    for block in book::blocks(BUILT_IN, HEAD, "dashboard").unwrap_or_default() {
        let id = block.raw.lines().next().unwrap_or_default();
        let id = id.strip_prefix("dashboard ").unwrap_or_default();
        if let Some(d) = read(&block, id) {
            all.push(Dashboard {
                built_in: true,
                ..d
            });
        }
    }
    all
}
