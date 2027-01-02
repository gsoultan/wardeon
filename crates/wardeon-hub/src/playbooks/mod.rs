// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Playbooks: what is done on hosts by itself when a rule raises an alert
//! (ADR 0025).
//!
//! Much of what an alert says was written by whoever attacks. So a playbook
//! does one of three things and no others, to what the alert is about and
//! nothing else, for a while, and only so many times an hour.

mod follower;
mod plan;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use kinetio::sync::mpsc;
use wardeon_detect::network::cidr;
use wardeon_detect::ruleset::Ruleset;

pub use follower::Follower;
pub use plan::{Seen, past};

use crate::accounts::{Failed, replace};
use crate::actions::MAX_MINUTES;
use crate::book::{self, Block, lines, one_line};
use crate::events::severity;
use crate::proto::wardeon::v1::{
    ActionKind as Kind, Playbook, PlaybookScope as Scope, PlaybookStatus, Trigger,
};

const FILE: &str = "playbooks";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-playbooks 1";

pub const MAX_PLAYBOOKS: usize = 50;
const MAX_NAME_CHARS: usize = 60;
const MAX_RULES: usize = 50;
const MAX_RULE_BYTES: usize = 128;
const MAX_KEEP: usize = 50;
const MAX_KEEP_BYTES: usize = 256;
const MAX_PER_HOUR: u32 = 200;
const MAX_TRIGGERS: usize = 2_000;
/// An alert that nothing is added to closes after ten minutes, and only the
/// next one is acted on again. What ends before that would leave a gap.
const MIN_MINUTES: u32 = 15;
/// Alerts that wait for the task at once. More are told of as missed.
const QUEUE: usize = 256;

const KINDS: [(Kind, &str); 3] = [
    (Kind::BlockAddress, "block"),
    (Kind::LockAccount, "lock"),
    (Kind::IsolateHost, "isolate"),
];

/// The field of an alert that `kind` is done to, if it is done to one.
pub fn field_of(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::BlockAddress => Some("source.ip"),
        Kind::LockAccount => Some("user.name"),
        _ => None,
    }
}

/// The keys in the file.
const KNOWN: [&str; 11] = [
    "name", "on", "do", "where", "minutes", "asks", "most", "by", "changed", "rule", "keep",
];

/// A playbook, and who changed it last.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    p: Playbook,
    by: String,
    changed: i64,
}

/// `given` as it is kept.
///
/// # Errors
/// If it makes no sense, in words for whoever asked.
fn checked(given: &Playbook) -> Result<Playbook, String> {
    let mut p = given.clone();
    let plain = |t: &str, most: usize| {
        (1..=most).contains(&t.len()) && t.trim() == t && !t.chars().any(char::is_control)
    };
    p.name = p.name.trim().to_owned();
    if !plain(&p.name, MAX_NAME_CHARS * 4) || p.name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("a name has 1 to {MAX_NAME_CHARS} characters"));
    }
    let Some((kind, _)) = KINDS.iter().find(|(k, _)| *k == p.kind) else {
        return Err("a playbook blocks an address, locks an account or cuts a host off".into());
    };
    match p.scope {
        Scope::Unspecified => return Err("say on which hosts".into()),
        Scope::EveryHost if *kind == Kind::IsolateHost => {
            return Err("a playbook cuts off one host, and not all of them".into());
        }
        Scope::EveryHost | Scope::Host => {}
    }
    if !(MIN_MINUTES..=MAX_MINUTES).contains(&p.minutes) {
        return Err(format!(
            "say for how long, from {MIN_MINUTES} minutes to 31 days"
        ));
    }
    if !(1..=MAX_PER_HOUR).contains(&p.most_per_hour) {
        return Err(format!(
            "say for how many alerts an hour, from 1 to {MAX_PER_HOUR}"
        ));
    }
    p.rule_ids.sort();
    p.rule_ids.dedup();
    if p.rule_ids.is_empty() || p.rule_ids.len() > MAX_RULES {
        return Err(format!("choose 1 to {MAX_RULES} rules"));
    }
    if !p.rule_ids.iter().all(|r| plain(r, MAX_RULE_BYTES)) {
        return Err("there is no rule with this id".into());
    }
    p.keep = p.keep.iter().map(|k| k.trim().to_owned()).collect();
    p.keep.sort();
    p.keep.dedup();
    if p.keep.len() > MAX_KEEP {
        return Err(format!("it leaves at most {MAX_KEEP} alone"));
    }
    if let Some(k) = p.keep.iter().find(|k| !plain(k, MAX_KEEP_BYTES)) {
        return Err(format!("{k:?} cannot be left alone: it is no name"));
    }
    if p.kind == Kind::BlockAddress
        && let Some(k) = p.keep.iter().find(|k| cidr(k).is_none())
    {
        return Err(format!(
            "{k:?} is no address and no network such as 10.0.0.0/8"
        ));
    }
    Ok(p)
}

/// Whether `p` can follow the rules it names.
///
/// # Errors
/// If it cannot, in words for whoever asked.
fn follows(p: &Playbook, rules: &Ruleset) -> Result<(), String> {
    for id in &p.rule_ids {
        let rule = rules.find(id).filter(|r| rules.raises(*r));
        let rule = rule.ok_or_else(|| format!("there is no rule {id:?} that raises alerts"))?;
        if let Some(field) = field_of(p.kind)
            && !is_about(rules, rule, field)
        {
            let title = rules.info(rule).map_or("", |i| i.title.as_str());
            return Err(format!(
                "the alerts of the rule {title:?} are not about one {field}"
            ));
        }
    }
    Ok(())
}

fn is_about(rules: &Ruleset, rule: u32, field: &str) -> bool {
    let by = rules.group_by(rule);
    by.iter().any(|f| f.to_string() == field)
}

/// The rules that a playbook which does `kind` can follow, by title.
pub fn triggers(kind: Kind, rules: &Ruleset) -> Vec<Trigger> {
    let running = u32::try_from(rules.running()).unwrap_or(0);
    let can = (0..running)
        .filter(|r| rules.raises(*r))
        .filter(|r| field_of(kind).is_none_or(|f| is_about(rules, *r, f)));
    let mut all: Vec<Trigger> = can
        .filter_map(|r| rules.info(r))
        .map(|i| Trigger {
            rule_id: i.id.clone(),
            title: i.title.clone(),
            severity: severity(i.level),
        })
        .collect();
    all.sort_by(|a, b| a.title.cmp(&b.title));
    all.truncate(MAX_TRIGGERS);
    all
}

impl Entry {
    fn write(&self, out: &mut String) {
        let p = &self.p;
        let kind = KINDS.iter().find(|(k, _)| *k == p.kind).map_or("", |k| k.1);
        let yes = |b: bool| if b { "yes" } else { "no" };
        let _ = writeln!(
            out,
            "playbook {}\nname {}\non {}\ndo {kind}\nwhere {}\nminutes {}\nasks {}\nmost {}\nby {}\n\
             changed {}",
            p.id,
            one_line(&p.name),
            yes(p.enabled),
            if p.scope == Scope::EveryHost {
                "every"
            } else {
                "host"
            },
            p.minutes,
            yes(p.asks),
            p.most_per_hour,
            self.by,
            self.changed,
        );
        for (word, all) in [("rule", &p.rule_ids), ("keep", &p.keep)] {
            for one in all {
                let _ = writeln!(out, "{word} {}", one_line(one));
            }
        }
    }

    fn read(block: &Block<'_>) -> Option<Entry> {
        let yes = |key| match block.get(key)? {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        };
        let all = |word: &str| -> Vec<String> {
            let of = block.lines.iter().filter(|(k, _)| *k == word);
            of.map(|(_, v)| lines(v)).collect()
        };
        // What this version does not know may be a limit of it.
        if block.lines.iter().any(|(k, _)| !KNOWN.contains(k)) {
            return None;
        }
        let kind = block.get("do")?;
        let p = Playbook {
            id: block.id?,
            name: lines(block.get("name")?),
            enabled: yes("on")?,
            rule_ids: all("rule"),
            kind: KINDS.iter().find(|(_, w)| *w == kind)?.0,
            scope: match block.get("where")? {
                "host" => Scope::Host,
                "every" => Scope::EveryHost,
                _ => return None,
            },
            minutes: block.get("minutes")?.parse().ok()?,
            asks: yes("asks")?,
            most_per_hour: block.get("most")?.parse().ok()?,
            keep: all("keep"),
        };
        Some(Entry {
            p: checked(&p).ok()?,
            by: block.get("by")?.to_owned(),
            changed: block.get("changed")?.parse().ok()?,
        })
    }
}

#[derive(Clone, Default)]
struct Book {
    all: Vec<Arc<Entry>>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "playbook")? {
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

/// How one is doing since the hub started.
#[derive(Clone, Default)]
struct Doing {
    runs: u64,
    last: i64,
    problem: String,
    problem_at: i64,
    /// When it was said last that it reached its limit.
    limit_told: i64,
}

#[derive(Default)]
struct Live {
    book: Book,
    /// Those that are on, by the place of their rules among the rules.
    of_rule: HashMap<String, Vec<Arc<Entry>>>,
}

impl Live {
    fn new(book: Book, rules: &Ruleset) -> Live {
        let mut of_rule: HashMap<String, Vec<Arc<Entry>>> = HashMap::new();
        for e in book.all.iter().filter(|e| e.p.enabled) {
            // One whose rule was removed or changed since follows the others.
            let one = |id: &&String| {
                let p = Playbook {
                    rule_ids: vec![(*id).clone()],
                    ..e.p.clone()
                };
                follows(&p, rules).is_ok()
            };
            for rule in e.p.rule_ids.iter().filter(one) {
                of_rule.entry(rule.clone()).or_default().push(Arc::clone(e));
            }
        }
        Live { book, of_rule }
    }
}

/// What was changed about one.
pub struct Change {
    pub before: Option<Playbook>,
    pub now: Playbook,
}

/// The playbooks, for the API, the thread that takes events and the task
/// that follows them.
pub struct Playbooks {
    data: PathBuf,
    live: RwLock<Live>,
    doing: Mutex<HashMap<u64, Doing>>,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
    queue: mpsc::Sender<Seen>,
    /// Alerts that there was no room for in the queue.
    missed: AtomicU64,
}

impl Playbooks {
    /// Reads the playbooks in the hub's folder. The second is for the task.
    ///
    /// # Errors
    /// If the file with them is there and cannot be read.
    pub fn open(
        data: &Path,
        rules: &Ruleset,
    ) -> io::Result<(Arc<Playbooks>, mpsc::Receiver<Seen>)> {
        let book = book::open(data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            eprintln!(
                "wardeon-hub: {} playbook(s) are not followed: this version cannot read them",
                book.unread.len()
            );
        }
        let (queue, seen) = mpsc::channel(QUEUE);
        let all = Playbooks {
            data: data.to_owned(),
            live: RwLock::new(Live::new(book, rules)),
            doing: Mutex::default(),
            changing: Mutex::default(),
            queue,
            missed: AtomicU64::new(0),
        };
        Ok((Arc::new(all), seen))
    }

    /// Goes on with `rules` in place of the ones before. For the thread that
    /// takes events, while nobody changes the playbooks.
    pub fn adopt(&self, rules: &Ruleset) {
        let live = Live::new(self.live().book.clone(), rules);
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = live;
    }

    fn live(&self) -> RwLockReadGuard<'_, Live> {
        self.live.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn doing(&self) -> MutexGuard<'_, HashMap<u64, Doing>> {
        self.doing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether one follows the rule with this id.
    pub fn wants(&self, rule: &str) -> bool {
        self.live().of_rule.contains_key(rule)
    }

    /// Has the task see to an alert. Never waits.
    pub fn see(&self, seen: Seen) {
        if self.queue.try_send(seen).is_err() {
            self.missed.fetch_add(1, Relaxed);
        }
    }

    /// Those that follow rule `rule`.
    fn of(&self, rule: &str) -> Vec<Arc<Entry>> {
        self.live().of_rule.get(rule).cloned().unwrap_or_default()
    }

    /// All of them by name, and how many more there are that cannot be read.
    pub fn all(&self, rules: &Ruleset) -> (Vec<PlaybookStatus>, usize) {
        let live = self.live();
        let doing = self.doing();
        let title = |id: &String| {
            let mut infos = rules.infos().iter();
            infos
                .find(|i| i.id == *id)
                .map_or_else(String::new, |i| i.title.clone())
        };
        let mut all: Vec<PlaybookStatus> = { live.book.all.iter() }
            .map(|e| {
                let d = doing.get(&e.p.id).cloned().unwrap_or_default();
                PlaybookStatus {
                    rule_titles: e.p.rule_ids.iter().map(title).collect(),
                    playbook: Some(e.p.clone()),
                    by: e.by.clone(),
                    changed_unix_nanos: e.changed,
                    runs: d.runs,
                    last_run_unix_nanos: d.last,
                    problem: d.problem,
                    problem_unix_nanos: d.problem_at,
                }
            })
            .collect();
        let name = |s: &PlaybookStatus| s.playbook.as_ref().map(|p| p.name.to_lowercase());
        all.sort_by_key(name);
        (all, live.book.unread.len())
    }

    /// Changes them, in the file first. Waits for the disk.
    fn change<T>(
        &self,
        rules: &Ruleset,
        change: impl FnOnce(&mut Book) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.live().book.clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &book.text()).map_err(Failed::File)?;
        let live = Live::new(book, rules);
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = live;
        Ok(done)
    }

    /// Adds one, or changes the one with the same number, as `by` asks.
    ///
    /// # Errors
    /// If it makes no sense, or the file cannot be written.
    pub fn set(
        &self,
        rules: &Ruleset,
        given: &Playbook,
        by: &str,
        now: i64,
    ) -> Result<Change, Failed> {
        let mut p = checked(given).map_err(Failed::Asked)?;
        // One that is off may wait for a rule that is not there now.
        if p.enabled {
            follows(&p, rules).map_err(Failed::Asked)?;
        }
        let change = self.change(rules, |book| {
            let name = p.name.to_lowercase();
            let same = |e: &Arc<Entry>| e.p.id != given.id && e.p.name.to_lowercase() == name;
            if book.all.iter().any(same) {
                return Err(format!("there is a playbook {:?} already", p.name));
            }
            let entry = |p: Playbook| {
                Arc::new(Entry {
                    p,
                    by: by.to_owned(),
                    changed: now,
                })
            };
            if given.id != 0 {
                let of = |e: &&mut Arc<Entry>| e.p.id == given.id;
                let e = book.all.iter_mut().find(of);
                let e = e.ok_or("this playbook is gone")?;
                let before = Some(e.p.clone());
                *e = entry(p.clone());
                return Ok(Change { before, now: p });
            }
            if book.all.len() + book.unread.len() >= MAX_PLAYBOOKS {
                return Err(format!("there are {MAX_PLAYBOOKS} playbooks, the most"));
            }
            let last = book.all.iter().map(|e| e.p.id).max().unwrap_or(0);
            p.id = u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1);
            book.all.push(entry(p.clone()));
            Ok(Change {
                before: None,
                now: p,
            })
        })?;
        // What it could not do may be what was changed.
        if let Some(d) = self.doing().get_mut(&change.now.id) {
            (d.problem, d.problem_at, d.limit_told) = (String::new(), 0, 0);
        }
        Ok(change)
    }

    /// Removes one.
    ///
    /// # Errors
    /// If there is none with this number, or the file cannot be written.
    pub fn remove(&self, rules: &Ruleset, id: u64) -> Result<Playbook, Failed> {
        let gone = self.change(rules, |book| {
            let at = book.all.iter().position(|e| e.p.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this playbook is gone already".to_owned())
        })?;
        self.doing().remove(&id);
        Ok(gone.p.clone())
    }
}

/// `given`, if it can be followed.
///
/// # Errors
/// If it makes no sense, in words for whoever asked.
pub fn sound(given: &Playbook, rules: &Ruleset) -> Result<Playbook, String> {
    let p = checked(given)?;
    follows(&p, rules)?;
    Ok(p)
}
