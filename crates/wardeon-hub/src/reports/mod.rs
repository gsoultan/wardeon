// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Dashboards that are sent through a channel every day, week or month
//! (ADR 0033).
//!
//! A report holds no numbers: when it is due the panels of its dashboard are
//! [counted](edition), [written](page) as the channel can show it, and
//! [sent](sender). What is remembered of it is which one was sent last, so
//! that the hub may be away when one is due.

pub mod edition;
pub mod page;
mod sender;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
mod when;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kinetio::sync::mpsc;

use crate::accounts::{Failed, replace};
use crate::book::{self, Block, Book, name, new_id, still};
use crate::proto::wardeon::v1::{Every, Report};
pub use sender::{CHANNEL_OFF, NO_CHANNEL, NO_DASHBOARD, Sender};
pub use when::Times;

const FILE: &str = "reports";
const HEAD: &str = "wardeon-reports 1";

pub const MAX_REPORTS: usize = 50;
const MAX_ID_BYTES: usize = 64;
/// Clocks differ from UTC by a multiple of this, and by so much at most.
const ZONE: i32 = 15;
const MAX_ZONE: i32 = 14 * 60;

const KINDS: [(&str, Every); 3] = [
    ("day", Every::Day),
    ("week", Every::Week),
    ("month", Every::Month),
];

/// A report and how far it is.
#[derive(Clone, Debug, PartialEq)]
struct Kept {
    report: Report,
    /// Every one that was due until then is dealt with.
    done: i64,
    /// When one was taken last; 0 for never.
    sent: i64,
}

/// What went wrong since one was sent last.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Trouble {
    why: String,
    /// How often in a row.
    times: u32,
    /// When it is tried again.
    retry: i64,
    /// Whether an event tells of it.
    told: bool,
}

/// How a report is doing.
#[derive(Clone, Debug)]
pub struct Standing {
    pub report: Report,
    pub sent: i64,
    pub problem: String,
    /// When it is tried again; 0 for not.
    pub retry: i64,
}

/// What the task has to do next.
#[derive(Debug, PartialEq)]
enum Next {
    /// This one, which was due at that time.
    Send(Box<Report>, i64),
    At(i64),
    Nothing,
}

#[derive(Default)]
struct Live {
    book: Book<Kept>,
    troubles: HashMap<u64, Trouble>,
}

/// The reports, for the API and the task.
pub struct Reports {
    data: PathBuf,
    live: Mutex<Live>,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
    wakes: mpsc::Sender<()>,
}

/// `given` as it is kept.
fn report(given: &Report) -> Result<Report, String> {
    let days = match given.every {
        Every::Unspecified => return Err("say how often it is sent".to_owned()),
        Every::Day => 0..=0,
        Every::Week => 1..=7,
        Every::Month => 1..=28,
    };
    if !days.contains(&given.day) {
        return Err(match given.every {
            Every::Week => "a day of the week is a number from 1, for Monday, to 7",
            Every::Month => "the day is from 1 to 28, which every month has",
            _ => "what is sent every day has no day of its own",
        }
        .to_owned());
    }
    if given.minute >= 24 * 60 {
        return Err("a day has 1440 minutes, from 0 on".to_owned());
    }
    if given.zone_minutes % ZONE != 0 || given.zone_minutes.abs() > MAX_ZONE {
        return Err(format!(
            "a clock is ahead of UTC by a multiple of {ZONE} minutes, at most {MAX_ZONE}"
        ));
    }
    let id = &given.dashboard_id;
    if !(1..=MAX_ID_BYTES).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("say which dashboard is sent".to_owned());
    }
    if given.channel_id == 0 {
        return Err("say through which channel it is sent".to_owned());
    }
    Ok(Report {
        name: name(&given.name, "a report")?,
        ..given.clone()
    })
}

fn write(k: &Kept, out: &mut String) {
    let r = &k.report;
    let on = if r.enabled { "yes" } else { "no" };
    let _ = writeln!(out, "report {}\nname {}\nenabled {on}", r.id, r.name);
    let _ = writeln!(out, "dashboard {}", r.dashboard_id);
    let _ = writeln!(out, "channel {}", r.channel_id);
    let every = KINDS.iter().find(|(_, e)| *e == r.every);
    let every = every.map_or("", |(w, _)| *w);
    let _ = writeln!(out, "every {every} {} {}", r.day, r.minute);
    let _ = writeln!(out, "zone {}", r.zone_minutes);
    let _ = writeln!(out, "by {}\nchanged {}", r.changed_by, r.changed_unix_nanos);
    let _ = writeln!(out, "done {}\nsent {}", k.done, k.sent);
}

/// What a file says of a report. `None` if this version cannot read all of
/// it.
fn read(block: &Block<'_>) -> Option<Kept> {
    let known = [
        "name",
        "enabled",
        "dashboard",
        "channel",
        "every",
        "zone",
        "by",
        "changed",
        "done",
        "sent",
    ];
    let all = block.lines.iter().all(|(k, _)| known.contains(k));
    all.then_some(())?;
    let text = |key| block.get(key).map(str::to_owned);
    let mut every = block.get("every")?.split(' ');
    let word = every.next()?;
    let r = Report {
        id: block.id?,
        name: text("name")?,
        enabled: block.get("enabled")? == "yes",
        dashboard_id: text("dashboard")?,
        channel_id: block.get("channel")?.parse().ok()?,
        every: KINDS.iter().find(|(w, _)| *w == word)?.1,
        day: every.next()?.parse().ok()?,
        minute: every.next()?.parse().ok()?,
        zone_minutes: block.get("zone")?.parse().ok()?,
        changed_by: text("by")?,
        changed_unix_nanos: block.get("changed")?.parse().ok()?,
    };
    Some(Kept {
        report: report(&r).ok()?,
        done: block.get("done")?.parse().ok()?,
        sent: block.get("sent")?.parse().ok()?,
    })
}

/// Whether `a` and `b` are due at the same times.
fn same_times(a: &Report, b: &Report) -> bool {
    (a.every, a.day, a.minute, a.zone_minutes) == (b.every, b.day, b.minute, b.zone_minutes)
}

impl Reports {
    /// Reads those in the hub's folder. The second is for the task.
    ///
    /// # Errors
    /// If the file with them is there and cannot be read.
    pub fn open(data: &Path) -> io::Result<(Arc<Reports>, mpsc::Receiver<()>)> {
        let book = book::open(data, FILE, HEAD, |t| Book::parse(t, HEAD, "report", read))?;
        let n = book.unread.len();
        if n > 0 {
            eprintln!("wardeon-hub: this version cannot read {n} report(s), which are not sent");
        }
        let (wakes, woken) = mpsc::channel(1);
        let reports = Reports {
            data: data.to_owned(),
            live: Mutex::new(Live {
                book,
                troubles: HashMap::new(),
            }),
            changing: Mutex::default(),
            wakes,
        };
        Ok((Arc::new(reports), woken))
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has the task look at what changed. If its queue is full it is about
    /// to.
    fn look(&self) {
        let _ = self.wakes.try_send(());
    }

    /// The reports by name and how each is doing, and how many more there
    /// are that cannot be read.
    pub fn all(&self) -> (Vec<Standing>, usize) {
        let live = self.live();
        let of = |k: &Kept| {
            let t = live.troubles.get(&k.report.id).cloned().unwrap_or_default();
            Standing {
                report: k.report.clone(),
                sent: k.sent,
                problem: t.why,
                retry: if k.report.enabled { t.retry } else { 0 },
            }
        };
        let mut all: Vec<_> = live.book.all.iter().map(of).collect();
        all.sort_by_cached_key(|s| s.report.name.to_lowercase());
        (all, live.book.unread.len())
    }

    /// The report with this number.
    pub fn get(&self, id: u64) -> Option<Report> {
        let live = self.live();
        let found = live.book.all.iter().find(|k| k.report.id == id);
        found.map(|k| k.report.clone())
    }

    /// Changes them, in the file first. Waits for the disk.
    fn change<T>(
        &self,
        change: impl FnOnce(&mut Book<Kept>) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.live().book.clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        let text = book.text(HEAD, write).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &text).map_err(Failed::File)?;
        self.live().book = book;
        Ok(done)
    }

    /// Adds one or changes one, as `by` asks for, and gives what it was
    /// before.
    ///
    /// # Errors
    /// If it makes no sense, somebody else changed it since, or the file
    /// cannot be written.
    pub fn save(
        &self,
        given: &Report,
        by: &str,
        now: i64,
    ) -> Result<(Report, Option<Report>), Failed> {
        let mut new = report(given).map_err(Failed::Asked)?;
        by.clone_into(&mut new.changed_by);
        new.changed_unix_nanos = now;
        let before = self.change(|book| {
            let same = |k: &Kept| {
                k.report.id != new.id && k.report.name.to_lowercase() == new.name.to_lowercase()
            };
            if book.all.iter().any(same) {
                return Err(format!("there is a report {:?} already", new.name));
            }
            if new.id == 0 {
                if book.all.len() + book.unread.len() >= MAX_REPORTS {
                    return Err(format!("there are {MAX_REPORTS} reports, the most"));
                }
                new.id = new_id(book.all.iter().map(|k| k.report.id), now);
                book.all.push(Kept {
                    report: new.clone(),
                    done: now,
                    sent: 0,
                });
                return Ok(None);
            }
            let at = book.all.iter_mut().find(|k| k.report.id == new.id);
            let at = at.ok_or("this report is gone")?;
            let old = &at.report;
            still(
                given.changed_unix_nanos,
                old.changed_unix_nanos,
                &old.changed_by,
            )?;
            new.changed_unix_nanos = now.max(old.changed_unix_nanos + 1);
            // What was due while it was off, or at another time, is not made
            // up for.
            if !old.enabled || !same_times(old, &new) {
                at.done = at.done.max(now);
            }
            Ok(Some(std::mem::replace(&mut at.report, new.clone())))
        })?;
        // What failed may work now, so it is tried at once.
        self.live().troubles.remove(&new.id);
        self.look();
        Ok((new, before))
    }

    /// Removes one.
    ///
    /// # Errors
    /// If there is none with this number, or the file cannot be written.
    pub fn remove(&self, id: u64) -> Result<Report, Failed> {
        let gone = self.change(|book| {
            let at = book.all.iter().position(|k| k.report.id == id);
            at.map(|at| book.all.remove(at).report)
                .ok_or_else(|| "this report is gone already".to_owned())
        })?;
        self.live().troubles.remove(&id);
        Ok(gone)
    }

    /// What is to be done at `now`.
    fn next(&self, now: i64) -> Next {
        let live = self.live();
        let mut next: Option<i64> = None;
        for k in live.book.all.iter().filter(|k| k.report.enabled) {
            let times = Times::of(&k.report);
            let due = times.last(now);
            let mut at = times.next(now);
            if due > k.done {
                let retry = live.troubles.get(&k.report.id).map_or(0, |t| t.retry);
                if retry <= now {
                    return Next::Send(Box::new(k.report.clone()), due);
                }
                at = at.min(retry);
            }
            next = Some(next.map_or(at, |n| n.min(at)));
        }
        next.map_or(Next::Nothing, Next::At)
    }

    /// What was due of the report `id` at `due` was taken at `now`, for all
    /// `but` says. Says whether an event told that it was failing. Waits for
    /// the disk.
    ///
    /// # Errors
    /// If the file cannot be written. Then it is sent again once the hub was
    /// started again.
    fn taken(&self, id: u64, due: i64, but: String, now: i64) -> Result<bool, Failed> {
        let mut live = self.live();
        let told = live.troubles.remove(&id).is_some_and(|t| t.told);
        let there = live.book.all.iter().any(|k| k.report.id == id);
        if there && !but.is_empty() {
            let why = format!("the last one was sent, but {but}");
            live.troubles.insert(
                id,
                Trouble {
                    why,
                    ..Trouble::default()
                },
            );
        }
        drop(live);
        self.mark(id, due, now).map(|()| told)
    }

    /// One of the report `id` that somebody asked for was taken at `now`, so
    /// one that waits need not wait longer. Waits for the disk.
    ///
    /// # Errors
    /// If the file cannot be written.
    fn sent(&self, id: u64, now: i64) -> Result<(), Failed> {
        if let Some(t) = self.live().troubles.get_mut(&id) {
            t.retry = 0;
        }
        self.look();
        self.mark(id, 0, now)
    }

    fn mark(&self, id: u64, due: i64, now: i64) -> Result<(), Failed> {
        let mark = |book: &mut Book<Kept>| {
            if let Some(k) = book.all.iter_mut().find(|k| k.report.id == id) {
                k.sent = k.sent.max(now);
                k.done = k.done.max(due);
            }
        };
        let kept = self.change(|book| {
            mark(book);
            Ok(())
        });
        if kept.is_err() {
            mark(&mut self.live().book);
        }
        kept
    }

    /// The report `r` could not be sent at `now`. It is tried again after
    /// `wait`, or longer if it failed before. Says whether it failed so often
    /// that somebody has to know, who does not yet.
    fn failed(&self, r: &Report, why: String, wait: i64, now: i64) -> bool {
        let mut live = self.live();
        // What failed with other settings says nothing about these.
        let same = live.book.all.iter().any(|k| k.report == *r);
        if !same {
            return false;
        }
        let t = live.troubles.entry(r.id).or_default();
        let usual = RETRIES.get(usize::try_from(t.times).unwrap_or(usize::MAX));
        let usual = usual.copied().unwrap_or(HOUR);
        t.times = t.times.saturating_add(1);
        t.why = why;
        t.retry = now.saturating_add(usual.max(wait.min(HOUR)));
        let alarm = t.times >= TOO_OFTEN && !t.told;
        t.told |= alarm;
        alarm
    }
}

const MINUTE: i64 = 60 * 1_000_000_000;
const HOUR: i64 = 60 * MINUTE;
/// How long to wait after each failure in a row; an hour after that.
const RETRIES: [i64; 3] = [MINUTE, 5 * MINUTE, 15 * MINUTE];
/// How often in a row it fails until that is an alert, about 20 minutes after
/// the first time.
const TOO_OFTEN: u32 = 4;
