// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Alerts: what a person should look at, once per thing it is about.
//!
//! A rule that matches a thousand times about one address is one alert with
//! a count, not a thousand. While events keep coming the alert is *open*
//! and kept in memory, in a table with a fixed ceiling; when it has been
//! quiet for [`QUIET`] it is closed, and the next match opens a new one.
//!
//! Alerts are stored in a TalusDB of their own, kept longer than the events
//! behind them. Its rows cannot be changed, so each row is a whole version
//! of an alert and the newest one counts. A version is written when the
//! alert opens, whenever its count has doubled, and when it closes: about
//! twenty rows for a million events. What people do about an alert is kept
//! next to them, see [`work`]; one that somebody closed is closed at once.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use kinetio_http::protobuf::Message;
use talus::{Codec, Options, Query, Talus, WalOptions, WriteBatch, field, severity_at_least};
use wardeon_core::{Event, audit, ecs};
use wardeon_detect::correlate::value;
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::{Match, Ruleset};
use wardeon_detect::sigma::Field;

use crate::events::{open_with, severity};
use crate::proto::wardeon::v1 as pb;
use crate::techniques;
use work::{Show, Worked, least, number};

pub mod work;

/// How long after its last event an alert is closed.
pub const QUIET: i64 = 10 * 60 * 1_000_000_000;
/// The most alerts open at once, and of one rule. Past either, further
/// matches of a rule share one alert that says it is about many things, so
/// a flood makes one loud alert instead of filling the list.
const MAX_OPEN: usize = 2048;
const MAX_OPEN_PER_RULE: u32 = 100;

/// How long alerts are kept, and the most disk they take.
const KEEP: Duration = Duration::from_secs(365 * 24 * 3600);
const DISK_BYTES: u64 = 256 << 20;

// The parts of one alert. With these an alert takes at most about 12 KiB.
const MAX_SENDERS: usize = 10;
const MAX_EVENTS: usize = 10;
const MAX_MATCHED: usize = 10;
pub const MAX_VALUE_BYTES: usize = 256;
const MAX_MESSAGE_BYTES: usize = 1024;

/// What an alert says of the event that raised it, for telling which alerts
/// belong together.
const INVOLVED: [&str; 5] = [
    ecs::HOST_NAME,
    ecs::USER_NAME,
    audit::LOGIN_NAME,
    ecs::SOURCE_IP,
    ecs::DESTINATION_IP,
];

pub(crate) const ID: &str = "alert.id";

/// Opens the store of alerts in `dir`.
///
/// # Errors
/// If the folder cannot be used.
pub fn open(dir: &Path) -> std::io::Result<Talus> {
    open_with(
        dir,
        Options {
            shards: 1,
            buffer_bytes: 1 << 20,
            buffer_rows: 4 << 10,
            wal: WalOptions {
                segment_size: 1 << 20,
                recycle: 1,
                buffer_capacity: 64 << 10,
            },
            retention: Some(KEEP),
            max_disk_bytes: Some(DISK_BYTES),
            compaction_target_bytes: 16 << 20,
            compaction_codec: Codec::Zstd(1),
            // An alert is found by its number and its time, never by its
            // words.
            templates_after: None,
            token_sets: false,
            token_sets_on_flush: false,
            word_index: false,
            id_fields: &[],
            max_open_files: 16,
            ..Options::default()
        },
    )
}

/// The open alerts.
#[derive(Default)]
pub struct Alerts {
    open: HashMap<String, Open>,
    /// How many are open, by rule.
    per_rule: Vec<u32>,
    key: String,
    last_id: u64,
    /// The latest `updated` time given, so that no two are equal and a page
    /// can end between any two alerts.
    last_updated: i64,
    /// The most severe that opened since [`Alerts::opened`] was called, as a
    /// number; 0 if none did.
    opened: i32,
    /// Since [`Alerts::met`] was called: each alert that opened, and each
    /// host that was the first time among those that told of one.
    met: Vec<Met>,
}

struct Met {
    alert: u64,
    sender: String,
}

struct Open {
    alert: pb::Alert,
    rule: u32,
    /// The count in its newest stored version; 0 if it has none.
    saved: u64,
}

/// A match and what it is about.
pub struct Raise<'a> {
    /// The rules that matched.
    pub rules: &'a Ruleset,
    /// The event that set it off.
    pub event: &'a Event,
    /// Who sent it.
    pub sender: &'a str,
    /// The time now.
    pub now: i64,
}

impl Alerts {
    /// Takes up the alerts still open when the hub last stopped, so that a
    /// restart does not raise them again. Those that somebody closed stay so.
    ///
    /// # Errors
    /// If the store cannot be read.
    pub fn load(db: &Talus, rules: &Ruleset, worked: &Worked, now: i64) -> talus::Result<Alerts> {
        let mut all = Alerts::default();
        let mut seen = HashSet::new();
        let since = u64::try_from(now.saturating_sub(QUIET)).unwrap_or(0);
        let alerts = severity_at_least(work::LEAST);
        let query = Query::range(since, u64::MAX).filter(&alerts).newest_first();
        db.scan(&query, &mut db.scanner(), |row| {
            if let Ok(alert) = pb::Alert::decode(row.body)
                && seen.insert(alert.id)
            {
                all.last_updated = all.last_updated.max(alert.updated_unix_nanos);
                all.last_id = all.last_id.max(alert.id);
                if !worked.is_closed(alert.id) {
                    all.take_up(alert, rules);
                }
            }
            all.open.len() < MAX_OPEN
        })?;
        Ok(all)
    }

    fn take_up(&mut self, alert: pb::Alert, rules: &Ruleset) {
        // The rule is gone or no longer runs: nothing will add to it.
        let Some(rule) = rules.find(&alert.rule_id) else {
            return;
        };
        self.name(rule, &alert);
        let saved = alert.count;
        self.insert(Open { alert, rule, saved });
    }

    /// Makes the key `alert` is found by, which is of rule `rule`.
    fn name(&mut self, rule: u32, alert: &pb::Alert) {
        self.key.clear();
        let _ = write!(self.key, "{rule}");
        for f in &alert.about {
            self.key.push('\0');
            self.key.push_str(&f.value);
        }
        if alert.many {
            self.key.push_str("\0*");
        }
    }

    fn insert(&mut self, o: Open) {
        let r = o.rule as usize;
        if self.per_rule.len() <= r {
            self.per_rule.resize(r + 1, 0);
        }
        if let Some(n) = self.per_rule.get_mut(r) {
            *n += 1;
        }
        self.open.insert(self.key.clone(), o);
    }

    /// Goes on with `rules` in place of the ones before. Alerts of a rule
    /// that is gone, is off or tells them apart by something else now get
    /// nothing more, and are stored in `versions` as they are.
    ///
    /// # Errors
    /// If a version does not fit in a row.
    pub fn adopt(&mut self, rules: &Ruleset, versions: &mut Versions) -> talus::Result<()> {
        let mut result = Ok(());
        self.per_rule.clear();
        for (_, mut o) in std::mem::take(&mut self.open) {
            let same = rules.find(&o.alert.rule_id).filter(|r| {
                let about = o.alert.about.iter().map(|f| f.name.as_str());
                o.alert.many || rules.group_by(*r).iter().map(Field::to_string).eq(about)
            });
            if let Some(rule) = same {
                o.rule = rule;
                self.name(rule, &o.alert);
                self.insert(o);
            } else if o.saved != o.alert.count
                && let Err(e) = versions.push(&o.alert)
            {
                result = Err(e);
            }
        }
        result
    }

    /// How many alerts are open.
    pub fn len(&self) -> usize {
        self.open.len()
    }

    /// Adds a match to the alert it belongs to, opening one if there is
    /// none, and appends the alert to `versions` if it is time to store it.
    ///
    /// # Errors
    /// If the version does not fit in a row.
    pub fn raise(
        &mut self,
        at: &Raise<'_>,
        m: &Match<'_>,
        scratch: &mut Scratch,
        versions: &mut Versions,
    ) -> talus::Result<()> {
        let updated = at.now.max(self.last_updated.saturating_add(1));
        self.last_updated = updated;
        let group = at.rules.group_by(m.rule);
        self.key.clear();
        let _ = write!(self.key, "{}", m.rule);
        for f in group {
            self.key.push('\0');
            self.key
                .push_str(cut(value(f, at.event).unwrap_or(""), MAX_VALUE_BYTES));
        }
        if !self.open.contains_key(&self.key) {
            let of_rule = self.per_rule.get(m.rule as usize).copied().unwrap_or(0);
            let many = self.open.len() >= MAX_OPEN || of_rule >= MAX_OPEN_PER_RULE;
            if many {
                self.key.clear();
                let _ = write!(self.key, "{}\0*", m.rule);
            }
            if !many || !self.open.contains_key(&self.key) {
                self.last_id = next_id(self.last_id, at.now, 1);
                let alert = new_alert(at, m, self.last_id, many, scratch);
                self.opened = self.opened.max(rank(alert.severity));
                self.insert(Open {
                    alert,
                    rule: m.rule,
                    saved: 0,
                });
            }
        }
        let Some(o) = self.open.get_mut(&self.key) else {
            return Ok(());
        };
        if add(&mut o.alert, at, m, updated) && self.met.len() < MAX_OPEN {
            self.met.push(Met {
                alert: o.alert.id,
                sender: at.sender.to_owned(),
            });
        }
        if o.alert.count >= o.saved.saturating_mul(2) {
            o.saved = o.alert.count;
            versions.push(&o.alert)?;
        }
        Ok(())
    }

    /// Closes the alerts that have been quiet, appending to `versions` what
    /// is not stored of them.
    ///
    /// # Errors
    /// If a version does not fit in a row.
    pub fn close_quiet(&mut self, now: i64, versions: &mut Versions) -> talus::Result<()> {
        let mut result = Ok(());
        let per_rule = &mut self.per_rule;
        self.open.retain(|_, o| {
            let quiet = now.saturating_sub(o.alert.updated_unix_nanos) >= QUIET;
            if o.saved != o.alert.count && (quiet || o.saved == 0) {
                o.saved = o.alert.count;
                if let Err(e) = versions.push(&o.alert) {
                    result = Err(e);
                }
            }
            if quiet && let Some(n) = per_rule.get_mut(o.rule as usize) {
                *n = n.saturating_sub(1);
            }
            !quiet
        });
        result
    }

    /// Appends to `versions` every open alert not stored as it is now.
    ///
    /// # Errors
    /// If a version does not fit in a row.
    pub fn save_all(&mut self, versions: &mut Versions) -> talus::Result<()> {
        for o in self.open.values_mut() {
            if o.saved != o.alert.count {
                o.saved = o.alert.count;
                versions.push(&o.alert)?;
            }
        }
        Ok(())
    }

    /// Marks every open alert as not stored, after a write of versions
    /// failed.
    pub fn unsaved(&mut self) {
        for o in self.open.values_mut() {
            o.saved = 0;
        }
    }

    /// The most severe alert that opened since this was last called, as a
    /// number; 0 if none did. For once they are stored.
    pub fn opened(&mut self) -> i32 {
        std::mem::take(&mut self.opened)
    }

    /// Calls `f` with the alert and the sender for each alert that
    /// opened, or that another host told of, since this was last called. For
    /// once they are stored.
    pub fn met(&mut self, mut f: impl FnMut(&pb::Alert, &str)) {
        for m in std::mem::take(&mut self.met) {
            let mut open = self.open.values().map(|o| &o.alert);
            if let Some(a) = open.find(|a| a.id == m.alert) {
                f(a, &m.sender);
            }
        }
    }

    /// The highest id of an alert that is open or opened since the hub
    /// started.
    pub fn last_id(&self) -> u64 {
        self.last_id
    }

    /// The `limit` most recently active open alerts, and the ids of all
    /// open ones.
    fn newest(&self, q: &List, worked: &Worked) -> (Vec<pb::Alert>, HashSet<u64>) {
        let mut found: Vec<&pb::Alert> = self
            .open
            .values()
            .map(|o| &o.alert)
            .filter(|a| {
                rank(a.severity) >= rank(q.min_severity)
                    && (q.before == 0 || a.updated_unix_nanos < q.before)
                    && a.updated_unix_nanos >= q.after
                    && worked.fits(&q.show, a.id)
                    && techniques::names(&a.tags, &q.technique)
            })
            .collect();
        found.sort_unstable_by_key(|a| std::cmp::Reverse(a.updated_unix_nanos));
        found.truncate(q.limit + 1);
        (
            found.into_iter().cloned().collect(),
            self.open.values().map(|o| o.alert.id).collect(),
        )
    }

    fn get(&self, id: u64) -> Option<pb::Alert> {
        let mut open = self.open.values().map(|o| &o.alert);
        open.find(|a| a.id == id).cloned()
    }
}

/// The last of `n` new ids in a row, all above `last`: milliseconds since
/// 1970, then a counter of 20 bits. TalusDB stores them as `i64`, which they
/// fit in for more than a hundred years.
pub fn next_id(last: u64, now: i64, n: u64) -> u64 {
    let ms = u64::try_from(now / 1_000_000).unwrap_or(0).min(1 << 42);
    last.max((ms << 20).saturating_sub(1)).saturating_add(n)
}

/// A severity as a number, which grows with it.
pub fn rank(s: pb::Severity) -> i32 {
    s as i32
}

/// `text`, cut to at most `max` bytes between characters.
pub fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

fn name(f: &Field) -> &str {
    match f {
        Field::Any | Field::Message => "message",
        Field::Source => "source",
        Field::Severity => "log.level",
        Field::Named(n) => n,
    }
}

/// An alert about `at`'s event, before anything is counted.
fn new_alert(at: &Raise<'_>, m: &Match<'_>, id: u64, many: bool, s: &mut Scratch) -> pb::Alert {
    let mut a = pb::Alert {
        id,
        many,
        ..pb::Alert::default()
    };
    if let Some(info) = at.rules.info(m.rule) {
        a.rule_id.clone_from(&info.id);
        a.title.clone_from(&info.title);
        a.description.clone_from(&info.description);
        a.severity = severity(info.level);
        a.tags.clone_from(&info.tags);
        a.false_positives.clone_from(&info.false_positives);
    }
    if !many {
        a.about = at
            .rules
            .group_by(m.rule)
            .iter()
            .map(|f| pb::Field {
                name: name(f).to_owned(),
                value: cut(value(f, at.event).unwrap_or(""), MAX_VALUE_BYTES).to_owned(),
            })
            .collect();
    }
    for name in INVOLVED {
        if let Some(v) = at.event.field(name) {
            a.involves.push(pb::Field {
                name: name.to_owned(),
                value: cut(v, MAX_VALUE_BYTES).to_owned(),
            });
        }
    }
    a.matched = at
        .rules
        .explain(m.rule, at.event, s)
        .into_iter()
        .take(MAX_MATCHED)
        .map(|m| pb::Matched {
            field: m.field,
            value: cut(&m.value, MAX_VALUE_BYTES).to_owned(),
            test: cut(&m.test, MAX_VALUE_BYTES).to_owned(),
        })
        .collect();
    a
}

/// Counts `m` into `a`. Says whether its sender is a new one.
fn add(a: &mut pb::Alert, at: &Raise<'_>, m: &Match<'_>, updated: i64) -> bool {
    let time = at.event.time_unix_nanos();
    let first = m.behind.iter().map(|r| r.time).min().unwrap_or(time);
    if a.count == 0 {
        (a.first_unix_nanos, a.last_unix_nanos) = (first, time);
    }
    a.first_unix_nanos = a.first_unix_nanos.min(first);
    a.last_unix_nanos = a.last_unix_nanos.max(time);
    a.updated_unix_nanos = updated;
    a.count = a.count.saturating_add(u64::from(m.count));
    // Buffers are kept, so an alert that is added to allocates nothing.
    a.message.clear();
    a.message
        .push_str(cut(at.event.message(), MAX_MESSAGE_BYTES));
    a.source.clear();
    a.source.push_str(cut(at.event.source(), MAX_VALUE_BYTES));
    let new = a.senders.len() < MAX_SENDERS && !a.senders.iter().any(|s| s == at.sender);
    if new {
        a.senders.push(at.sender.to_owned());
    }
    for r in m.behind {
        if a.events.iter().any(|e| e.id == r.id) {
            continue;
        }
        if a.events.len() >= MAX_EVENTS {
            a.events.remove(0);
        }
        a.events.push(pb::EventRef {
            time_unix_nanos: r.time,
            id: r.id,
        });
    }
    // A rule that goes on after its alert closed names events it had counted
    // for that one; an alert never says fewer than it shows.
    a.count = a.count.max(a.events.len() as u64);
    new
}

/// Versions of alerts on their way to the store.
#[derive(Default)]
pub struct Versions {
    rows: WriteBatch,
    encoded: Vec<u8>,
}

impl Versions {
    /// Takes up `a` as it is.
    ///
    /// # Errors
    /// If it does not fit.
    pub fn push(&mut self, a: &pb::Alert) -> talus::Result<()> {
        self.encoded.clear();
        a.encode(&mut self.encoded);
        self.rows.push(
            u64::try_from(a.updated_unix_nanos).unwrap_or(0),
            a.rule_id.as_bytes(),
            u8::try_from(rank(a.severity)).unwrap_or(0),
            &self.encoded,
        )?;
        self.rows.field(ID, i64::try_from(a.id).unwrap_or(i64::MAX))
    }

    /// Writes the versions to `db` and forgets them.
    ///
    /// # Errors
    /// If they could not be written; they are forgotten all the same, and
    /// [`Alerts::unsaved`] has them written again.
    pub fn write(&mut self, db: &Talus) -> talus::Result<()> {
        let result = db.write(&self.rows);
        self.rows.clear();
        result
    }
}

/// Which alerts to list.
pub struct List {
    /// The most returned.
    pub limit: usize,
    /// Only those at least this severe.
    pub min_severity: pb::Severity,
    /// Only those last active before this; 0 for all.
    pub before: i64,
    /// Only those last active at or after this.
    pub after: i64,
    /// Only those that are like this.
    pub show: Show,
    /// Only those about this technique of ATT&CK or a part of it; all when
    /// empty.
    pub technique: String,
}

/// Lists alerts, open and closed, the most recently active first.
///
/// # Errors
/// If the store cannot be read.
pub fn list(
    worked: &RwLock<Worked>,
    open: &Mutex<Alerts>,
    db: &Talus,
    q: &List,
) -> talus::Result<pb::ListAlertsResponse> {
    let worked = work::read(worked);
    let (mut alerts, mut seen) = lock(open).newest(q, &worked);
    let end = u64::try_from(q.before)
        .ok()
        .filter(|b| *b > 0)
        .unwrap_or(u64::MAX);
    let start = u64::try_from(q.after).unwrap_or(0);
    let severe = severity_at_least(least(q.min_severity));
    let query = Query::range(start, end).filter(&severe).newest_first();
    let mut closed = 0;
    db.scan(&query, &mut db.scanner(), |row| {
        // The first version met is the newest; an open alert is newer in
        // memory than in any. Most rows are left out by their number alone.
        if let Some(id) = number(row.fields.get(ID))
            && worked.fits(&q.show, id)
            && seen.insert(id)
            && let Ok(a) = pb::Alert::decode(row.body)
            && techniques::names(&a.tags, &q.technique)
        {
            alerts.push(a);
            closed += 1;
        }
        closed <= q.limit
    })?;
    alerts.sort_by_key(|a| std::cmp::Reverse(a.updated_unix_nanos));
    let more = alerts.len() > q.limit;
    alerts.truncate(q.limit);
    for a in &mut alerts {
        a.work = Some(worked.of(a.id));
    }
    Ok(pb::ListAlertsResponse {
        next_before_unix_nanos: alerts
            .last()
            .filter(|_| more)
            .map_or(0, |a| a.updated_unix_nanos),
        alerts,
    })
}

/// The alert with this id.
///
/// # Errors
/// If the store cannot be read.
pub fn get(
    worked: &RwLock<Worked>,
    open: &Mutex<Alerts>,
    db: &Talus,
    id: u64,
) -> talus::Result<Option<pb::Alert>> {
    let mut found = lock(open).get(id);
    if found.is_none() {
        let is = field(ID).eq(i64::try_from(id).unwrap_or(i64::MAX));
        let query = Query::range(opened_at(id), u64::MAX)
            .filter(&is)
            .newest_first()
            .limit(1);
        db.scan(&query, &mut db.scanner(), |row| {
            found = pb::Alert::decode(row.body).ok();
            false
        })?;
    }
    Ok(found.map(|a| pb::Alert {
        work: Some(work::read(worked).of(id)),
        ..a
    }))
}

/// Those of `ids` that there are, by when they began.
///
/// # Errors
/// If the store cannot be read.
pub fn many(
    worked: &RwLock<Worked>,
    open: &Mutex<Alerts>,
    db: &Talus,
    ids: &[u64],
) -> talus::Result<Vec<pb::Alert>> {
    let mut left: HashSet<u64> = ids.iter().copied().collect();
    let mut all: Vec<pb::Alert> = {
        let open = lock(open);
        let open = open.open.values().map(|o| &o.alert);
        open.filter(|a| left.contains(&a.id)).cloned().collect()
    };
    for a in &all {
        left.remove(&a.id);
    }
    if let Some(first) = left.iter().min() {
        let of = |id: &u64| i64::try_from(*id).unwrap_or(i64::MAX);
        let is = field(ID).is_in(left.iter().map(of));
        let query = Query::range(opened_at(*first), u64::MAX);
        let query = query.filter(&is).newest_first();
        db.scan(&query, &mut db.scanner(), |row| {
            if let Ok(a) = pb::Alert::decode(row.body)
                && left.remove(&a.id)
            {
                all.push(a);
            }
            !left.is_empty()
        })?;
    }
    let worked = work::read(worked);
    for a in &mut all {
        a.work = Some(worked.of(a.id));
    }
    all.sort_by_key(|a| (a.first_unix_nanos, a.id));
    Ok(all)
}

/// A time before anything was stored about the alert `id`. Its number says
/// when it opened, up to a clock that was set back.
fn opened_at(id: u64) -> u64 {
    let opened = (id >> 20).saturating_mul(1_000_000);
    opened.saturating_sub(86_400_000_000_000)
}

/// The id of an alert that opens at `now`, or one before the first.
pub fn id_at(now: i64) -> u64 {
    next_id(0, now, 0)
}

/// How far back [`since`] looks, and the most alerts it counts.
const NEWS: i64 = 24 * 3600 * 1_000_000_000;
const MAX_NEWS: usize = 20_000;

/// Which of the alerts [`since`] finds it gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// The most severe, and of those the latest.
    Worst(usize),
    /// The first.
    First(usize),
}

/// Alerts that opened after another one.
#[derive(Default)]
pub struct News {
    pub alerts: Vec<pb::Alert>,
    /// How many there are, those left out included.
    pub total: usize,
    /// The highest id among all of them.
    pub last: u64,
}

/// The stored alerts that opened after the one called `id`, today or
/// yesterday, and are at least this severe.
///
/// # Errors
/// If the store cannot be read.
pub fn since(db: &Talus, id: u64, min: pb::Severity, now: i64, pick: Pick) -> talus::Result<News> {
    let opened = i64::try_from((id >> 20).saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    // The clock may have been set back since. No alert is stored with a time
    // before the one its number was made of, for both only ever grow.
    let from = opened.min(now).max(now.saturating_sub(NEWS)).max(0);
    let severe = severity_at_least(least(min));
    let newer = field(ID).gt(i64::try_from(id).unwrap_or(i64::MAX));
    let filter = severe.and(newer);
    let query = Query::range(u64::try_from(from).unwrap_or(0), u64::MAX)
        .filter(&filter)
        .newest_first();
    let mut news = News::default();
    let mut seen = HashSet::new();
    db.scan(&query, &mut db.scanner(), |row| {
        // The first version met is the newest.
        if let Ok(a) = pb::Alert::decode(row.body)
            && seen.insert(a.id)
        {
            news.last = news.last.max(a.id);
            keep(&mut news.alerts, a, pick);
        }
        seen.len() < MAX_NEWS
    })?;
    news.total = seen.len();
    match pick {
        Pick::Worst(_) => news
            .alerts
            .sort_by_key(|a| std::cmp::Reverse((rank(a.severity), a.id))),
        Pick::First(_) => news.alerts.sort_by_key(|a| a.id),
    }
    Ok(news)
}

/// Adds `a` to `to` if it is one of those picked, for the one it is picked
/// over.
fn keep(to: &mut Vec<pb::Alert>, a: pb::Alert, pick: Pick) {
    let worth = |a: &pb::Alert| match pick {
        Pick::Worst(_) => (rank(a.severity), a.id),
        Pick::First(_) => (0, u64::MAX - a.id),
    };
    let (Pick::Worst(most) | Pick::First(most)) = pick;
    if to.len() < most {
        to.push(a);
    } else if let Some(least) = to.iter_mut().min_by_key(|b| worth(b))
        && worth(least) < worth(&a)
    {
        *least = a;
    }
}

/// Locks the open alerts. A panic aborts the hub, so the lock is never
/// left poisoned outside a test.
pub fn lock(m: &Mutex<Alerts>) -> std::sync::MutexGuard<'_, Alerts> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;
    use wardeon_core::Limits;
    use wardeon_detect::correlate::EventRef;
    use wardeon_detect::ruleset::Source;

    pub(super) const MIN: i64 = 60 * 1_000_000_000;
    pub(super) const NOW: i64 = 1_800_000_000 * 1_000_000_000;

    const RULES: &str = "title: Failed login\nid: failed\nlevel: medium\ndescription: d\n\
        tags: [attack.t1110]\nlogsource:\n  product: linux\ndetection:\n  sel:\n    message|contains: failed\n  condition: sel\n\
        wardeon:\n  group-by: [source.ip]\n---\n\
        title: Loud\nid: loud\nlevel: critical\nlogsource:\n  product: linux\ndetection:\n  sel:\n    message|contains: loud\n  condition: sel\n";

    pub(super) struct World {
        _dir: Dir,
        pub rules: Ruleset,
        pub db: Talus,
        pub open: Mutex<Alerts>,
        pub worked: RwLock<Worked>,
        pub versions: Versions,
        scratch: Scratch,
        id: u64,
    }

    impl World {
        pub fn new() -> World {
            let dir = Dir::new();
            let rules = Ruleset::load(&[Source {
                origin: "test",
                text: RULES,
            }]);
            assert_eq!(rules.running(), 2);
            World {
                db: open(dir.path()).unwrap(),
                _dir: dir,
                rules,
                open: Mutex::default(),
                worked: RwLock::default(),
                versions: Versions::default(),
                scratch: Scratch::new(),
                id: 0,
            }
        }

        pub fn event(&mut self, message: &str, ip: &str, now: i64) {
            let mut e = Event::new(now, "sshd", Limits::DEFAULT);
            e.set_message(message);
            e.push_field("source.ip", ip);
            self.id += 1;
            let behind = [EventRef {
                time: now,
                id: self.id,
            }];
            let hits = self.rules.matches(&e, &mut self.scratch).to_vec();
            assert_eq!(hits.len(), 1, "{message}");
            for rule in hits {
                let m = Match {
                    rule,
                    count: 1,
                    behind: &behind,
                };
                let at = Raise {
                    rules: &self.rules,
                    event: &e,
                    sender: "web-1",
                    now,
                };
                lock(&self.open)
                    .raise(&at, &m, &mut self.scratch, &mut self.versions)
                    .unwrap();
            }
            self.versions.write(&self.db).unwrap();
        }

        pub fn close(&mut self, now: i64) {
            lock(&self.open)
                .close_quiet(now, &mut self.versions)
                .unwrap();
            self.versions.write(&self.db).unwrap();
        }

        pub fn list(&self, limit: usize, before: i64) -> pb::ListAlertsResponse {
            let q = List {
                limit,
                min_severity: pb::Severity::Unspecified,
                before,
                after: 0,
                show: Show::default(),
                technique: String::new(),
            };
            self.list_of(&q)
        }

        pub fn list_of(&self, q: &List) -> pb::ListAlertsResponse {
            list(&self.worked, &self.open, &self.db, q).unwrap()
        }

        pub fn get(&self, id: u64) -> Option<pb::Alert> {
            get(&self.worked, &self.open, &self.db, id).unwrap()
        }

        /// Stops, and starts again at `now`.
        pub fn restart(&mut self, now: i64) {
            lock(&self.open).save_all(&mut self.versions).unwrap();
            self.versions.write(&self.db).unwrap();
            let worked = Worked::load(&self.db).unwrap();
            let open = Alerts::load(&self.db, &self.rules, &worked, now).unwrap();
            (self.worked, self.open) = (RwLock::new(worked), Mutex::new(open));
        }

        pub fn rows(&self) -> u64 {
            let s = self.db.stats();
            s.memory_rows + s.file_rows
        }
    }

    #[test]
    fn many_matches_about_one_thing_are_one_alert_that_explains_itself() {
        let mut w = World::new();
        for i in 0..1000 {
            w.event("failed again", "203.0.113.7", NOW + i);
        }
        w.event("failed once", "198.51.100.4", NOW + 5000);
        let got = w.list(10, 0);
        assert_eq!(got.next_before_unix_nanos, 0);
        let counts: Vec<_> = got.alerts.iter().map(|a| a.count).collect();
        assert_eq!(counts, [1, 1000]);
        let a = got.alerts.last().unwrap();
        assert_eq!(
            (a.title.as_str(), a.rule_id.as_str()),
            ("Failed login", "failed")
        );
        assert_eq!(a.about.first().unwrap().value, "203.0.113.7");
        assert_eq!((a.first_unix_nanos, a.last_unix_nanos), (NOW, NOW + 999));
        assert_eq!(a.senders, ["web-1"]);
        let why = a.matched.first().unwrap();
        assert_eq!(
            (why.field.as_str(), why.value.as_str()),
            ("message", "failed again")
        );
        let ids: Vec<_> = a.events.iter().map(|e| e.id).collect();
        assert_eq!(ids, (991..=1000).collect::<Vec<_>>());
        // 1000 events, stored at 1, 2, 4, ... 512; and the other alert.
        assert_eq!(w.rows(), 11);
    }

    #[test]
    fn what_opened_since_another_alert_is_found_once_and_the_worst_first() {
        let mut w = World::new();
        let ip = |n: i64| format!("10.0.0.{n}");
        for n in 0..5 {
            w.event("failed", &ip(n), NOW + n * MIN);
        }
        assert_eq!(lock(&w.open).opened(), rank(pb::Severity::Medium));
        assert_eq!(lock(&w.open).opened(), 0, "told once");
        let end = NOW + 10 * MIN;
        w.event("loud", "x", NOW + 4 * MIN + 1);
        // More of the same is no new alert, though it is a new version.
        w.event("failed", &ip(1), NOW + 5 * MIN);
        assert_eq!(lock(&w.open).opened(), rank(pb::Severity::Critical));
        let names = |n: &News| -> Vec<String> {
            let about = |a: &pb::Alert| a.about.first().map(|f| f.value.clone());
            let all = n.alerts.iter();
            all.map(|a| about(a).filter(|v| !v.is_empty()).unwrap_or("loud".into()))
                .collect()
        };
        let since = |id, min, now, pick| since(&w.db, id, min, now, pick).unwrap();
        let any = pb::Severity::Info;
        let all = since(0, any, end, Pick::First(9));
        assert_eq!(
            names(&all),
            [
                "10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "loud"
            ]
        );
        assert_eq!(all.alerts.get(1).map(|a| a.count), Some(2), "as it is now");
        let ids: Vec<u64> = all.alerts.iter().map(|a| a.id).collect();
        assert_eq!((all.total, Some(&all.last)), (6, ids.last()));
        // The first ones, of those after the second.
        let second = *ids.get(1).unwrap();
        let some = since(second, any, end, Pick::First(2));
        assert_eq!(names(&some), ["10.0.0.2", "10.0.0.3"]);
        assert_eq!((some.total, some.last), (4, all.last));
        let worst = since(second, any, end, Pick::Worst(3));
        assert_eq!(names(&worst), ["loud", "10.0.0.4", "10.0.0.3"]);
        assert_eq!((worst.total, worst.last), (4, all.last));
        let severe = since(0, pb::Severity::High, end, Pick::Worst(3));
        assert_eq!((names(&severe), severe.total), (vec!["loud".into()], 1));
        let none = since(all.last, any, end, Pick::Worst(3));
        assert_eq!((none.alerts.len(), none.total, none.last), (0, 0, 0));
        // What is older than a day is no news.
        let late = since(0, any, NOW + 24 * 60 * MIN + 2 * MIN, Pick::First(9));
        assert_eq!(late.total, 5, "0.1 was active at the fifth minute");
    }

    #[test]
    fn what_opens_after_the_clock_was_set_back_is_found() {
        let mut w = World::new();
        w.event("failed", "a", NOW);
        let told = lock(&w.open).last_id();
        // As after a restart, with a clock that is an hour behind.
        let before = NOW - 60 * MIN;
        w.open = Mutex::new(Alerts::load(&w.db, &w.rules, &Worked::default(), before).unwrap());
        assert_eq!(lock(&w.open).last_id(), told);
        w.event("failed", "b", before);
        let all = since(&w.db, told, pb::Severity::Info, before, Pick::First(9)).unwrap();
        assert_eq!(all.total, 1);
        assert!(all.last > told && id_at(before) < told);
        // And after one with no alert to go by.
        w.open = Mutex::default();
        w.event("failed", "c", before - 60 * MIN);
        let from = id_at(before - 60 * MIN);
        let all = since(&w.db, from, pb::Severity::Info, before, Pick::First(9)).unwrap();
        assert_eq!(all.total, 3);
        // Set back by a little, and asked once it is as late again as it was.
        let mut w = World::new();
        w.event("failed", "a", NOW);
        let told = lock(&w.open).last_id();
        w.event("failed", "b", NOW - 5 * MIN);
        let all = since(&w.db, told, pb::Severity::Info, NOW + MIN, Pick::First(9)).unwrap();
        assert_eq!(all.total, 1);
    }

    #[test]
    fn a_quiet_alert_closes_and_the_next_match_opens_another() {
        let mut w = World::new();
        for i in 0..3 {
            w.event("failed", "a", NOW + i);
        }
        w.close(NOW + 9 * MIN);
        assert_eq!(lock(&w.open).len(), 1);
        w.close(NOW + 11 * MIN);
        assert_eq!(lock(&w.open).len(), 0);
        // The last version has the whole count, though 3 is no power of 2.
        assert_eq!(w.list(10, 0).alerts.first().unwrap().count, 3);
        w.event("failed", "a", NOW + 12 * MIN);
        let got = w.list(10, 0).alerts;
        assert_eq!(got.iter().map(|a| a.count).collect::<Vec<_>>(), [1, 3]);
        let old = w.get(got.last().unwrap().id);
        assert_eq!(old.unwrap().count, 3);
        assert!(w.get(5).is_none());
    }

    #[test]
    fn a_flood_of_things_shares_one_alert_and_memory_stays_bounded() {
        let mut w = World::new();
        for i in 0..5000 {
            w.event("failed", &format!("10.0.{}.{}", i / 256, i % 256), NOW + i);
        }
        let all = w.list(500, 0).alerts;
        assert_eq!(all.len(), MAX_OPEN_PER_RULE as usize + 1);
        let many: Vec<_> = all.iter().filter(|a| a.many).collect();
        assert_eq!(many.len(), 1);
        assert_eq!(many.first().unwrap().count, 4900);
        assert!(many.first().unwrap().about.is_empty());
        // One that is open already is still counted by itself.
        w.event("failed", "10.0.0.1", NOW + 6000);
        assert_eq!(w.list(1, 0).alerts.first().unwrap().count, 2);
        // And once they are quiet there is room again.
        w.close(NOW + 20 * MIN);
        w.event("failed", "10.9.9.9", NOW + 20 * MIN);
        assert!(!w.list(1, 0).alerts.first().unwrap().many);
    }

    #[test]
    fn a_restart_goes_on_with_the_open_alerts() {
        let mut w = World::new();
        for i in 0..5 {
            w.event("failed", "a", NOW + i);
        }
        let before = w.list(1, 0).alerts.remove(0);
        w.restart(NOW + MIN);
        w.event("failed", "a", NOW + MIN);
        let after = w.list(10, 0).alerts;
        assert_eq!(after.len(), 1);
        let after = after.first().unwrap();
        assert_eq!((after.id, after.count), (before.id, 6));
        // One that went quiet while the hub was away is not taken up.
        w.restart(NOW + 30 * MIN);
        assert_eq!(lock(&w.open).len(), 0);
    }

    #[test]
    fn pages_of_alerts_join_and_severity_narrows_them() {
        let mut w = World::new();
        for i in 0..25 {
            // All at one moment, half of them closed.
            w.event("failed", &format!("{i}"), NOW + i / 13 * 15 * MIN);
            if i == 12 {
                w.close(NOW + 15 * MIN);
            }
        }
        w.event("loud", "x", NOW + 16 * MIN);
        let (mut ids, mut before) = (Vec::new(), 0);
        for _ in 0..20 {
            let p = w.list(4, before);
            assert!(p.alerts.len() <= 4);
            ids.extend(p.alerts.iter().map(|a| a.id));
            before = p.next_before_unix_nanos;
            if before == 0 {
                break;
            }
        }
        assert_eq!(ids.len(), 26);
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), 26);
        let q = List {
            limit: 10,
            min_severity: pb::Severity::High,
            before: 0,
            after: 0,
            show: Show::default(),
            technique: String::new(),
        };
        let late = List {
            limit: 100,
            min_severity: pb::Severity::Unspecified,
            before: 0,
            after: NOW + 15 * MIN,
            show: Show::default(),
            technique: String::new(),
        };
        // Those active since then: open ones and closed ones alike.
        let late = w.list_of(&late).alerts;
        assert_eq!(late.len(), 13);
        let high = w.list_of(&q).alerts;
        assert_eq!(high.len(), 1);
        assert_eq!(high.first().unwrap().title, "Loud");
    }

    #[test]
    fn a_failed_write_is_made_up_for() {
        let mut w = World::new();
        w.event("failed", "a", NOW);
        lock(&w.open).unsaved();
        let rows = w.rows();
        w.close(NOW + MIN);
        assert_eq!(w.rows(), rows + 1);
        w.close(NOW + 2 * MIN);
        assert_eq!(w.rows(), rows + 1, "written again without need");
    }

    #[test]
    fn ids_rise_even_when_the_clock_does_not() {
        let a = next_id(0, NOW, 1);
        let b = next_id(a, NOW - MIN, 5);
        assert_eq!(b, a + 5);
        assert!(next_id(b, NOW + MIN, 1) > b);
        assert!(i64::try_from(next_id(0, i64::MAX, 1)).is_ok());
    }
}
