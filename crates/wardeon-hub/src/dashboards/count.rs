// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Counts events and alerts: how many, of what, and when.
//!
//! The latest is counted first, in slices of the time asked for. Out of time,
//! a count ends after a slice and says how far back it got.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::RwLock;
use std::time::Instant;

use kinetio_http::protobuf::Message as _;
use talus::{Aggregate, Filter, Key, Query, Talus, Value, severity_at_least};
use wardeon_core::Severity;

use super::tally::Tallies;
use crate::alerts::work::{self, Worked, least, number};
use crate::events::{self, MAX_QUERY_BYTES, SearchError};
use crate::proto::wardeon::v1::{
    self as pb, Alert, AlertStatus, CountResponse, Measure, Question, Subject, Verdict,
};
use crate::techniques;

/// The most groups told.
pub const MAX_GROUPS: u32 = 100;
const MAX_FIELD_BYTES: usize = 128;
/// Alerts counted once each at most, in one count.
const MAX_ALERTS: usize = 100_000;
/// Slices of the time asked for. Between two a count can end.
const SLICES: u64 = 32;
/// Rows read between two looks at the clock.
const TURN: u64 = 4096;

const MINUTE: u64 = 60 * 1_000_000_000;
const DAY: u64 = 24 * 60 * MINUTE;
/// How long a step of time may be. The shortest is taken that leaves no more
/// than [`MAX_STEPS`].
const STEPS: [u64; 12] = [
    MINUTE,
    5 * MINUTE,
    10 * MINUTE,
    30 * MINUTE,
    60 * MINUTE,
    3 * 60 * MINUTE,
    6 * 60 * MINUTE,
    12 * 60 * MINUTE,
    DAY,
    7 * DAY,
    30 * DAY,
    90 * DAY,
];
const MAX_STEPS: u64 = 61;
/// Clocks differ from UTC by a multiple of this.
const ZONE: i64 = 15;
const MAX_ZONE: i64 = 18 * 60;
/// What steps are put together from, so that they can begin at any such
/// difference.
const PART: u64 = 5 * MINUTE;

/// What to count, and of when.
pub struct Ask<'a> {
    pub question: &'a Question,
    /// From this time on, until before this one.
    pub after: u64,
    pub before: u64,
    pub limit: usize,
    pub over_time: bool,
    /// Minutes the clock of who asks is ahead of UTC.
    pub zone: i32,
    pub now: u64,
    /// When to stop and tell what was counted.
    pub deadline: Instant,
}

/// Whether `q` can be answered.
///
/// # Errors
/// If not, why, in words for whoever asked.
pub fn check(q: &Question, now: u64) -> Result<(), String> {
    let measured = !matches!(q.measure, Measure::Unspecified | Measure::Count);
    if measured == q.field.is_empty() {
        return Err(if measured {
            "name the field with the numbers, such as http.response.bytes".to_owned()
        } else {
            "a count has no field with numbers".to_owned()
        });
    }
    if measured && !is_field(&q.field) {
        return Err(format!("{:?} is no name of a field", q.field));
    }
    if !q.by.is_empty() && !is_field(&q.by) {
        return Err(format!("{:?} is no name of a field", q.by));
    }
    match q.subject {
        Subject::Unspecified => Err("say whether events or alerts are counted".to_owned()),
        Subject::Events if q.min_severity != pb::Severity::Unspecified => {
            Err("for events the level is part of the search, such as level >= high".to_owned())
        }
        Subject::Events if matches!(q.by.as_str(), "message" | "body" | "ts" | "time") => {
            Err("events are grouped by a field, source or level".to_owned())
        }
        Subject::Events if q.search.len() > MAX_QUERY_BYTES => {
            Err(format!("a search is at most {MAX_QUERY_BYTES} bytes"))
        }
        Subject::Events => match parse(&q.search, now) {
            Ok(_) => Ok(()),
            Err(SearchError::Text(why)) => Err(why),
            Err(SearchError::Store(e)) => Err(e.to_string()),
        },
        Subject::Alerts if !q.search.is_empty() => {
            Err("a search finds events; alerts are chosen by their level".to_owned())
        }
        Subject::Alerts if measured => Err("alerts can only be counted".to_owned()),
        Subject::Alerts => Ok(()),
    }
}

/// Whether events can have a field of this name.
fn is_field(name: &str) -> bool {
    (1..=MAX_FIELD_BYTES).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic())
}

fn parse(search: &str, now: u64) -> Result<talus::TextQuery, SearchError> {
    let q = events::parse(
        if search.trim().is_empty() {
            "*"
        } else {
            search
        },
        now,
    )?;
    if q.limit != u64::MAX {
        return Err(SearchError::Text(
            "what is counted has no limit, so nothing may follow |".to_owned(),
        ));
    }
    Ok(q)
}

/// The steps of time a count is told in.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Steps {
    first: u64,
    each: u64,
    count: usize,
}

impl Steps {
    const NONE: Steps = Steps {
        first: 0,
        each: u64::MAX,
        count: 0,
    };

    fn new(after: u64, before: u64, zone: i32) -> Steps {
        let long = before.saturating_sub(after);
        let fits = |s: &&u64| long.div_ceil(**s) < MAX_STEPS;
        let each = STEPS.iter().find(fits).copied().unwrap_or(366 * DAY);
        let zone = (i64::from(zone) / ZONE * ZONE).clamp(-MAX_ZONE, MAX_ZONE);
        let ahead = zone.unsigned_abs() * MINUTE;
        let local = if zone < 0 {
            after.saturating_sub(ahead)
        } else {
            after.saturating_add(ahead)
        };
        let begun = local % each;
        let first = after.saturating_sub(begun);
        let count = before.saturating_sub(first).div_ceil(each);
        Steps {
            first,
            each,
            count: usize::try_from(count).unwrap_or(0),
        }
    }

    fn of(&self, time: u64) -> usize {
        usize::try_from(time.saturating_sub(self.first) / self.each).unwrap_or(usize::MAX)
    }
}

/// From the latest to the earliest slice of a time.
struct Slices {
    after: u64,
    end: u64,
    each: u64,
}

impl Slices {
    fn new(after: u64, before: u64) -> Slices {
        Slices {
            after,
            end: before.max(after),
            each: (before.saturating_sub(after) / SLICES).max(MINUTE),
        }
    }

    /// The next one, unless there is none or no time is left.
    fn next(&mut self, deadline: Instant, begun: bool) -> Option<(u64, u64)> {
        if self.end <= self.after || (begun && Instant::now() >= deadline) {
            return None;
        }
        let start = self.after.max(self.end.saturating_sub(self.each));
        Some((start, std::mem::replace(&mut self.end, start)))
    }
}

/// Counts events.
///
/// # Errors
/// If the search cannot be understood or the store cannot be read.
pub fn events(db: &Talus, ask: &Ask<'_>) -> Result<CountResponse, SearchError> {
    let question = ask.question;
    let q = parse(&question.search, ask.now)?;
    let (after, before) = (ask.after.max(q.start), ask.before.min(q.end));
    let steps = ask.steps();
    let mut t = Tallies::new(question.measure, steps.count);
    let mut slices = Slices::new(after, before);
    let (mut begun, mut damaged) = (false, 0);
    let mut reached = before.max(after);
    let mut scan = Scan::new(db, question);
    while let Some((start, end)) = slices.next(ask.deadline, begun) {
        begun = true;
        let mut query = Query::range(start, end);
        query.source = q.source.as_deref();
        query.filter = q.filter.as_ref();
        let (bad, at) = if scan.is_plain {
            (plain(db, &query, question, &steps, &mut t)?, start)
        } else {
            scan.run(db, query, &steps, ask.deadline, &mut t)?
        };
        damaged += bad;
        reached = at.max(start);
        if reached > start {
            break;
        }
    }
    Ok(CountResponse {
        damaged_blocks: damaged,
        ..steps.told(t.told(ask.limit), reached)
    })
}

impl Ask<'_> {
    fn steps(&self) -> Steps {
        if self.over_time {
            Steps::new(self.after, self.before, self.zone)
        } else {
            Steps::NONE
        }
    }
}

impl Steps {
    /// `r` with what was counted, and how.
    fn told(&self, r: CountResponse, reached: u64) -> CountResponse {
        let time = |t| i64::try_from(t).unwrap_or(i64::MAX);
        let (first, each) = if self.count == 0 {
            (0, 0)
        } else {
            (time(self.first), time(self.each))
        };
        CountResponse {
            counted_after_unix_nanos: time(reached),
            first_step_unix_nanos: first,
            step_nanos: each,
            ..r
        }
    }
}

/// Counts what `query` finds all together or by level. TalusDB knows this of
/// most blocks without reading them.
fn plain(
    db: &Talus,
    query: &Query<'_>,
    q: &Question,
    steps: &Steps,
    t: &mut Tallies,
) -> Result<u64, SearchError> {
    let by_level = !q.by.is_empty();
    let mut ask = Aggregate::count(*query);
    if by_level {
        ask = ask.by_severity();
    }
    if steps.count > 0 {
        ask = ask.window(steps.each.min(PART));
    }
    let mut a = db.aggregator();
    let stats = db.aggregate(&ask, &mut a).map_err(SearchError::Store)?;
    for b in a.buckets() {
        // A part that began before the range does not count for the step
        // before it.
        let step = steps.of(b.window.max(query.start));
        t.all(step, b.count, 0.0);
        if let Key::Severity(n) = b.key {
            t.group(level(n), "", step, b.count, 0.0);
        }
    }
    Ok(stats.damaged_blocks)
}

/// Counts by a field or measures one, which takes reading the events.
struct Scan<'a> {
    scanner: talus::Scanner<talus::RealEnv>,
    /// The fields read.
    fields: Vec<&'a str>,
    by: &'a str,
    measured: &'a str,
    text: String,
    rows: u64,
    /// There is nothing to read.
    is_plain: bool,
}

impl<'a> Scan<'a> {
    fn new(db: &Talus, q: &'a Question) -> Scan<'a> {
        let (by, measured) = (q.by.as_str(), q.field.as_str());
        let named = [by, measured].into_iter();
        Scan {
            scanner: db.scanner(),
            fields: named
                .filter(|n| !matches!(*n, "" | SOURCE | LEVEL))
                .collect(),
            by,
            measured,
            text: String::new(),
            rows: 0,
            is_plain: measured.is_empty() && matches!(by, "" | LEVEL),
        }
    }

    /// Counts what `query` finds into `t`. Says how many blocks were damaged
    /// and back to when it got.
    fn run(
        &mut self,
        db: &Talus,
        query: Query<'_>,
        steps: &Steps,
        deadline: Instant,
        t: &mut Tallies,
    ) -> Result<(u64, u64), SearchError> {
        let mut query = query.newest_first();
        query.body = false;
        let mut reached = query.start;
        // No field at all means every field.
        if !self.fields.is_empty() {
            query = query.select(&self.fields);
        }
        let Scan {
            by,
            measured,
            text,
            rows,
            ..
        } = self;
        let stats = db
            .scan(&query, &mut self.scanner, |row| {
                *rows += 1;
                if rows.is_multiple_of(TURN) && Instant::now() >= deadline {
                    reached = row.ts;
                    return false;
                }
                let value = if measured.is_empty() {
                    0.0
                } else {
                    match row.fields.get(*measured).and_then(numeric) {
                        Some(n) => n,
                        None => return true,
                    }
                };
                let step = steps.of(row.ts);
                t.all(step, 1, value);
                match *by {
                    "" => {}
                    LEVEL => t.group(level(row.severity), "", step, 1, value),
                    SOURCE => {
                        let source = String::from_utf8_lossy(row.source);
                        t.group(&source, "", step, 1, value);
                    }
                    by => match row.fields.get(by) {
                        Some(Value::Str(s)) => {
                            t.group(&String::from_utf8_lossy(s), "", step, 1, value);
                        }
                        Some(v) => {
                            text.clear();
                            let _ = match v {
                                Value::Int(n) => write!(text, "{n}"),
                                Value::Float(n) => write!(text, "{n}"),
                                Value::Bool(b) => write!(text, "{b}"),
                                Value::Str(_) => Ok(()),
                            };
                            t.group(text, "", step, 1, value);
                        }
                        None => t.ungrouped(),
                    },
                }
                true
            })
            .map_err(SearchError::Store)?;
        Ok((stats.damaged_blocks, reached))
    }
}

const SOURCE: &str = "source";
const LEVEL: &str = "level";

#[allow(clippy::cast_precision_loss)]
fn numeric(v: Value<'_>) -> Option<f64> {
    match v {
        Value::Int(n) => Some(n as f64),
        Value::Float(n) => n.is_finite().then_some(n),
        Value::Bool(_) | Value::Str(_) => None,
    }
}

fn level(n: u8) -> &'static str {
    match Severity::from_number(u64::from(n)) {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Counts alerts.
///
/// # Errors
/// If the store cannot be read.
pub fn alerts(
    worked: &RwLock<Worked>,
    db: &Talus,
    ask: &Ask<'_>,
) -> Result<CountResponse, SearchError> {
    let by = ask.question.by.as_str();
    let steps = ask.steps();
    let mut t = Tallies::new(Measure::Count, steps.count);
    let worked = work::read(worked);
    let severe: Filter = severity_at_least(least(ask.question.min_severity));
    let query = Query::range(ask.after, ask.before)
        .filter(&severe)
        .newest_first();
    let mut seen = HashSet::new();
    let mut reached = ask.after;
    let mut rows = 0u64;
    let stats = db
        .scan(&query, &mut db.scanner(), |row| {
            rows += 1;
            let late = rows.is_multiple_of(TURN / 16) && Instant::now() >= ask.deadline;
            if late || seen.len() >= MAX_ALERTS {
                reached = row.ts;
                return false;
            }
            let Some(id) = number(row.fields.get(crate::alerts::ID)) else {
                return true;
            };
            if !seen.insert(id) {
                return true;
            }
            let step = steps.of(row.ts);
            t.all(step, 1, 0.0);
            if by.is_empty() {
                return true;
            }
            let Ok(a) = Alert::decode(row.body) else {
                t.ungrouped();
                return true;
            };
            let mut any = false;
            groups(&a, by, &worked, |key, name| {
                any = true;
                t.group(key, name, step, 1, 0.0);
            });
            if !any {
                t.ungrouped();
            }
            true
        })
        .map_err(SearchError::Store)?;
    Ok(CountResponse {
        damaged_blocks: stats.damaged_blocks,
        ..steps.told(t.told(ask.limit), reached)
    })
}

/// Calls `f` with each value of `by` that `a` has, and what it is called.
fn groups(a: &Alert, by: &str, worked: &Worked, mut f: impl FnMut(&str, &str)) {
    let mut one = |key: &str| {
        if !key.is_empty() {
            f(key, "");
        }
    };
    match by {
        "rule" => f(&a.rule_id, &a.title),
        LEVEL => one(level(
            u8::try_from(crate::alerts::rank(a.severity)).unwrap_or(1),
        )),
        SOURCE => one(&a.source),
        "owner" => one(&worked.of(a.id).owner),
        "status" => one(match worked.of(a.id).status {
            AlertStatus::New | AlertStatus::Unspecified => "new",
            AlertStatus::InProgress => "in progress",
            AlertStatus::Closed => "closed",
        }),
        "verdict" => one(match worked.of(a.id).verdict {
            Verdict::Unspecified => "",
            Verdict::Handled => "handled",
            Verdict::Expected => "expected",
            Verdict::FalseAlarm => "false alarm",
        }),
        "technique" => techniques::all_of(&a.tags).iter().for_each(|t| one(t)),
        field => {
            let named = a.about.iter().chain(&a.involves);
            let mut all: Vec<&str> = named
                .filter(|x| x.name == field)
                .map(|x| x.value.as_str())
                .collect();
            all.sort_unstable();
            all.dedup();
            all.into_iter().for_each(one);
        }
    }
}
