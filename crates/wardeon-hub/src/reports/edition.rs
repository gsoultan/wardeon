// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a report says: the answers to the panels of a dashboard, of the time
//! it is about.

use std::sync::{Arc, PoisonError};
use std::time::Instant;

use talus::Query;

use crate::api::SEARCH_TIME;
use crate::dashboards::count::{self as counting, Ask};
use crate::events::{self, Search, SearchError};
use crate::proto::wardeon::v1::{
    CountResponse, Dashboard, Event, Every, Look, Measure, Panel, Question, Report, Subject,
};
use crate::state::{Shared, now};

/// What is shown if a panel does not say how much.
const USUAL: usize = 10;
const USUAL_LINES: usize = 5;
/// What is counted this much later than asked for is told.
const MINUTE: u64 = 60 * 1_000_000_000;

/// A report as it is sent.
#[derive(Clone, Debug)]
pub struct Edition {
    pub id: u64,
    pub name: String,
    pub every: Every,
    pub dashboard_id: String,
    pub dashboard: String,
    /// From this time on, until before the other.
    pub since: i64,
    pub until: i64,
    /// Minutes the clock its times are told in is ahead of UTC.
    pub zone: i32,
    pub parts: Vec<Part>,
}

/// One panel.
#[derive(Clone, Debug)]
pub struct Part {
    pub title: String,
    pub question: Question,
    pub answer: Answer,
    /// Since when it is counted, if that is not since the beginning.
    pub only_since: Option<i64>,
    /// Some is missing: a part of the store cannot be read.
    pub damaged: bool,
}

#[derive(Clone, Debug)]
pub enum Answer {
    /// One number, and that of the time as long before, if it is known.
    Number(f64, Option<f64>),
    /// Over time, and of each group.
    Time(CountResponse),
    /// The largest groups.
    Top(CountResponse),
    Events(Vec<Event>),
    /// Why there is none.
    Failed(String),
}

/// What the panels of `d` show of the time from `since` until `until`, for
/// the report `r`. One after the other, so that a hub that stops waits for
/// one at most.
pub async fn make(
    shared: &Arc<Shared>,
    r: &Report,
    d: &Dashboard,
    since: i64,
    until: i64,
) -> Edition {
    let mut parts = Vec::with_capacity(d.panels.len());
    for p in &d.panels {
        let (shared, p, zone) = (Arc::clone(shared), p.clone(), r.zone_minutes);
        let time = |t: i64| u64::try_from(t).unwrap_or(0);
        let (since, until) = (time(since), time(until));
        let count = move || part(&shared, p, since, until, zone);
        parts.push(kinetio::spawn_blocking(count).await);
    }
    Edition {
        id: r.id,
        name: r.name.clone(),
        every: r.every,
        dashboard_id: d.id.clone(),
        dashboard: d.name.clone(),
        since,
        until,
        zone: r.zone_minutes,
        parts,
    }
}

/// The time to count, as [`Ask`] has it.
#[derive(Clone, Copy)]
struct Time {
    after: u64,
    before: u64,
    zone: i32,
    now: u64,
}

fn part(s: &Shared, p: Panel, since: u64, until: u64, zone: i32) -> Part {
    let question = p.question.unwrap_or_default();
    let now = u64::try_from(now()).unwrap_or(0);
    // Nothing older than this is stored.
    let keep = u64::try_from(s.settings.keep.as_nanos()).unwrap_or(u64::MAX);
    let oldest = now.saturating_sub(keep);
    let time = Time {
        after: since.max(oldest).min(until),
        before: until,
        zone,
        now,
    };
    let shown = usize::try_from(p.limit).unwrap_or(0);
    let shown = |usual| if shown == 0 { usual } else { shown };
    let mut part = Part {
        title: p.title,
        answer: Answer::Failed(String::new()),
        question,
        only_since: None,
        damaged: false,
    };
    let q = &part.question;
    let (answer, from, damaged) = match p.look {
        Look::Events => match latest(s, q, time, shown(USUAL)) {
            Ok(x) => x,
            Err(why) => (Answer::Failed(why), since, false),
        },
        look => {
            let (is_time, limit) = match look {
                Look::Time => (true, shown(USUAL_LINES)),
                Look::Top => (false, shown(USUAL)),
                _ => (false, 1),
            };
            match count(s, q, time, limit, is_time) {
                Ok(r) => {
                    let from = u64::try_from(r.counted_after_unix_nanos).unwrap_or(0);
                    let damaged = r.damaged_blocks > 0;
                    let answer = match look {
                        Look::Time => Answer::Time(r),
                        Look::Top => Answer::Top(r),
                        _ => {
                            let whole = from <= since && !damaged;
                            let before = if whole { before(s, q, time) } else { None };
                            Answer::Number(number(q, &r), before)
                        }
                    };
                    (answer, from, damaged)
                }
                Err(why) => (Answer::Failed(why), since, false),
            }
        }
    };
    let late = from > since.saturating_add(MINUTE);
    part.only_since = late.then(|| i64::try_from(from).unwrap_or(i64::MAX));
    (part.answer, part.damaged) = (answer, damaged);
    part
}

fn why(e: SearchError) -> String {
    match e {
        SearchError::Text(why) => why,
        SearchError::Store(e) => format!("the hub cannot read what it stored: {e}"),
    }
}

fn count(
    s: &Shared,
    question: &Question,
    t: Time,
    limit: usize,
    over_time: bool,
) -> Result<CountResponse, String> {
    // One at a time, with those who look at a dashboard meanwhile.
    let _turn = s.counting.lock().unwrap_or_else(PoisonError::into_inner);
    let ask = Ask {
        question,
        after: t.after,
        before: t.before,
        limit,
        over_time,
        zone: t.zone,
        now: t.now,
        deadline: Instant::now() + SEARCH_TIME,
    };
    let done = match question.subject {
        Subject::Alerts => counting::alerts(&s.worked, &s.alerts, &ask),
        _ => counting::events(&s.events, &ask),
    };
    done.map_err(why)
}

/// What was measured of all. Of nothing there is no average.
fn number(q: &Question, r: &CountResponse) -> f64 {
    let total = r.total.clone().unwrap_or_default();
    let of_all = matches!(q.measure, Measure::Average | Measure::Largest);
    if of_all && total.count == 0.0 {
        f64::NAN
    } else {
        total.number
    }
}

/// The number of the time before `t` that is as long. `None` if the hub does
/// not have all of that time: a hub that was installed yesterday would make
/// today look bad.
fn before(s: &Shared, q: &Question, t: Time) -> Option<f64> {
    let after = t.after.checked_sub(t.before - t.after)?;
    let mut older = false;
    s.events
        .scan(&Query::range(0, after), &mut s.events.scanner(), |_| {
            older = true;
            false
        })
        .ok()?;
    if !older {
        return None;
    }
    let time = Time {
        after,
        before: t.after,
        ..t
    };
    let r = count(s, q, time, 1, false).ok()?;
    let counted = u64::try_from(r.counted_after_unix_nanos).unwrap_or(u64::MAX);
    (counted <= after && r.damaged_blocks == 0).then(|| number(q, &r))
}

/// The latest `limit` events.
fn latest(s: &Shared, q: &Question, t: Time, limit: usize) -> Result<(Answer, u64, bool), String> {
    let _turn = s.counting.lock().unwrap_or_else(PoisonError::into_inner);
    let found = events::search(
        &s.events,
        &Search {
            text: if q.search.trim().is_empty() {
                "*"
            } else {
                &q.search
            },
            limit,
            before: t.before,
            after: t.after,
            now: t.now,
            deadline: Instant::now() + SEARCH_TIME,
        },
    );
    let mut r = found.map_err(why)?;
    r.events.truncate(limit);
    // Out of time it says how far back it looked.
    let from = if r.out_of_time {
        u64::try_from(r.next_before_unix_nanos).unwrap_or(t.before)
    } else {
        t.after
    };
    Ok((Answer::Events(r.events), from, r.damaged_blocks > 0))
}
