// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Holding a rule against the events that are stored already, so that
//! whoever writes it sees what it finds before it raises an alert.

use std::time::Instant;

use talus::{Query, Talus};
use wardeon_core::{Event, Limits};
use wardeon_detect::correlate::EventRef;
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::Ruleset;

use crate::events::{event, number_of, refill};
use crate::proto::wardeon::v1::TryRuleResponse;

/// The furthest back a trial goes.
pub const MAX_HOURS: u32 = 720;
const HOUR: u64 = 3_600_000_000_000;
/// The most events a trial shows.
const MAX_SHOWN: usize = 10;
/// How many events go by between two looks at the clock.
const TURN: u64 = 512;

/// Holds the rule `id` of `rules` against what was stored in the `hours`
/// before `now`, until `deadline`. A rule on single events begins with the
/// newest. One that counts others needs them as they came, and begins with
/// the oldest.
///
/// # Errors
/// If the store cannot be read.
pub fn past(
    db: &Talus,
    rules: &Ruleset,
    id: &str,
    (hours, now): (u32, u64),
    deadline: Instant,
) -> talus::Result<TryRuleResponse> {
    let mut out = TryRuleResponse::default();
    let Some(rule) = rules.find(id) else {
        return Ok(out);
    };
    let counts = rules.info(rule).is_some_and(|i| i.correlation);
    let hours = u64::from(hours.min(MAX_HOURS));
    let mut query = Query::range(now.saturating_sub(hours * HOUR), u64::MAX);
    if !counts {
        query = query.newest_first();
    }
    let mut memory = rules.memory();
    let mut scratch = Scratch::new();
    let mut e = Event::new(0, "", Limits::DEFAULT);
    db.scan(&query, &mut db.scanner(), |row| {
        if out.looked % TURN == TURN - 1 && Instant::now() >= deadline {
            out.out_of_time = true;
            return false;
        }
        out.looked += 1;
        let time = i64::try_from(row.ts).unwrap_or(i64::MAX);
        if out.looked == 1 {
            (out.from_unix_nanos, out.until_unix_nanos) = (time, time);
        }
        out.from_unix_nanos = out.from_unix_nanos.min(time);
        out.until_unix_nanos = out.until_unix_nanos.max(time);
        refill(&mut e, &row);
        let at = EventRef {
            time,
            id: number_of(&row),
        };
        let mut found = 0;
        for &r in rules.matches(&e, &mut scratch) {
            if counts {
                rules.follow(r, &e, at, &mut memory, |m| {
                    found += u64::from(m.rule == rule);
                });
            } else {
                found += u64::from(r == rule);
            }
        }
        out.matches += found;
        if found > 0 && out.events.len() < MAX_SHOWN {
            out.events.push(event(&row));
        }
        true
    })?;
    Ok(out)
}
