// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! When a report is due, and of when it tells.
//!
//! Each tells of the time since the one before it was due, so that nothing
//! falls between two of them.

use wardeon_core::time::{Civil, days_from_civil};

use crate::proto::wardeon::v1::{Every, Report};

const MINUTE: i64 = 60 * 1_000_000_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// Monday is 1, and the first day of 1970 was a Thursday.
const FIRST: i64 = 3;

/// The days and the time of day a report is sent, as a clock on the wall of
/// whoever set it up shows them.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    every: Every,
    day: i64,
    minute: i64,
    zone: i64,
}

impl Times {
    pub fn of(r: &Report) -> Times {
        Times {
            every: r.every,
            day: r.day.into(),
            minute: i64::from(r.minute) * MINUTE,
            zone: i64::from(r.zone_minutes) * MINUTE,
        }
    }

    /// The day it is due, in the week or month the day `today` is in, both in
    /// days since 1970.
    fn in_this(&self, today: i64) -> i64 {
        match self.every {
            Every::Week => today - (today + FIRST).rem_euclid(7) + self.day - 1,
            Every::Month => {
                let c = Civil::of(today.saturating_mul(DAY));
                days_from_civil(c.year, c.month, self.day)
            }
            Every::Day | Every::Unspecified => today,
        }
    }

    /// The day it is due the time before, or with `forth` after, `due`.
    fn beside(&self, due: i64, forth: bool) -> i64 {
        let far = match self.every {
            Every::Week => 7,
            // No month is longer, and it is due before the 29th of each. So
            // this is a day in the month beside it.
            Every::Month if forth => 32 - self.day,
            Every::Month => self.day,
            Every::Day | Every::Unspecified => 1,
        };
        self.in_this(if forth { due + far } else { due - far })
    }

    fn at(&self, day: i64) -> i64 {
        day.saturating_mul(DAY)
            .saturating_add(self.minute)
            .saturating_sub(self.zone)
    }

    /// When it was due last, at `now` or before.
    pub fn last(&self, now: i64) -> i64 {
        let day = self.in_this(now.saturating_add(self.zone).div_euclid(DAY));
        if self.at(day) <= now {
            self.at(day)
        } else {
            self.at(self.beside(day, false))
        }
    }

    /// When it is due next, after `now`.
    pub fn next(&self, now: i64) -> i64 {
        let day = self.in_this(now.saturating_add(self.zone).div_euclid(DAY));
        if self.at(day) > now {
            self.at(day)
        } else {
            self.at(self.beside(day, true))
        }
    }

    /// From when on the one that ends at `until` tells. What was asked for
    /// at any other time is as long as one that was due then.
    pub fn since(&self, until: i64) -> i64 {
        let due = self.last(until);
        let before = self.last(due.saturating_sub(1));
        until.saturating_sub(due.saturating_sub(before))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use wardeon_core::time::{Time, parse};

    use super::*;

    fn times(every: Every, day: u32, minute: u32, zone_minutes: i32) -> Times {
        Times::of(&Report {
            every,
            day,
            minute,
            zone_minutes,
            ..Report::default()
        })
    }

    fn at(t: &str) -> i64 {
        parse(t).unwrap()
    }

    #[test]
    fn it_is_due_on_its_day_at_its_time_where_its_owner_is() {
        // Friday, the first of January 2027.
        let now = "2027-01-01T05:00:00Z";
        for (t, last, next, since) in [
            (
                times(Every::Day, 0, 8 * 60, 0),
                "2026-12-31T08:00:00Z",
                "2027-01-01T08:00:00Z",
                "2026-12-30T08:00:00Z",
            ),
            // In Jakarta it is noon.
            (
                times(Every::Day, 0, 8 * 60, 420),
                "2027-01-01T01:00:00Z",
                "2027-01-02T01:00:00Z",
                "2026-12-31T01:00:00Z",
            ),
            // In Los Angeles it is still Thursday.
            (
                times(Every::Week, 4, 20 * 60, -480),
                "2027-01-01T04:00:00Z",
                "2027-01-08T04:00:00Z",
                "2026-12-25T04:00:00Z",
            ),
            (
                times(Every::Week, 1, 0, 0),
                "2026-12-28T00:00:00Z",
                "2027-01-04T00:00:00Z",
                "2026-12-21T00:00:00Z",
            ),
            (
                times(Every::Week, 7, 0, 0),
                "2026-12-27T00:00:00Z",
                "2027-01-03T00:00:00Z",
                "2026-12-20T00:00:00Z",
            ),
            (
                times(Every::Month, 1, 300, 0),
                "2027-01-01T05:00:00Z",
                "2027-02-01T05:00:00Z",
                "2026-12-01T05:00:00Z",
            ),
            (
                times(Every::Month, 28, 0, 0),
                "2026-12-28T00:00:00Z",
                "2027-01-28T00:00:00Z",
                "2026-11-28T00:00:00Z",
            ),
        ] {
            let now = at(now);
            assert_eq!(Time(t.last(now)).to_string(), last, "{t:?}");
            assert_eq!(Time(t.next(now)).to_string(), next, "{t:?}");
            assert_eq!(Time(t.since(at(last))).to_string(), since, "{t:?}");
        }
    }

    #[test]
    fn nothing_falls_between_two() {
        let kinds = (1..=7).map(|d| (Every::Week, d));
        let kinds = kinds.chain((1..=28).map(|d| (Every::Month, d)));
        for (every, day) in kinds.chain([(Every::Day, 0)]) {
            for zone in [-720, 0, 345, 840] {
                let t = times(every, day, 23 * 60 + 59, zone);
                let mut due = t.next(at("2027-01-01T00:00:00Z"));
                // Two years of months, with a leap day in them.
                for _ in 0..24 {
                    let next = t.next(due);
                    assert!(next > due);
                    assert_eq!((t.last(next), t.last(next - 1)), (next, due));
                    assert_eq!(t.since(next), due, "{t:?}");
                    due = next;
                }
            }
        }
    }

    #[test]
    fn one_that_is_sent_now_is_as_long_as_the_others() {
        let t = times(Every::Week, 1, 480, 0);
        let now = at("2027-01-01T05:00:00Z");
        assert_eq!(t.since(now), at("2026-12-25T05:00:00Z"));
    }
}
