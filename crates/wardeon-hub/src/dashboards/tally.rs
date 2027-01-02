// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Numbers for each value of something, in bounded memory whatever the
//! values are: most of them come from machines an attacker may control.

use std::cmp::Ordering;
use std::collections::HashMap;

use crate::alerts::cut;
use crate::proto::wardeon::v1::{CountResponse, Measure, Tally};

/// Groups kept when there are too many. They are counted until there are
/// twice as many, then the smaller half is dropped.
pub const KEPT: usize = 2048;
/// The longest value told apart. Two that begin with the same this many
/// bytes are one group.
pub const MAX_VALUE_BYTES: usize = 256;

/// What was added up.
#[derive(Clone, Copy, Debug)]
struct Sum {
    n: u64,
    sum: f64,
    max: f64,
}

impl Sum {
    const NONE: Sum = Sum {
        n: 0,
        sum: 0.0,
        max: f64::NEG_INFINITY,
    };

    fn add(&mut self, n: u64, value: f64) {
        self.n += n;
        self.sum += value;
        self.max = self.max.max(value);
    }

    #[allow(clippy::cast_precision_loss)]
    fn count(&self) -> f64 {
        self.n as f64
    }

    /// What `measure` says of it: 0 if there is nothing.
    fn number(&self, measure: Measure) -> f64 {
        match measure {
            _ if self.n == 0 => 0.0,
            Measure::Count | Measure::Unspecified => self.count(),
            Measure::Sum => self.sum,
            Measure::Average => self.sum / self.count(),
            Measure::Largest => self.max,
        }
    }

    /// The same of a step of time, where nothing has neither an average nor a
    /// largest number.
    fn step(&self, measure: Measure) -> f64 {
        if self.n == 0 && matches!(measure, Measure::Average | Measure::Largest) {
            return f64::NAN;
        }
        self.number(measure)
    }
}

/// One group.
#[derive(Debug)]
struct Line {
    name: String,
    all: Sum,
    /// One for each step of time, if that is asked for.
    steps: Vec<Sum>,
}

impl Line {
    fn new(name: &str, steps: usize) -> Line {
        Line {
            name: name.to_owned(),
            all: Sum::NONE,
            steps: vec![Sum::NONE; steps],
        }
    }

    fn add(&mut self, step: usize, n: u64, value: f64) {
        self.all.add(n, value);
        if let Some(s) = self.steps.get_mut(step) {
            s.add(n, value);
        }
    }

    fn told(&self, value: &str, measure: Measure) -> Tally {
        Tally {
            value: value.to_owned(),
            name: self.name.clone(),
            number: self.all.number(measure),
            count: self.all.count(),
            steps: self.steps.iter().map(|s| s.step(measure)).collect(),
        }
    }
}

/// The groups so far.
pub struct Tallies {
    measure: Measure,
    steps: usize,
    groups: HashMap<String, Line>,
    total: Line,
    ungrouped: u64,
    /// Groups were dropped.
    dropped: bool,
}

impl Tallies {
    /// For `steps` steps of time, 0 for none.
    pub fn new(measure: Measure, steps: usize) -> Tallies {
        Tallies {
            measure,
            steps,
            groups: HashMap::new(),
            total: Line::new("", steps),
            ungrouped: 0,
            dropped: false,
        }
    }

    /// Counts `n` things at once in all, of which `value` was measured.
    pub fn all(&mut self, step: usize, n: u64, value: f64) {
        self.total.add(step, n, value);
    }

    /// Counts `n` of them in the group `key` too. `name` is what it is
    /// called, if that is something else.
    pub fn group(&mut self, key: &str, name: &str, step: usize, n: u64, value: f64) {
        let key = cut(key, MAX_VALUE_BYTES);
        if let Some(line) = self.groups.get_mut(key) {
            line.add(step, n, value);
            return;
        }
        if self.groups.len() >= 2 * KEPT {
            self.drop_small();
        }
        let mut line = Line::new(cut(name, MAX_VALUE_BYTES), self.steps);
        line.add(step, n, value);
        self.groups.insert(key.to_owned(), line);
    }

    /// Counts one that is in no group.
    pub fn ungrouped(&mut self) {
        self.ungrouped += 1;
    }

    /// Leaves the largest [`KEPT`]. An average says nothing of how much is
    /// behind it, so there it is the count that decides.
    fn drop_small(&mut self) {
        let by = match self.measure {
            Measure::Average => Measure::Count,
            m => m,
        };
        let mut all: Vec<(String, Line)> = self.groups.drain().collect();
        all.sort_unstable_by(|a, b| larger(&a.0, &a.1, &b.0, &b.1, by));
        all.truncate(KEPT);
        self.groups.extend(all);
        self.dropped = true;
    }

    /// The `limit` largest, with what they are of.
    #[allow(clippy::cast_precision_loss)]
    pub fn told(&self, limit: usize) -> CountResponse {
        let mut all: Vec<(&String, &Line)> = self.groups.iter().collect();
        all.sort_unstable_by(|a, b| larger(a.0, a.1, b.0, b.1, self.measure));
        let told = |(key, line): &(&String, &Line)| line.told(key, self.measure);
        let least = if self.dropped { 2 * KEPT + 1 } else { 0 };
        CountResponse {
            groups: all.iter().take(limit).map(told).collect(),
            total: Some(self.total.told("", self.measure)),
            group_count: u32::try_from(all.len().max(least)).unwrap_or(u32::MAX),
            approximate: self.dropped,
            ungrouped: self.ungrouped as f64,
            ..CountResponse::default()
        }
    }
}

/// The larger first. Two that are as large are always in the same order.
fn larger(a_key: &str, a: &Line, b_key: &str, b: &Line, by: Measure) -> Ordering {
    let (x, y) = (a.all.number(by), b.all.number(by));
    y.total_cmp(&x).then_with(|| a_key.cmp(b_key))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::float_cmp)]
mod tests {
    use super::*;

    #[test]
    fn a_group_has_what_was_asked_for() {
        for (measure, a, b, all, first) in [
            (Measure::Count, 3.0, 1.0, 4.0, [2.0, 1.0]),
            (Measure::Sum, 6.0, 40.0, 46.0, [3.0, 3.0]),
            (Measure::Average, 2.0, 40.0, 11.5, [1.5, 3.0]),
            (Measure::Largest, 3.0, 40.0, 40.0, [2.0, 3.0]),
        ] {
            let mut t = Tallies::new(measure, 2);
            for (key, step, v) in [("a", 0, 1.0), ("a", 0, 2.0), ("a", 1, 3.0), ("b", 1, 40.0)] {
                t.all(step, 1, v);
                t.group(key, "", step, 1, v);
            }
            let r = t.told(10);
            let of = |k: &str| r.groups.iter().find(|g| g.value == k).unwrap();
            assert_eq!((of("a").number, of("b").number), (a, b), "{measure:?}");
            assert_eq!(r.total.as_ref().unwrap().number, all, "{measure:?}");
            assert_eq!(of("a").steps, first, "{measure:?}");
            let largest = if a > b { "a" } else { "b" };
            assert_eq!(r.groups[0].value, largest, "{measure:?}");
            assert_eq!((r.group_count, r.approximate), (2, false));
        }
    }

    #[test]
    fn a_flood_of_values_does_not_hide_the_ones_that_matter() {
        let mut t = Tallies::new(Measure::Count, 0);
        for i in 0..50_000u32 {
            t.group(&format!("noise-{i}"), "", 0, 1, 0.0);
            if i % 10 == 0 {
                t.group("203.0.113.7", "", 0, 1, 0.0);
            }
            assert!(t.groups.len() <= 2 * KEPT);
        }
        let r = t.told(3);
        assert_eq!(r.groups[0].value, "203.0.113.7");
        assert_eq!(r.groups[0].count, 5_000.0);
        assert!(r.approximate);
        assert!(r.group_count as usize > 2 * KEPT);
        assert_eq!(r.groups.len(), 3);
    }

    #[test]
    fn a_long_value_is_cut_and_still_counted() {
        let mut t = Tallies::new(Measure::Count, 0);
        let long = "\u{e9}".repeat(4000);
        t.group(&long, "", 0, 1, 0.0);
        t.group(&long, "", 0, 1, 0.0);
        let r = t.told(1);
        assert_eq!(r.groups[0].count, 2.0);
        assert!(r.groups[0].value.len() <= MAX_VALUE_BYTES);
    }

    #[test]
    fn nothing_is_zero_and_has_no_average() {
        for (m, is_told) in [
            (Measure::Count, true),
            (Measure::Sum, true),
            (Measure::Average, false),
            (Measure::Largest, false),
        ] {
            let total = Tallies::new(m, 1).told(5).total.unwrap();
            assert_eq!(total.number, 0.0);
            // No average is not one of 0.
            assert_eq!(total.steps[0].is_nan(), !is_told, "{m:?}");
        }
    }
}
