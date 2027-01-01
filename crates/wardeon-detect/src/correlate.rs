// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Counting matches over time, in a fixed amount of memory.
//!
//! Each correlation counts apart for each combination of its `group-by`
//! values, and those values are the attacker's to choose: a new address per
//! attempt is a new group per attempt. So each correlation has a table of a
//! fixed size, set when the rules are loaded. A new group takes the place
//! of the one unused longest among the eight it may sit in, and a group
//! thrown out before its time is counted, so an operator can see when a
//! flood is wider than the table.
//!
//! Times are the events' own, so an agent that was offline and catches up
//! is judged by when things happened. Events may arrive out of order.

use std::hash::{BuildHasher, Hasher, RandomState};

use wardeon_core::Event;

use crate::sigma::{Correlation, Counting, Field};

/// Memory for one correlation's table, at most.
const TABLE_BYTES: usize = 1024 * 1024;
/// Memory for all of them.
pub const TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Places a group may sit in.
const WAYS: usize = 8;
/// The fewest groups a table holds.
const MIN_GROUPS: usize = 64;
/// The most groups a table holds.
const MAX_GROUPS: usize = 8192;
/// The most events an alert points back to.
pub const MAX_BEHIND: usize = 10;
/// No time: earlier than any event.
const NEVER: i64 = i64::MIN;

/// Points to a stored event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventRef {
    /// When it was recorded, in nanoseconds since the Unix epoch.
    pub time: i64,
    /// Its id at the hub.
    pub id: u64,
}

/// The same as two numbers. The system gives memory for these only as it is
/// written to, which for a struct of our own it does not: ten megabytes were
/// filled with zeros at the start and never used.
type Packed = [u64; 2];

fn pack(at: EventRef) -> Packed {
    [at.time.cast_unsigned(), at.id]
}

fn unpack([time, id]: Packed) -> EventRef {
    EventRef {
        time: time.cast_signed(),
        id,
    }
}

/// What one correlation has seen.
pub struct Table {
    counting: Counting,
    group_by: Vec<Field>,
    span: i64,
    /// Entries per group.
    each: usize,
    /// Per group: the hash of its values, or 0 if it is free.
    keys: Vec<u64>,
    /// Per group: its newest event.
    newest: Vec<i64>,
    /// Per entry: when it was seen, or for a sequence when it started.
    times: Vec<i64>,
    /// Per entry: the value's hash, or for a sequence when it got here.
    marks: Vec<u64>,
    /// Per group: the latest events, in turn.
    behind: Vec<Packed>,
    /// Per group: how many of those have been written.
    written: Vec<u32>,
    /// Per group: how many events came since it last fired.
    fresh: Vec<u32>,
    hasher: RandomState,
    evicted: u64,
}

impl Table {
    /// An empty table for `c`. Its memory is taken from the system only as
    /// groups come to use it.
    pub fn new(c: &Correlation) -> Table {
        let (each, groups) = Table::shape(c);
        let marks = match c.counting {
            Counting::Values(..) | Counting::InOrder => groups * each,
            Counting::Events(_) | Counting::Together => 0,
        };
        Table {
            counting: c.counting.clone(),
            group_by: c.group_by.clone(),
            span: c.span_nanos,
            each,
            // All zero, which the system gives without touching the memory.
            keys: vec![0; groups],
            newest: vec![0; groups],
            times: vec![0; groups * each],
            marks: vec![0; marks],
            behind: vec![[0; 2]; groups * MAX_BEHIND],
            written: vec![0; groups],
            fresh: vec![0; groups],
            hasher: RandomState::new(),
            evicted: 0,
        }
    }

    /// Entries per group, and groups.
    fn shape(c: &Correlation) -> (usize, usize) {
        let each = match c.counting {
            Counting::Events(n) | Counting::Values(n, _) => n as usize,
            Counting::Together | Counting::InOrder => c.rules.len(),
        };
        let fit = TABLE_BYTES / Table::group_bytes(each);
        let groups = if fit.is_power_of_two() {
            fit
        } else {
            fit.next_power_of_two() / 2
        };
        (each, groups.clamp(MIN_GROUPS, MAX_GROUPS))
    }

    fn group_bytes(each: usize) -> usize {
        each * 16 + MAX_BEHIND * size_of::<Packed>() + 24
    }

    /// The most memory a table for `c` takes.
    pub fn bytes(c: &Correlation) -> usize {
        let (each, groups) = Table::shape(c);
        groups * Table::group_bytes(each)
    }

    /// Groups thrown out to make room while they still counted.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Counts event `e`, which the rule at `place` among those this follows
    /// matched. If that completes the correlation, calls `fire` with how
    /// many events it took that no earlier call was about, so that adding
    /// them up counts each once, and with the latest of all it took, oldest
    /// first.
    ///
    /// An event without one of the `group-by` fields cannot be told apart
    /// from others without it, so it is not counted.
    pub fn count(
        &mut self,
        place: usize,
        e: &Event,
        at: EventRef,
        fire: impl FnOnce(u32, &[EventRef]),
    ) {
        let Some(key) = self.key(e) else { return };
        let value = match &self.counting {
            Counting::Values(_, f) => match value(f, e) {
                Some(v) => self.hasher.hash_one(v) | 1,
                None => return,
            },
            _ => 0,
        };
        let g = self.group(key, at.time);
        if let Some(n) = self.newest.get_mut(g) {
            *n = (*n).max(at.time);
        }
        let (from, to) = (g * self.each, (g + 1) * self.each);
        let Some(times) = self.times.get_mut(from..to) else {
            return;
        };
        let marks = self.marks.get_mut(from..to).unwrap_or_default();
        // Whether the event counts at all, and whether that is enough.
        let (counts, mut complete) = match self.counting {
            Counting::Events(_) => {
                let kept = keep_newest(times, at.time).is_some();
                (kept, kept && within(times, self.span))
            }
            Counting::Values(..) => {
                let i = match marks.iter().position(|m| *m == value) {
                    Some(i) => {
                        if let Some(t) = times.get_mut(i) {
                            *t = (*t).max(at.time);
                        }
                        Some(i)
                    }
                    None => keep_newest(times, at.time),
                };
                match i.and_then(|i| marks.get_mut(i)) {
                    Some(m) => {
                        *m = value;
                        (true, within(times, self.span))
                    }
                    None => (false, false),
                }
            }
            Counting::Together => {
                if let Some(t) = times.get_mut(place) {
                    *t = (*t).max(at.time);
                }
                (true, within(times, self.span))
            }
            Counting::InOrder => {
                let started = match place.checked_sub(1) {
                    None => Some(at.time),
                    Some(before) => times
                        .get(before)
                        .copied()
                        .zip(marks.get(before).copied())
                        .filter(|&(start, reached)| {
                            start != NEVER
                                && reached as i64 <= at.time
                                && at.time.saturating_sub(start) <= self.span
                        })
                        .map(|(start, _)| start),
                };
                match (started, times.get_mut(place), marks.get_mut(place)) {
                    (Some(start), Some(t), Some(m)) if start >= *t => {
                        *t = start;
                        *m = at.time as u64;
                        (true, place + 1 == self.each)
                    }
                    _ => (false, false),
                }
            }
        };
        // When what completes it began.
        let began = match self.counting {
            Counting::InOrder => times.last().copied().unwrap_or(NEVER),
            _ => times
                .iter()
                .fold(NEVER, |a, t| a.max(*t))
                .saturating_sub(self.span),
        };
        let from = g * MAX_BEHIND;
        let (Some(ring), Some(written), Some(fresh)) = (
            self.behind.get_mut(from..from + MAX_BEHIND),
            self.written.get_mut(g),
            self.fresh.get_mut(g),
        ) else {
            return;
        };
        let held = (*written as usize).min(MAX_BEHIND);
        // An event that matches two of the rules comes twice, and is one.
        let again = ring.iter().take(held).any(|b| *b == pack(at));
        if counts && !again {
            if let Some(b) = ring.get_mut(*written as usize % MAX_BEHIND) {
                *b = pack(at);
            }
            *written = written.wrapping_add(1).max(1);
            *fresh = fresh.saturating_add(1);
        }
        complete &= counts;
        if !complete {
            return;
        }
        let new = (*fresh).min(u32::try_from(self.each).unwrap_or(u32::MAX));
        *fresh = 0;
        // Those from before it began had no part in it.
        let held = (*written as usize).min(MAX_BEHIND);
        let mut behind = [EventRef::default(); MAX_BEHIND];
        let mut n = 0;
        let held = ring.iter().take(held).map(|b| unpack(*b));
        for b in held.filter(|b| b.time >= began) {
            if let Some(to) = behind.get_mut(n) {
                *to = b;
                n += 1;
            }
        }
        let behind = behind.get_mut(..n).unwrap_or_default();
        behind.sort_unstable();
        fire(new, behind);
    }

    /// The hash of `e`'s group, never 0. Keyed at random, so nobody can
    /// pick values that land on each other.
    fn key(&self, e: &Event) -> Option<u64> {
        let mut h = self.hasher.build_hasher();
        for f in &self.group_by {
            let v = value(f, e)?;
            h.write_usize(v.len());
            h.write(v.as_bytes());
        }
        Some(h.finish() | 1)
    }

    /// The group for `key`, made if it is new.
    fn group(&mut self, key: u64, now: i64) -> usize {
        // The low bit is always set, so it does not choose.
        let sets = (self.keys.len() / WAYS).max(1);
        let from = ((key >> 1) as usize % sets) * WAYS;
        let ways = self.keys.get(from..from + WAYS).unwrap_or(&[]);
        if let Some(i) = ways.iter().position(|k| *k == key) {
            return from + i;
        }
        let g = from
            + ways.iter().position(|k| *k == 0).unwrap_or_else(|| {
                self.newest
                    .get(from..from + WAYS)
                    .and_then(|n| (0..).zip(n).min_by_key(|(_, t)| **t))
                    .map_or(0, |(i, _)| i)
            });
        if let (Some(k), Some(n)) = (self.keys.get_mut(g), self.newest.get_mut(g)) {
            if *k != 0 && n.saturating_add(self.span) > now {
                self.evicted += 1;
            }
            *k = key;
            *n = NEVER;
        }
        if let (Some(w), Some(f)) = (self.written.get_mut(g), self.fresh.get_mut(g)) {
            (*w, *f) = (0, 0);
        }
        let (from, to) = (g * self.each, (g + 1) * self.each);
        if let Some(t) = self.times.get_mut(from..to) {
            t.fill(NEVER);
        }
        if let Some(m) = self.marks.get_mut(from..to) {
            m.fill(0);
        }
        g
    }
}

/// Puts `time` in the place of the oldest of `times`, unless it is older
/// still. Returns the place.
fn keep_newest(times: &mut [i64], time: i64) -> Option<usize> {
    let (i, oldest) = times.iter().enumerate().min_by_key(|(_, t)| **t)?;
    if *oldest > time {
        return None;
    }
    if let Some(t) = times.get_mut(i) {
        *t = time;
    }
    Some(i)
}

/// Whether every entry is filled and they span at most `span`.
fn within(times: &[i64], span: i64) -> bool {
    let (oldest, newest) = times
        .iter()
        .fold((i64::MAX, NEVER), |(a, b), t| (a.min(*t), b.max(*t)));
    oldest != NEVER && newest.saturating_sub(oldest) <= span
}

/// The event's value for `f`, if it has one.
pub fn value<'e>(f: &Field, e: &'e Event) -> Option<&'e str> {
    match f {
        Field::Message | Field::Any => Some(e.message()),
        Field::Source => Some(e.source()),
        Field::Severity => Some(e.severity().as_str()),
        Field::Named(n) => e.field(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardeon_core::Limits;

    const SEC: i64 = 1_000_000_000;

    fn table(counting: Counting, rules: usize) -> Table {
        Table::new(&Correlation {
            rules: vec![String::new(); rules],
            group_by: vec![Field::Named("ip".into())],
            span_nanos: 60 * SEC,
            counting,
            generate: false,
        })
    }

    /// Counts one event at `secs` and says how many events back the match
    /// has, if it is one.
    fn hit(t: &mut Table, place: usize, secs: i64, ip: &str, user: &str) -> Option<usize> {
        fire(t, place, secs, ip, user).map(|(_, behind)| behind.len())
    }

    /// The same, and how many events the match adds, and their times.
    fn fire(
        t: &mut Table,
        place: usize,
        secs: i64,
        ip: &str,
        user: &str,
    ) -> Option<(u32, Vec<i64>)> {
        let at = EventRef {
            time: secs * SEC,
            id: secs as u64,
        };
        send(t, place, at, ip, user)
    }

    fn send(
        t: &mut Table,
        place: usize,
        at: EventRef,
        ip: &str,
        user: &str,
    ) -> Option<(u32, Vec<i64>)> {
        let mut e = Event::new(0, "s", Limits::DEFAULT);
        e.push_field("ip", ip);
        e.push_field("user", user);
        let mut fired = None;
        t.count(place, &e, at, |n, behind| {
            fired = Some((n, behind.iter().map(|b| b.time / SEC).collect()));
        });
        fired
    }

    #[test]
    fn an_event_is_counted_once_however_often_the_rule_fires() {
        let mut t = table(Counting::Events(10), 1);
        let mut total = 0;
        for secs in 0..24 {
            if let Some((n, behind)) = fire(&mut t, 0, secs, "a", "") {
                total += n;
                assert_eq!(behind, (secs - 9..=secs).collect::<Vec<_>>());
            }
        }
        assert_eq!(total, 24, "24 events were sent");
        // One that is alone does not fire, and the next that does brings it.
        let mut t = table(Counting::Events(3), 1);
        let fired: Vec<_> = [0, 10, 60, 71, 72, 73]
            .map(|s| fire(&mut t, 0, s, "a", ""))
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(
            fired,
            [
                (3, vec![0, 10, 60]),
                (2, vec![60, 71, 72]),
                (1, vec![60, 71, 72, 73])
            ]
        );
        // A long quiet time in between: only what is in the new one's time.
        assert_eq!(fire(&mut t, 0, 1000, "a", ""), None);
        assert_eq!(fire(&mut t, 0, 2000, "a", ""), None);
        assert_eq!(fire(&mut t, 0, 2001, "a", ""), None);
        assert_eq!(
            fire(&mut t, 0, 2002, "a", ""),
            Some((3, vec![2000, 2001, 2002]))
        );
    }

    #[test]
    fn one_event_that_matches_two_rules_is_one_event() {
        let mut t = table(Counting::Together, 2);
        assert_eq!(fire(&mut t, 0, 5, "a", ""), None);
        assert_eq!(fire(&mut t, 1, 5, "a", ""), Some((1, vec![5])));
    }

    #[test]
    fn events_are_counted_apart_and_within_the_time() {
        let mut t = table(Counting::Events(3), 1);
        assert_eq!(hit(&mut t, 0, 0, "a", ""), None);
        assert_eq!(hit(&mut t, 0, 10, "a", ""), None);
        assert_eq!(hit(&mut t, 0, 20, "b", ""), None);
        assert_eq!(hit(&mut t, 0, 60, "a", ""), Some(3), "60 s is within 60 s");
        assert_eq!(hit(&mut t, 0, 71, "a", ""), None, "10, 60, 71");
        assert_eq!(hit(&mut t, 0, 72, "a", ""), Some(3));
    }

    #[test]
    fn events_out_of_order_count_the_same() {
        let mut t = table(Counting::Events(3), 1);
        for secs in [100, 40] {
            assert_eq!(hit(&mut t, 0, secs, "a", ""), None);
        }
        assert_eq!(hit(&mut t, 0, 70, "a", ""), Some(3));
        // Older than anything kept: changes nothing.
        let mut t = table(Counting::Events(2), 1);
        hit(&mut t, 0, 200, "a", "");
        assert_eq!(hit(&mut t, 0, 1, "a", ""), None);
        assert_eq!(hit(&mut t, 0, 210, "a", ""), Some(2));
        assert_eq!(hit(&mut t, 0, 2, "a", ""), None, "too old to count");
    }

    #[test]
    fn different_values_are_counted_once_each() {
        let mut t = table(Counting::Values(3, Field::Named("user".into())), 1);
        for (secs, user) in [(0, "x"), (1, "x"), (2, "x"), (3, "y"), (4, "y")] {
            assert_eq!(hit(&mut t, 0, secs, "a", user), None);
        }
        assert_eq!(hit(&mut t, 0, 5, "a", "z"), Some(6));
        assert_eq!(hit(&mut t, 0, 65, "a", "w"), None, "x and y are too old");
    }

    #[test]
    fn rules_together_and_in_order() {
        let mut t = table(Counting::Together, 2);
        assert_eq!(hit(&mut t, 1, 0, "a", ""), None);
        assert_eq!(hit(&mut t, 0, 61, "a", ""), None);
        assert_eq!(hit(&mut t, 1, 62, "a", ""), Some(2));

        let mut t = table(Counting::InOrder, 3);
        for (place, secs) in [(2, 0), (1, 1), (0, 2), (2, 3)] {
            assert_eq!(hit(&mut t, place, secs, "a", ""), None);
        }
        assert_eq!(hit(&mut t, 1, 30, "a", ""), None);
        assert_eq!(hit(&mut t, 2, 63, "a", ""), None, "started 61 s before");
        assert_eq!(hit(&mut t, 0, 64, "a", ""), None);
        assert_eq!(hit(&mut t, 1, 65, "a", ""), None);
        assert_eq!(hit(&mut t, 2, 66, "a", ""), Some(3));
    }

    #[test]
    fn a_flood_of_groups_stays_in_the_table_and_is_counted() {
        let mut t = table(Counting::Events(1000), 1);
        let keys = t.keys.len();
        for i in 0..10_000 {
            hit(&mut t, 0, i / 1000, &format!("ip-{i}"), "");
        }
        assert_eq!(t.keys.len(), keys);
        assert!(t.evicted() > 9_000, "{}", t.evicted());
        // A group that keeps coming back is not the one thrown out.
        let mut t = table(Counting::Events(1000), 1);
        let mut fired = None;
        for i in 0..1000 {
            let at = EventRef {
                time: 10 * SEC,
                id: i,
            };
            fired = send(&mut t, 0, at, "steady", "");
            for j in 0..20 {
                hit(&mut t, 0, 9, &format!("ip-{i}-{j}"), "");
            }
        }
        assert_eq!(fired, Some((1000, vec![10; MAX_BEHIND])));
    }

    #[test]
    fn an_event_without_the_field_is_not_counted() {
        let mut t = table(Counting::Events(1), 1);
        let e = Event::new(0, "s", Limits::DEFAULT);
        let mut fired = false;
        t.count(0, &e, EventRef::default(), |_, _| fired = true);
        assert!(!fired);
    }

    #[test]
    fn tables_stay_within_their_memory() {
        for n in [1, 5, 10, 100, 1000] {
            let c = Correlation {
                rules: vec![String::new()],
                group_by: Vec::new(),
                span_nanos: 1,
                counting: Counting::Events(n),
                generate: false,
            };
            assert!(Table::bytes(&c) <= TABLE_BYTES + TABLE_BYTES / 16, "{n}");
        }
    }
}
