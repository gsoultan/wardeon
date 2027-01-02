// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A table of a fixed size of what was seen when. What is new takes the place
//! of what was seen longest ago among the eight places it may be in.

use super::KNOWN_FOR;

/// What was not seen for so many days is new again.
const FORGET: u16 = 90;
const WAYS: usize = 8;
/// One in the file: its hash, the first and the last day, and the rest.
const BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// 0 for none.
    hash: u64,
    /// Days since 1970.
    pub first: u16,
    pub last: u16,
    /// A bit for each hour of the day it was seen at, in UTC, and above them
    /// on how many days.
    rest: u32,
}

impl Entry {
    fn days(&self) -> u8 {
        self.rest.to_le_bytes()[3]
    }

    /// Whether it was known for long enough before `day`, and seen on `days`
    /// of them.
    pub fn is_settled(&self, day: u16, days: u8) -> bool {
        day.saturating_sub(self.first) >= KNOWN_FOR && self.days() >= days
    }

    /// Whether it was ever seen at `hour`, or the hour before or after.
    pub fn is_usual(&self, hour: u8) -> bool {
        let near = [hour + 23, hour, hour + 1];
        near.iter().any(|h| self.rest & (1 << (h % 24)) != 0)
    }

    /// It was seen. Says whether that is news.
    fn see(&mut self, day: u16, hour: u8) -> bool {
        let was = *self;
        self.rest |= 1 << (hour % 24);
        if day > self.last {
            self.last = day;
            if self.days() < u8::MAX {
                self.rest += 1 << 24;
            }
        }
        *self != was
    }
}

pub struct Table {
    all: Vec<Entry>,
}

/// The most bytes of a table of `entries` in the file.
pub fn most_bytes(entries: usize) -> usize {
    4 + entries * BYTES
}

impl Table {
    /// An empty one, for `entries`, a power of two. Its memory is used as it
    /// fills.
    pub fn new(entries: usize) -> Table {
        Table {
            all: vec![Entry::default(); entries],
        }
    }

    fn places(&self, hash: u64) -> std::ops::Range<usize> {
        let sets = (self.all.len() / WAYS) as u64;
        // The remainder is less than the length, which fits.
        let set = usize::try_from(hash % sets.max(1)).unwrap_or(0);
        set * WAYS..(set + 1) * WAYS
    }

    pub fn find(&self, hash: u64) -> Option<&Entry> {
        let all = self.all.get(self.places(hash))?;
        all.iter().find(|e| e.hash == hash)
    }

    /// Records that `hash` was seen. Gives what was known of it before, and
    /// whether anything is different now.
    pub fn meet(&mut self, hash: u64, day: u16, hour: u8) -> (Option<Entry>, bool) {
        let places = self.places(hash);
        let Some(all) = self.all.get_mut(places) else {
            return (None, false);
        };
        let at = all.iter().position(|e| e.hash == hash);
        if let Some(e) = at.and_then(|i| all.get_mut(i))
            && day.saturating_sub(e.last) <= FORGET
        {
            let before = *e;
            return (Some(before), e.see(day, hour));
        }
        let oldest = || (0..all.len()).min_by_key(|i| all.get(*i).map(|e| e.last));
        if let Some(e) = at.or_else(oldest).and_then(|i| all.get_mut(i)) {
            *e = Entry {
                hash,
                first: day,
                last: day,
                rest: 1 << 24 | 1 << (hour % 24),
            };
        }
        (None, true)
    }

    pub fn forget(&mut self, hash: u64) {
        let places = self.places(hash);
        let all = self.all.get_mut(places).unwrap_or_default();
        if let Some(e) = all.iter_mut().find(|e| e.hash == hash) {
            *e = Entry::default();
        }
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let used = || self.all.iter().filter(|e| e.hash != 0);
        let n = u32::try_from(used().count()).unwrap_or(u32::MAX);
        out.extend_from_slice(&n.to_le_bytes());
        for e in used() {
            out.extend_from_slice(&e.hash.to_le_bytes());
            out.extend_from_slice(&e.first.to_le_bytes());
            out.extend_from_slice(&e.last.to_le_bytes());
            out.extend_from_slice(&e.rest.to_le_bytes());
        }
    }

    /// The one that `b` begins with, which goes on after it.
    pub fn read(entries: usize, b: &mut &[u8]) -> Option<Table> {
        let (n, rest) = b.split_first_chunk::<4>()?;
        let n = usize::try_from(u32::from_le_bytes(*n)).ok()?;
        let (all, rest) = rest.split_at_checked(n.checked_mul(BYTES)?)?;
        *b = rest;
        let mut table = Table::new(entries);
        for e in all.as_chunks::<BYTES>().0 {
            let e = u128::from_le_bytes(*e);
            #[allow(clippy::cast_possible_truncation, reason = "each is its part")]
            let e = Entry {
                hash: e as u64,
                first: (e >> 64) as u16,
                last: (e >> 80) as u16,
                rest: (e >> 96) as u32,
            };
            let places = table.places(e.hash);
            let free = table.all.get_mut(places)?.iter_mut();
            // A file of a larger table: what does not fit is forgotten.
            if let Some(slot) = free.min_by_key(|e| e.last).filter(|s| s.last < e.last) {
                *slot = e;
            }
        }
        Some(table)
    }
}
