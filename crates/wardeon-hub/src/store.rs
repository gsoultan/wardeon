// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The hub's recent events, in a fixed amount of memory.
//!
//! Until TalusDB takes over storage, the hub keeps the newest events it has
//! received in a ring of segments: each segment is a buffer of encoded
//! events, filled in turn, and the oldest is emptied for reuse when the ring
//! comes round. Memory is the segments' total, set at start, whatever the
//! senders do; once every segment has filled, storing allocates nothing.

use wardeon_core::Event;
use wardeon_core::wire::{decode_event, put_event};

/// Counters the console shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Events taken.
    pub events: u64,
    /// Batches taken.
    pub batches: u64,
    /// Batches refused as malformed.
    pub refused: u64,
    /// Events the hub cut to its limits.
    pub trimmed: u64,
    /// Events pushed out of the ring by newer ones.
    pub evicted: u64,
}

/// A ring of `segments` buffers of `segment_bytes` each.
pub struct Store {
    segments: Vec<Vec<u8>>,
    segment_bytes: usize,
    /// The segment being filled.
    head: usize,
    /// Events in each segment, to count what eviction drops.
    held: Vec<u64>,
    counts: Counts,
}

impl Store {
    /// A ring of at most `total_bytes`, in `segments` parts (at least 2,
    /// so emptying the oldest never empties everything).
    pub fn new(total_bytes: usize, segments: usize) -> Store {
        let segments = segments.max(2);
        Store {
            segments: (0..segments).map(|_| Vec::new()).collect(),
            segment_bytes: (total_bytes / segments).max(1),
            head: 0,
            held: vec![0; segments],
            counts: Counts::default(),
        }
    }

    /// Stores already-encoded events (each as written by `put_event`).
    /// `encoded` may hold several; `events` says how many.
    pub fn append(&mut self, encoded: &[u8], events: u64, trimmed: u64) {
        self.counts.batches += 1;
        self.counts.events += events;
        self.counts.trimmed += trimmed;
        if encoded.len() > self.segment_bytes {
            // A batch larger than a segment: store it event by event.
            let mut rest = encoded;
            while let Some((one, tail)) = split_first_event(rest) {
                self.put(one, 1);
                rest = tail;
            }
            return;
        }
        self.put(encoded, events);
    }

    fn put(&mut self, bytes: &[u8], events: u64) {
        let full = self
            .segments
            .get(self.head)
            .is_some_and(|s| s.len() + bytes.len() > self.segment_bytes);
        if full {
            self.head = (self.head + 1) % self.segments.len();
            if let (Some(seg), Some(n)) = (
                self.segments.get_mut(self.head),
                self.held.get_mut(self.head),
            ) {
                seg.clear();
                self.counts.evicted += *n;
                *n = 0;
            }
        }
        if bytes.len() > self.segment_bytes {
            // Larger than a whole segment: the limits make this impossible
            // for one event, but never store past the bound.
            self.counts.evicted += events;
            return;
        }
        if let (Some(seg), Some(n)) = (
            self.segments.get_mut(self.head),
            self.held.get_mut(self.head),
        ) {
            seg.extend_from_slice(bytes);
            *n += events;
        }
    }

    /// Counts a batch refused as malformed.
    pub fn refuse(&mut self) {
        self.counts.refused += 1;
    }

    /// The counters.
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Calls `f` with each of the newest events, newest first, decoding
    /// into `scratch`, until `f` returns false.
    pub fn newest(&self, scratch: &mut Event, mut f: impl FnMut(&Event) -> bool) {
        let n = self.segments.len();
        for back in 0..n {
            let at = (self.head + n - back) % n;
            let Some(seg) = self.segments.get(at) else {
                continue;
            };
            // Events in a segment are oldest first; collect their offsets
            // from the end by walking forward once.
            let mut ends = Vec::new();
            let mut rest: &[u8] = seg;
            while let Some((one, tail)) = split_first_event(rest) {
                ends.push(one);
                rest = tail;
            }
            for one in ends.iter().rev() {
                let body = strip_len(one);
                if decode_event(body, scratch).is_ok() && !f(scratch) {
                    return;
                }
            }
        }
    }

    /// Bytes the ring holds now, at most its total.
    pub fn bytes(&self) -> usize {
        self.segments.iter().map(Vec::len).sum()
    }
}

/// Reads a varint length prefix: (value, bytes it took).
fn read_len(b: &[u8]) -> Option<(usize, usize)> {
    let mut v = 0u64;
    for (i, byte) in b.iter().enumerate().take(10) {
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((usize::try_from(v).ok()?, i + 1));
        }
    }
    None
}

/// The first length-prefixed event in `b`, and what follows it.
fn split_first_event(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, took) = read_len(b)?;
    b.split_at_checked(took.checked_add(len)?)
}

/// An event's encoding without its length prefix.
fn strip_len(one: &[u8]) -> &[u8] {
    read_len(one)
        .and_then(|(_, took)| one.get(took..))
        .unwrap_or_default()
}

/// Encodes `e` as the store keeps it.
pub fn encode(e: &Event, out: &mut Vec<u8>) {
    put_event(e, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardeon_core::Limits;

    fn event(i: i64) -> Vec<u8> {
        let mut e = Event::new(i, "sshd", Limits::DEFAULT);
        e.set_message("Failed password for root");
        let mut out = Vec::new();
        encode(&e, &mut out);
        out
    }

    fn newest_times(s: &Store, n: usize) -> Vec<i64> {
        let mut scratch = Event::new(0, "", Limits::DEFAULT);
        let mut out = Vec::new();
        s.newest(&mut scratch, |e| {
            out.push(e.time_unix_nanos());
            out.len() < n
        });
        out
    }

    #[test]
    fn newest_events_come_back_newest_first() {
        let mut s = Store::new(64 * 1024, 4);
        for i in 1..=5 {
            s.append(&event(i), 1, 0);
        }
        assert_eq!(newest_times(&s, 3), vec![5, 4, 3]);
        assert_eq!(s.counts().events, 5);
    }

    #[test]
    fn memory_never_passes_the_bound_and_eviction_is_counted() {
        let one = event(1).len();
        let mut s = Store::new(one * 40, 4);
        for i in 1..=10_000 {
            s.append(&event(i), 1, 0);
            assert!(s.bytes() <= one * 40);
        }
        let c = s.counts();
        assert_eq!(c.events, 10_000);
        assert!(c.evicted > 9_900, "{c:?}");
        assert_eq!(newest_times(&s, 1), vec![10_000]);
    }

    #[test]
    fn a_batch_bigger_than_a_segment_is_split_not_dropped() {
        let mut batch = Vec::new();
        for i in 1..=50 {
            batch.extend(event(i));
        }
        let mut s = Store::new(batch.len(), 4);
        s.append(&batch, 50, 0);
        assert_eq!(newest_times(&s, 1), vec![50]);
        assert!(s.bytes() <= batch.len());
    }
}
