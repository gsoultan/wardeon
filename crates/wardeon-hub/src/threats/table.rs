// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Every list as one table that events are held against.
//!
//! Looking allocates nothing and takes the same few steps whatever is on the
//! lists: a search by halves among the networks, and one for a name or a hash
//! by a number made of it. An entry takes 9 bytes, 33 for a network of IPv6.

use std::hash::{BuildHasher as _, Hasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

use wardeon_core::{Event, ecs};

use super::read::{Entry, Line, bounds, is_hash, line};

/// What Sysmon says of a file: `SHA256=…,MD5=…`.
const SYSMON: &str = "winlog.event_data.Hashes";

/// How often something on a list was met.
#[derive(Debug, Default)]
pub struct Hits {
    pub events: AtomicU64,
    pub last: AtomicI64,
}

/// A list in the table.
#[derive(Clone, Debug)]
pub struct Listed {
    pub name: String,
    pub hits: Arc<Hits>,
}

/// A number that addresses can be.
trait Number: Copy + Ord {
    fn before(self) -> Option<Self>;
    fn after(self) -> Option<Self>;
}

impl Number for u32 {
    fn before(self) -> Option<u32> {
        self.checked_sub(1)
    }
    fn after(self) -> Option<u32> {
        self.checked_add(1)
    }
}

impl Number for u128 {
    fn before(self) -> Option<u128> {
        self.checked_sub(1)
    }
    fn after(self) -> Option<u128> {
        self.checked_add(1)
    }
}

/// A network from its first address to its last, and which list it is on.
type Span<N> = (N, N, u8);

/// Networks, none of which is in another.
#[derive(Debug)]
struct Ranges<N> {
    first: Vec<N>,
    last: Vec<N>,
    of: Vec<u8>,
}

impl<N: Number> Ranges<N> {
    /// Those in `all`. What is in several belongs to the closest of them, and
    /// of two that are the same to the one that is on the earlier list.
    fn new(mut all: Vec<Span<N>>) -> Ranges<N> {
        all.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        all.dedup_by(|b, a| (a.0, a.1) == (b.0, b.1));
        let mut ranges = Ranges {
            first: Vec::with_capacity(all.len()),
            last: Vec::with_capacity(all.len()),
            of: Vec::with_capacity(all.len()),
        };
        // Those that the next may be in, the closest last, and from where on
        // nothing is said yet.
        let mut around: Vec<(N, u8)> = Vec::new();
        let mut from: Option<N> = None;
        for (first, last, of) in all {
            while let Some((end, list)) = around.pop_if(|(end, _)| *end < first) {
                ranges.add(from, Some(end), list);
                from = from.max(end.after());
            }
            if let Some((_, list)) = around.last() {
                ranges.add(from, first.before(), *list);
            }
            around.push((last, of));
            from = Some(first);
        }
        while let Some((end, list)) = around.pop() {
            ranges.add(from, Some(end), list);
            from = end.after();
            if from.is_none() {
                break;
            }
        }
        ranges.first.shrink_to_fit();
        ranges.last.shrink_to_fit();
        ranges.of.shrink_to_fit();
        ranges
    }

    fn add(&mut self, first: Option<N>, last: Option<N>, of: u8) {
        let (Some(first), Some(last)) = (first, last) else {
            return;
        };
        if first > last {
            return;
        }
        // Next to the one before and on the same list: one is enough.
        if let (Some(end), Some(list)) = (self.last.last_mut(), self.of.last())
            && *list == of
            && end.after() == Some(first)
        {
            *end = last;
            return;
        }
        self.first.push(first);
        self.last.push(last);
        self.of.push(of);
    }

    fn find(&self, a: N) -> Option<u8> {
        let at = self.first.partition_point(|f| *f <= a).checked_sub(1)?;
        let of = self.of.get(at)?;
        self.last.get(at).filter(|l| a <= **l).map(|_| *of)
    }
}

/// Names and hashes, each by its number.
#[derive(Debug, Default)]
struct Keyed {
    keys: Vec<u64>,
    of: Vec<u8>,
}

impl Keyed {
    fn new(mut all: Vec<(u64, u8)>) -> Keyed {
        all.sort_unstable();
        all.dedup_by_key(|(k, _)| *k);
        Keyed {
            keys: all.iter().map(|(k, _)| *k).collect(),
            of: all.iter().map(|(_, l)| *l).collect(),
        }
    }

    fn find(&self, key: u64) -> Option<u8> {
        let at = self.keys.binary_search(&key).ok()?;
        self.of.get(at).copied()
    }
}

/// How many of each there are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sizes {
    pub networks: u32,
    pub names: u32,
    pub hashes: u32,
}

impl Sizes {
    pub fn all(self) -> usize {
        let all = [self.networks, self.names, self.hashes];
        all.iter().filter_map(|n| usize::try_from(*n).ok()).sum()
    }

    /// How many of each are in `text`.
    pub fn of(text: &str) -> Sizes {
        let mut s = Sizes::default();
        for l in text.lines() {
            match line(l) {
                Line::Entry(Entry::Net(..)) => s.networks += 1,
                Line::Entry(Entry::Name(_)) => s.names += 1,
                Line::Entry(Entry::Hash(_)) => s.hashes += 1,
                Line::Nothing | Line::Page | Line::Other => {}
            }
        }
        s
    }
}

/// What is being put into a table.
#[derive(Default)]
pub struct Making {
    random: RandomState,
    v4: Vec<Span<u32>>,
    v6: Vec<Span<u128>>,
    keyed: Vec<(u64, u8)>,
    lists: Vec<Listed>,
}

impl Making {
    /// Adds what is in `text` as the list `of`. There are at most 256.
    pub fn add(&mut self, of: Listed, text: &str) {
        let Ok(n) = u8::try_from(self.lists.len()) else {
            return;
        };
        self.lists.push(of);
        for l in text.lines() {
            match line(l) {
                Line::Entry(Entry::Net(IpAddr::V4(a), bits)) => {
                    let (first, last) = bounds(a, bits);
                    self.v4.push((first, last, n));
                }
                Line::Entry(Entry::Net(IpAddr::V6(a), bits)) => {
                    let rest = u128::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
                    let a = a.to_bits();
                    self.v6.push((a & !rest, a | rest, n));
                }
                Line::Entry(Entry::Name(t)) => {
                    self.keyed.push((number(&self.random, Kind::Name, t), n));
                }
                Line::Entry(Entry::Hash(t)) => {
                    self.keyed.push((number(&self.random, Kind::Hash, t), n));
                }
                Line::Nothing | Line::Page | Line::Other => {}
            }
        }
    }

    pub fn done(self) -> Known {
        Known {
            random: self.random,
            v4: Ranges::new(self.v4),
            v6: Ranges::new(self.v6),
            keyed: Keyed::new(self.keyed),
            lists: self.lists,
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Name = 0,
    Hash = 1,
}

/// The number of `text`, whatever its capitals. The hub draws how they are
/// made when it starts, so nobody can make a name that has that of another.
fn number(random: &RandomState, kind: Kind, text: &str) -> u64 {
    let mut h = start(random, kind);
    text.bytes()
        .rev()
        .for_each(|b| h.write_u8(b.to_ascii_lowercase()));
    h.finish()
}

fn start(random: &RandomState, kind: Kind) -> std::hash::DefaultHasher {
    let mut h = random.build_hasher();
    h.write_u8(kind as u8);
    h
}

/// Something in an event that is on a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match<'e> {
    pub field: &'static str,
    pub value: &'e str,
    pub list: u8,
}

/// All lists together.
#[derive(Debug)]
pub struct Known {
    random: RandomState,
    v4: Ranges<u32>,
    v6: Ranges<u128>,
    keyed: Keyed,
    lists: Vec<Listed>,
}

impl Default for Known {
    fn default() -> Known {
        Making::default().done()
    }
}

impl Known {
    /// Whether there is nothing to look for.
    pub fn is_empty(&self) -> bool {
        self.v4.of.is_empty() && self.v6.of.is_empty() && self.keyed.of.is_empty()
    }

    pub fn list(&self, n: u8) -> Option<&Listed> {
        self.lists.get(usize::from(n))
    }

    /// The list the address `text` is on.
    fn address(&self, text: &str) -> Option<u8> {
        match text.parse::<IpAddr>().ok()?.to_canonical() {
            IpAddr::V4(a) => self.v4.find(a.to_bits()),
            IpAddr::V6(a) => self.v6.find(a.to_bits()),
        }
    }

    /// The list the host `text` or a domain it is in is on, the closest one
    /// first.
    fn name(&self, text: &str) -> Option<u8> {
        if self.keyed.of.is_empty() {
            return None;
        }
        let text = text.strip_suffix('.').unwrap_or(text);
        let mut h = start(&self.random, Kind::Name);
        let mut found = None;
        for b in text.bytes().rev() {
            if b == b'.' {
                found = self.keyed.find(h.finish()).or(found);
            }
            h.write_u8(b.to_ascii_lowercase());
        }
        self.keyed.find(h.finish()).or(found)
    }

    fn hash(&self, text: &str) -> Option<u8> {
        if self.keyed.of.is_empty() || !is_hash(text) {
            return None;
        }
        self.keyed.find(number(&self.random, Kind::Hash, text))
    }

    /// What of `e` is on a list. Of several things, the one that says most: a
    /// bad file is here, a bad host was called, and last that one called,
    /// which on the internet they do all day.
    pub fn find<'e>(&self, e: &'e Event) -> Option<Match<'e>> {
        if self.is_empty() {
            return None;
        }
        let mut best: Option<(u8, Match<'e>)> = None;
        for (name, value) in e.fields() {
            let (rank, field, list) = match name {
                ecs::FILE_SHA256 => (0, ecs::FILE_SHA256, self.hash(value)),
                ecs::DESTINATION_IP => (1, ecs::DESTINATION_IP, self.address(value)),
                ecs::DESTINATION_DOMAIN => (2, ecs::DESTINATION_DOMAIN, self.name(value)),
                ecs::DNS_QUESTION => (3, ecs::DNS_QUESTION, self.name(value)),
                ecs::SOURCE_IP => (4, ecs::SOURCE_IP, self.address(value)),
                SYSMON => {
                    let hashes = value.split(',').filter_map(|h| h.split_once('='));
                    let found = hashes
                        .map(|(_, h)| h)
                        .find_map(|h| Some((h, self.hash(h)?)));
                    if let Some((value, list)) = found {
                        let field = SYSMON;
                        best = Some((0, Match { field, value, list }));
                    }
                    continue;
                }
                _ => continue,
            };
            if let Some(list) = list
                && best.is_none_or(|(r, _)| rank < r)
            {
                best = Some((rank, Match { field, value, list }));
            }
        }
        best.map(|(_, m)| m)
    }

    /// Counts that the list `n` was met at `now`.
    pub fn count(&self, n: u8, now: i64) {
        if let Some(l) = self.list(n) {
            l.hits.events.fetch_add(1, Relaxed);
            l.hits.last.store(now, Relaxed);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use wardeon_core::Limits;

    use super::*;

    fn known(lists: &[(&str, &str)]) -> Known {
        let mut making = Making::default();
        for (name, text) in lists {
            let hits = Arc::default();
            let name = (*name).to_owned();
            making.add(Listed { name, hits }, text);
        }
        making.done()
    }

    fn found(k: &Known, fields: &[(&str, &str)]) -> Option<(String, String, String)> {
        let mut e = Event::new(1, "app", Limits::DEFAULT);
        fields.iter().for_each(|(n, v)| {
            e.push_field(n, v);
        });
        let m = k.find(&e)?;
        let list = k.list(m.list).unwrap().name.clone();
        Some((m.field.to_owned(), m.value.to_owned(), list))
    }

    fn on(k: &Known, field: &str, value: &str) -> String {
        found(k, &[(field, value)]).map_or_else(String::new, |f| f.2)
    }

    #[test]
    fn an_address_is_on_the_list_with_the_closest_network() {
        let k = known(&[
            (
                "wide",
                "10.0.0.0/8\n255.255.255.0/24\n2001:db8::/32\n9.9.9.9",
            ),
            (
                "close",
                "10.1.0.0/16\n10.1.2.0/24\n10.1.0.0/16\n0.0.0.0/32\n9.9.9.9",
            ),
            ("one", "10.1.2.3\n255.255.255.255\n2001:db8:1::1\nffff::/16"),
        ]);
        for (ip, want) in [
            ("10.0.0.0", "wide"),
            ("10.0.255.255", "wide"),
            ("10.1.0.0", "close"),
            ("10.1.2.2", "close"),
            ("10.1.2.3", "one"),
            ("10.1.2.4", "close"),
            ("10.1.255.255", "close"),
            ("10.2.0.0", "wide"),
            ("10.255.255.255", "wide"),
            ("11.0.0.0", ""),
            ("9.255.255.255", ""),
            ("9.9.9.9", "wide"),
            ("0.0.0.0", "close"),
            ("0.0.0.1", ""),
            ("255.255.255.254", "wide"),
            ("255.255.255.255", "one"),
            ("::ffff:10.1.2.3", "one"),
            ("2001:db8::", "wide"),
            ("2001:db8:1::1", "one"),
            ("2001:db8:1::2", "wide"),
            ("2001:db9::", ""),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "one"),
            ("no address", ""),
        ] {
            assert_eq!(on(&k, "source.ip", ip), want, "{ip}");
        }
    }

    /// Against the slow way, on networks that lie in and next to each other.
    #[test]
    fn what_is_found_is_what_the_smallest_network_says() {
        let mut seed = 7u32;
        let mut next = move |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8) % n
        };
        for round in 0..200 {
            let mut all: Vec<Span<u32>> = Vec::new();
            for _ in 0..next(30) {
                let size = 1 << next(8);
                let first = next(256 / size) * size;
                // So that both ends of what addresses can be are in it.
                let base = if next(2) == 0 { 0 } else { u32::MAX - 255 };
                let of = u8::try_from(next(3)).unwrap();
                all.push((base + first, base + first + (size - 1), of));
            }
            let ranges = Ranges::new(all.clone());
            for a in (0..256).chain(u32::MAX - 255..=u32::MAX) {
                let around = all.iter().filter(|s| (s.0..=s.1).contains(&a));
                let want = around.min_by_key(|s| (s.1 - s.0, s.2)).map(|s| s.2);
                assert_eq!(ranges.find(a), want, "round {round}, {a}: {all:?}");
            }
        }
    }

    #[test]
    fn a_name_is_on_a_list_if_it_or_a_domain_around_it_is() {
        let k = known(&[
            ("names", "Bad.Example.com\nexample.net"),
            ("closer", "very.bad.example.com\n192.0.2.1"),
        ]);
        for (name, want) in [
            ("bad.example.com", "names"),
            ("BAD.example.COM.", "names"),
            ("a.b.bad.example.com", "names"),
            ("very.bad.example.com", "closer"),
            ("x.very.bad.example.com", "closer"),
            ("notbad.example.com", ""),
            ("example.com", ""),
            ("com", ""),
            ("bad.example.com.evil.org", ""),
            (".example.net", "names"),
            ("", ""),
            (".", ""),
        ] {
            assert_eq!(on(&k, "dns.question.name", name), want, "{name}");
        }
        let long = "a.".repeat(4000);
        assert_eq!(on(&k, "dns.question.name", &long), "");
    }

    #[test]
    fn of_several_things_in_an_event_the_worst_is_told() {
        let (sha, md5) = ("ab".repeat(32), "CD".repeat(16));
        let text = format!("192.0.2.1\n192.0.2.2\nbad.example.com\n{sha}\n{md5}");
        let k = known(&[("all", &text)]);
        let all = [
            ("source.ip", "192.0.2.1"),
            ("dns.question.name", "bad.example.com"),
            ("destination.domain", "x.bad.example.com"),
            ("destination.ip", "192.0.2.2"),
            ("file.hash.sha256", &*sha.to_uppercase()),
        ];
        for n in 1..=all.len() {
            let some = all.get(..n).unwrap();
            let (field, value, _) = found(&k, some).unwrap();
            assert_eq!(Some(&(&*field, &*value)), some.last());
            // Whichever the sender says first.
            let turned: Vec<_> = some.iter().rev().copied().collect();
            let (field, value, _) = found(&k, &turned).unwrap();
            assert_eq!(Some(&(&*field, &*value)), some.last());
        }
        let sysmon = format!("SHA1={},MD5={md5},IMPHASH=00", "0".repeat(40));
        let (field, value, _) = found(&k, &[("winlog.event_data.Hashes", &sysmon)]).unwrap();
        assert_eq!((&*field, value), (SYSMON, md5));
        // A hash of a file is none of what it is named after.
        assert_eq!(on(&k, "file.hash.sha256", "bad.example.com"), "");
        assert_eq!(on(&k, "destination.domain", &sha), "");
        assert_eq!(on(&k, "url.domain", "bad.example.com"), "");
        assert!(found(&Known::default(), &all).is_none());
    }
}
