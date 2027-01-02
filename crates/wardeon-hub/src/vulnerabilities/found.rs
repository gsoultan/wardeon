// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was found on a host, as the hub keeps it: a file for each. It begins
//! with the totals, so that the hub need not read all of each to know those.

use std::collections::HashMap;
use std::io::{self, Read as _};
use std::path::Path;

use kinetio_http::protobuf::Message;
use wardeon_vuln::{Cve, Level};

/// What each begins with, and which kind it is.
const MARK: &[u8; 8] = b"wardvln1";
/// The most bytes of the totals: two names of files and some numbers.
const MAX_HEAD_BYTES: usize = 1024;
/// The most bytes of all. It has at most [`MAX_MATCHES`] rows.
///
/// [`MAX_MATCHES`]: wardeon_vuln::MAX_MATCHES
const MAX_BYTES: u64 = 16 << 20;
const ROW_BYTES: usize = 16;
const NO_FIX: u16 = u16::MAX;

/// The bits of a row's last byte.
const LEVEL: u8 = 0b111;
const EXPLOITED: u8 = 1 << 3;
const RANSOM: u8 = 1 << 4;
const RESTART: u8 = 1 << 5;
const PAID: u8 = 1 << 6;

/// What can be said of a host without looking at each thing found.
#[derive(Message, Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    /// The files of the lists it was compared with.
    #[proto(1)]
    pub list: String,
    #[proto(2)]
    pub about: String,
    /// When the inventory was written that was compared, both parts of it.
    #[proto(3, fixed)]
    pub system: i64,
    #[proto(4, fixed)]
    pub packages: i64,
    /// When that was done, in nanoseconds since 1970.
    #[proto(5, fixed)]
    pub at: i64,
    /// How many vulnerabilities there are, each once.
    #[proto(6)]
    pub total: u32,
    #[proto(7)]
    pub critical: u32,
    #[proto(8)]
    pub high: u32,
    #[proto(9)]
    pub exploited: u32,
    #[proto(10)]
    pub fixable: u32,
    #[proto(11)]
    pub restart: u32,
    #[proto(12)]
    pub left_out: u32,
}

/// Packages that were built from the same.
#[derive(Message, Clone, Debug, Default, PartialEq, Eq)]
pub struct Group {
    #[proto(1)]
    pub name: String,
    #[proto(2)]
    pub version: String,
    /// What they are called.
    #[proto(3)]
    pub packages: Vec<String>,
    /// The versions that something is gone in.
    #[proto(4)]
    pub fixes: Vec<String>,
}

#[derive(Message, Debug, Default)]
struct Body {
    #[proto(1)]
    groups: Vec<Group>,
    #[proto(2)]
    rows: Vec<u8>,
}

/// What can be done about it. What comes later is better.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fix {
    None,
    Paid,
    Restart,
    Update,
}

/// A vulnerability in one of the groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub cve: Cve,
    /// When it was first found on the host, in seconds since 1970.
    pub since: u32,
    pub group: u16,
    /// Which of the group's fixes it is gone in.
    pub fixed: Option<u16>,
    pub fix: Fix,
    pub level: Level,
    /// In tenths.
    pub score: u8,
    /// Of 10,000.
    pub likely: u16,
    pub exploited: bool,
    pub ransom: bool,
}

/// What comes first where there is more than fits: what attackers use, what
/// can be fixed, and then how bad it is.
pub type Rank = (bool, bool, Level, u8, u16, Cve);

impl Row {
    /// Whether an update or a restart removes it.
    pub fn is_fixable(&self) -> bool {
        self.fix >= Fix::Restart
    }

    /// Greater is worse.
    pub fn rank(&self) -> Rank {
        (
            self.exploited,
            self.is_fixable(),
            self.level,
            self.score,
            self.likely,
            self.cve,
        )
    }

    fn encode(&self, to: &mut Vec<u8>) {
        let bit = |is: bool, bit: u8| if is { bit } else { 0 };
        let level = Level::ALL.iter().position(|l| *l == self.level);
        let bits = u8::try_from(level.unwrap_or(0)).unwrap_or(0)
            | bit(self.exploited, EXPLOITED)
            | bit(self.ransom, RANSOM)
            | bit(self.fix == Fix::Restart, RESTART)
            | bit(self.fix == Fix::Paid, PAID);
        to.extend_from_slice(&self.cve.number().to_le_bytes());
        to.extend_from_slice(&self.since.to_le_bytes());
        to.extend_from_slice(&self.group.to_le_bytes());
        to.extend_from_slice(&self.fixed.unwrap_or(NO_FIX).to_le_bytes());
        to.extend_from_slice(&self.likely.to_le_bytes());
        to.extend_from_slice(&[self.score, bits]);
    }

    fn decode(from: [u8; ROW_BYTES]) -> Option<Row> {
        let [
            c0,
            c1,
            c2,
            c3,
            s0,
            s1,
            s2,
            s3,
            g0,
            g1,
            f0,
            f1,
            l0,
            l1,
            score,
            bits,
        ] = from;
        let fixed = Some(u16::from_le_bytes([f0, f1])).filter(|f| *f != NO_FIX);
        let fix = match fixed {
            None => Fix::None,
            Some(_) if bits & PAID != 0 => Fix::Paid,
            Some(_) if bits & RESTART != 0 => Fix::Restart,
            Some(_) => Fix::Update,
        };
        Some(Row {
            cve: Cve::of(u32::from_le_bytes([c0, c1, c2, c3])),
            since: u32::from_le_bytes([s0, s1, s2, s3]),
            group: u16::from_le_bytes([g0, g1]),
            fixed,
            fix,
            level: Level::ALL.get(usize::from(bits & LEVEL)).copied()?,
            score,
            likely: u16::from_le_bytes([l0, l1]),
            exploited: bits & EXPLOITED != 0,
            ransom: bits & RANSOM != 0,
        })
    }
}

/// What was found on a host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub head: Head,
    pub groups: Vec<Group>,
    /// By group and then by number.
    pub rows: Vec<Row>,
}

impl Found {
    /// Counts what is in `rows` into the head.
    pub fn count(&mut self) {
        let h = &mut self.head;
        (h.total, h.critical, h.high) = (0, 0, 0);
        (h.exploited, h.fixable, h.restart) = (0, 0, 0);
        for r in best(&self.rows).values() {
            h.total += 1;
            h.critical += u32::from(r.level == Level::Critical);
            h.high += u32::from(r.level == Level::High);
            h.exploited += u32::from(r.exploited);
            h.fixable += u32::from(r.is_fixable());
            h.restart += u32::from(r.fix == Fix::Restart);
        }
    }

    /// The group that `row` is in, and the version it is gone in.
    pub fn of(&self, row: &Row) -> (&Group, &str) {
        static NONE: Group = Group {
            name: String::new(),
            version: String::new(),
            packages: Vec::new(),
            fixes: Vec::new(),
        };
        let group = self.groups.get(usize::from(row.group)).unwrap_or(&NONE);
        let fix = row.fixed.and_then(|f| group.fixes.get(usize::from(f)));
        (group, fix.map_or("", String::as_str))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut rows = Vec::with_capacity(self.rows.len() * ROW_BYTES);
        self.rows.iter().for_each(|r| r.encode(&mut rows));
        let body = Body {
            groups: self.groups.clone(),
            rows,
        };
        let head = self.head.encode_to_vec();
        let len = u32::try_from(head.len()).unwrap_or(u32::MAX);
        let mut all = MARK.to_vec();
        all.extend_from_slice(&len.to_le_bytes());
        all.extend_from_slice(&head);
        all.extend_from_slice(&body.encode_to_vec());
        all
    }

    /// The one in `file`. None if there is none, or one of another version of
    /// the hub.
    ///
    /// # Errors
    /// If it cannot be read.
    pub fn read(file: &Path) -> io::Result<Option<Found>> {
        let Some(bytes) = start(file, MAX_BYTES)? else {
            return Ok(None);
        };
        Ok(decode(&bytes))
    }

    /// The same of its head alone.
    ///
    /// # Errors
    /// If it cannot be read.
    pub fn head(file: &Path) -> io::Result<Option<Head>> {
        let most = MARK.len() + 4 + MAX_HEAD_BYTES;
        let bytes = start(file, most as u64)?;
        Ok(bytes.and_then(|b| Some(head(&b)?.0)))
    }
}

/// Each vulnerability once, where the most can be done about it.
pub fn best(rows: &[Row]) -> HashMap<Cve, &Row> {
    let mut all: HashMap<Cve, &Row> = HashMap::with_capacity(rows.len());
    for r in rows {
        let known = all.entry(r.cve).or_insert(r);
        if known.fix < r.fix {
            *known = r;
        }
    }
    all
}

/// The first `most` bytes of `file`, if there is one.
fn start(file: &Path, most: u64) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    match std::fs::File::open(file) {
        Ok(f) => f.take(most).read_to_end(&mut bytes)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Some(bytes))
}

/// The head, and what follows it.
fn head(bytes: &[u8]) -> Option<(Head, &[u8])> {
    let rest = bytes.strip_prefix(MARK)?;
    let (len, rest) = rest.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_le_bytes(*len)).ok()?;
    let (head, rest) = rest.split_at_checked(len)?;
    Some((Head::decode(head).ok()?, rest))
}

fn decode(bytes: &[u8]) -> Option<Found> {
    let (head, rest) = head(bytes)?;
    let body = Body::decode(rest).ok()?;
    let rows = body.rows.as_chunks::<ROW_BYTES>();
    let (rows, []) = rows else {
        return None;
    };
    Some(Found {
        head,
        groups: body.groups,
        rows: rows
            .iter()
            .map(|r| Row::decode(*r))
            .collect::<Option<_>>()?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    fn row(cve: &str, group: u16, fix: Fix) -> Row {
        Row {
            cve: cve.parse().unwrap(),
            since: 1_798_000_000,
            group,
            fixed: (fix != Fix::None).then_some(0),
            fix,
            level: Level::High,
            score: 78,
            likely: 9_999,
            exploited: false,
            ransom: false,
        }
    }

    fn group(name: &str) -> Group {
        Group {
            name: name.into(),
            version: "1.0-1".into(),
            packages: vec![name.into(), format!("{name}-dev")],
            fixes: vec!["1.0-2".into()],
        }
    }

    #[test]
    fn it_reads_as_it_was_written() {
        let mut rows = vec![
            row("CVE-2024-3094", 0, Fix::None),
            row("CVE-2024-3095", 0, Fix::Paid),
            row("CVE-2024-3096", 1, Fix::Restart),
            row("CVE-2024-3097", 1, Fix::Update),
        ];
        for (i, level) in Level::ALL.into_iter().enumerate() {
            let used = Row {
                exploited: i % 2 == 0,
                ransom: i == 2,
                level,
                score: 100,
                ..row("CVE-2021-44228", 1, Fix::Update)
            };
            rows.push(used);
        }
        let mut found = Found {
            head: Head {
                list: "debian-13-0123456789abcdef.list".into(),
                at: 1_798_000_000_000_000_000,
                left_out: 3,
                ..Head::default()
            },
            groups: vec![group("zlib"), group("linux")],
            rows,
        };
        found.count();
        let dir = Dir::new();
        let file = dir.path().join("web-01.found");
        assert_eq!(Found::read(&file).unwrap(), None);
        assert_eq!(Found::head(&file).unwrap(), None);
        let bytes = found.encode();
        std::fs::write(&file, &bytes).unwrap();
        assert_eq!(Found::read(&file).unwrap().as_ref(), Some(&found));
        assert_eq!(Found::head(&file).unwrap(), Some(found.head.clone()));
        let (group, fixed) = found.of(found.rows.get(3).unwrap());
        assert_eq!((group.name.as_str(), fixed), ("linux", "1.0-2"));
        // One that is cut off is none.
        for n in 0..bytes.len() {
            let cut = decode(bytes.get(..n).unwrap());
            assert!(
                cut.is_none() || cut.as_ref().unwrap().rows.is_empty(),
                "{n}"
            );
        }
    }

    #[test]
    fn each_is_counted_once_and_as_what_can_be_done_about_it() {
        let worse = Row {
            exploited: true,
            level: Level::Critical,
            ..row("CVE-2024-3096", 1, Fix::Restart)
        };
        let mut found = Found {
            rows: vec![
                row("CVE-2024-3094", 0, Fix::None),
                row("CVE-2024-3094", 1, Fix::Update),
                row("CVE-2024-3095", 0, Fix::Paid),
                worse,
            ],
            ..Found::default()
        };
        found.count();
        found.count();
        let h = &found.head;
        assert_eq!((h.total, h.critical, h.high), (3, 1, 2));
        assert_eq!((h.exploited, h.fixable, h.restart), (1, 2, 1));
    }

    #[test]
    fn what_attackers_use_and_what_can_be_fixed_comes_first() {
        let bad = Row {
            level: Level::Critical,
            score: 98,
            ..row("CVE-2024-1000", 0, Fix::None)
        };
        let used = Row {
            exploited: true,
            level: Level::Low,
            score: 12,
            ..bad
        };
        let fixable = row("CVE-2024-1001", 0, Fix::Update);
        let paid = row("CVE-2024-1002", 0, Fix::Paid);
        let later = row("CVE-2024-1003", 0, Fix::Update);
        let mut all = [paid, bad, fixable, used, later];
        all.sort_by_key(|r| std::cmp::Reverse(r.rank()));
        assert_eq!(all, [used, later, fixable, bad, paid]);
    }
}
