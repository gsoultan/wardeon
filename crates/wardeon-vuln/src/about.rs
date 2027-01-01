// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a vulnerability is.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek};

use crate::{Cve, Table, Writer};

/// How bad it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Nobody has said so yet.
    #[default]
    Unknown,
    /// Of little use to anybody.
    Low,
    /// Of use together with something else.
    Medium,
    /// It gives away or breaks a lot.
    High,
    /// It hands over the host, from afar.
    Critical,
}

impl Level {
    /// All of them, from the least.
    pub const ALL: [Level; 5] = [
        Level::Unknown,
        Level::Low,
        Level::Medium,
        Level::High,
        Level::Critical,
    ];

    /// What CVSS calls `score`, which is in tenths.
    #[must_use]
    pub fn of_score(score: u8) -> Level {
        match score {
            0 => Level::Unknown,
            1..40 => Level::Low,
            40..70 => Level::Medium,
            70..90 => Level::High,
            _ => Level::Critical,
        }
    }

    /// Its name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Level::Unknown => "unknown",
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
            Level::Critical => "critical",
        }
    }
}

/// What is known of a vulnerability.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct About {
    /// Its CVSS score in tenths, 0 if it has none.
    pub score: u8,
    /// How bad it is: as its score says, or if it has none as those say who
    /// publish the system.
    pub level: Level,
    /// Attackers use it: it is in the catalogue that CISA keeps of those.
    pub exploited: bool,
    /// So do those who want a ransom.
    pub ransom: bool,
    /// How likely somebody tries to use it in the next 30 days, of 10,000,
    /// as EPSS says. 0 if it says nothing.
    pub likely: u16,
    /// The day it was published, from 1970.
    pub published: u16,
    /// What it is, in a sentence.
    pub text: String,
}

const EXPLOITED: u8 = 1;
const RANSOM: u8 = 2;

impl About {
    /// Writes the file that [`Known`] reads.
    ///
    /// # Errors
    /// If a text is too long.
    pub fn write_all(all: &BTreeMap<Cve, About>) -> io::Result<Vec<u8>> {
        let mut to = Writer::default();
        for (cve, about) in all {
            to.add(&key(RATED, *cve), &about.encode())?;
        }
        for (cve, about) in all {
            to.add(&key(TOLD, *cve), about.text.as_bytes())?;
        }
        to.finish()
    }

    /// All but its text.
    fn encode(&self) -> [u8; 7] {
        let flags = (u8::from(self.exploited) * EXPLOITED) | (u8::from(self.ransom) * RANSOM);
        let [l0, l1] = self.likely.to_le_bytes();
        let [p0, p1] = self.published.to_le_bytes();
        [self.score, self.level as u8, flags, l0, l1, p0, p1]
    }

    fn decode(from: &[u8]) -> Option<About> {
        let [score, level, flags, l0, l1, p0, p1] = *from else {
            return None;
        };
        Some(About {
            score,
            level: Level::ALL.get(usize::from(level)).copied()?,
            exploited: flags & EXPLOITED != 0,
            ransom: flags & RANSOM != 0,
            likely: u16::from_le_bytes([l0, l1]),
            published: u16::from_le_bytes([p0, p1]),
            text: String::new(),
        })
    }
}

/// What is known of each, in a table of its own. What can be counted comes
/// first and the texts after all of it: they are most of the file, and who
/// compares a host needs none of them.
pub struct Known<R>(Table<R>);

/// The first byte of the keys.
const RATED: u8 = 0;
const TOLD: u8 = 1;

fn key(kind: u8, cve: Cve) -> [u8; 5] {
    let [a, b, c, d] = cve.number().to_be_bytes();
    [kind, a, b, c, d]
}

impl<R: Read + Seek> Known<R> {
    /// Reads `table`.
    pub fn new(table: Table<R>) -> Known<R> {
        Known(table)
    }

    /// What is known of `cve`, without its text. Those asked for in their
    /// order cost least.
    ///
    /// # Errors
    /// If the file cannot be read or is damaged.
    pub fn rated(&mut self, cve: Cve) -> io::Result<Option<About>> {
        Ok(self.0.get(&key(RATED, cve))?.and_then(About::decode))
    }

    /// The text about `cve`.
    ///
    /// # Errors
    /// If the file cannot be read or is damaged.
    pub fn text(&mut self, cve: Cve) -> io::Result<Option<&str>> {
        let text = self.0.get(&key(TOLD, cve))?;
        Ok(text.and_then(|t| std::str::from_utf8(t).ok()))
    }

    /// Gives every text to `each`.
    ///
    /// # Errors
    /// If the file cannot be read or is damaged.
    pub fn texts(&mut self, mut each: impl FnMut(Cve, &str)) -> io::Result<()> {
        self.0.each_from(&[TOLD], |key, text| {
            if let ([TOLD, n @ ..], Ok(text)) = (key, std::str::from_utf8(text))
                && let Ok(n) = <[u8; 4]>::try_from(n)
            {
                each(Cve::of(u32::from_be_bytes(n)), text);
            }
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_as_it_was_written() {
        let mut all = BTreeMap::new();
        for level in Level::ALL {
            for (exploited, ransom) in [(false, false), (true, false), (true, true)] {
                let about = About {
                    score: 98,
                    level,
                    exploited,
                    ransom,
                    likely: 9_321,
                    published: 20_454,
                    text: format!("Größe of a buffer, {}", all.len()),
                };
                all.insert(Cve::of(u32::MAX - 7 * all.len() as u32), about);
            }
        }
        let file = About::write_all(&all).unwrap();
        let mut known = Known::new(Table::open(io::Cursor::new(file)).unwrap());
        let mut texts = Vec::new();
        known
            .texts(|cve, text| texts.push((cve, text.to_owned())))
            .unwrap();
        let wanted: Vec<_> = all.iter().map(|(c, a)| (*c, a.text.clone())).collect();
        assert_eq!(texts, wanted);
        for (cve, about) in all {
            let text = known.text(cve).unwrap().unwrap().to_owned();
            let rated = known.rated(cve).unwrap().unwrap();
            assert_eq!(rated.text, "");
            assert_eq!(About { text, ..rated }, about);
        }
        let none = Cve::of(u32::MAX - 1);
        assert_eq!(known.rated(none).unwrap(), None);
        assert_eq!(known.text(none).unwrap(), None);
    }

    #[test]
    fn what_is_not_as_it_was_written_says_nothing() {
        assert!(About::decode(&[98, 4, 0, 0, 0, 0, 0]).is_some());
        assert_eq!(About::decode(&[98, 4, 0, 0, 0, 0]), None);
        assert_eq!(About::decode(&[98, 4, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(About::decode(&[98, 5, 0, 0, 0, 0, 0]), None);
        let mut w = Writer::default();
        w.add(&key(TOLD, Cve::of(2)), b"\xff").unwrap();
        w.add(&key(TOLD, Cve::of(3)), b"fine").unwrap();
        w.add(&[TOLD, 0, 0, 1], b"short").unwrap();
        let file = io::Cursor::new(w.finish().unwrap());
        let mut known = Known::new(Table::open(file).unwrap());
        let mut texts = Vec::new();
        known
            .texts(|cve, text| texts.push((cve.number(), text.to_owned())))
            .unwrap();
        assert_eq!(texts, [(3, "fine".to_owned())]);
        assert_eq!(known.text(Cve::of(2)).unwrap(), None);
    }

    #[test]
    fn scores_have_the_names_that_cvss_gives_them() {
        let of = |s: &[u8]| s.iter().map(|s| Level::of_score(*s)).collect::<Vec<_>>();
        use Level::*;
        assert_eq!(
            of(&[0, 1, 39, 40, 69, 70, 89, 90, 100]),
            [
                Unknown, Low, Low, Medium, Medium, High, High, Critical, Critical
            ]
        );
    }
}
