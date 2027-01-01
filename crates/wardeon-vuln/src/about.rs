// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a vulnerability is.

use crate::Cve;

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
    /// The key it has in its table.
    #[must_use]
    pub fn key(cve: Cve) -> [u8; 4] {
        cve.number().to_be_bytes()
    }

    /// As it is written there.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let flags = (u8::from(self.exploited) * EXPLOITED) | (u8::from(self.ransom) * RANSOM);
        let mut to = vec![self.score, self.level as u8, flags];
        to.extend_from_slice(&self.likely.to_le_bytes());
        to.extend_from_slice(&self.published.to_le_bytes());
        to.extend_from_slice(self.text.as_bytes());
        to
    }

    /// Reads what [`encode`](Self::encode) wrote.
    #[must_use]
    pub fn decode(from: &[u8]) -> Option<About> {
        let (head, text) = from.split_first_chunk::<7>()?;
        let [score, level, flags, l0, l1, p0, p1] = *head;
        Some(About {
            score,
            level: Level::ALL.get(usize::from(level)).copied()?,
            exploited: flags & EXPLOITED != 0,
            ransom: flags & RANSOM != 0,
            likely: u16::from_le_bytes([l0, l1]),
            published: u16::from_le_bytes([p0, p1]),
            text: std::str::from_utf8(text).ok()?.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_as_it_was_written() {
        for level in Level::ALL {
            for (exploited, ransom) in [(false, false), (true, false), (true, true)] {
                let about = About {
                    score: 98,
                    level,
                    exploited,
                    ransom,
                    likely: 9_321,
                    published: 20_454,
                    text: "Größe of a buffer".into(),
                };
                assert_eq!(About::decode(&about.encode()), Some(about));
            }
        }
        assert_eq!(About::decode(&[98, 4, 0, 0, 0, 0]), None);
        assert_eq!(About::decode(&[98, 5, 0, 0, 0, 0, 0]), None);
        assert_eq!(About::decode(&[98, 4, 0, 0, 0, 0, 0, 0xff]), None);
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
