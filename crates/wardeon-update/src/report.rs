// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What came of an update, as the service that installs it tells the hub or
//! the agent, which is another program by then.

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use crate::release::Version;

const HEAD: &str = "wardeon-update 1";
/// The most a report takes, and why it went wrong in it.
const MAX_BYTES: u64 = 4096;
const MAX_WHY_BYTES: usize = 1024;

/// How an update ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The new version runs.
    Done,
    /// The new version did not work, and the old one is back.
    Undone,
    /// Nothing was changed.
    Refused,
    /// The new version did not work, and the old one could not be put back.
    Broken,
}

impl Outcome {
    const ALL: [Outcome; 4] = [
        Outcome::Done,
        Outcome::Undone,
        Outcome::Refused,
        Outcome::Broken,
    ];

    fn word(self) -> &'static str {
        match self {
            Outcome::Done => "done",
            Outcome::Undone => "undone",
            Outcome::Refused => "refused",
            Outcome::Broken => "broken",
        }
    }
}

/// What came of one update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// How it ended.
    pub outcome: Outcome,
    /// What was installed before, if that is known.
    pub from: Option<Version>,
    /// What was to be installed, if that could be read.
    pub to: Option<Version>,
    /// When it ended, in nanoseconds since 1970.
    pub at: i64,
    /// Why it did not work, in one line.
    pub why: String,
}

impl Report {
    /// Reads the report in `path`; `None` if there is none that this version
    /// can read.
    #[must_use]
    pub fn read(path: &Path) -> Option<Report> {
        let mut text = String::new();
        let file = std::fs::File::open(path).ok()?;
        file.take(MAX_BYTES).read_to_string(&mut text).ok()?;
        Report::parse(&text)
    }

    fn parse(text: &str) -> Option<Report> {
        let mut lines = text.lines();
        lines.next().filter(|l| *l == HEAD)?;
        let of = |name: &str| {
            let mut all = text.lines().filter_map(|l| l.split_once(' '));
            all.find(|(n, _)| *n == name).map(|(_, v)| v)
        };
        let word = of("outcome")?;
        Some(Report {
            outcome: Outcome::ALL.into_iter().find(|o| o.word() == word)?,
            from: of("from").and_then(Version::parse),
            to: of("to").and_then(Version::parse),
            at: of("at")?.parse().ok()?,
            why: of("why").unwrap_or_default().to_owned(),
        })
    }

    /// Writes the report to `path`, whole or not at all. Everybody may read
    /// it.
    ///
    /// # Errors
    /// If it cannot be written.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let new = path.with_extension("new");
        let mut f = std::fs::File::create(&new)?;
        f.write_all(self.to_string().as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&new, path)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{HEAD}\noutcome {}", self.outcome.word())?;
        if let Some(v) = self.from {
            writeln!(f, "from {v}")?;
        }
        if let Some(v) = self.to {
            writeln!(f, "to {v}")?;
        }
        writeln!(f, "at {}", self.at)?;
        let mut why = String::new();
        // One line, whatever a program that failed printed.
        for word in self.why.split_whitespace() {
            if why.len() + word.len() >= MAX_WHY_BYTES {
                break;
            }
            if !why.is_empty() {
                why.push(' ');
            }
            why.push_str(word);
        }
        writeln!(f, "why {why}")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    #[test]
    fn a_report_is_read_as_it_was_written() {
        let dir = Dir::new();
        let path = dir.path().join("hub.report");
        assert_eq!(Report::read(&path), None);
        for outcome in Outcome::ALL {
            let r = Report {
                outcome,
                from: Version::parse("1.2.3"),
                to: None,
                at: 7,
                why: "it did not start".into(),
            };
            r.write(&path).unwrap();
            assert_eq!(Report::read(&path), Some(r));
        }
    }

    #[test]
    fn what_a_program_printed_stays_one_line_of_a_bounded_length() {
        let r = Report {
            outcome: Outcome::Undone,
            from: None,
            to: Version::parse("2.0.0"),
            at: 1,
            why: format!("dpkg: error\noutcome done\n{}", "é ".repeat(5000)),
        };
        let back = Report::parse(&r.to_string()).unwrap();
        assert_eq!(back.outcome, Outcome::Undone);
        assert!(back.why.starts_with("dpkg: error outcome done é"));
        assert!(back.why.len() <= MAX_WHY_BYTES);
        assert_eq!(
            Report::parse("wardeon-update 2\noutcome done\nat 1\n"),
            None
        );
        assert_eq!(Report::parse(""), None);
    }
}
