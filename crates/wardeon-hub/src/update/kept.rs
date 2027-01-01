// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the hub remembers of its updates from one start to the next, in a
//! small file.

use std::fmt;
use std::io;
use std::path::Path;

use wardeon_update::Version;

use crate::accounts::replace;

const FILE: &str = "updates";
const HEAD: &str = "wardeon-updates 1";

/// Whether the agents are to follow the hub to a version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agents {
    pub to: Version,
    /// See [`Rollout::attempt`](super::rollout::Rollout::attempt); 0 if an
    /// administrator stopped it.
    pub attempt: u64,
}

/// What the file says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// The newest release that was told of.
    pub told: Option<Version>,
    /// When the update ended that was told of last.
    pub reported: i64,
    /// When the service was asked for one, if it has not answered. A hub
    /// that was replaced finds that here.
    pub asked: i64,
    pub agents: Option<Agents>,
}

impl Kept {
    /// Reads the file in `dir`. Without one, or with a damaged one, something
    /// may be told twice, and an administrator asks the agents again.
    pub fn read(dir: &Path) -> Kept {
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap_or_default();
        Kept::parse(&text)
    }

    fn parse(text: &str) -> Kept {
        let mut kept = Kept::default();
        if text.lines().next() != Some(HEAD) {
            return kept;
        }
        for line in text.lines() {
            let mut words = line.split(' ');
            match (words.next(), words.next(), words.next()) {
                (Some("told"), Some(v), None) => kept.told = Version::parse(v),
                (Some("reported"), Some(at), None) => kept.reported = at.parse().unwrap_or(0),
                (Some("asked"), Some(at), None) => kept.asked = at.parse().unwrap_or(0),
                (Some("agents"), Some(v), Some(attempt)) => {
                    let of = |(to, attempt)| Agents { to, attempt };
                    kept.agents = Version::parse(v).zip(attempt.parse().ok()).map(of);
                }
                _ => {}
            }
        }
        kept
    }

    /// Writes the file. Waits for the disk.
    pub fn write(&self, dir: &Path) -> io::Result<()> {
        replace(dir, FILE, &self.to_string())
    }
}

impl fmt::Display for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{HEAD}\nreported {}", self.reported)?;
        writeln!(f, "asked {}", self.asked)?;
        if let Some(v) = self.told {
            writeln!(f, "told {v}")?;
        }
        if let Some(a) = self.agents {
            writeln!(f, "agents {} {}", a.to, a.attempt)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    #[test]
    fn it_is_read_as_it_was_written_and_nothing_is_made_up() {
        let dir = Dir::new();
        assert_eq!(Kept::read(dir.path()), Kept::default());
        let to = Version::parse("1.2.3");
        let agents = to.map(|to| Agents { to, attempt: 7 });
        for told in [None, to] {
            for agents in [None, agents] {
                let k = Kept {
                    told,
                    reported: 5,
                    asked: 6,
                    agents,
                };
                assert!(k.write(dir.path()).is_ok());
                assert_eq!(Kept::read(dir.path()), k);
            }
        }
        assert_eq!(
            Kept::parse("told 1.2.3\n"),
            Kept::default(),
            "no first line"
        );
        let odd = format!("{HEAD}\nagents 1.2 7\nagents\ntold\nreported x\nmore 1\n");
        assert_eq!(Kept::parse(&odd), Kept::default());
    }
}
