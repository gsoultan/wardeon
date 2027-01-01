// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the agent and its helper say to each other: one line from the agent,
//! some from the helper. A person can read and write them.

use std::fmt::{self, Write as _};
use std::net::IpAddr;

use super::Kind;

/// The longest line of either.
pub const MAX_LINE_BYTES: usize = 1024;
/// The last line of an answer, so that one that was cut short is not taken
/// for a whole one.
const LAST: &str = "that is all";

/// What is to be done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// To this address.
    Block(IpAddr),
    /// To a process. Its number may be another one's by now, so its name and
    /// when it began have to fit as well.
    Stop {
        /// Its number.
        pid: u32,
        /// When it began, in nanoseconds since 1970.
        started: i64,
        /// What the kernel calls it.
        name: String,
    },
    /// To the account with this name.
    Lock(String),
    /// To the whole host.
    Isolate,
}

impl What {
    /// Which kind it is.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            What::Block(_) => Kind::Block,
            What::Stop { .. } => Kind::Stop,
            What::Lock(_) => Kind::Lock,
            What::Isolate => Kind::Isolate,
        }
    }

    /// The one of `kind` to `target`, as the hub names it. `None` if it makes
    /// no sense.
    #[must_use]
    pub fn new(kind: Kind, target: &str, pid: u32, started: i64) -> Option<What> {
        let plain = !target.is_empty()
            && target.len() <= MAX_LINE_BYTES / 2
            && !target.chars().any(char::is_control)
            && target.trim() == target;
        match kind {
            Kind::Block => target
                .parse()
                .ok()
                .map(|a: IpAddr| a.to_canonical())
                .map(What::Block),
            Kind::Stop if plain => Some(What::Stop {
                pid,
                started,
                name: target.to_owned(),
            }),
            Kind::Lock if plain => Some(What::Lock(target.to_owned())),
            Kind::Isolate => Some(What::Isolate),
            _ => None,
        }
    }
}

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind().word())?;
        match self {
            What::Block(ip) => write!(f, " {ip}"),
            What::Stop { pid, started, name } => write!(f, " {pid} {started} {name}"),
            What::Lock(name) => write!(f, " {name}"),
            What::Isolate => Ok(()),
        }
    }
}

/// What the agent asks of its helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// How things are.
    Look,
    /// To do something, for some seconds.
    Do {
        /// The hub's number for it.
        id: u64,
        /// How long.
        seconds: u64,
        /// What.
        what: What,
    },
    /// To undo what has this number, before its time is over.
    End(u64),
}

impl Ask {
    /// What `line` asks for.
    #[must_use]
    pub fn parse(line: &str) -> Option<Ask> {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "look" if rest.is_empty() => Some(Ask::Look),
            "end" => rest.parse().ok().map(Ask::End),
            "do" => {
                let mut parts = rest.splitn(4, ' ');
                let id = parts.next()?.parse().ok()?;
                let seconds = parts.next()?.parse().ok()?;
                let kind = Kind::of(parts.next()?)?;
                let target = parts.next().unwrap_or("");
                let (pid, started, target) = if kind == Kind::Stop {
                    let mut of = target.splitn(3, ' ');
                    let (pid, at) = (of.next()?.parse().ok()?, of.next()?.parse().ok()?);
                    (pid, at, of.next()?)
                } else {
                    (0, 0, target)
                };
                let what = What::new(kind, target, pid, started)?;
                Some(Ask::Do { id, seconds, what })
            }
            _ => None,
        }
    }
}

impl fmt::Display for Ask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ask::Look => f.write_str("look"),
            Ask::Do { id, seconds, what } => write!(f, "do {id} {seconds} {what}"),
            Ask::End(id) => write!(f, "end {id}"),
        }
    }
}

/// What the helper says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// Why what was asked for was not done; `None` if it was.
    pub problem: Option<String>,
    /// What is allowed and can be done here.
    pub able: Vec<Kind>,
    /// What is allowed and cannot be done, and what is missing. May be empty.
    pub lacks: String,
    /// What is in force, and for how many seconds more.
    pub stands: Vec<(u64, u64)>,
    /// What was done not long ago and has no end, such as a process that was
    /// stopped.
    pub did: Vec<u64>,
}

impl Answer {
    /// Reads one. `None` if it is not whole.
    #[must_use]
    pub fn parse(text: &str) -> Option<Answer> {
        let mut answer = Answer::default();
        for line in text.lines() {
            if line == LAST {
                return Some(answer);
            }
            let (word, rest) = line.split_once(' ')?;
            match word {
                "no" => answer.problem = Some(rest.to_owned()),
                "able" => answer.able = rest.split(' ').filter_map(Kind::of).collect(),
                "lacks" => rest.clone_into(&mut answer.lacks),
                "stands" => {
                    let (id, left) = rest.split_once(' ')?;
                    answer.stands.push((id.parse().ok()?, left.parse().ok()?));
                }
                "did" => answer.did.push(rest.parse().ok()?),
                // Of a later version, which was installed a moment ago.
                _ => {}
            }
        }
        None
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(why) = &self.problem {
            writeln!(f, "no {}", one_line(why))?;
        }
        f.write_str("able")?;
        self.able
            .iter()
            .try_for_each(|k| write!(f, " {}", k.word()))?;
        // So that there is a space after the word, always.
        f.write_str(if self.able.is_empty() { " \n" } else { "\n" })?;
        if !self.lacks.is_empty() {
            writeln!(f, "lacks {}", one_line(&self.lacks))?;
        }
        for (id, left) in &self.stands {
            writeln!(f, "stands {id} {left}")?;
        }
        for id in &self.did {
            writeln!(f, "did {id}")?;
        }
        writeln!(f, "{LAST}")
    }
}

/// `text` on one line that is not too long.
fn one_line(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if out.len() + word.len() > MAX_LINE_BYTES / 2 {
            out.push_str(" ...");
            break;
        }
        let space = if out.is_empty() { "" } else { " " };
        let _ = write!(out, "{space}{word}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn what_is_asked_arrives_as_it_was_meant() {
        let what = |kind, target: &str| What::new(kind, target, 812, 1_700_000_000_120_000_000);
        for (ask, line) in [
            (Ask::Look, "look"),
            (Ask::End(7), "end 7"),
            (
                Ask::Do {
                    id: 9,
                    seconds: 3600,
                    what: what(Kind::Block, "::ffff:203.0.113.7").unwrap(),
                },
                "do 9 3600 block 203.0.113.7",
            ),
            (
                Ask::Do {
                    id: 9,
                    seconds: 0,
                    what: what(Kind::Stop, "a b) S 1").unwrap(),
                },
                "do 9 0 stop 812 1700000000120000000 a b) S 1",
            ),
            (
                Ask::Do {
                    id: 9,
                    seconds: 60,
                    what: what(Kind::Lock, "bob").unwrap(),
                },
                "do 9 60 lock bob",
            ),
            (
                Ask::Do {
                    id: 9,
                    seconds: 60,
                    what: what(Kind::Isolate, "").unwrap(),
                },
                "do 9 60 isolate",
            ),
        ] {
            assert_eq!(ask.to_string(), line);
            assert_eq!(Ask::parse(line), Some(ask), "{line}");
        }
    }

    #[test]
    fn what_makes_no_sense_is_not_passed_on() {
        for (kind, target) in [
            (Kind::Block, ""),
            (Kind::Block, "10.0.0.0/8"),
            (Kind::Block, "example.com"),
            (Kind::Lock, ""),
            (Kind::Lock, "bob\nend 7"),
            (Kind::Lock, " bob"),
            (Kind::Stop, ""),
        ] {
            assert_eq!(What::new(kind, target, 1, 1), None, "{target:?}");
        }
        for line in [
            "",
            "look at",
            "do",
            "do 1 2 reboot",
            "do 1 2 stop 3",
            "end",
            "do 1 -2 isolate",
        ] {
            assert_eq!(Ask::parse(line), None, "{line:?}");
        }
    }

    #[test]
    fn an_answer_arrives_whole_or_not_at_all() {
        let answer = Answer {
            problem: Some("line one\nable isolate".into()),
            able: vec![Kind::Block, Kind::Lock],
            lacks: "isolate: no nft".into(),
            stands: vec![(3, 60), (4, 0)],
            did: vec![5],
        };
        let text = answer.to_string();
        let got = Answer::parse(&text).unwrap();
        // It cannot be made to say what the helper did not.
        assert_eq!(got.problem.as_deref(), Some("line one able isolate"));
        assert_eq!((&got.able, &got.lacks), (&answer.able, &answer.lacks));
        assert_eq!((&got.stands, &got.did), (&answer.stands, &answer.did));
        let cut = text.strip_suffix(&format!("{LAST}\n")).unwrap();
        assert_eq!(Answer::parse(cut), None);
        let none = Answer::default();
        assert_eq!(Answer::parse(&none.to_string()), Some(none));
    }
}
