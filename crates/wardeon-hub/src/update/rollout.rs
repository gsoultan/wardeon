// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Bringing the agents to the hub's version without losing sight of all of
//! them at once.
//!
//! One goes first. Each that comes back with the new version lets one more go
//! at the same time, so a hundred take about as long as seven. Once more than
//! one in ten fail, nobody further begins until an administrator says so.
//!
//! An agent is asked in the answer to one of its calls, so there is no list
//! to work through: whoever calls and is of an earlier version is next.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use wardeon_update::Version;

/// How long an agent may take from being asked to calling with the new
/// version.
const TAKES: Duration = Duration::from_secs(15 * 60);
/// The most at a time.
const MAX_AT_ONCE: usize = 50;

/// What an agent says it is: `wardeon-agent/0.1.0 (linux amd64 deb)`, or
/// `(windows amd64 exe)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    pub version: Version,
    /// Whether it can update itself.
    pub able: bool,
}

impl Program {
    /// Reads what `client` says; `None` if it is no agent of Wardeon's.
    pub fn of(client: &str) -> Option<Program> {
        let rest = client.strip_prefix("wardeon-agent/")?;
        let (version, more) = rest.split_once(' ').unwrap_or((rest, ""));
        Some(Program {
            version: Version::parse(version)?,
            able: [" deb)", " exe)"].iter().any(|kind| more.ends_with(kind)),
        })
    }
}

/// Something to tell about the agent `name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub name: String,
    /// What it was of.
    pub from: Version,
    /// Why it is not of the hub's version now, if it is not.
    pub failed: Option<String>,
}

/// An agent that was asked.
struct Asked {
    at: Instant,
    from: Version,
}

/// The agents' way to the version `to`.
pub struct Rollout {
    to: Version,
    /// Tells one attempt at all of this from the next; 0 before the first.
    attempt: u64,
    /// Whether more are asked.
    going: bool,
    done: usize,
    under_way: HashMap<String, Asked>,
    failed: BTreeMap<String, String>,
    stopped: Option<String>,
}

impl Rollout {
    /// One in which nobody is asked.
    pub fn new(to: Version) -> Rollout {
        Rollout {
            to,
            attempt: 0,
            going: false,
            done: 0,
            under_way: HashMap::new(),
            failed: BTreeMap::new(),
            stopped: None,
        }
    }

    /// Asks from now on. What failed before may try again.
    pub fn go(&mut self, attempt: u64) {
        *self = Rollout {
            attempt,
            going: true,
            ..Rollout::new(self.to)
        };
    }

    /// Asks nobody further. Those that were are not called back.
    pub fn stop(&mut self, why: &str) {
        self.going = false;
        self.stopped = Some(why.to_owned());
    }

    pub fn attempt(&self) -> u64 {
        self.attempt
    }

    pub fn is_going(&self) -> bool {
        self.going
    }

    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    pub fn failed(&self) -> &BTreeMap<String, String> {
        &self.failed
    }

    pub fn under_way(&self) -> usize {
        self.under_way.len()
    }

    /// The agent `name` called, as `client`. Says whether to ask it, and
    /// what there is to tell.
    pub fn called(&mut self, name: &str, client: &str, now: Instant) -> (bool, Option<Told>) {
        let Some(p) = Program::of(client) else {
            return (false, None);
        };
        if p.version >= self.to {
            let done = self.under_way.remove(name).map(|a| Told {
                name: name.to_owned(),
                from: a.from,
                failed: None,
            });
            self.done += usize::from(done.is_some());
            return (false, done);
        }
        if self.under_way.contains_key(name) {
            return (true, None);
        }
        let room = self.under_way.len() < (self.done + 1).min(MAX_AT_ONCE);
        if !self.going || !p.able || !room || self.failed.contains_key(name) {
            return (false, None);
        }
        let from = p.version;
        let asked = Asked { at: now, from };
        self.under_way.insert(name.to_owned(), asked);
        (true, None)
    }

    /// Whether the agent `name` was asked and is to get the package.
    pub fn is_asked(&self, name: &str) -> bool {
        self.under_way.contains_key(name)
    }

    /// The agent `name` could not, in `attempt`. One that says so of another
    /// attempt says what is known already.
    pub fn fail(&mut self, name: &str, attempt: u64, why: &str) -> Option<Told> {
        (attempt == self.attempt).then(|| self.give_up(name, why))?
    }

    fn give_up(&mut self, name: &str, why: &str) -> Option<Told> {
        let asked = self.under_way.remove(name)?;
        self.failed.insert(name.to_owned(), why.to_owned());
        let failed = self.failed.len();
        if self.going && failed * 10 > self.done + failed {
            let of = self.done + failed;
            self.stop(&format!("{failed} of {of} failed"));
        }
        Some(Told {
            name: name.to_owned(),
            from: asked.from,
            failed: Some(why.to_owned()),
        })
    }

    /// Gives up those that were asked too long ago.
    pub fn expire(&mut self, now: Instant) -> Vec<Told> {
        let late = |a: &Asked| now.saturating_duration_since(a.at) >= TAKES;
        let late: Vec<String> = self
            .under_way
            .iter()
            .filter(|(_, a)| late(a))
            .map(|(n, _)| n.clone())
            .collect();
        let why = format!("it did not call with {} within 15 minutes", self.to);
        late.iter().filter_map(|n| self.give_up(n, &why)).collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const OLD: &str = "wardeon-agent/0.1.0 (linux amd64 deb)";
    const NEW: &str = "wardeon-agent/0.2.0 (linux amd64 deb)";

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn going() -> Rollout {
        let mut r = Rollout::new(v("0.2.0"));
        r.go(7);
        r
    }

    /// How many of `names` are asked when they call.
    fn asked(r: &mut Rollout, names: std::ops::Range<u32>, client: &str) -> usize {
        let now = Instant::now();
        names
            .filter(|n| r.called(&format!("web-{n}"), client, now).0)
            .count()
    }

    #[test]
    fn an_agent_says_what_it_is_and_whether_it_can() {
        let of = |c| Program::of(c).map(|p| (p.version.to_string(), p.able));
        assert_eq!(of(OLD), Some(("0.1.0".into(), true)));
        let windows = "wardeon-agent/0.1.0 (windows amd64 exe)";
        assert_eq!(of(windows), Some(("0.1.0".into(), true)));
        assert_eq!(
            of("wardeon-agent/0.1.0 (linux amd64)"),
            Some(("0.1.0".into(), false))
        );
        assert_eq!(of("wardeon-agent/0.1.0"), Some(("0.1.0".into(), false)));
        for c in [
            "",
            "gateon/1.0.0 (linux amd64 deb)",
            "wardeon-agent/x",
            "wardeon-agent/",
        ] {
            assert_eq!(of(c), None, "{c}");
        }
    }

    #[test]
    fn one_goes_first_and_each_that_is_back_lets_one_more_go() {
        let mut r = going();
        assert_eq!(asked(&mut r, 0..100, OLD), 1);
        // It is asked again until it is done; nobody else is.
        assert_eq!(asked(&mut r, 0..100, OLD), 1);
        let (ask, told) = r.called("web-0", NEW, Instant::now());
        assert!(!ask);
        let told = told.unwrap();
        assert_eq!(
            (told.name.as_str(), told.from, told.failed),
            ("web-0", v("0.1.0"), None)
        );
        assert_eq!(asked(&mut r, 1..100, OLD), 2);
        assert_eq!(asked(&mut r, 1..3, NEW), 0);
        assert_eq!(asked(&mut r, 3..100, OLD), 4);
        // It is told once.
        assert_eq!(r.called("web-0", NEW, Instant::now()), (false, None));
        assert_eq!(r.under_way(), 4);
    }

    #[test]
    fn there_is_a_limit_to_how_many_go_at_once() {
        let mut r = going();
        for n in 0..200 {
            asked(&mut r, n..n + 1, OLD);
            asked(&mut r, n..n + 1, NEW);
        }
        assert_eq!(asked(&mut r, 200..400, OLD), MAX_AT_ONCE);
    }

    #[test]
    fn nobody_is_asked_who_cannot_or_need_not_or_before_it_begins() {
        let mut r = Rollout::new(v("0.2.0"));
        assert_eq!(asked(&mut r, 0..9, OLD), 0);
        r.go(7);
        for c in [
            NEW,
            "wardeon-agent/0.3.0 (linux amd64 deb)",
            "wardeon-agent/0.1.0",
            "gateon/1.0.0",
            "",
        ] {
            assert_eq!(asked(&mut r, 0..9, c), 0, "{c}");
        }
        assert!(!r.is_asked("web-0"));
        assert_eq!(asked(&mut r, 0..9, OLD), 1);
        assert!(r.is_asked("web-0") && !r.is_asked("web-1"));
    }

    #[test]
    fn it_stops_when_the_first_fails_and_goes_on_when_told() {
        let mut r = going();
        asked(&mut r, 0..1, OLD);
        assert_eq!(r.fail("web-0", 6, "of another attempt"), None);
        assert_eq!(r.fail("web-1", 7, "was not asked"), None);
        let told = r.fail("web-0", 7, "the disk is full").unwrap();
        assert_eq!(told.failed.as_deref(), Some("the disk is full"));
        assert_eq!(r.stopped(), Some("1 of 1 failed"));
        assert_eq!(r.failed().len(), 1);
        assert_eq!(asked(&mut r, 0..9, OLD), 0);
        r.go(8);
        assert_eq!((r.stopped(), r.failed().len()), (None, 0));
        assert_eq!(asked(&mut r, 0..9, OLD), 1);
    }

    #[test]
    fn one_in_ten_may_fail() {
        let mut r = going();
        for n in 0..9 {
            asked(&mut r, n..n + 1, OLD);
            asked(&mut r, n..n + 1, NEW);
        }
        asked(&mut r, 9..12, OLD);
        assert!(r.fail("web-9", 7, "no").is_some());
        assert_eq!(r.stopped(), None);
        // Not again in this attempt.
        assert_eq!(asked(&mut r, 9..10, OLD), 0);
        assert!(r.fail("web-10", 7, "no").is_some());
        assert_eq!(r.stopped(), Some("2 of 11 failed"));
        // The one that was asked before goes on.
        assert!(r.is_asked("web-11"));
        assert!(r.called("web-11", NEW, Instant::now()).1.is_some());
    }

    #[test]
    fn one_that_does_not_come_back_has_failed() {
        let mut r = going();
        asked(&mut r, 0..1, OLD);
        assert_eq!(r.expire(Instant::now()), []);
        let told = r.expire(Instant::now() + TAKES);
        assert_eq!(told.len(), 1);
        let why = told.first().and_then(|t| t.failed.clone()).unwrap();
        assert!(why.contains("0.2.0 within 15 minutes"));
        assert!(r.stopped().is_some());
    }
}
