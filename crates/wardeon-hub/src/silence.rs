// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Telling that an agent went silent, and that it is back.
//!
//! An agent of this project calls every minute, with or without something
//! to send. One that stops is a host that is down or cut off, or that
//! somebody wants nobody to watch, and no rule on events can see it: there
//! are none. So the hub records an event of its own, and a rule raises the
//! alert.
//!
//! One task looks after all of them. It sleeps until the first moment one
//! could be silent, which moves on with every call, so it wakes every two
//! or three minutes at most, and not at all in a hub that has no agents.
//! Each silence is told once. Who should call is kept in a small file, so
//! that an agent stopped while the hub was down is missed all the same.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use crate::access::Access;
use crate::accounts::{Agent, replace};
use crate::ingest::Ingest;
use crate::proto::wardeon::v1::AgentState;
use crate::state;

/// How the agents of this project introduce themselves.
const AGENT: &str = "wardeon-agent/";
/// Three calls missed.
const SILENT_AFTER: Duration = Duration::from_secs(3 * 60);
/// A hub that wakes this long after it meant to was not running, as in a
/// virtual machine that was paused. Then nobody could call it, and everybody
/// gets their three minutes again.
pub const LATE: Duration = Duration::from_secs(20);
/// How long to wait before telling again what could not be stored.
pub const AGAIN: Duration = Duration::from_secs(30);

const FILE: &str = "calls";
/// The first line, so that another version refuses a file it would misread.
const HEAD: &str = "wardeon-calls 1";
/// More than all the agents a hub can have take.
const MAX_FILE_BYTES: u64 = 4 << 20;

const MINUTE: i64 = 60 * 1_000_000_000;

/// What an agent has done since the hub started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// When it last called, in nanoseconds since 1970; 0 if that is not
    /// known.
    pub at: i64,
    pub events: u64,
    pub client: String,
    /// When it last called, unless its silence was told since.
    heard: Option<Instant>,
    /// When it is silent unless it calls. Only for those that call every
    /// minute.
    due: Option<Instant>,
    /// Its silence was told, with when it had last called.
    silent: Option<i64>,
}

/// Something to tell about the agent `name`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Word {
    name: String,
    /// It is back, rather than gone.
    back: bool,
    /// When it had last called before the silence; 0 if that is not known.
    last: i64,
    /// When it called again.
    at: i64,
}

impl Seen {
    /// The agent called, as `client`. Says whether there is something to
    /// tell or to keep: it had not called before, or it was silent.
    ///
    /// Something else that has the key of an agent of ours is not it: what
    /// collects logs on a host would hide that the agent there was stopped.
    pub fn called(&mut self, client: &str, at: i64, now: Instant) -> bool {
        let ours = client.starts_with(AGENT);
        if !ours && (self.due.is_some() || self.silent.is_some()) {
            return false;
        }
        (self.at, self.heard) = (at, Some(now));
        if self.client != client {
            client.clone_into(&mut self.client);
        }
        let was = self.due.is_some();
        self.due = ours.then(|| now + SILENT_AFTER);
        self.silent.is_some() || self.due.is_some() != was
    }

    /// What it is doing.
    pub fn state(&self, now: Instant) -> AgentState {
        let gone = self.silent.is_some() && self.heard.is_none();
        match self.due {
            _ if gone => AgentState::Silent,
            Some(due) if due <= now => AgentState::Silent,
            _ if self.at == 0 => AgentState::NotSeen,
            Some(_) => AgentState::Reporting,
            None if self.heard.is_some_and(|h| now < h + SILENT_AFTER) => AgentState::Reporting,
            None => AgentState::Quiet,
        }
    }

    fn word(&self, name: &str, now: Instant) -> Option<Word> {
        let (back, last) = match self.silent {
            Some(last) => (true, self.heard.map(|_| last)?),
            None => (false, self.due.filter(|d| *d <= now).map(|_| self.at)?),
        };
        Some(Word {
            name: name.to_owned(),
            back,
            last,
            at: self.at,
        })
    }

    /// `w` was told. It may have called since.
    fn told(&mut self, w: &Word, now: Instant) {
        self.silent = (!w.back).then_some(w.last);
        if !w.back && self.due.is_some_and(|d| d <= now) {
            self.heard = None;
        }
    }

    /// When it should be looked at, if it does not call.
    fn next(&self) -> Option<Instant> {
        self.due.filter(|_| self.silent.is_none())
    }
}

/// What there is to tell now, by name.
fn words(seen: &HashMap<String, Seen>, now: Instant) -> Vec<Word> {
    let mut all: Vec<Word> = seen.iter().filter_map(|(n, s)| s.word(n, now)).collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    all
}

/// Gives everybody who should call their three minutes again, if the hub
/// was not running: it is `now`, long after it meant to wake.
fn afresh(seen: &mut HashMap<String, Seen>, meant: Instant, now: Instant) {
    if now <= meant + LATE {
        return;
    }
    for s in seen.values_mut() {
        s.due = s.due.map(|d| d.max(now + SILENT_AFTER));
    }
}

/// Who should call and who was told to be silent, as it is kept.
fn text(seen: &HashMap<String, Seen>) -> String {
    use std::fmt::Write as _;
    let mut all: Vec<_> = seen.iter().collect();
    all.sort_by_key(|(n, _)| n.as_str());
    let mut text = format!("{HEAD}\n");
    for (name, s) in all {
        let _ = match (s.silent, s.due) {
            (Some(last), _) => writeln!(text, "{name} silent {last}"),
            (None, Some(_)) => writeln!(text, "{name} calls"),
            (None, None) => Ok(()),
        };
    }
    text
}

/// Takes up what `text` says of `agents`. Those that should call have three
/// minutes from `now` to do so.
fn take_up(
    text: &str,
    agents: &[Agent],
    seen: &mut HashMap<String, Seen>,
    now: Instant,
) -> Result<(), String> {
    let known: HashSet<&str> = agents.iter().map(|a| a.name.as_str()).collect();
    let mut lines = text.lines().zip(1u32..);
    if lines.next().map(|(l, _)| l) != Some(HEAD) {
        return Err(format!("does not begin with {HEAD:?}"));
    }
    for (line, n) in lines {
        let mut words = line.split(' ');
        let s = match (words.next(), words.next(), words.next(), words.next()) {
            (Some(_), Some("calls"), None, _) => Some(Seen {
                due: Some(now + SILENT_AFTER),
                ..Seen::default()
            }),
            (Some(_), Some("silent"), Some(at), None) => at.parse().ok().map(|at| Seen {
                at,
                silent: Some(at),
                ..Seen::default()
            }),
            _ => None,
        };
        let s = s.ok_or_else(|| format!("line {n} cannot be read"))?;
        if let Some(name) = line.split(' ').next().filter(|n| known.contains(n)) {
            seen.insert(name.to_owned(), s);
        }
    }
    Ok(())
}

/// `ns` in words, to the minute or less exactly.
pub fn long(ns: i64) -> String {
    let minutes = (ns / MINUTE).max(1);
    let (n, unit) = match minutes {
        0..120 => (minutes, "minute"),
        120..2880 => (minutes / 60, "hour"),
        _ => (minutes / 60 / 24, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

fn event(w: &Word) -> Event {
    let mut e = Event::new(state::now(), source::HUB, Limits::DEFAULT);
    let name = &w.name;
    let (severity, action, message) = if w.back {
        let after = if w.last == 0 {
            String::new()
        } else {
            format!(", after {} of silence", long(w.at.saturating_sub(w.last)))
        };
        let message = format!("The agent {name} calls again{after}");
        (Severity::Info, "agent-back", message)
    } else {
        let since = if w.last == 0 {
            "since the hub started".to_owned()
        } else {
            format!("for {}", long(state::now().saturating_sub(w.last)))
        };
        let message = format!("The agent {name} has not called {since}");
        (Severity::Medium, "agent-silent", message)
    };
    e.set_severity(severity);
    e.set_message(&message);
    e.push_field("event.category", "host");
    e.push_field(ecs::EVENT_ACTION, action);
    // The host it is about, not the one it comes from.
    e.push_field(ecs::HOST_NAME, name);
    e
}

/// The task that looks after the agents' calls.
pub struct Watch {
    dir: PathBuf,
    access: Arc<Access>,
    ingest: Ingest,
    /// Something of [`Seen::called`]'s to tell or to keep.
    wake: mpsc::Receiver<()>,
    /// What the file says.
    kept: String,
    /// It could not be written, which is said once.
    failing: bool,
}

impl Watch {
    /// Takes up who should call from the file in `dir`. Without one, or with
    /// a damaged one, an agent is missed once it has called.
    pub fn new(dir: &Path, access: Arc<Access>, ingest: Ingest) -> Watch {
        // One is enough: whoever is woken looks at everything.
        let (tell, wake) = mpsc::channel(1);
        access.tell(tell);
        let mut kept = String::new();
        let read = std::fs::File::open(dir.join(FILE))
            .and_then(|f| f.take(MAX_FILE_BYTES).read_to_string(&mut kept));
        let taken = match read {
            Ok(_) => access
                .seen(|agents, seen| take_up(&kept, agents, seen, Instant::now()))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = taken {
            let path = dir.join(FILE);
            eprintln!(
                "wardeon-hub: {}: {e}; an agent that was stopped while the hub was is not missed",
                path.display()
            );
        }
        Watch {
            dir: dir.to_owned(),
            access,
            ingest,
            wake,
            kept,
            failing: false,
        }
    }

    /// Tells until the hub stops.
    pub async fn run(mut self) {
        loop {
            // One that calls while its silence is told is told to be back
            // when it calls the next time.
            let words = self.access.seen(|_, seen| words(seen, Instant::now()));
            let stored = self.tell(&words).await;
            self.keep().await;
            let next = self.next(stored);
            if !self.sleep(next).await {
                return;
            }
        }
    }

    /// When to look again; never, if nobody is to be missed. `stored` says
    /// whether everything there was to tell could be stored.
    fn next(&self, stored: bool) -> Option<Instant> {
        if !stored {
            return Some(Instant::now() + AGAIN);
        }
        self.access
            .seen(|_, seen| seen.values().filter_map(Seen::next).min())
    }

    /// Records `words`, and says whether they could all be stored.
    async fn tell(&self, words: &[Word]) -> bool {
        for w in words {
            if !self.ingest.note(&event(w)).await {
                return false;
            }
            self.access.seen(|_, seen| {
                if let Some(s) = seen.get_mut(&w.name) {
                    s.told(w, Instant::now());
                }
            });
        }
        true
    }

    /// Sleeps until `next`, or until there is something to do. Says whether
    /// the hub goes on.
    async fn sleep(&mut self, next: Option<Instant>) -> bool {
        let Some(next) = next else {
            return self.wake.recv().await.is_some();
        };
        let now = Instant::now();
        let until = next.max(now);
        let woken = kinetio::time::timeout(until - now, self.wake.recv()).await;
        self.access
            .seen(|_, seen| afresh(seen, until, Instant::now()));
        woken.is_err() || woken.is_ok_and(|w| w.is_some())
    }

    /// Writes down who should call, if that changed.
    async fn keep(&mut self) {
        let text = self.access.seen(|_, seen| text(seen));
        if text == self.kept {
            return;
        }
        let (dir, new) = (self.dir.clone(), text.clone());
        match kinetio::spawn_blocking(move || replace(&dir, FILE, &new)).await {
            Ok(()) => (self.kept, self.failing) = (text, false),
            Err(e) => {
                if !std::mem::replace(&mut self.failing, true) {
                    let path = self.dir.join(FILE);
                    eprintln!("wardeon-hub: {}: {e}", path.display());
                }
            }
        }
    }
}

#[cfg(test)]
impl Seen {
    /// Makes it look as if it had not called for so long that it will be
    /// missed after `left`.
    pub fn age(&mut self, left: Duration) {
        let long = i64::try_from(SILENT_AFTER.as_nanos()).unwrap_or(0);
        self.at = (self.at - long).max(0);
        self.heard = self.heard.and_then(|h| h.checked_sub(SILENT_AFTER));
        self.due = self.due.map(|_| Instant::now() + left);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const OURS: &str = "wardeon-agent/0.0.1";
    const SEC: i64 = 1_000_000_000;

    fn after(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    fn agents(names: &[&str]) -> Vec<Agent> {
        let agent = |n: &&str| Agent {
            name: (*n).to_owned(),
            key: crate::secret::digest(n),
            added: 0,
        };
        names.iter().map(agent).collect()
    }

    #[test]
    fn only_an_agent_that_should_call_is_silent() {
        let start = Instant::now();
        for (client, secs, want) in [
            ("", 5, AgentState::Reporting),
            (OURS, 179, AgentState::Reporting),
            (OURS, 180, AgentState::Silent),
            ("connect-go/1.19", 179, AgentState::Reporting),
            ("connect-go/1.19", 180, AgentState::Quiet),
        ] {
            let mut s = Seen::default();
            assert_eq!(s.state(start), AgentState::NotSeen);
            s.called(client, SEC, start);
            assert_eq!(s.state(after(start, secs)), want, "{client} {secs}");
            let told = s.word("a", after(start, secs)).is_some();
            assert_eq!(told, want == AgentState::Silent, "{client} {secs}");
        }
    }

    #[test]
    fn a_silence_is_told_once_and_so_is_its_end() {
        let start = Instant::now();
        let mut s = Seen::default();
        assert!(s.called(OURS, 7 * SEC, start), "who should call is kept");
        assert!(!s.called(OURS, 8 * SEC, start), "nothing new");
        assert_eq!(s.next(), Some(after(start, 180)));
        assert_eq!(s.word("a", after(start, 179)), None);

        let gone = s.word("a", after(start, 200)).unwrap();
        assert_eq!((gone.back, gone.last), (false, 8 * SEC));
        s.told(&gone, after(start, 200));
        assert_eq!(s.word("a", after(start, 9_000)), None);
        assert_eq!(s.next(), None, "nothing to wait for but its call");
        assert_eq!(s.state(after(start, 9_000)), AgentState::Silent);

        let at = after(start, 9_000);
        assert!(s.called(OURS, 9_000 * SEC, at), "it is back");
        assert_eq!(s.state(at), AgentState::Reporting);
        let back = s.word("a", at).unwrap();
        assert_eq!(
            (back.back, back.last, back.at),
            (true, 8 * SEC, 9_000 * SEC)
        );
        s.told(&back, at);
        assert_eq!(s.word("a", at), None);
        assert_eq!(s.next(), Some(at + SILENT_AFTER));
    }

    #[test]
    fn what_else_has_its_key_does_not_hide_that_an_agent_is_silent() {
        let start = Instant::now();
        let mut s = Seen::default();
        s.called("Fluent-Bit", SEC, start);
        assert!(s.called(OURS, 2 * SEC, start), "from now on it is missed");
        assert!(!s.called("Fluent-Bit", 170 * SEC, after(start, 170)));
        let gone = s.word("a", after(start, 180)).unwrap();
        assert_eq!((gone.back, gone.last), (false, 2 * SEC));
        s.told(&gone, after(start, 180));
        assert!(!s.called("Fluent-Bit", 190 * SEC, after(start, 190)));
        assert_eq!(s.state(after(start, 190)), AgentState::Silent);
        assert_eq!(s.word("a", after(start, 190)), None, "it is not back");
        assert!(s.called(OURS, 200 * SEC, after(start, 200)));
        assert!(s.word("a", after(start, 200)).unwrap().back);
        assert_eq!(s.client, OURS);
    }

    #[test]
    fn an_agent_that_calls_while_its_silence_is_told_is_back() {
        let start = Instant::now();
        let mut s = Seen::default();
        s.called(OURS, SEC, start);
        let gone = s.word("a", after(start, 181)).unwrap();
        s.called(OURS, 182 * SEC, after(start, 182));
        s.told(&gone, after(start, 183));
        assert_eq!(s.state(after(start, 183)), AgentState::Reporting);
        assert!(s.word("a", after(start, 183)).unwrap().back);
    }

    #[test]
    fn after_a_pause_of_the_hub_everybody_has_their_time_again() {
        let start = Instant::now();
        let mut seen = HashMap::new();
        let all = ["d", "a", "e", "c", "b"];
        for name in all.into_iter().chain(["gateway"]) {
            let mut s = Seen::default();
            s.called(if name == "gateway" { "" } else { OURS }, SEC, start);
            seen.insert(name.to_owned(), s);
        }
        let now = after(start, 600);
        afresh(&mut seen, after(start, 590), now);
        assert_eq!(words(&seen, now).len(), 5, "it was only busy");
        afresh(&mut seen, after(start, 180), now);
        assert_eq!(words(&seen, now), []);
        assert_eq!(seen["a"].state(now), AgentState::Reporting);
        assert_eq!(seen["gateway"].state(now), AgentState::Quiet);
        let gone = words(&seen, now + SILENT_AFTER);
        let names: Vec<_> = gone.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d", "e"]);
    }

    #[test]
    fn a_hub_that_starts_again_knows_whom_to_miss() {
        let start = Instant::now();
        let mut seen = HashMap::new();
        for (name, client) in [("c", OURS), ("a", OURS), ("b", OURS), ("gateway", "")] {
            let mut s = Seen::default();
            s.called(client, 5 * SEC, start);
            seen.insert(name.to_owned(), s);
        }
        let b = seen.get_mut("b").unwrap();
        let gone = b.word("b", after(start, 180)).unwrap();
        b.told(&gone, after(start, 180));
        let kept = text(&seen);
        assert_eq!(
            kept,
            "wardeon-calls 1\na calls\nb silent 5000000000\nc calls\n"
        );

        // "c" was removed while the hub was down.
        let mut again = HashMap::new();
        let known = agents(&["a", "b", "gateway"]);
        take_up(&kept, &known, &mut again, start).unwrap();
        assert_eq!(again.len(), 2);
        assert_eq!(again["a"].state(start), AgentState::NotSeen);
        assert_eq!(again["b"].state(start), AgentState::Silent);
        assert_eq!(words(&again, after(start, 179)), []);
        let gone = words(&again, after(start, 180));
        assert_eq!((gone.len(), gone[0].name.as_str()), (1, "a"));
        let said = event(&gone[0]);
        let want = "The agent a has not called since the hub started";
        assert_eq!(said.message(), want);
        // The one whose silence was told before is told to be back, when it
        // is the one that calls.
        let b = again.get_mut("b").unwrap();
        assert!(!b.called("Fluent-Bit", 64 * SEC, start));
        assert_eq!(b.word("b", start), None);
        assert!(b.called(OURS, 65 * SEC, start));
        let back = event(&b.word("b", start).unwrap());
        let want = "The agent b calls again, after 1 minute of silence";
        assert_eq!(back.message(), want);
        assert_eq!(back.field(ecs::HOST_NAME), Some("b"));
    }

    #[test]
    fn what_could_not_be_stored_is_told_again() {
        let dir = crate::testing::Dir::new();
        crate::testing::people(dir.path());
        let access = Arc::new(Access::open(dir.path()).unwrap());
        let ingest = Ingest::closed(&access, dir.path());
        let watch = Watch::new(dir.path(), Arc::clone(&access), ingest);
        let start = Instant::now();
        let mut s = Seen::default();
        s.called(OURS, SEC, start);
        access.seen(|_, seen| seen.insert("web-01".into(), s));
        assert_eq!(watch.next(true), Some(start + SILENT_AFTER));
        let gone = || access.seen(|_, seen| words(seen, after(start, 180)));
        assert_eq!(gone().len(), 1);
        assert!(!kinetio::block_on(watch.tell(&gone())));
        assert_eq!(gone().len(), 1);
        let again = watch.next(false).unwrap() - start;
        assert!(again >= AGAIN && again < 2 * AGAIN, "{again:?}");
    }

    #[test]
    fn a_damaged_file_is_refused() {
        for text in [
            "",
            "wardeon-calls 2\n",
            "wardeon-calls 1\na\n",
            "wardeon-calls 1\na sings\n",
            "wardeon-calls 1\na silent\n",
            "wardeon-calls 1\na silent x\n",
            "wardeon-calls 1\na silent 1 2\n",
            "wardeon-calls 1\na calls 1\n",
        ] {
            let mut seen = HashMap::new();
            let done = take_up(text, &agents(&["a"]), &mut seen, Instant::now());
            assert!(done.is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_time_is_told_in_the_unit_people_use() {
        for (ns, want) in [
            (0, "1 minute"),
            (3 * MINUTE + 5, "3 minutes"),
            (119 * MINUTE, "119 minutes"),
            (120 * MINUTE, "2 hours"),
            (47 * 60 * MINUTE, "47 hours"),
            (48 * 60 * MINUTE, "2 days"),
        ] {
            assert_eq!(long(ns), want);
        }
    }
}
