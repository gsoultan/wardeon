// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the hub asks hosts to do, from the asking to the end of it: who
//! asked, who agreed, and what the host says of it (ADR 0024).
//!
//! The host has the last word. What it does not list as in force is over,
//! whatever the hub thought, and what it lists and nobody can see here is
//! undone.

mod desk;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard};

pub use desk::{Desk, Over};

use crate::accounts::{Failed, Role, replace};
use crate::book::{self, Block, lines, one_line};
use crate::proto::wardeon::v1::{
    Action, ActionKind as Kind, ActionState as State, HostAction, Playbook, StartActionRequest,
    TakeActionsRequest, TakeActionsResponse,
};

const FILE: &str = "actions";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-actions 1";
/// The most that are kept. The oldest that are over make room for new ones.
pub const MAX_ACTIONS: usize = 1_000;
/// The most of them that playbooks asked for and that are not over, so that
/// people can always ask for more.
const MAX_BY_PLAYBOOKS: usize = 700;
/// The most hosts in one request.
pub const MAX_HOSTS: usize = 200;
const MAX_REASON_CHARS: usize = 300;
const MAX_PROBLEM_CHARS: usize = 300;
const MAX_TARGET_BYTES: usize = 256;
/// The longest that anything is in force: 31 days. The agent's own bound.
pub const MAX_MINUTES: u32 = 31 * 24 * 60;
/// The most that an agent is told of at once. It asks again at once.
const MAX_GIVEN: usize = 50;

const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;
const DAY: i64 = 24 * 60 * MINUTE;
/// How long something may wait for an administrator.
const DECIDED: i64 = 24 * 60 * MINUTE;
/// How long something may wait for the host to do it. What is done an hour
/// late is rarely what somebody wants by then.
const TAKEN: i64 = 15 * MINUTE;
/// A host undoes what is over by itself. This long after, that is believed
/// without hearing of it.
const SURELY: i64 = 2 * MINUTE;

const KINDS: [(Kind, &str); 4] = [
    (Kind::BlockAddress, "block"),
    (Kind::StopProcess, "stop"),
    (Kind::LockAccount, "lock"),
    (Kind::IsolateHost, "isolate"),
];

const STATES: [(State, &str); 9] = [
    (State::Waiting, "waiting"),
    (State::Asked, "asked"),
    (State::InForce, "in-force"),
    (State::Done, "done"),
    (State::Ending, "ending"),
    (State::Ended, "ended"),
    (State::Failed, "failed"),
    (State::Declined, "declined"),
    (State::Dropped, "dropped"),
];

fn word<T: PartialEq>(all: &[(T, &'static str)], of: &T) -> &'static str {
    all.iter().find(|(t, _)| t == of).map_or("", |(_, w)| w)
}

fn of_word<T: Copy>(all: &[(T, &'static str)], word: &str) -> Option<T> {
    all.iter().find(|(_, w)| *w == word).map(|(t, _)| *t)
}

/// What somebody must be to have `kind` done without asking anybody. A block
/// keeps one address out for a while; the others stop work on a host.
pub fn alone(kind: Kind) -> Role {
    match kind {
        Kind::BlockAddress => Role::Analyst,
        _ => Role::Admin,
    }
}

/// Whether it is not over.
pub fn is_current(a: &Action) -> bool {
    use State::{Asked, Ending, InForce, Waiting};
    matches!(a.state, Waiting | Asked | InForce | Ending)
}

/// Whether somebody who looks at `now` has to see it: what is not over, and
/// for a day what a host did not do, for whoever asked may think it did.
pub fn concerns(a: &Action, now: i64) -> bool {
    let undone = matches!(a.state, State::Failed | State::Dropped);
    is_current(a) || (undone && now.saturating_sub(a.changed_unix_nanos) < DAY)
}

/// What `a` is, after "asked to" or "could not".
pub fn what(a: &Action) -> String {
    let on = &a.host;
    match a.kind {
        Kind::BlockAddress => format!("block {} on {on}", a.target),
        Kind::StopProcess => format!("stop {} ({}) on {on}", a.target, a.pid),
        Kind::LockAccount => format!("lock the account {} on {on}", a.target),
        Kind::IsolateHost | Kind::Unspecified => format!("cut {on} off from the network"),
    }
}

/// How long `a` is to be in force, for a sentence.
pub fn how_long(a: &Action) -> String {
    let (n, unit) = match a.minutes {
        0 => return String::new(),
        m if m % (24 * 60) == 0 => (m / (24 * 60), "day"),
        m if m % 60 == 0 => (m / 60, "hour"),
        m => (m, "minute"),
    };
    format!(" for {n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// What came of what a playbook asked for.
#[derive(Debug, PartialEq)]
pub enum Followed {
    Asked(Vec<Action>),
    /// It is asked for or in force on all of these hosts.
    Stands,
    /// None of the hosts lets the hub do that.
    Nowhere,
    /// This account undid the same within the last day, or did not agree.
    Against(String),
    /// It asked for as much within the last hour as it may.
    Enough,
}

/// Something that came of an action, which is worth an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Came {
    Done,
    Failed,
    Ended,
    /// Nobody came for it, or decided, in time.
    Dropped,
}

#[derive(Clone)]
struct Kept {
    a: Action,
    /// When an agent was told of it first. 0 if none was.
    given: i64,
}

impl Kept {
    fn be(&mut self, state: State, now: i64) {
        (self.a.state, self.a.changed_unix_nanos) = (state, now);
    }

    fn is_for(&self, id: u64, host: &str) -> bool {
        self.a.id == id && self.a.host == host
    }

    /// When it is over at the latest, if it began now.
    fn end(&self, now: i64) -> i64 {
        now.saturating_add(i64::from(self.a.minutes) * MINUTE)
    }

    /// Whether nobody undid it and the host may have done it nevertheless.
    fn is_lost(&self) -> bool {
        self.a.state == State::Dropped && self.given > 0 && self.a.ended_by.is_empty()
    }
}

/// What came of actions since it was asked last.
type News = Vec<(Came, Action)>;

#[derive(Clone, Default)]
struct Book {
    all: Vec<Kept>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

fn read(block: &Block<'_>) -> Option<Kept> {
    let number = |key| block.get(key).map_or(Some(0), |v| v.parse::<i64>().ok());
    let text = |key| block.get(key).unwrap_or_default().to_owned();
    Some(Kept {
        a: Action {
            id: block.id?,
            kind: of_word(&KINDS, block.get("kind")?)?,
            host: block.get("host")?.to_owned(),
            target: text("target"),
            pid: u32::try_from(number("pid")?).ok()?,
            started_unix_nanos: number("started")?,
            minutes: u32::try_from(number("minutes")?).ok()?,
            reason: lines(&text("reason")),
            alert_id: u64::try_from(number("alert")?).ok()?,
            asked_by: text("by"),
            decided_by: text("decided"),
            ended_by: text("undone"),
            asked_unix_nanos: number("asked")?,
            state: of_word(&STATES, block.get("state")?)?,
            changed_unix_nanos: number("changed")?,
            until_unix_nanos: number("until")?,
            problem: lines(&text("problem")),
            playbook_id: u64::try_from(number("playbook")?).ok()?,
            playbook: lines(&text("named")),
        },
        given: number("given")?,
    })
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "action")? {
            match read(&block) {
                Some(a) => book.all.push(a),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        for Kept { a, given } in &self.all {
            let _ = writeln!(
                s,
                "action {}\nkind {}\nhost {}\nstate {}",
                a.id,
                word(&KINDS, &a.kind),
                a.host,
                word(&STATES, &a.state)
            );
            for (key, n) in [
                ("pid", i64::from(a.pid)),
                ("started", a.started_unix_nanos),
                ("minutes", i64::from(a.minutes)),
                ("alert", i64::try_from(a.alert_id).unwrap_or(0)),
                ("asked", a.asked_unix_nanos),
                ("changed", a.changed_unix_nanos),
                ("until", a.until_unix_nanos),
                ("given", *given),
                ("playbook", i64::try_from(a.playbook_id).unwrap_or(0)),
            ] {
                if n != 0 {
                    let _ = writeln!(s, "{key} {n}");
                }
            }
            for (key, text) in [
                ("target", &a.target),
                ("by", &a.asked_by),
                ("decided", &a.decided_by),
                ("undone", &a.ended_by),
                ("reason", &a.reason),
                ("problem", &a.problem),
                ("named", &a.playbook),
            ] {
                if !text.is_empty() {
                    let _ = writeln!(s, "{key} {}", one_line(text));
                }
            }
        }
        s.extend(self.unread.iter().map(String::as_str));
        s
    }

    fn find(&mut self, id: u64) -> Result<&mut Kept, String> {
        let found = self.all.iter_mut().find(|k| k.a.id == id);
        found.ok_or_else(|| "there is no such action any more".to_owned())
    }

    /// Gives up what waited too long, and what is surely over.
    fn late(&mut self, now: i64, news: &mut News) {
        for k in &mut self.all {
            let waited = now.saturating_sub(k.a.changed_unix_nanos);
            let over = k.a.until_unix_nanos.saturating_add(SURELY) <= now;
            let (state, came, problem) = match k.a.state {
                State::Waiting if waited >= DECIDED => {
                    let why = "no administrator decided within a day";
                    (State::Dropped, Came::Dropped, why)
                }
                State::Asked if waited >= TAKEN => {
                    let why = if k.given == 0 {
                        "the host's agent did not come for it within 15 minutes"
                    } else {
                        "the host did not say within 15 minutes whether it did it"
                    };
                    (State::Dropped, Came::Dropped, why)
                }
                State::InForce | State::Ending if over => (State::Ended, Came::Ended, ""),
                _ => continue,
            };
            k.be(state, now);
            k.a.problem = problem.to_owned();
            news.push((came, k.a.clone()));
        }
    }

    /// Takes in what the agent of a host says of what it was asked.
    fn hear(&mut self, req: &TakeActionsRequest, now: i64, news: &mut News) {
        let host = req.sender.as_str();
        for o in &req.outcomes {
            let of = |k: &&mut Kept| k.is_for(o.id, host) && k.a.state == State::Asked;
            let Some(k) = self.all.iter_mut().find(of) else {
                continue;
            };
            let came = if !o.problem.is_empty() {
                k.a.problem = o.problem.chars().take(MAX_PROBLEM_CHARS).collect();
                k.be(State::Failed, now);
                Came::Failed
            } else if k.a.kind == Kind::StopProcess {
                k.be(State::Done, now);
                Came::Done
            } else {
                k.a.until_unix_nanos = k.end(now);
                k.be(State::InForce, now);
                Came::Done
            };
            news.push((came, k.a.clone()));
        }
        for k in self.all.iter_mut().filter(|k| k.a.host == host) {
            let stands = req.standing.iter().find(|s| s.id == k.a.id);
            match (stands, k.a.state) {
                // What it did and could not say so.
                (Some(_), State::Asked) => {
                    k.a.until_unix_nanos = k.end(now);
                    k.be(State::InForce, now);
                    news.push((Came::Done, k.a.clone()));
                }
                (Some(_), State::Dropped) if k.is_lost() => {
                    k.a.until_unix_nanos = k.end(now);
                    k.a.problem.clear();
                    k.be(State::InForce, now);
                    news.push((Came::Done, k.a.clone()));
                }
                (None, State::InForce | State::Ending) => {
                    k.be(State::Ended, now);
                    news.push((Came::Ended, k.a.clone()));
                }
                _ => {}
            }
            // The host's own count of what is left, if it is another one.
            if let (Some(s), State::InForce) = (stands, k.a.state) {
                let left = i64::try_from(s.seconds).unwrap_or(i64::MAX);
                let until = now.saturating_add(left.saturating_mul(SECOND));
                if until.abs_diff(k.a.until_unix_nanos) >= MINUTE.unsigned_abs() {
                    k.a.until_unix_nanos = until.min(k.end(now));
                }
            }
        }
    }

    /// What the agent of `req` is to do now.
    fn give(&mut self, req: &TakeActionsRequest, now: i64) -> TakeActionsResponse {
        let mut res = TakeActionsResponse::default();
        let here = |k: &&mut Kept| k.a.host == req.sender && k.a.state == State::Asked;
        for k in self.all.iter_mut().filter(here).take(MAX_GIVEN) {
            if k.given == 0 {
                k.given = now;
            }
            res.begin.push(HostAction {
                id: k.a.id,
                kind: k.a.kind,
                target: k.a.target.clone(),
                pid: k.a.pid,
                started_unix_nanos: k.a.started_unix_nanos,
                seconds: u64::from(k.a.minutes) * 60,
            });
        }
        let stays = |id: u64| {
            let k = self.all.iter().find(|k| k.is_for(id, &req.sender));
            k.is_some_and(|k| k.a.state == State::InForce)
        };
        let gone = req.standing.iter().map(|s| s.id).filter(|id| !stays(*id));
        res.end = gone.take(MAX_GIVEN).collect();
        res
    }

    fn start(&mut self, asked: &Asked<'_>, hosts: &[String], now: i64) -> Vec<Action> {
        let mut new = Vec::new();
        for host in hosts {
            let same = |k: &Kept| {
                is_current(&k.a)
                    && k.a.kind == asked.req.kind
                    && k.a.host == *host
                    && k.a.target == asked.target
                    && k.a.pid == asked.req.pid
            };
            if self.all.iter().any(same) {
                continue;
            }
            let last = self.all.iter().map(|k| k.a.id).max().unwrap_or(0);
            let a = Action {
                id: u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1),
                kind: asked.req.kind,
                host: host.clone(),
                target: asked.target.clone(),
                pid: asked.req.pid,
                started_unix_nanos: asked.req.started_unix_nanos,
                minutes: asked.req.minutes,
                reason: asked.req.reason.trim().to_owned(),
                alert_id: asked.req.alert_id,
                asked_by: asked.by.to_owned(),
                playbook_id: asked.playbook.map_or(0, |p| p.id),
                playbook: asked.playbook.map_or_else(String::new, |p| p.name.clone()),
                asked_unix_nanos: now,
                changed_unix_nanos: now,
                state: if asked.direct {
                    State::Asked
                } else {
                    State::Waiting
                },
                ..Action::default()
            };
            new.push(a.clone());
            self.all.push(Kept { a, given: 0 });
        }
        new
    }

    /// Why `p` asks for nothing now, if it does not.
    fn bars(
        &self,
        asked: &Asked<'_>,
        p: &Playbook,
        hosts: &[String],
        now: i64,
    ) -> Option<Followed> {
        let same = |k: &&Kept| {
            k.a.kind == asked.req.kind && k.a.target == asked.target && hosts.contains(&k.a.host)
        };
        let same: Vec<&Kept> = self.all.iter().filter(same).collect();
        let stands = |host: &String| same.iter().any(|k| k.a.host == *host && is_current(&k.a));
        if hosts.iter().all(stands) {
            return Some(Followed::Stands);
        }
        // Whoever undid it, or did not agree, knew something that the rule
        // does not.
        let recent = |k: &&Kept| now.saturating_sub(k.a.changed_unix_nanos) < DAY;
        let against = |k: &Kept| match k.a.state {
            State::Declined => Some(k.a.decided_by.clone()),
            State::Ending | State::Ended | State::Dropped if !k.a.ended_by.is_empty() => {
                Some(k.a.ended_by.clone())
            }
            // Undone where it was in force, by whoever may do that there.
            State::Ended if k.a.changed_unix_nanos + MINUTE < k.a.until_unix_nanos => {
                Some(format!("somebody on {}", k.a.host))
            }
            _ => None,
        };
        if let Some(who) = same.into_iter().filter(recent).find_map(against) {
            return Some(Followed::Against(who));
        }
        let of = |k: &&Kept| {
            k.a.playbook_id == p.id && now.saturating_sub(k.a.asked_unix_nanos) < 60 * MINUTE
        };
        let mut alerts: Vec<u64> = self.all.iter().filter(of).map(|k| k.a.alert_id).collect();
        alerts.sort_unstable();
        alerts.dedup();
        let most = usize::try_from(p.most_per_hour).unwrap_or(usize::MAX);
        let new = !alerts.contains(&asked.req.alert_id);
        (new && alerts.len() >= most).then_some(Followed::Enough)
    }

    /// Forgets the oldest that are over. Says whether there is room then.
    fn make_room(&mut self) -> bool {
        let most = MAX_ACTIONS.saturating_sub(self.unread.len());
        let mut over = self.all.len().saturating_sub(most);
        self.all.retain(|k| {
            let goes = over > 0 && !is_current(&k.a);
            over -= usize::from(goes);
            !goes
        });
        over == 0
    }
}

/// What somebody asks for.
pub struct Asked<'a> {
    pub req: &'a StartActionRequest,
    /// The target as it is kept.
    target: String,
    by: &'a str,
    /// Whether nobody has to agree.
    direct: bool,
    playbook: Option<&'a Playbook>,
}

impl<'a> Asked<'a> {
    /// What `by` asks for.
    ///
    /// # Errors
    /// If it makes no sense, in words for whoever asked.
    pub fn new(req: &'a StartActionRequest, by: &'a str, role: Role) -> Result<Asked<'a>, String> {
        let plain = |t: &str| {
            !t.is_empty()
                && t.len() <= MAX_TARGET_BYTES
                && t.trim() == t
                && !t.chars().any(char::is_control)
        };
        let target = match req.kind {
            Kind::Unspecified => return Err("say what is to be done".into()),
            Kind::BlockAddress => {
                let ip = req.target.trim().parse::<IpAddr>();
                let ip = ip.map_err(|_| "name one address, such as 203.0.113.9")?;
                ip.to_canonical().to_string()
            }
            Kind::StopProcess if req.pid == 0 || req.started_unix_nanos <= 0 => {
                return Err("name a process by its number and when it began".into());
            }
            Kind::StopProcess | Kind::LockAccount if !plain(&req.target) => {
                return Err("name what it is about".into());
            }
            Kind::StopProcess | Kind::LockAccount => req.target.clone(),
            Kind::IsolateHost => String::new(),
        };
        let lasts = req.kind != Kind::StopProcess;
        if lasts && !(1..=MAX_MINUTES).contains(&req.minutes) {
            return Err("say for how long, from a minute to 31 days".into());
        }
        if !lasts && req.minutes != 0 {
            return Err("a process is stopped for good".into());
        }
        if !(1..=MAX_REASON_CHARS).contains(&req.reason.trim().chars().count()) {
            return Err(format!("say why, in 1 to {MAX_REASON_CHARS} characters"));
        }
        if req.hosts.is_empty() || req.hosts.len() > MAX_HOSTS {
            return Err(format!("name 1 to {MAX_HOSTS} hosts"));
        }
        Ok(Asked {
            req,
            target,
            by,
            direct: role >= alone(req.kind),
            playbook: None,
        })
    }

    /// What `playbook` asks for.
    ///
    /// # Errors
    /// If it makes no sense, in words.
    pub fn by_playbook(
        req: &'a StartActionRequest,
        playbook: &'a Playbook,
    ) -> Result<Asked<'a>, String> {
        let asked = Asked::new(req, "", Role::Admin)?;
        Ok(Asked {
            direct: !playbook.asks,
            playbook: Some(playbook),
            ..asked
        })
    }
}

impl Asked<'_> {
    /// Whether it keeps `address` out.
    pub fn blocks(&self, address: IpAddr) -> bool {
        self.req.kind == Kind::BlockAddress && self.target == address.to_canonical().to_string()
    }
}

/// All of them.
pub struct Actions {
    data: PathBuf,
    live: RwLock<Book>,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
    /// The agents that are there for them.
    pub desk: Desk,
}

impl Actions {
    /// Those kept in `data`.
    ///
    /// # Errors
    /// If they cannot be read.
    pub fn open(data: &Path) -> io::Result<Actions> {
        let book = book::open(data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            eprintln!(
                "wardeon-hub: {} action(s) on hosts are not shown: this version cannot read them",
                book.unread.len()
            );
        }
        Ok(Actions {
            data: data.to_owned(),
            live: RwLock::new(book),
            changing: Mutex::default(),
            desk: Desk::default(),
        })
    }

    fn live(&self) -> RwLockReadGuard<'_, Book> {
        self.live.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Those that are `wanted`, the latest first, and how many of all wait
    /// for an administrator.
    pub fn all(&self, now: i64, wanted: impl Fn(&Action) -> bool) -> (Vec<Action>, usize) {
        let mut book = self.live().clone();
        book.late(now, &mut News::new());
        let waits = |k: &&Kept| k.a.state == State::Waiting;
        let waiting = book.all.iter().filter(waits).count();
        let all = book.all.into_iter().rev().map(|k| k.a);
        (all.filter(wanted).collect(), waiting)
    }

    /// Makes a change, and with it what time made of the others.
    fn change<T>(
        &self,
        now: i64,
        change: impl FnOnce(&mut Book, &mut News) -> Result<T, String>,
    ) -> Result<(T, News), Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut book, mut news) = (self.live().clone(), News::new());
        book.late(now, &mut news);
        let done = change(&mut book, &mut news).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &book.text()).map_err(Failed::File)?;
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = book;
        Ok((done, news))
    }

    /// Asks the hosts for what somebody wants. Those that are asked for the
    /// same already are not asked again.
    pub fn start(&self, asked: &Asked<'_>, now: i64) -> Result<(Vec<Action>, News), Failed> {
        let mut hosts = asked.req.hosts.clone();
        hosts.sort();
        hosts.dedup();
        let (new, news) = self.change(now, |book, _| {
            if let Some(h) = hosts.iter().find(|h| !self.desk.can(h, asked.req.kind)) {
                return Err(format!(
                    "{h} does not let the hub do that; its owner allows it there, in \
                     /etc/wardeon/agent.env"
                ));
            }
            let new = book.start(asked, &hosts, now);
            if new.is_empty() {
                return Err("that is asked for or in force already".into());
            }
            if !book.make_room() {
                return Err(format!(
                    "there are {MAX_ACTIONS} actions waiting or in force, the most; undo some"
                ));
            }
            Ok(new)
        })?;
        for a in &new {
            self.desk.wake(&a.host);
        }
        Ok((new, news))
    }

    /// Asks the hosts for what a playbook wants. Nobody is there to be told
    /// that it makes no sense, so what cannot be done says why not.
    pub fn follow(&self, asked: &Asked<'_>, now: i64) -> Result<(Followed, News), Failed> {
        let Some(p) = asked.playbook else {
            return Err(Failed::Asked("no playbook asks for this".into()));
        };
        let can = |h: &&String| self.desk.can(h, asked.req.kind);
        let hosts: Vec<String> = asked.req.hosts.iter().filter(can).cloned().collect();
        if hosts.is_empty() {
            return Ok((Followed::Nowhere, News::new()));
        }
        if let Some(not) = self.live().bars(asked, p, &hosts, now) {
            return Ok((not, News::new()));
        }
        let done = self.change(now, |book, _| {
            // Somebody may have changed something meanwhile.
            if let Some(not) = book.bars(asked, p, &hosts, now) {
                return Ok(not);
            }
            let new = book.start(asked, &hosts, now);
            let by_playbooks = |k: &&Kept| is_current(&k.a) && k.a.playbook_id != 0;
            let room = book.all.iter().filter(by_playbooks).count() <= MAX_BY_PLAYBOOKS;
            if !room || !book.make_room() {
                return Err("too much is waiting or in force already".into());
            }
            Ok(Followed::Asked(new))
        })?;
        if let Followed::Asked(new) = &done.0 {
            new.iter().for_each(|a| self.desk.wake(&a.host));
        }
        Ok(done)
    }

    /// Lets what waits go ahead, or not, as `by` decided.
    pub fn decide(
        &self,
        id: u64,
        agree: bool,
        by: &str,
        now: i64,
    ) -> Result<(Action, News), Failed> {
        let (a, news) = self.change(now, |book, _| {
            let k = book.find(id)?;
            if k.a.state != State::Waiting {
                return Err("nobody has to decide about this any more".into());
            }
            by.clone_into(&mut k.a.decided_by);
            k.be(if agree { State::Asked } else { State::Declined }, now);
            Ok(k.a.clone())
        })?;
        self.desk.wake(&a.host);
        Ok((a, news))
    }

    /// Undoes what is in force or takes back what was not done yet, for
    /// `by`, who is `role`.
    pub fn end(&self, id: u64, by: &str, role: Role, now: i64) -> Result<(Action, News), Failed> {
        let (a, news) = self.change(now, |book, _| {
            let k = book.find(id)?;
            let state = match k.a.state {
                State::Waiting => State::Dropped,
                _ if role < alone(k.a.kind) => {
                    return Err("only an administrator may undo this".into());
                }
                State::Asked if k.given == 0 => State::Dropped,
                State::Asked if k.a.kind == Kind::StopProcess => {
                    return Err("the host is stopping it already".into());
                }
                State::Asked => {
                    k.a.until_unix_nanos = k.end(now);
                    State::Ending
                }
                State::InForce => State::Ending,
                _ => return Err("this is not in force any more".into()),
            };
            by.clone_into(&mut k.a.ended_by);
            k.be(state, now);
            Ok(k.a.clone())
        })?;
        self.desk.wake(&a.host);
        Ok((a, news))
    }

    /// Takes in what an agent says, and gives what it is to do now.
    fn heard(book: &mut Book, req: &TakeActionsRequest, now: i64, news: &mut News) -> Turn {
        let given = |b: &Book| b.all.iter().filter(|k| k.given > 0).count();
        let (before, until) = (given(book), |b: &Book| {
            b.all
                .iter()
                .map(|k| k.a.until_unix_nanos)
                .collect::<Vec<_>>()
        });
        let was = until(book);
        book.hear(req, now, news);
        let res = book.give(req, now);
        let changed = !news.is_empty() || given(book) != before || until(book) != was;
        Turn { res, changed }
    }

    /// What the agent of `req` is to do now, after taking in what it says.
    /// Waits for the disk only if that changes something.
    ///
    /// # Errors
    /// If it cannot be stored.
    pub fn take(
        &self,
        req: &TakeActionsRequest,
        now: i64,
    ) -> Result<(TakeActionsResponse, News), Failed> {
        let (mut book, mut news) = (self.live().clone(), News::new());
        book.late(now, &mut news);
        let turn = Self::heard(&mut book, req, now, &mut news);
        if !turn.changed {
            return Ok((turn.res, news));
        }
        self.change(now, |book, news| Ok(Self::heard(book, req, now, news).res))
    }

    /// Gives up what is asked of `host`, whose agent was removed.
    pub fn forget(&self, host: &str, now: i64) -> io::Result<()> {
        self.desk.forget(host);
        let of = |k: &Kept| k.a.host == host && is_current(&k.a);
        if !self.live().all.iter().any(of) {
            return Ok(());
        }
        let done = self.change(now, |book, _| {
            for k in book.all.iter_mut().filter(|k| of(k)) {
                let stood = matches!(k.a.state, State::InForce | State::Ending);
                k.be(if stood { State::Ended } else { State::Dropped }, now);
                "the host's agent was removed".clone_into(&mut k.a.problem);
            }
            Ok(())
        });
        match done {
            Err(Failed::File(e)) => Err(e),
            _ => Ok(()),
        }
    }
}

struct Turn {
    res: TakeActionsResponse,
    changed: bool,
}
