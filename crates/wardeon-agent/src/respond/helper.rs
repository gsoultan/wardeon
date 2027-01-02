// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is done on this host, and remembered until it is over.
//!
//! What is in force is in a file that only whoever looks after the host can
//! change, for a block is gone when the host starts again and has to be put
//! back. How each thing is done is for the [`Host`] to know.

use std::fmt;
use std::io;
use std::net::{IpAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};

use super::standing::{self, Stand, Standing, Way};
use super::{Allowed, Answer, Ask, Kind, What};
use crate::inventory::Around;
use crate::say;

/// Most addresses of the hub.
const MAX_HUBS: usize = 16;
/// The longest something may be in force. The hub asks for less.
pub(super) const MAX_SECONDS: u64 = 31 * 24 * 3600;
pub(super) const NANOS: i64 = 1_000_000_000;

/// Who the hub is and what its host allows.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// What may be done.
    pub allowed: Allowed,
    /// Where the hub is, as `https://host:port`.
    pub hub: String,
}

impl Rules {
    /// Whether the hub is known by a name, for which somebody has to be asked.
    pub(super) fn hub_is_named(&self) -> bool {
        host_of(&self.hub).is_some_and(|(h, _)| h.parse::<IpAddr>().is_err())
    }
}

/// How a system does what is asked for.
pub trait Host {
    /// What is missing to do something of `kind`.
    fn lacks(&self, kind: Kind) -> Option<&'static str>;

    /// Who is around this host.
    fn around(&self) -> Around;

    /// Has the system drop what `all` says at `now`, and nothing more.
    ///
    /// # Errors
    /// If it does not, in words.
    fn wall(&self, all: &[Stand], rules: &Rules, now: i64) -> Result<(), String>;

    /// Ends the process `pid` if it is called `name` and began at `started`.
    ///
    /// # Errors
    /// If it is another one, may not be ended or does not end, in words.
    fn stop(&self, pid: u32, started: i64, name: &str) -> Result<(), String>;

    /// Whether the account `name` may be locked. Gives what this host calls it,
    /// and how it is now, in one word.
    ///
    /// # Errors
    /// If it may not, in words.
    fn may_lock(&self, name: &str) -> Result<(String, String), String>;

    /// Locks the account `name` and puts out who is signed in to it.
    ///
    /// # Errors
    /// If that fails, in words.
    fn lock(&self, name: &str) -> Result<(), String>;

    /// Has the account `name` be as it `was`, unless it was changed since.
    ///
    /// # Errors
    /// If that fails, in words.
    fn open(&self, name: &str, was: &str) -> Result<(), String>;
}

/// What acts on a host.
pub struct Helper<H> {
    /// Where it remembers what it did.
    dir: PathBuf,
    rules: Rules,
    host: H,
}

impl<H> fmt::Debug for Helper<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Helper")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// The name of the host in `url`, and the port.
pub(super) fn host_of(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let usual = if scheme == "https" { 443 } else { 80 };
    let (name, port) = match host.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?,
        None => host.split_at(host.find(':').unwrap_or(host.len())),
    };
    let port = match port.strip_prefix(':') {
        Some(p) => p.parse().ok()?,
        None => usual,
    };
    Some((name.to_owned(), port))
}

impl<H: Host> Helper<H> {
    /// One for `host` that remembers what it did in `dir`.
    pub fn new(host: H, dir: &Path, rules: Rules) -> Helper<H> {
        Helper {
            dir: dir.to_owned(),
            rules,
            host,
        }
    }

    /// Does what `ask` is for, and says how things are after that.
    pub fn answer(&self, ask: &Ask, now: i64) -> Answer {
        let mut answer = Answer::default();
        for kind in &self.rules.allowed.kinds {
            match self.host.lacks(*kind) {
                None => answer.able.push(*kind),
                Some(what) if answer.lacks.is_empty() => {
                    answer.lacks = format!("{} needs {what}", kind.word());
                }
                Some(what) => {
                    answer.lacks += &format!(", {} needs {what}", kind.word());
                }
            }
        }
        let problem = Standing::open(&self.dir)
            .map_err(|e| format!("cannot read what was done before: {e}"))
            .and_then(|mut all| {
                // What was asked for does not wait for what went wrong before.
                if let Err(e) = self.tidy(&mut all, now) {
                    say!("what was done before is not as it should be: {e}");
                }
                let done = match ask {
                    Ask::Look => Ok(()),
                    Ask::End(id) => self.end(&mut all, *id, now),
                    Ask::Do { id, seconds, what } => {
                        self.begin(&mut all, *id, *seconds, what, &answer.able, now)
                    }
                };
                for s in all.list() {
                    let left = s.until.saturating_sub(now).max(0) / NANOS;
                    let left = u64::try_from(left).unwrap_or(0);
                    match s.way {
                        Way::Stopped => answer.did.push(s.id),
                        _ => answer.stands.push((s.id, left)),
                    }
                }
                done
            });
        answer.problem = problem.err();
        if let (Some(why), Ask::Do { what, .. }) = (&answer.problem, ask) {
            say!("not done: {what}: {why}");
        }
        answer
    }

    /// What is in force, in words, for a person.
    ///
    /// # Errors
    /// If nobody knows.
    pub fn list(&self, now: i64) -> io::Result<String> {
        const NOTHING: &str = "nothing is blocked, locked or cut off\n";
        // The folder comes with the first thing the hub asks for.
        if !self.dir.try_exists()? {
            return Ok(NOTHING.into());
        }
        let all = Standing::open(&self.dir)?;
        let lines = all.list().iter().filter(|s| s.until > now);
        let lines = lines.filter_map(|s| {
            let minutes = ((s.until - now) / NANOS + 59) / 60;
            Some(format!("{}, for {minutes} minutes more\n", s.way.say()?))
        });
        let text: String = lines.collect();
        Ok(if text.is_empty() {
            NOTHING.into()
        } else {
            text
        })
    }

    /// Undoes all that is in force.
    ///
    /// # Errors
    /// If some of it could not be undone.
    pub fn undo(&self) -> io::Result<()> {
        if !self.dir.try_exists()? {
            return Ok(());
        }
        let mut all = Standing::open(&self.dir)?;
        let gone = all.take(|_| true);
        let opened = self.release(&all, &gone);
        let wall = match self.host.lacks(Kind::Block) {
            None => self.host.wall(&[], &self.rules, 0),
            Some(_) => Ok(()),
        };
        opened.and(wall).map_err(io::Error::other)?;
        all.save()
    }

    /// Forgets what is over, and puts back what should be in force and may
    /// not be: the host was started again, or somebody emptied its firewall.
    fn tidy(&self, all: &mut Standing, now: i64) -> Result<(), String> {
        let over = all.take(|s| s.until <= now);
        let opened = self.release(all, &over);
        let wall = all.list().iter().chain(&over).any(|s| s.way.is_wall());
        if opened.is_err() {
            // To be tried again the next time.
            for s in over.into_iter().filter(|s| !s.way.is_wall()) {
                all.add(s);
            }
            all.save().map_err(unsaved)?;
        } else if !over.is_empty() {
            all.save().map_err(unsaved)?;
        }
        let built = if wall { self.build(all, now) } else { Ok(()) };
        opened.and(built)
    }

    /// Has the kernel drop what `all` says, and nothing more.
    fn build(&self, all: &Standing, now: i64) -> Result<(), String> {
        self.host.wall(all.list(), &self.rules, now)
    }

    /// Opens the accounts that were locked by what is in `gone` and by
    /// nothing in `all`.
    fn release(&self, all: &Standing, gone: &[Stand]) -> Result<(), String> {
        let mut result = Ok(());
        for s in gone {
            let Way::Locked { name, was } = &s.way else {
                continue;
            };
            let locked = |o: &Stand| matches!(&o.way, Way::Locked { name: n, .. } if n == name);
            if all.list().iter().any(locked) {
                continue;
            }
            match self.host.open(name, was) {
                Ok(()) => say!("the account {name} can sign in again"),
                Err(e) => result = Err(e),
            }
        }
        result
    }

    fn end(&self, all: &mut Standing, id: u64, now: i64) -> Result<(), String> {
        let gone = all.take(|s| s.id == id && s.way != Way::Stopped);
        let Some(s) = gone.first() else {
            return Ok(());
        };
        if s.way.is_wall() {
            self.build(all, now)?;
        }
        self.release(all, &gone)?;
        all.save().map_err(unsaved)?;
        say!(
            "undone before its time: {}",
            s.way.say().unwrap_or_default()
        );
        Ok(())
    }

    fn begin(
        &self,
        all: &mut Standing,
        id: u64,
        seconds: u64,
        what: &What,
        able: &[Kind],
        now: i64,
    ) -> Result<(), String> {
        // The agent did not hear that it was done.
        if all.list().iter().any(|s| s.id == id) {
            return Ok(());
        }
        let kind = what.kind();
        if !self.rules.allowed.kinds.contains(&kind) {
            return Err(format!(
                "this host does not allow it: {:?} is not in WARDEON_AGENT_RESPOND",
                kind.word()
            ));
        }
        if !able.contains(&kind) {
            return Err(self.host.lacks(kind).unwrap_or("something").to_owned() + " is missing");
        }
        let lasting = kind != Kind::Stop;
        if lasting && !(1..=MAX_SECONDS).contains(&seconds) {
            return Err("it has to have an end, in 31 days at the latest".into());
        }
        if all.is_full() {
            return Err("too much is in force on this host already; undo some of it".into());
        }
        let way = match what {
            What::Block(ip) => {
                let (around, hub) = (self.host.around(), self.hub());
                may_block(*ip, &self.rules.allowed, &around, &hub)?;
                Way::Blocked(*ip)
            }
            What::Isolate => {
                let hub = self.hub();
                if hub.is_empty() {
                    return Err(
                        "the address of the hub is not known, so nobody could undo it".into(),
                    );
                }
                let own = self.host.around().own;
                if hub
                    .iter()
                    .any(|(ip, _)| ip.is_loopback() || own.contains(ip))
                {
                    return Err("the hub is on this host: nobody could reach it any more".into());
                }
                Way::Alone(hub)
            }
            What::Stop { pid, started, name } => {
                self.host.stop(*pid, *started, name)?;
                say!("stopped the process {pid}, {name}");
                Way::Stopped
            }
            What::Lock(name) => {
                let (name, was) = self.host.may_lock(name)?;
                let locked = all.list().iter().find_map(|s| match &s.way {
                    Way::Locked { name: n, was } if *n == name => Some(was.clone()),
                    _ => None,
                });
                Way::Locked {
                    name,
                    was: locked.unwrap_or(was),
                }
            }
        };
        // Written down first: what is done and nobody knows of would stay.
        let seconds = if lasting { seconds } else { standing::KNOWN };
        let seconds = i64::try_from(seconds).unwrap_or(0);
        let until = now.saturating_add(seconds.saturating_mul(NANOS));
        let this = way.clone();
        all.add(Stand { id, until, way });
        let saved = all.save().map_err(unsaved);
        let done = saved.and_then(|()| match &this {
            Way::Blocked(_) | Way::Alone(_) => self.build(all, now),
            Way::Locked { name, .. } => self.host.lock(name),
            Way::Stopped => Ok(()),
        });
        if let Err(why) = done {
            let gone = all.take(|s| s.id == id);
            // As far as it came.
            if kind == Kind::Lock {
                let _ = self.release(all, &gone);
            } else if lasting {
                let _ = self.build(all, now);
            }
            all.save().map_err(unsaved)?;
            return Err(why);
        }
        if lasting {
            say!("done, for {seconds} seconds: {what}");
        }
        Ok(())
    }

    /// Where the hub is; nothing if nobody can say.
    fn hub(&self) -> Vec<(IpAddr, u16)> {
        let Some((name, port)) = host_of(&self.rules.hub) else {
            return Vec::new();
        };
        let found = (name.as_str(), port).to_socket_addrs();
        let mut all: Vec<_> = found
            .into_iter()
            .flatten()
            .map(|a| (a.ip().to_canonical(), port))
            .take(MAX_HUBS)
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    }
}

fn unsaved(e: io::Error) -> String {
    format!("cannot write down what was done: {e}")
}

/// Whether nothing is lost when `ip` is blocked.
///
/// # Errors
/// If so much is that it is refused, in words.
fn may_block(
    ip: IpAddr,
    allowed: &Allowed,
    around: &Around,
    hub: &[(IpAddr, u16)],
) -> Result<(), String> {
    let why = if ip.is_loopback() || ip.is_unspecified() {
        "is this host itself"
    } else if ip.is_multicast() || ip == IpAddr::from([255; 4]) {
        "is no single host"
    } else if around.own.contains(&ip) {
        "is an address of this host"
    } else if around.gateways.contains(&ip) {
        "is where this host sends what is for others"
    } else if around.resolvers.contains(&ip) {
        "is whom this host asks for names"
    } else if hub.iter().any(|(h, _)| *h == ip) {
        "is the hub"
    } else if allowed.keep.iter().any(|n| n.has(ip)) {
        "is never to be blocked, says WARDEON_AGENT_RESPOND_KEEP"
    } else {
        return Ok(());
    };
    Err(format!("{ip} {why}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::*;

    /// A host that finds accounts by any capitals, as Windows does, and how
    /// each of its accounts is.
    #[derive(Clone, Default)]
    struct Plain(Rc<RefCell<BTreeMap<String, &'static str>>>);

    impl Host for Plain {
        fn lacks(&self, _: Kind) -> Option<&'static str> {
            None
        }

        fn around(&self) -> Around {
            Around::default()
        }

        fn wall(&self, _: &[Stand], _: &Rules, _: i64) -> Result<(), String> {
            Ok(())
        }

        fn stop(&self, _: u32, _: i64, _: &str) -> Result<(), String> {
            Ok(())
        }

        fn may_lock(&self, name: &str) -> Result<(String, String), String> {
            let all = self.0.borrow();
            let found = all.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
            let (name, is) = found.ok_or("none")?;
            Ok((name.clone(), (*is).to_owned()))
        }

        fn lock(&self, name: &str) -> Result<(), String> {
            *self.0.borrow_mut().get_mut(name).ok_or("none")? = "off";
            Ok(())
        }

        fn open(&self, name: &str, was: &str) -> Result<(), String> {
            if was == "on" {
                *self.0.borrow_mut().get_mut(name).ok_or("none")? = "on";
            }
            Ok(())
        }
    }

    #[test]
    fn an_account_is_locked_until_the_last_who_wants_that_by_whatever_name() {
        let dir = std::env::temp_dir().join(format!("wardeon-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = Plain::default();
        host.0.borrow_mut().insert("Ann Lee".into(), "on");
        let allowed = Allowed {
            kinds: vec![Kind::Lock],
            ..Allowed::default()
        };
        let hub = String::new();
        let helper = Helper::new(host.clone(), &dir, Rules { allowed, hub });
        let lock = |id, seconds, name: &str, now| {
            let what = What::Lock(name.into());
            let answer = helper.answer(&Ask::Do { id, seconds, what }, now);
            assert_eq!(answer.problem, None);
        };
        let is = || host.0.borrow().get("Ann Lee").copied();
        lock(1, 10, "ann lee", 1);
        lock(2, 20, "ANN LEE", 1);
        assert_eq!(is(), Some("off"));
        let text = helper.list(1).unwrap();
        assert!(text.contains("sign in as Ann Lee, for"), "{text}");
        // The first is over, and the second is not.
        let answer = helper.answer(&Ask::Look, 11 * NANOS);
        assert_eq!(answer.stands.len(), 1);
        assert_eq!(is(), Some("off"));
        helper.answer(&Ask::Look, 21 * NANOS);
        assert_eq!(is(), Some("on"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
