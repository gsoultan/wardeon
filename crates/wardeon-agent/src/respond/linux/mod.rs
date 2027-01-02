// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The helper: what acts on a host with Linux, as root.
//!
//! systemd starts one for each request and connects it with the agent. It
//! lives for a moment, so nothing that runs all the time has these rights.
//!
//! What is in force is in a file that only root can change, for a block is
//! gone when the host starts again and has to be put back. A block and a cut
//! end by themselves in the kernel, whatever happens to Wardeon. The end of a
//! lock is noticed the next time a helper runs; the agent sees to that.

mod account;
mod process;
mod standing;
#[cfg(test)]
mod tests;
mod tools;
mod wall;

use std::io::{self, BufRead as _, Read as _, Write as _};
use std::net::{IpAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};

use super::{Allowed, Answer, Ask, Kind, MAX_LINE_BYTES, What};
use crate::say;
use standing::{Stand, Standing, Way};
pub use tools::{System, Tools};

/// The longest something may be in force. The hub asks for less.
const MAX_SECONDS: u64 = 31 * 24 * 3600;
const NANOS: i64 = 1_000_000_000;

/// Who the hub is and what its host allows.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// What may be done.
    pub allowed: Allowed,
    /// Where the hub is, as `https://host:port`.
    pub hub: String,
}

/// What acts on a host.
pub struct Helper<T> {
    /// Where its files are.
    root: PathBuf,
    /// Where it remembers what it did.
    dir: PathBuf,
    rules: Rules,
    tools: T,
}

/// Whoever it is on the other end of the line that began this program.
///
/// # Errors
/// If nothing can be read or written there.
pub fn serve<T: Tools>(helper: &Helper<T>, now: i64) -> io::Result<()> {
    let mut line = String::new();
    let most = u64::try_from(MAX_LINE_BYTES).unwrap_or(0);
    io::stdin().lock().take(most).read_line(&mut line)?;
    let answer = match line.strip_suffix('\n').and_then(Ask::parse) {
        Some(ask) => helper.answer(&ask, now),
        None => Answer {
            problem: Some("this is nothing the helper knows".into()),
            ..Answer::default()
        },
    };
    io::stdout().lock().write_all(answer.to_string().as_bytes())
}

/// The name of the host in `url`, and the port.
fn host_of(url: &str) -> Option<(String, u16)> {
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

impl<T: Tools> Helper<T> {
    /// One for the host whose files are below `root`, that remembers what it
    /// did in `dir`.
    pub fn new(root: &Path, dir: &Path, rules: Rules, tools: T) -> Helper<T> {
        Helper {
            root: root.to_owned(),
            dir: dir.to_owned(),
            rules,
            tools,
        }
    }

    /// Does what `ask` is for, and says how things are after that.
    pub fn answer(&self, ask: &Ask, now: i64) -> Answer {
        let mut answer = Answer::default();
        for kind in &self.rules.allowed.kinds {
            match self.tools.lacks(*kind) {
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
        let wall = match self.tools.lacks(Kind::Block) {
            None => self.tools.wall(wall::NONE),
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
        let around = crate::inventory::around(&self.root);
        self.tools
            .wall(&wall::script(all.list(), &self.rules, &around, now))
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
            match account::open(&self.root, &self.tools, name, was) {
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
            return Err(self.tools.lacks(kind).unwrap_or("something").to_owned() + " is missing");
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
                let around = crate::inventory::around(&self.root);
                let hub = self.hub();
                wall::may_block(*ip, &self.rules.allowed, &around, &hub)?;
                Way::Blocked(*ip)
            }
            What::Isolate => {
                let hub = self.hub();
                if hub.is_empty() {
                    return Err(
                        "the address of the hub is not known, so nobody could undo it".into(),
                    );
                }
                if hub.iter().any(|(ip, _)| ip.is_loopback()) {
                    return Err("the hub is on this host: nobody could reach it any more".into());
                }
                Way::Alone(hub)
            }
            What::Stop { pid, started, name } => {
                process::stop(&self.root, &self.tools, *pid, *started, name)?;
                say!("stopped the process {pid}, {name}");
                Way::Stopped
            }
            What::Lock(name) => {
                let locked = all.list().iter().find_map(|s| match &s.way {
                    Way::Locked { name: n, was } if n == name => Some(was.clone()),
                    _ => None,
                });
                let was = account::may_lock(&self.root, name)?;
                Way::Locked {
                    name: name.clone(),
                    was: locked.unwrap_or(was),
                }
            }
        };
        // Written down first: what is done and nobody knows of would stay.
        let seconds = if lasting { seconds } else { standing::KNOWN };
        let seconds = i64::try_from(seconds).unwrap_or(0);
        let until = now.saturating_add(seconds.saturating_mul(NANOS));
        all.add(Stand { id, until, way });
        let saved = all.save().map_err(unsaved);
        let done = saved.and_then(|()| match what {
            What::Block(_) | What::Isolate => self.build(all, now),
            What::Lock(name) => account::lock(&self.tools, name),
            What::Stop { .. } => Ok(()),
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
            .take(wall::MAX_HUBS)
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    }
}

fn unsaved(e: io::Error) -> String {
    format!("cannot write down what was done: {e}")
}
