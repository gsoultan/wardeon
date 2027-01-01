// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task behind the hub's updates. Everything that takes time happens
//! here, one thing after another, and on a thread that may wait.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;
use wardeon_core::{Event, Limits, Severity, ecs, source};
use wardeon_update::{File, Keys, Outcome, Report, Signed, Version, arch, ask, command, empty};

use super::fetch::{self, Problem};
use super::kept::{Agents, Kept};
use super::rollout::Told;
use super::{AGENT, HUB, Mode, Updates, packages};
use crate::config::Settings;
use crate::ingest::Ingest;
use crate::proto::wardeon::v1::UpdateStage;
use crate::{secret, state};

/// How often a release is looked for, and how soon after the start: some
/// minutes, not the same for every hub.
const EVERY: Duration = Duration::from_secs(24 * 3600);
const SOON: Duration = Duration::from_secs(120);
const SPREAD_SECS: u64 = 600;
/// How often to look for what came of an update, and for how long.
const LOOK: Duration = Duration::from_secs(1);
const TAKES: Duration = Duration::from_secs(20 * 60);

/// What somebody asks the task for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Check,
    Install { agents: bool },
    Agents,
    StopAgents,
}

enum Wake {
    Asked(Ask),
    Time,
    Stop,
}

/// An update of the hub that the service was asked for.
struct Asked {
    at: Instant,
    /// The same in nanoseconds since 1970.
    time: i64,
}

/// The task.
pub struct Keeper {
    updates: Arc<Updates>,
    asked: mpsc::Receiver<Ask>,
    ingest: Ingest,
    kept: Kept,
    installing: Option<Asked>,
    /// What was told last of a release that is none.
    alarmed: Option<String>,
}

impl Keeper {
    pub fn new(updates: Arc<Updates>, asked: mpsc::Receiver<Ask>, ingest: Ingest) -> Keeper {
        Keeper {
            kept: Kept::read(&updates.data),
            updates,
            asked,
            ingest,
            installing: None,
            alarmed: None,
        }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        self.reported().await;
        if self.kept.asked != 0 {
            // The service starts the hub before it can say how that went.
            self.updates.live().stage = UpdateStage::Installing;
            let (at, time) = (Instant::now(), self.kept.asked);
            self.installing = Some(Asked { at, time });
        }
        self.resume().await;
        let looks = self.updates.mode != Mode::Off && self.updates.blind().is_none();
        let mut next = looks.then(|| Instant::now() + first());
        loop {
            let look = self.installing.as_ref().map(|_| Instant::now() + LOOK);
            match self.wait(look.or(next)).await {
                Wake::Stop => return,
                Wake::Asked(what) => self.answer(what).await,
                Wake::Time if look.is_some() => self.installed().await,
                Wake::Time => {
                    // Somebody may have run the service.
                    self.reported().await;
                    self.check().await;
                    next = Some(Instant::now() + EVERY);
                }
            }
        }
    }

    async fn wait(&mut self, until: Option<Instant>) -> Wake {
        let asked = |a: Option<Ask>| a.map_or(Wake::Stop, Wake::Asked);
        let Some(until) = until else {
            return asked(self.asked.recv().await);
        };
        let left = until.saturating_duration_since(Instant::now());
        kinetio::time::timeout(left, self.asked.recv())
            .await
            .map_or(Wake::Time, asked)
    }

    async fn answer(&mut self, what: Ask) {
        match what {
            Ask::Check => self.check().await,
            // The one before is not over.
            Ask::Install { .. } if self.installing.is_some() => {}
            Ask::Install { agents } => self.install(agents).await,
            Ask::Agents => {
                self.keep_agents(attempt()).await;
                self.resume().await;
            }
            Ask::StopAgents => {
                self.keep_agents(0).await;
                self.updates
                    .live()
                    .rollout
                    .stop("an administrator stopped it");
            }
        }
    }

    /// Looks for a release, and tells or installs it.
    async fn check(&mut self) {
        let u = Arc::clone(&self.updates);
        u.live().stage = UpdateStage::Checking;
        let found = kinetio::spawn_blocking(move || fetch::latest(&u.from, &u.keys)).await;
        let own = self.updates.own;
        let newer = {
            let mut live = self.updates.live();
            live.stage = UpdateStage::Idle;
            live.checked = state::now();
            live.problem = found.as_ref().err().map(Problem::words).unwrap_or_default();
            if let Ok(signed) = &found {
                live.latest = Some(signed.clone());
            }
            let newer = found.as_ref().ok().map(|s| s.release.version);
            newer.filter(|v| *v > own)
        };
        if let Err(Problem::False(why)) = &found {
            self.alarm(why).await;
        }
        let tried = {
            let live = self.updates.live();
            // One that did not work here is for somebody to look at.
            let failed = live.last.as_ref().filter(|r| r.outcome != Outcome::Done);
            failed.and_then(|r| r.to)
        };
        let alone = self.updates.mode == Mode::Install && self.updates.cannot().is_none();
        let installs = alone && newer.is_some() && newer != tried;
        if let Some(v) = newer
            && self.kept.told != newer
            && !installs
        {
            let text = format!("Wardeon {v} is out, and this hub is {own}");
            self.note(Severity::Info, "update-available", &text, None)
                .await;
            self.kept.told = Some(v);
            self.keep().await;
        }
        if installs {
            let v = newer.map(|v| v.to_string()).unwrap_or_default();
            // The task itself takes it from its queue next.
            if let Err(e) = self.updates.install(&v, true) {
                self.updates.live().problem = e;
            }
        } else if found.is_ok() {
            // What the agents wait for may be here now.
            self.resume().await;
        }
    }

    /// Fetches the hub's package and asks for it to be installed.
    async fn install(&mut self, agents: bool) {
        let latest = self.updates.live().latest.clone();
        let Some(signed) = latest else {
            return self.failed("there is no release to install".into());
        };
        self.updates.live().stage = UpdateStage::Fetching;
        let version = signed.release.version;
        if agents {
            // Read by the hub that this one is replaced with.
            self.kept.agents = Some(Agents {
                to: version,
                attempt: attempt(),
            });
        }
        // Before it is asked: this hub may be gone right after.
        let time = state::now();
        self.kept.asked = time;
        self.keep().await;
        let u = Arc::clone(&self.updates);
        let done = kinetio::spawn_blocking(move || hand_over(&u, &signed)).await;
        match done {
            Ok(()) => {
                self.updates.live().stage = UpdateStage::Installing;
                let at = Instant::now();
                self.installing = Some(Asked { at, time });
            }
            Err(p) => {
                if let Problem::False(why) = &p {
                    self.alarm(why).await;
                }
                self.kept.asked = 0;
                self.keep().await;
                self.failed(p.words());
            }
        }
    }

    /// Looks for what came of the update that was asked for, by this hub or
    /// by the one it replaced.
    async fn installed(&mut self) {
        let Some(asked) = &self.installing else {
            return;
        };
        let said = Report::read(&self.updates.report).filter(|r| r.at >= asked.time);
        if said.is_none() && asked.at.elapsed() < TAKES {
            return;
        }
        self.installing = None;
        match said {
            Some(r) => {
                self.reported().await;
                if r.outcome == Outcome::Done {
                    self.updates.live().stage = UpdateStage::Idle;
                } else {
                    self.failed(r.why);
                }
            }
            None => {
                self.kept.asked = 0;
                self.keep().await;
                let why = "the service that installs updates did not answer; see systemctl \
                           status wardeon-hub-update";
                self.failed(why.to_owned());
            }
        }
    }

    fn failed(&self, why: String) {
        eprintln!("wardeon-hub: not updated: {why}");
        let mut live = self.updates.live();
        (live.stage, live.problem) = (UpdateStage::Idle, why);
    }

    /// Takes up what came of the last update, and tells it once.
    async fn reported(&mut self) {
        let Some(r) = Report::read(&self.updates.report) else {
            return;
        };
        let at = r.at;
        self.updates.live().last = Some(r.clone());
        if at <= self.kept.reported {
            return;
        }
        let v = |v: Option<_>| v.map_or_else(|| "another version".to_owned(), of_version);
        let (from, to, why) = (v(r.from), v(r.to), r.why.as_str());
        let (severity, action, text) = match r.outcome {
            Outcome::Done => (
                Severity::Info,
                "hub-updated",
                format!("The hub was updated from {from} to {to}"),
            ),
            Outcome::Undone => (
                Severity::High,
                "update-undone",
                format!("The update of the hub to {to} was undone, and it is {from} again: {why}"),
            ),
            Outcome::Refused => (
                Severity::High,
                "update-refused",
                format!("The hub was not updated: {why}"),
            ),
            Outcome::Broken => (
                Severity::High,
                "update-undone",
                format!("The update of the hub to {to} failed and could not be undone: {why}"),
            ),
        };
        if self.note(severity, action, &text, None).await {
            self.kept.reported = at;
            if at >= self.kept.asked {
                self.kept.asked = 0;
            }
            self.keep().await;
        }
    }

    /// Has the agents asked, if they are to follow to this hub's version and
    /// are not yet.
    async fn resume(&mut self) {
        let own = self.updates.own;
        let ours = self.kept.agents.filter(|a| a.to == own);
        if ours.is_none() && self.updates.mode == Mode::Install && self.updates.blind().is_none() {
            self.keep_agents(attempt()).await;
        }
        let ours = self.kept.agents.filter(|a| a.to == own && a.attempt != 0);
        let Some(agents) = ours else {
            return;
        };
        if self.updates.live().rollout.attempt() == agents.attempt {
            return;
        }
        let u = Arc::clone(&self.updates);
        match kinetio::spawn_blocking(move || agent_packages(&u)).await {
            Ok(signed) => {
                let mut live = self.updates.live();
                live.packages = Some(signed);
                live.rollout.go(agents.attempt);
                self.updates.asking.store(true, Relaxed);
            }
            Err(p) => {
                if let Problem::False(why) = &p {
                    self.alarm(why).await;
                }
                let mut live = self.updates.live();
                live.rollout.stop(&p.words());
            }
        }
    }

    async fn keep_agents(&mut self, attempt: u64) {
        self.kept.agents = Some(Agents {
            to: self.updates.own,
            attempt,
        });
        self.keep().await;
    }

    async fn keep(&self) {
        let (kept, dir) = (self.kept, self.updates.data.clone());
        if let Err(e) = kinetio::spawn_blocking(move || kept.write(&dir)).await {
            eprintln!("wardeon-hub: cannot remember what was updated: {e}");
        }
    }

    /// Somebody publishes, or passes on, what is no release. Said once for as
    /// long as it is the same.
    async fn alarm(&mut self, why: &str) {
        if self.alarmed.as_deref() == Some(why) {
            return;
        }
        self.alarmed = Some(why.to_owned());
        let from = &self.updates.from;
        let text = format!("What {from} has for a release of Wardeon was refused: {why}");
        self.note(Severity::High, "release-refused", &text, None)
            .await;
    }

    async fn note(
        &self,
        severity: Severity,
        action: &str,
        text: &str,
        agent: Option<&str>,
    ) -> bool {
        self.ingest
            .note(&event(severity, action, text, agent))
            .await
    }
}

fn of_version(v: Version) -> String {
    v.to_string()
}

fn event(severity: Severity, action: &str, text: &str, agent: Option<&str>) -> Event {
    let mut e = Event::new(state::now(), source::HUB, Limits::DEFAULT);
    e.set_severity(severity);
    e.set_message(text);
    e.push_field("event.category", "package");
    e.push_field(ecs::EVENT_ACTION, action);
    if let Some(name) = agent {
        e.push_field(ecs::HOST_NAME, name);
    }
    e
}

/// The event of an agent that has the hub's version now, or could not get
/// it.
pub fn of_agent(t: &Told, to: Version) -> Event {
    let (name, from) = (&t.name, t.from);
    match &t.failed {
        None => {
            let text = format!("The agent {name} was updated from {from} to {to}");
            event(Severity::Info, "agent-updated", &text, Some(name))
        }
        Some(why) => {
            let text = format!("The agent {name} was not updated from {from} to {to}: {why}");
            event(Severity::Medium, "agent-update-failed", &text, Some(name))
        }
    }
}

/// Tells one attempt from another: the time, which only goes on.
fn attempt() -> u64 {
    u64::try_from(state::now()).unwrap_or(1).max(1)
}

fn first() -> Duration {
    // Without a random number, it is just the same for all.
    let n = secret::random::<8>().map_or(0, u64::from_le_bytes);
    SOON + Duration::from_secs(n % SPREAD_SECS)
}

fn disk(e: &io::Error, dir: &Path) -> Problem {
    Problem::Away(format!("{}: {e}", dir.display()))
}

/// Fetches the hub's package of `signed` and leaves it for the service.
fn hand_over(u: &Updates, signed: &Signed) -> Result<(), Problem> {
    let none = || Problem::Away("there is no service that installs updates".into());
    let dir = u.dir.as_deref().ok_or_else(none)?;
    bring(&u.from, signed, dir)?;
    ask(dir).map_err(|e| disk(&e, dir))
}

/// Fetches the hub's package of `signed` into `dir`.
fn bring(from: &str, signed: &Signed, dir: &Path) -> Result<(), Problem> {
    let release = &signed.release;
    let none = || Problem::Away(format!("{} has no package for this host", release.version));
    let file = release.package(HUB, arch()).ok_or_else(none)?;
    let bytes = fetch::file(from, file)?;
    empty(dir)
        .and_then(|()| std::fs::write(dir.join(&file.name), bytes))
        .and_then(|()| signed.write(dir))
        .map_err(|e| disk(&e, dir))
}

/// Installs the release that is out, for somebody with a shell on the host.
///
/// # Errors
/// If there is none, or it was not installed.
pub fn by_hand(settings: &Settings) -> io::Result<String> {
    let (from, report) = (&settings.updates_from, command::report_of(HUB));
    let failed = |p: Problem| io::Error::other(p.words());
    let signed = fetch::latest(from, &Keys::built_in()).map_err(failed)?;
    let (own, out) = (wardeon_core::VERSION, signed.release.version);
    if Version::parse(own).is_some_and(|v| v >= out) {
        return Ok(format!("the newest release is {out}, and this is {own}"));
    }
    let dir = report.with_file_name("fetched");
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    bring(from, &signed, &dir).map_err(failed)?;
    let done = command::apply(HUB, Some(&dir));
    let _ = std::fs::remove_dir_all(&dir);
    done
}

/// The release of this hub's version with every package for agents, from the
/// hub's folder or from where it is published.
fn agent_packages(u: &Updates) -> Result<Signed, Problem> {
    let (dir, own) = (packages(&u.data), u.own);
    let of_agents = |s: &Signed| -> Vec<File> {
        let all = s.release.files.iter();
        // The installer for Windows is for people.
        let wanted = |f: &&File| f.name.starts_with(AGENT) && !f.name.ends_with(".msi");
        all.filter(wanted).cloned().collect()
    };
    let here = Signed::read(&dir, &u.keys).ok().filter(|s| {
        let whole = |f: &File| std::fs::read(dir.join(&f.name)).is_ok_and(|b| f.is(&b));
        s.release.version == own && of_agents(s).iter().all(whole)
    });
    if let Some(signed) = here {
        return Ok(signed);
    }
    let signed = fetch::latest(&u.from, &u.keys)?;
    let out = signed.release.version;
    if out > own {
        let why = format!("{out} is out and this hub is {own}; update the hub first");
        return Err(Problem::Away(why));
    }
    if out < own {
        let why = format!("there is no release of {own} to give them");
        return Err(Problem::Away(why));
    }
    empty(&dir).map_err(|e| disk(&e, &dir))?;
    for file in of_agents(&signed) {
        let bytes = fetch::file(&u.from, &file)?;
        std::fs::write(dir.join(&file.name), bytes).map_err(|e| disk(&e, &dir))?;
    }
    signed.write(&dir).map_err(|e| disk(&e, &dir))?;
    Ok(signed)
}
