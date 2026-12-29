// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Keeping the hub and its agents up to date (ADR 0012).
//!
//! One task looks once a day whether a release is out, and tells. The rest is
//! up to an administrator, or to the setting that says to go on alone. The
//! hub cannot change its own program. It fetches the package, checks it and
//! leaves it for a service that runs as root, which checks it again; what came
//! of it, the hub reads when it is started, which may be the old one.
//!
//! Agents get their package from the hub, for many can reach nobody else. The
//! hub cannot make them take one that was not signed.

mod fetch;
mod keeper;
mod kept;
pub mod rollout;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use kinetio::sync::mpsc;
use wardeon_update::{Keys, Report, Signed, Version};

use crate::config::Settings;
use crate::proto::wardeon::v1::UpdateStage;
use keeper::Ask;
pub use keeper::{Keeper, by_hand, of_agent};
use rollout::{Rollout, Told};

/// The packages the hub has for agents, below its folder.
const PACKAGES: &str = "agent-packages";
/// What the hub's own package is called.
pub const HUB: &str = "wardeon-hub";
/// What those of agents begin with.
pub const AGENT: &str = "wardeon-agent";

/// Whether the hub looks for releases by itself, and what it does then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// It never looks.
    Off,
    /// It says that one is out.
    Tell,
    /// It installs it, and then the agents'.
    Install,
}

/// What is known, and what is being done.
struct Live {
    stage: UpdateStage,
    latest: Option<Signed>,
    /// When a release was last looked for, in nanoseconds since 1970.
    checked: i64,
    problem: String,
    /// The last update of the hub.
    last: Option<Report>,
    rollout: Rollout,
    /// What agents get, once it is here.
    packages: Option<Signed>,
}

/// What the console sees of `Live`.
pub struct View {
    pub stage: UpdateStage,
    pub latest: Option<Version>,
    pub checked: i64,
    pub problem: String,
    pub last: Option<Report>,
    pub going: bool,
    pub stopped: String,
    pub under_way: usize,
    pub failed: Vec<(String, String)>,
}

/// The hub's updates: one for all that ask.
pub struct Updates {
    mode: Mode,
    /// Where releases are published.
    from: String,
    /// Where the service looks that installs them, if there is one.
    dir: Option<PathBuf>,
    /// Where it says what came of it.
    report: PathBuf,
    data: PathBuf,
    /// This hub's version.
    own: Version,
    keys: Keys,
    live: Mutex<Live>,
    /// Whether any agent is asked or was: looked at for every batch.
    asking: AtomicBool,
    tell: mpsc::Sender<Ask>,
}

impl Updates {
    /// The updates that `settings` ask for, and the end of the task's queue.
    pub fn new(settings: &Settings, keys: Keys) -> (Arc<Updates>, mpsc::Receiver<Ask>) {
        // Those who ask are people with a button.
        let (tell, asked) = mpsc::channel(4);
        // A build of any other version updates to nothing.
        let own = Version::parse(wardeon_core::VERSION).unwrap_or(Version::MAX);
        let updates = Updates {
            mode: settings.updates,
            from: settings.updates_from.clone(),
            dir: settings.update_dir.clone(),
            report: settings.update_report.clone(),
            data: settings.data.clone(),
            own,
            keys,
            live: Mutex::new(Live {
                stage: UpdateStage::Idle,
                latest: None,
                checked: 0,
                problem: String::new(),
                last: None,
                rollout: Rollout::new(own),
                packages: None,
            }),
            asking: AtomicBool::new(false),
            tell,
        };
        (Arc::new(updates), asked)
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn own(&self) -> Version {
        self.own
    }

    /// Why this hub cannot tell a release from something else, if it cannot.
    fn blind(&self) -> Option<&'static str> {
        self.keys
            .is_empty()
            .then_some("this build knows no key that signs releases")
    }

    /// Why this hub cannot update itself, if it cannot.
    pub fn cannot(&self) -> Option<&'static str> {
        let by_hand = "it was not installed from a package; update it the way it was installed";
        self.blind()
            .or_else(|| self.dir.is_none().then_some(by_hand))
    }

    /// What there is to see, and what there is to tell of agents that did not
    /// come back.
    pub fn view(&self) -> (View, Vec<Told>) {
        let mut live = self.live();
        let told = live.rollout.expire(Instant::now());
        let failed = live.rollout.failed().iter();
        let view = View {
            stage: live.stage,
            latest: live.latest.as_ref().map(|l| l.release.version),
            checked: live.checked,
            problem: live.problem.clone(),
            last: live.last.clone(),
            going: live.rollout.is_going(),
            stopped: live.rollout.stopped().unwrap_or_default().to_owned(),
            under_way: live.rollout.under_way(),
            failed: failed.map(|(n, w)| (n.clone(), w.clone())).collect(),
        };
        (view, told)
    }

    fn ask(&self, what: Ask) -> Result<(), String> {
        let full = |_| "the hub is busy with what was asked before".to_owned();
        self.tell.try_send(what).map_err(full)
    }

    /// Has a release looked for.
    ///
    /// # Errors
    /// If this hub would not know one, or something else is being done.
    pub fn check(&self) -> Result<(), String> {
        if let Some(why) = self.blind() {
            return Err(why.into());
        }
        self.begin(UpdateStage::Checking, Ask::Check)
    }

    /// Has `version` installed, and then the agents' if `agents` says so.
    ///
    /// # Errors
    /// If this hub cannot, or it is not what is out.
    pub fn install(&self, version: &str, agents: bool) -> Result<(), String> {
        if let Some(why) = self.cannot() {
            return Err(why.into());
        }
        match self.live().latest.as_ref().map(|l| &l.release) {
            Some(r) if r.version.to_string() == version => r.follows(self.own)?,
            _ => return Err("this is not the release that is out now; look again".into()),
        }
        self.begin(UpdateStage::Fetching, Ask::Install { agents })
    }

    fn begin(&self, stage: UpdateStage, ask: Ask) -> Result<(), String> {
        let mut live = self.live();
        if live.stage != UpdateStage::Idle {
            return Err("the hub is at it already".into());
        }
        self.ask(ask)?;
        live.stage = stage;
        live.problem.clear();
        Ok(())
    }

    /// Has the agents asked, or asked again after it stopped.
    ///
    /// # Errors
    /// If this hub would not know a release.
    pub fn update_agents(&self) -> Result<(), String> {
        if let Some(why) = self.blind() {
            return Err(why.into());
        }
        self.ask(Ask::Agents)
    }

    /// Has no further agent asked.
    ///
    /// # Errors
    /// If the task is busy.
    pub fn stop_agents(&self) -> Result<(), String> {
        self.ask(Ask::StopAgents)
    }

    /// The agent `name` called, as `client`. Says whether to ask it to
    /// update, and what there is to tell. Costs nothing while no agent is
    /// asked.
    pub fn called(&self, name: &str, client: &str) -> (bool, Vec<Told>) {
        if !self.asking.load(Relaxed) {
            return (false, Vec::new());
        }
        let mut live = self.live();
        let now = Instant::now();
        let mut told = live.rollout.expire(now);
        let (ask, more) = live.rollout.called(name, client, now);
        told.extend(more);
        (ask, told)
    }

    /// What the agent `name` gets, which says how its last attempt went.
    pub fn offer(&self, name: &str, attempt: u64, problem: &str) -> (Option<Offer>, Option<Told>) {
        let mut live = self.live();
        let told = (!problem.is_empty())
            .then(|| live.rollout.fail(name, attempt, problem))
            .flatten();
        let asked = live.rollout.is_asked(name);
        let offer = live.packages.as_ref().filter(|_| asked).map(|p| Offer {
            attempt: live.rollout.attempt(),
            release: p.text.clone(),
            signature: p.signature.clone(),
        });
        (offer, told)
    }

    /// Where `file` is, if it is one that the agent `name` was asked to
    /// fetch.
    pub fn package(&self, name: &str, file: &str) -> Option<PathBuf> {
        let live = self.live();
        let files = &live.packages.as_ref()?.release.files;
        let known = file.starts_with(AGENT) && files.iter().any(|f| f.name == file);
        (known && live.rollout.is_asked(name)).then(|| packages(&self.data).join(file))
    }
}

/// What an agent is given.
pub struct Offer {
    pub attempt: u64,
    pub release: Vec<u8>,
    pub signature: Vec<u8>,
}

fn packages(data: &Path) -> PathBuf {
    data.join(PACKAGES)
}
