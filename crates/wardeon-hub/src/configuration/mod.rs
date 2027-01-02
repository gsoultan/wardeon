// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether each host is set up as it should be (ADR 0023).
//!
//! An agent tells its settings by name, as a part of the inventory, and the
//! checks here say what is right. Nothing of it is stored: a host has a few
//! kilobytes of settings, which are judged when somebody asks. So a new check
//! holds at once for every host, and for one that is turned off too.

mod accepted;
mod check;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use crate::accounts::Failed;
use crate::accounts::HUB;
use crate::inventory::{Inventories, within};
use crate::proto::wardeon::v1::{AcceptedRisk, CheckState, FoundSetting, Inventory};
use crate::state::folder;
use accepted::Accepted;
pub use check::{Check, Outcome};

/// How what people write down is read, for what is written like checks.
pub mod read {
    pub use super::check::{Res, at, several, text};
}
use check::{MAX_CHECKS, Told};

/// The checks Wardeon ships, from `checks/` at the root of the repository.
const BUILT_IN: &[(&str, &str)] = &[
    ("agent.yml", include_str!("../../../../checks/agent.yml")),
    ("linux.yml", include_str!("../../../../checks/linux.yml")),
    (
        "windows.yml",
        include_str!("../../../../checks/windows.yml"),
    ),
];
/// How many of the things that are new an event names.
const MAX_NAMED: usize = 5;

/// The checks, and what somebody decided to live with.
pub struct Configuration {
    checks: Vec<Check>,
    accepted: Accepted,
    inventory: Arc<Inventories>,
}

/// How a host does in one check.
pub struct Result {
    pub host: String,
    /// What came of it. Accepted in place of failed if somebody decided so.
    pub outcome: Outcome,
    pub accepted: Option<AcceptedRisk>,
}

/// How many hosts do how in one check.
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub passed: u32,
    pub failed: u32,
    pub unknown: u32,
    pub accepted: u32,
}

impl Counts {
    fn add(&mut self, state: CheckState) {
        match state {
            CheckState::Passed => self.passed += 1,
            CheckState::Failed => self.failed += 1,
            CheckState::Unknown => self.unknown += 1,
            CheckState::Accepted => self.accepted += 1,
            CheckState::NotApplicable | CheckState::Unspecified => {}
        }
    }

    /// How many hosts it is about.
    fn about(&self) -> u32 {
        self.passed + self.failed + self.unknown + self.accepted
    }

    fn of(&self, state: CheckState) -> u32 {
        match state {
            CheckState::Passed => self.passed,
            CheckState::Failed => self.failed,
            CheckState::Unknown => self.unknown,
            CheckState::Accepted => self.accepted,
            CheckState::NotApplicable | CheckState::Unspecified => 0,
        }
    }
}

/// How one host does in all.
#[derive(Clone, Copy, Default)]
pub struct Score {
    pub told: i64,
    pub left_out: u32,
    pub counts: Counts,
    pub critical: u32,
    pub high: u32,
}

/// A page of the checks.
pub struct Page<'a> {
    /// Each with how many hosts do how, and how the host does that was asked
    /// for.
    pub checks: Vec<(&'a Check, Counts, Option<Result>)>,
    pub total: usize,
    pub partial: bool,
}

/// What somebody wants to see of the checks.
pub struct Ask<'a> {
    pub hosts: &'a [String],
    /// Whether that is one host and somebody wants to know how it does.
    pub one: bool,
    pub words: &'a [&'a str],
    pub state: CheckState,
    pub skip: usize,
    pub most: usize,
    /// When to stop looking.
    pub until: Instant,
}

/// Which comes first where somebody looks for what to do.
fn order(state: CheckState) -> u8 {
    match state {
        CheckState::Failed => 0,
        CheckState::Unknown => 1,
        CheckState::Accepted => 2,
        CheckState::Passed => 3,
        CheckState::NotApplicable | CheckState::Unspecified => 4,
    }
}

/// The built-in checks and those in `dir`, which may replace them.
fn load(dir: Option<&Path>) -> io::Result<Vec<Check>> {
    let own = match dir {
        Some(dir) => folder(dir, "checks")?,
        None => Vec::new(),
    };
    let built_in = BUILT_IN.iter().map(|(name, text)| (*name, *text));
    let own = own
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()));
    let mut all: Vec<Check> = Vec::new();
    for (name, text) in built_in.chain(own) {
        let (good, bad) = check::read(text);
        for why in bad {
            eprintln!("wardeon-hub: a check in {name} is not used: {why}");
        }
        for c in good {
            if let Some(same) = all.iter_mut().find(|a| a.id == c.id) {
                *same = c;
            } else if all.len() < MAX_CHECKS {
                all.push(c);
            } else {
                let why = format!("there are more than {MAX_CHECKS} checks");
                return Err(io::Error::other(why));
            }
        }
    }
    Ok(all)
}

impl Configuration {
    /// Reads the checks, and what somebody decided to live with from `data`.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn open(
        data: &Path,
        own: Option<&Path>,
        inventory: Arc<Inventories>,
    ) -> io::Result<Configuration> {
        Ok(Configuration {
            checks: load(own)?,
            accepted: Accepted::open(data)?,
            inventory,
        })
    }

    /// Those Wardeon ships, and nothing that somebody decided.
    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub fn built_in(inventory: &Arc<Inventories>) -> Configuration {
        let none = Path::new("/nowhere");
        Configuration::open(none, None, Arc::clone(inventory)).unwrap()
    }

    pub fn find(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }

    /// Whether `name` is a check, or a control that one is part of.
    pub fn stands(&self, name: &str) -> bool {
        let mut all = self.checks.iter();
        all.any(|c| c.id == name || c.controls.iter().any(|n| n == name))
    }

    fn judge(&self, c: &Check, host: &str, told: &Told<'_>) -> Result {
        let mut outcome = c.judge(told);
        let failed = outcome.state == CheckState::Failed;
        let accepted = failed.then(|| self.accepted.of(&c.id, host)).flatten();
        if accepted.is_some() {
            outcome.state = CheckState::Accepted;
        }
        Result {
            host: host.to_owned(),
            outcome,
            accepted,
        }
    }

    /// The checks that are asked for, those that fail first.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn list(&self, ask: &Ask<'_>) -> io::Result<Page<'_>> {
        let fits = |c: &&Check| {
            ask.words.iter().all(|w| {
                let all = [&c.id, &c.title, &c.area];
                let mut all = all.into_iter().chain(&c.controls);
                all.any(|t| within(t, w))
            })
        };
        let mut all: Vec<(&Check, Counts, Option<Result>)> = { self.checks.iter() }
            .filter(fits)
            .map(|c| (c, Counts::default(), None))
            .collect();
        let mut partial = false;
        for host in ask.hosts {
            if Instant::now() >= ask.until {
                partial = true;
                break;
            }
            let Some(settings) = self.inventory.settings(host)? else {
                continue;
            };
            let told = Told::new(&settings);
            for (c, counts, one) in &mut all {
                let result = self.judge(c, host, &told);
                counts.add(result.outcome.state);
                if ask.one {
                    *one = Some(result);
                }
            }
        }
        let any = ask.state == CheckState::Unspecified;
        all.retain(|(_, counts, one)| match one {
            // Half of them are about another system than that of the host.
            Some(r) if any => r.outcome.state != CheckState::NotApplicable,
            Some(r) => r.outcome.state == ask.state,
            None => any || counts.of(ask.state) > 0,
        });
        let severity = |c: &Check| std::cmp::Reverse(c.severity);
        if ask.one {
            let state = |r: &Option<Result>| r.as_ref().map_or(4, |r| order(r.outcome.state));
            all.sort_by_key(|(c, _, one)| (state(one), severity(c)));
        } else {
            // At the end what is about none of them.
            let place = |n: &Counts| match (n.failed, n.about()) {
                (0, 0) => 2,
                (0, _) => 1,
                _ => 0,
            };
            all.sort_by_key(|(c, n, _)| (place(n), severity(c), std::cmp::Reverse(n.failed)));
        }
        Ok(Page {
            total: all.len(),
            checks: all.into_iter().skip(ask.skip).take(ask.most).collect(),
            partial,
        })
    }

    /// How each of `hosts` does in `c`, those that fail first, but for those
    /// it is not about. Says whether there was no time for all.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn of(
        &self,
        c: &Check,
        hosts: &[String],
        until: Instant,
    ) -> io::Result<(Vec<Result>, Counts, bool)> {
        let (mut all, mut counts) = (Vec::new(), Counts::default());
        let mut partial = false;
        for host in hosts {
            if Instant::now() >= until {
                partial = true;
                break;
            }
            if let Some(settings) = self.inventory.settings(host)? {
                let result = self.judge(c, host, &Told::new(&settings));
                counts.add(result.outcome.state);
                if result.outcome.state != CheckState::NotApplicable {
                    all.push(result);
                }
            }
        }
        all.sort_by_key(|r| order(r.outcome.state));
        Ok((all, counts, partial))
    }

    /// How `host` does in all of them.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn score(&self, host: &str) -> io::Result<Score> {
        let Some(settings) = self.inventory.settings(host)? else {
            return Ok(Score::default());
        };
        let mut score = Score {
            told: settings.told_unix_nanos,
            left_out: settings.left_out,
            ..Score::default()
        };
        let told = Told::new(&settings);
        for c in &self.checks {
            let state = self.judge(c, host, &told).outcome.state;
            score.counts.add(state);
            if state == CheckState::Failed {
                score.critical += u32::from(c.severity == Severity::Critical);
                score.high += u32::from(c.severity == Severity::High);
            }
        }
        Ok(score)
    }

    /// What somebody decided about the check `id`.
    pub fn accepted(&self, id: &str) -> Vec<AcceptedRisk> {
        self.accepted.about(id)
    }

    /// Accepts what `risk` says, as `by` decided.
    ///
    /// # Errors
    /// If it makes no sense, or the file cannot be written.
    pub fn accept(
        &self,
        risk: &AcceptedRisk,
        by: &str,
        now: i64,
    ) -> std::result::Result<AcceptedRisk, Failed> {
        if self.find(&risk.check_id).is_none() {
            return Err(Failed::Asked("there is no such check".into()));
        }
        if !risk.host.is_empty() && !self.inventory.knows(&risk.host) {
            let why = "there is no inventory of a host with this name";
            return Err(Failed::Asked(why.into()));
        }
        self.accepted.add(risk, by, now)
    }

    /// Takes that back.
    ///
    /// # Errors
    /// If it is gone already, or the file cannot be written.
    pub fn take_back(&self, id: u64) -> std::result::Result<AcceptedRisk, Failed> {
        self.accepted.remove(id)
    }

    /// Forgets the host `name`, which was removed.
    ///
    /// # Errors
    /// If the file cannot be written.
    pub fn forget(&self, name: &str) -> io::Result<()> {
        self.accepted.forget(name)
    }

    /// The events of `host` about what is worse or better in `new` than it was
    /// in `old`. Both are judged by the checks of now, so that a new check
    /// says nothing about the host.
    pub fn changes(&self, host: &str, old: &Inventory, new: &Inventory, now: i64) -> Batch {
        let mut batch = Batch::new();
        let mut event = Event::new(now, source::CONFIGURATION, Limits::DEFAULT);
        // The hub says so, not the host: nobody else may.
        batch.clear(HUB);
        let (before, after) = (Told::new(old), Told::new(new));
        for c in &self.checks {
            let (was, is) = (c.judge(&before), c.judge(&after));
            let (action, named): (_, Vec<&FoundSetting>) = match (was.state, is.state) {
                // What was not known may have been so all the time.
                (CheckState::Unknown | CheckState::Unspecified, _) => continue,
                (_, CheckState::Failed) => {
                    let known: HashSet<Key<'_>> = was.found.iter().map(key).collect();
                    let failed = was.state == CheckState::Failed;
                    let is_new = |f: &&FoundSetting| !failed || !known.contains(&key(f));
                    let new: Vec<_> = is.found.iter().filter(is_new).collect();
                    // Of more than are told, one may have come in the place
                    // of another that was fixed.
                    if new.is_empty() || (failed && was.more > 0) {
                        continue;
                    }
                    ("configuration-weakened", new)
                }
                (CheckState::Failed, CheckState::Passed | CheckState::NotApplicable) => {
                    ("configuration-improved", was.found.iter().collect())
                }
                _ => continue,
            };
            let accepted = self.accepted.of(&c.id, host).is_some();
            tell(&mut event, now, (host, c), (action, &named), accepted);
            batch.push(&event);
        }
        batch
    }
}

type Key<'a> = (&'a str, &'a str, &'a str, &'a str);

/// What tells one thing that is wrong from another.
fn key(f: &FoundSetting) -> Key<'_> {
    (&f.setting, &f.value, &f.file, &f.only)
}

/// `f` in words.
fn said(f: &FoundSetting) -> String {
    let mut text = match (f.unset, f.value.as_str()) {
        (true, "") => format!("{} is not there", f.setting),
        (true, v) => format!("{} is not set, which means {v}", f.setting),
        (false, v) => format!("{} is {v}", f.setting),
    };
    if !f.only.is_empty() {
        text = format!("{text} for {}", f.only);
    }
    if !f.file.is_empty() {
        text = format!("{text} in {}", f.file);
    }
    text
}

/// Makes `event` say that `named` came or went, and so `c` fails or passes.
fn tell(
    event: &mut Event,
    now: i64,
    (host, c): (&str, &Check),
    (action, named): (&str, &[&FoundSetting]),
    accepted: bool,
) {
    let worse = action == "configuration-weakened";
    let mut what: Vec<String> = named.iter().take(MAX_NAMED).map(|f| said(f)).collect();
    if named.len() > MAX_NAMED {
        what.push(format!("and {} more", named.len() - MAX_NAMED));
    }
    let verb = if worse { "fails" } else { "passes" };
    let was = if worse { "" } else { "It was: " };
    event.reset(now, source::CONFIGURATION);
    event.set_message(&format!(
        "{host} {verb} the check \"{}\". {was}{}",
        c.title,
        what.join("; ")
    ));
    event.push_field(ecs::HOST_NAME, host);
    event.push_field(ecs::EVENT_CATEGORY, "configuration");
    event.push_field(ecs::EVENT_ACTION, action);
    event.push_field("check.id", &c.id);
    event.push_field("check.title", &c.title);
    event.push_field("check.severity", c.severity.as_str());
    event.push_field("check.accepted", if accepted { "yes" } else { "no" });
    // The first stands for all where somebody looks for one.
    if let Some(f) = named.first() {
        let fields = [
            ("check.setting", &f.setting),
            ("check.value", &f.value),
            ("check.only", &f.only),
            ("file.path", &f.file),
        ];
        for (name, value) in fields.iter().filter(|(_, v)| !v.is_empty()) {
            event.push_field(name, value);
        }
    }
}
