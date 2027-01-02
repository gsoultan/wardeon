// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the hub knows that requirements are held against, and what comes of
//! it for each.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use kinetio_http::protobuf::Message as _;
use talus::{Query, Talus, severity_at_least};
use wardeon_core::Severity;
use wardeon_detect::ruleset::State;

use super::{Framework, Requirement};
use crate::access::Access;
use crate::alerts::rank;
use crate::alerts::work::{self, LEAST};
use crate::configuration::{Ask, Counts};
use crate::events::SearchError;
use crate::ingest::Ingest;
use crate::inventory::within;
use crate::inventory_api::unread;
use crate::proto::wardeon::v1::{
    self as pb, AgentState, AlertStatus, CheckEvidence, CheckState, Holding, InventoryPart, Proof,
    ProofKind, RuleEvidence, Verdict,
};
use crate::techniques;
use crate::vulnerabilities::{self, Seen};

/// The most alerts counted, and how many go by between two looks at the
/// clock.
const MAX_ALERTS: usize = 200_000;
const TURN: usize = 512;
const DAY: i64 = 24 * 3_600 * 1_000_000_000;
/// How far back alerts are looked at.
const PAST: i64 = 30 * DAY;
/// From how many tenths of the disk events may take on it is full of them. The
/// store deletes the oldest until they take less than nine.
const FULL: u64 = 8;
/// How many hosts a sentence names.
const MAX_NAMED: usize = 3;

/// What is to be looked at.
pub struct Scope<'a> {
    /// Words that are all in the name of a host.
    pub words: &'a [&'a str],
    /// From when on alerts count; `None` for not at all.
    pub after: Option<i64>,
    pub now: i64,
    /// When to stop looking.
    pub until: Instant,
}

impl Scope<'_> {
    fn is(&self, name: &str) -> bool {
        self.words.iter().all(|w| within(name, w))
    }
}

/// A check, and how many hosts do how in it.
struct Checked {
    id: String,
    title: String,
    controls: Vec<String>,
    severity: Severity,
    counts: Counts,
}

/// A rule that raises alerts, and how many it raised.
struct Watching {
    tags: Vec<String>,
    runs: bool,
    alerts: u32,
    last: i64,
}

pub struct Facts {
    /// How many hosts told how they are set up.
    pub hosts: usize,
    /// Those that did not, by name.
    pub untold: Vec<String>,
    /// Whether there was no time for everything.
    pub partial: bool,
    /// Whether nobody sends anything.
    nobody: bool,
    checks: Vec<Checked>,
    rules: Vec<Watching>,
    /// For how many days events are kept.
    keeps: u64,
    /// How many days of them there are, if the disk is full of them, so that
    /// the oldest go sooner.
    fits: Option<u64>,
    proofs: HashMap<ProofKind, (Holding, String)>,
}

/// `n` of something, such as "1 host" or "3 hosts".
fn many(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

fn days_of(n: u64) -> String {
    many(usize::try_from(n).unwrap_or(usize::MAX), "day")
}

/// How many days of events there are, if there is no more room for them.
pub(super) fn fits(db: &Talus, most: u64, now: i64) -> Result<Option<u64>, SearchError> {
    if db.stats().file_bytes < most / 10 * FULL {
        return Ok(None);
    }
    let mut oldest = now;
    // What is from the future has no place here.
    let end = u64::try_from(now).unwrap_or(0);
    db.scan(&Query::range(0, end).limit(1), &mut db.scanner(), |row| {
        oldest = i64::try_from(row.ts).unwrap_or(now);
        false
    })
    .map_err(SearchError::Store)?;
    Ok(u64::try_from(now.saturating_sub(oldest) / DAY).ok())
}

/// The first of `all`, and how many more there are.
fn named(all: &[String]) -> String {
    let first = all.get(..MAX_NAMED.min(all.len())).unwrap_or_default();
    let more = all.len() - first.len();
    let first = first.join(", ");
    if more == 0 {
        first
    } else {
        format!("{first} and {more} more")
    }
}

/// Something that holds unless one of `each` is otherwise.
pub(super) fn worst(each: impl IntoIterator<Item = Holding>) -> Holding {
    let mut all = Holding::Unspecified;
    for one in each {
        all = match (all, one) {
            (Holding::Fails, _) | (_, Holding::Fails) => Holding::Fails,
            (Holding::Unknown, _) | (_, Holding::Unknown) => Holding::Unknown,
            (Holding::Unspecified, one) => one,
            (all, _) => all,
        };
    }
    all
}

impl Facts {
    /// What is known now. Waits for the disk.
    ///
    /// # Errors
    /// If a store or a file cannot be read.
    pub fn gather(
        ingest: &Ingest,
        access: &Access,
        scope: &Scope<'_>,
    ) -> Result<Facts, SearchError> {
        let shared = &ingest.shared;
        let mut hosts = ingest.inventory.names();
        hosts.retain(|h| scope.is(h));
        hosts.sort_unstable();
        let page = ingest
            .configuration
            .list(&Ask {
                hosts: &hosts,
                one: false,
                words: &[],
                state: CheckState::Unspecified,
                skip: 0,
                most: usize::MAX,
                until: scope.until,
            })
            .map_err(unread)?;
        let checks = { page.checks.into_iter() }.map(|(c, counts, _)| Checked {
            id: c.id.clone(),
            title: c.title.clone(),
            controls: c.controls.clone(),
            severity: c.severity,
            counts,
        });
        let agents = access.agents().into_iter().filter(|(n, ..)| scope.is(n));
        let at = Instant::now();
        let agents: Vec<_> = agents.map(|(n, _, s)| (n, s.state(at))).collect();
        let mut untold: BTreeSet<String> = agents.iter().map(|(n, _)| n.clone()).collect();
        untold.extend(hosts.iter().cloned());
        let all = untold.len();
        for h in &hosts {
            let told = ingest.inventory.written(h, InventoryPart::Settings);
            if told.map_err(unread)? > 0 {
                untold.remove(h);
            }
        }
        let keep = shared.settings.keep;
        let mut facts = Facts {
            hosts: all - untold.len(),
            untold: untold.into_iter().collect(),
            partial: page.partial,
            nobody: agents.is_empty() && hosts.is_empty() && shared.devices.list("", 0, 1).1 == 0,
            checks: checks.collect(),
            rules: Vec::new(),
            keeps: keep.as_secs() / 86_400,
            fits: fits(&shared.events, shared.settings.disk_bytes, scope.now)?,
            proofs: HashMap::new(),
        };
        let waiting = facts.alerts(ingest, scope)?;
        facts.say(ProofKind::Heard, heard(&agents));
        facts.say(ProofKind::Inventory, inventory(&agents, &hosts));
        let compared = compared(ingest, &hosts);
        let patched = facts.patched(ingest, &hosts, scope.until, compared.0)?;
        facts.say(ProofKind::Compared, compared);
        facts.say(ProofKind::Patched, patched);
        facts.say(ProofKind::Told, told(ingest));
        facts.say(ProofKind::Handled, facts.handled(waiting));
        Ok(facts)
    }

    fn say(&mut self, kind: ProofKind, what: (Holding, String)) {
        self.proofs.insert(kind, what);
    }

    /// Takes up the rules with the alerts of each. Gives how many severe ones
    /// nobody took up within a day.
    fn alerts(&mut self, ingest: &Ingest, scope: &Scope<'_>) -> Result<usize, SearchError> {
        let shared = &ingest.shared;
        let rules = shared.rules.now();
        let mut by_id: HashMap<&str, usize> = HashMap::new();
        for i in rules.infos().iter().filter(|i| i.raises) {
            by_id.insert(&i.id, self.rules.len());
            self.rules.push(Watching {
                tags: i.tags.clone(),
                runs: i.state == State::Running,
                alerts: 0,
                last: 0,
            });
        }
        let past = scope.now.saturating_sub(PAST);
        let after = scope.after.map(|a| a.max(past));
        let severe = rank(pb::Severity::High);
        // Without a count only severe alerts are of interest.
        let least = after.map_or(work::least(pb::Severity::High), |_| LEAST);
        let filter = severity_at_least(least);
        let since = u64::try_from(past).unwrap_or(0);
        let query = Query::range(since, u64::MAX).filter(&filter).newest_first();
        let worked = work::read(&shared.worked);
        let (mut seen, mut rows, mut waiting) = (HashSet::new(), 0_usize, 0);
        let (mut partial, db) = (false, &shared.alerts);
        db.scan(&query, &mut db.scanner(), |row| {
            rows += 1;
            if seen.len() >= MAX_ALERTS || (rows % TURN == 0 && Instant::now() >= scope.until) {
                partial = true;
                return false;
            }
            let Ok(a) = pb::Alert::decode(row.body) else {
                return true;
            };
            if !seen.insert(a.id)
                || !(scope.words.is_empty() || a.senders.iter().any(|s| scope.is(s)))
            {
                return true;
            }
            let work = worked.of(a.id);
            let opened = i64::try_from((a.id >> 20).saturating_mul(1_000_000)).unwrap_or(i64::MAX);
            let late = scope.now.saturating_sub(opened) > DAY;
            waiting +=
                usize::from(late && work.status == AlertStatus::New && rank(a.severity) >= severe);
            let counts = after.is_some_and(|after| a.updated_unix_nanos > after)
                && work.verdict != Verdict::FalseAlarm;
            if counts
                && let Some(of) = by_id.get(a.rule_id.as_str())
                && let Some(w) = self.rules.get_mut(*of)
            {
                w.alerts = w.alerts.saturating_add(1);
                w.last = w.last.max(a.updated_unix_nanos);
            }
            true
        })
        .map_err(SearchError::Store)?;
        self.partial |= partial;
        Ok(waiting)
    }

    fn handled(&self, waiting: usize) -> (Holding, String) {
        if waiting > 0 {
            let found = format!(
                "{} of severity high or critical of the last 30 days {} for somebody longer than a day.",
                many(waiting, "alert"),
                if waiting == 1 { "waits" } else { "wait" }
            );
            return (Holding::Fails, found);
        }
        if self.partial {
            let found = "There was no time to look at every alert.";
            return (Holding::Unknown, found.into());
        }
        let found = "No alert of severity high or critical of the last 30 days waits for somebody \
                     longer than a day.";
        (Holding::Holds, found.into())
    }

    fn patched(
        &mut self,
        ingest: &Ingest,
        hosts: &[String],
        until: Instant,
        compared: Holding,
    ) -> Result<(Holding, String), SearchError> {
        let page = ingest
            .vulnerabilities
            .list(&vulnerabilities::Ask {
                hosts,
                words: &[],
                min_level: wardeon_vuln::Level::High,
                exploited: false,
                fixable: true,
                skip: 0,
                most: 0,
                until,
            })
            .map_err(unread)?;
        self.partial |= page.partial;
        Ok(if page.total > 0 {
            let found = match page.total {
                1 => "1 vulnerability that is high or critical is left, and an update closes it."
                    .into(),
                n => format!(
                    "{n} vulnerabilities that are high or critical are left, and updates close them."
                ),
            };
            (Holding::Fails, found)
        } else if compared == Holding::Holds && !page.partial {
            let found = "No vulnerability that is high or critical is left that an update closes.";
            (Holding::Holds, found.into())
        } else {
            let found = "Not every host is compared with the list of vulnerabilities.";
            (Holding::Unknown, found.into())
        })
    }

    /// How `r` stands, and what speaks for and against it.
    pub fn judge(&self, r: &Requirement) -> pb::Requirement {
        let mut checks: Vec<(Holding, CheckEvidence)> = { self.checks.iter() }
            .filter(|c| {
                r.checks
                    .iter()
                    .any(|id| *id == c.id || c.controls.contains(id))
            })
            .map(|c| (of(c.counts), check(c)))
            .collect();
        checks.sort_by_key(|(h, c)| (place(*h), std::cmp::Reverse(rank(c.severity))));
        let rules = (!r.watches.is_empty()).then(|| self.watched(&r.watches));
        let mut proofs: Vec<Proof> = { r.proofs.iter() }
            .filter_map(|kind| {
                let (state, found) = self.proofs.get(kind)?.clone();
                let kind = *kind;
                Some(Proof { kind, state, found })
            })
            .collect();
        if r.keeps_days > 0 {
            proofs.push(self.kept(r.keeps_days));
        }
        let each = { checks.iter().map(|(h, _)| *h) }
            .chain(rules.iter().map(|r| r.state))
            .chain(proofs.iter().map(|p| p.state));
        let state = match worst(each) {
            // No host has anything it is about.
            Holding::Unspecified => Holding::Unknown,
            // A host that was not looked at may fail.
            Holding::Holds if self.partial => Holding::Unknown,
            // And so may one that nobody knows how it is set up.
            Holding::Holds
                if !r.checks.is_empty() && (self.hosts == 0 || !self.untold.is_empty()) =>
            {
                Holding::Unknown
            }
            state => state,
        };
        pb::Requirement {
            id: r.id.clone(),
            title: r.title.clone(),
            area: r.area.clone(),
            state,
            checks: checks.into_iter().map(|(_, c)| c).collect(),
            rules,
            proofs,
            yours: r.yours.clone(),
        }
    }

    /// The rules that look for one of `techniques`.
    fn watched(&self, techniques: &[String]) -> RuleEvidence {
        let mut all = RuleEvidence {
            techniques: techniques.to_vec(),
            ..RuleEvidence::default()
        };
        let looks = |w: &&Watching| techniques.iter().any(|t| techniques::names(&w.tags, t));
        for w in self.rules.iter().filter(looks) {
            *(if w.runs {
                &mut all.running
            } else {
                &mut all.idle
            }) += 1;
            all.alerts = all.alerts.saturating_add(w.alerts);
            all.last_unix_nanos = all.last_unix_nanos.max(w.last);
        }
        all.state = match all.running {
            0 => Holding::Fails,
            // Rules that see nothing find nothing.
            _ if self.nobody => Holding::Unknown,
            _ => Holding::Holds,
        };
        all
    }

    fn kept(&self, days: u32) -> Proof {
        let days = u64::from(days);
        let (state, found) = if self.keeps < days {
            let found = format!(
                "Events are kept for {}, and it takes {days}. WARDEON_HUB_KEEP_DAYS in the \
                 settings of the hub says how long.",
                days_of(self.keeps)
            );
            (Holding::Fails, found)
        } else if let Some(had) = self.fits.filter(|had| *had < days) {
            let found = format!(
                "The disk that events may take is full after {}, and it takes {days}. \
                 WARDEON_HUB_DISK_MIB in the settings of the hub says how much they may take.",
                days_of(had)
            );
            (Holding::Fails, found)
        } else {
            let found = format!("Events are kept for {}.", days_of(self.keeps));
            (Holding::Holds, found)
        };
        Proof {
            kind: ProofKind::Kept,
            state,
            found,
        }
    }

    /// `f`, and how many of its requirements hold.
    pub fn sum(&self, f: &Framework, all: &[pb::Requirement]) -> pb::Framework {
        let of = |h| crate::api::count(all.iter().filter(|r| r.state == h).count());
        pb::Framework {
            id: f.id.clone(),
            name: f.name.clone(),
            about: f.about.clone(),
            source: f.source.clone(),
            fails: of(Holding::Fails),
            unknown: of(Holding::Unknown),
            holds: of(Holding::Holds),
        }
    }
}

/// Which comes first where somebody looks for what to do.
fn place(h: Holding) -> u8 {
    match h {
        Holding::Fails => 0,
        Holding::Unknown => 1,
        Holding::Holds => 2,
        Holding::Unspecified => 3,
    }
}

/// What hosts that do like this mean. Unspecified if it is about none.
fn of(n: Counts) -> Holding {
    match n {
        Counts { failed: 1.., .. } => Holding::Fails,
        Counts { unknown: 1.., .. } => Holding::Unknown,
        Counts { passed: 1.., .. } | Counts { accepted: 1.., .. } => Holding::Holds,
        _ => Holding::Unspecified,
    }
}

fn check(c: &Checked) -> CheckEvidence {
    CheckEvidence {
        id: c.id.clone(),
        title: c.title.clone(),
        severity: crate::configuration_api::severity(c.severity),
        passed: c.counts.passed,
        failed: c.counts.failed,
        unknown: c.counts.unknown,
        accepted: c.counts.accepted,
    }
}

pub(super) fn heard(agents: &[(String, AgentState)]) -> (Holding, String) {
    let is = |states: &[AgentState]| -> Vec<String> {
        let all = agents.iter().filter(|(_, s)| states.contains(s));
        all.map(|(n, _)| n.clone()).collect()
    };
    let gone = is(&[AgentState::Silent]);
    let never = is(&[AgentState::NotSeen, AgentState::Quiet]);
    if !gone.is_empty() {
        (Holding::Fails, format!("Silent: {}.", named(&gone)))
    } else if agents.is_empty() {
        (Holding::Unknown, "There is no agent.".into())
    } else if !never.is_empty() {
        (
            Holding::Unknown,
            format!("Not heard of lately: {}.", named(&never)),
        )
    } else {
        let all = match agents.len() {
            1 => "The agent reports.".into(),
            n => format!("All {n} agents report."),
        };
        (Holding::Holds, all)
    }
}

pub(super) fn inventory(agents: &[(String, AgentState)], hosts: &[String]) -> (Holding, String) {
    let untold = agents
        .iter()
        .filter(|(n, _)| hosts.binary_search(n).is_err());
    let untold: Vec<String> = untold.map(|(n, _)| n.clone()).collect();
    if hosts.is_empty() {
        let found = "No agent told what is on its host.";
        (Holding::Unknown, found.into())
    } else if untold.is_empty() {
        let found = format!("{} told what is on them.", many(hosts.len(), "host"));
        (Holding::Holds, found)
    } else {
        let found = format!("Not known what is on {}.", named(&untold));
        (Holding::Fails, found)
    }
}

fn compared(ingest: &Ingest, hosts: &[String]) -> (Holding, String) {
    let all = &ingest.vulnerabilities;
    if !all.view().on {
        let found = "Looking for vulnerabilities is turned off.";
        return (Holding::Fails, found.into());
    }
    let (mut waits, mut unlisted) = (Vec::new(), Vec::new());
    for h in hosts {
        match all.seen(h) {
            Some(Seen::Compared(_)) => {}
            Some(Seen::NotListed) => unlisted.push(h.clone()),
            None => waits.push(h.clone()),
        }
    }
    if hosts.is_empty() {
        (Holding::Unknown, "There is no host to compare.".into())
    } else if !waits.is_empty() {
        (
            Holding::Unknown,
            format!("Not compared yet: {}.", named(&waits)),
        )
    } else if !unlisted.is_empty() {
        let found = format!("There is no list for the system of {}.", named(&unlisted));
        (Holding::Unknown, found)
    } else {
        let found = format!(
            "{} compared with the list of vulnerabilities, again whenever one of them changes.",
            many(hosts.len(), "host")
        );
        (Holding::Holds, found)
    }
}

fn told(ingest: &Ingest) -> (Holding, String) {
    let (all, _) = ingest.notices.all();
    let all: Vec<_> = all.into_iter().filter(|(c, _)| c.tells()).collect();
    let (good, bad): (Vec<_>, Vec<_>) = all.iter().partition(|(_, s)| s.problem.is_empty());
    let names = |of: &[&(crate::notify::Channel, crate::notify::State)]| {
        let all: Vec<String> = of.iter().map(|(c, _)| c.name.clone()).collect();
        named(&all)
    };
    if all.is_empty() {
        let found = "No channel is told of alerts.";
        (Holding::Fails, found.into())
    } else if good.is_empty() {
        (
            Holding::Fails,
            format!("Alerts do not get to {}.", names(&bad)),
        )
    } else if bad.is_empty() {
        (Holding::Holds, format!("Alerts go to {}.", names(&good)))
    } else {
        let found = format!("Alerts go to {}, but not to {}.", names(&good), names(&bad));
        (Holding::Fails, found)
    }
}
