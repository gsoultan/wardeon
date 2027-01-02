// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much the alerts of the last week weigh together for each host and each
//! account (ADR 0035). Worked out when somebody asks, from the alerts that are
//! there; nothing is kept.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use kinetio_http::protobuf::Message as _;
use talus::{Query, severity_at_least};
use wardeon_core::{audit, ecs};

use crate::alerts::rank;
use crate::alerts::work::{self, LEAST};
use crate::events::SearchError;
use crate::ingest::Ingest;
use crate::inventory::{self, within};
use crate::inventory_api::unread;
use crate::proto::wardeon::v1::{self as pb, AlertStatus, InventoryPart, RiskKind, Severity};

const DAY: i64 = 24 * 3_600 * 1_000_000_000;
/// For how long an alert weighs something.
const PAST: i64 = 7 * DAY;
/// The most alerts looked at, and how many go by between two looks at the
/// clock.
const MAX_ALERTS: usize = 200_000;
const TURN: usize = 512;
/// The most hosts or accounts told apart. Names of accounts are for whoever
/// guesses them to choose.
const MAX_NAMES: usize = 20_000;
/// The most rules of which alerts count for one of them.
const MAX_RULES: usize = 500;
/// Of so many alerts of a rule the next would add nothing that can be seen.
const MAX_OF_ONE: usize = 12;
/// A point, in the parts that are counted with.
const POINT: u64 = 1_000;
pub const MOST: u32 = 100;

/// What an alert weighs on its first day, in points.
fn weight(s: Severity) -> u64 {
    match s {
        Severity::Critical => 80,
        Severity::High => 40,
        Severity::Medium => 15,
        Severity::Low => 5,
        _ => 0,
    }
}

/// How `score` is called.
fn level(score: u32) -> Severity {
    match score {
        80.. => Severity::Critical,
        50.. => Severity::High,
        20.. => Severity::Medium,
        _ => Severity::Low,
    }
}

/// What an alert of this weight weighs after `age`: all of it on the first
/// day, and then less until it is nothing after a week.
fn aged(weight: u64, age: i64) -> u64 {
    let left = PAST.saturating_sub(age).clamp(0, PAST - DAY);
    let (left, all) = (
        left.unsigned_abs() / 1_000_000,
        (PAST - DAY).unsigned_abs() / 1_000_000,
    );
    weight * POINT * left / all
}

/// The alerts of one rule about one host or account.
struct Reason {
    title: String,
    severity: Severity,
    /// What the heaviest of them weigh, the heaviest first.
    weights: Vec<u64>,
    alerts: u32,
    last: (i64, u64),
}

impl Reason {
    fn points(&self) -> u64 {
        let all = self.weights.iter().zip(0u32..);
        all.map(|(w, n)| w >> n.min(63)).sum()
    }

    fn add(&mut self, a: &pb::Alert, weight: u64) {
        let at = self.weights.partition_point(|w| *w >= weight);
        self.weights.insert(at, weight);
        self.weights.truncate(MAX_OF_ONE);
        self.alerts = self.alerts.saturating_add(1);
        self.last = self.last.max((a.updated_unix_nanos, a.id));
        if rank(a.severity) > rank(self.severity) {
            self.severity = a.severity;
        }
    }
}

/// A host or an account, as it was first written, and what is about it.
struct One {
    name: String,
    reasons: HashMap<String, Reason>,
}

/// Whom to look at.
pub struct Ask<'a> {
    pub kind: RiskKind,
    /// Words that are all in the name, or the name itself.
    pub words: &'a [&'a str],
    pub name: Option<&'a str>,
    pub now: i64,
    /// When to stop looking.
    pub until: Instant,
}

impl Ask<'_> {
    fn wants(&self, name: &str) -> bool {
        match self.name {
            Some(n) => n.eq_ignore_ascii_case(name),
            None => self.words.iter().all(|w| within(name, w)),
        }
    }
}

/// Whom `a` is about: hosts or accounts, each once.
fn about<'a>(a: &'a pb::Alert, kind: RiskKind, out: &mut Vec<&'a str>) {
    fn add<'a>(out: &mut Vec<&'a str>, name: &'a str) {
        if !name.is_empty() && !out.iter().any(|o| o.eq_ignore_ascii_case(name)) {
            out.push(name);
        }
    }
    let named = |all: &'a [pb::Field], name: &str| {
        let found = all.iter().find(|f| f.name == name);
        found.map_or("", |f| f.value.as_str())
    };
    out.clear();
    if kind == RiskKind::Account {
        for field in [ecs::USER_NAME, audit::LOGIN_NAME] {
            add(out, named(&a.about, field));
            add(out, named(&a.involves, field));
        }
        return;
    }
    add(out, named(&a.about, ecs::HOST_NAME));
    if !out.is_empty() {
        return;
    }
    // One address may attack many hosts, and what is involved is of the first
    // event alone. Where hosts speak for themselves, whoever sent is one.
    add(out, named(&a.involves, ecs::HOST_NAME));
    let itself = |h: &&str| a.senders.iter().any(|s| s.eq_ignore_ascii_case(h));
    if out.first().is_none_or(itself) {
        for s in &a.senders {
            add(out, s);
        }
    }
}

/// Those with a score, the highest first, and whether there was no time or no
/// room for all. Waits for the disk.
///
/// # Errors
/// If a store or a file cannot be read.
pub fn all(ingest: &Ingest, ask: &Ask<'_>) -> Result<(Vec<pb::Risk>, bool), SearchError> {
    let shared = &ingest.shared;
    let filter = severity_at_least(LEAST);
    let since = u64::try_from(ask.now.saturating_sub(PAST)).unwrap_or(0);
    let query = Query::range(since, u64::MAX).filter(&filter).newest_first();
    let worked = work::read(&shared.worked);
    let mut seen = HashSet::new();
    let mut found: HashMap<String, One> = HashMap::new();
    let (mut partial, mut rows) = (false, 0_usize);
    let db = &shared.alerts;
    db.scan(&query, &mut db.scanner(), |row| {
        rows += 1;
        if seen.len() >= MAX_ALERTS || (rows % TURN == 0 && Instant::now() >= ask.until) {
            partial = true;
            return false;
        }
        let Ok(a) = pb::Alert::decode(row.body) else {
            return true;
        };
        // The newest version of each says how it is now.
        if !seen.insert(a.id) || worked.of(a.id).status == AlertStatus::Closed {
            return true;
        }
        let age = ask.now.saturating_sub(a.updated_unix_nanos).max(0);
        let weight = aged(weight(a.severity), age);
        if weight == 0 {
            return true;
        }
        let mut names = Vec::new();
        about(&a, ask.kind, &mut names);
        for name in names.into_iter().filter(|n| ask.wants(n)) {
            let key = name.to_ascii_lowercase();
            if !found.contains_key(&key) && found.len() >= MAX_NAMES {
                partial = true;
                continue;
            }
            let one = found.entry(key).or_insert_with(|| One {
                name: name.to_owned(),
                reasons: HashMap::new(),
            });
            if !one.reasons.contains_key(&a.rule_id) && one.reasons.len() >= MAX_RULES {
                partial = true;
                continue;
            }
            let reason = one.reasons.entry(a.rule_id.clone());
            let reason = reason.or_insert_with(|| Reason {
                title: a.title.clone(),
                severity: a.severity,
                weights: Vec::new(),
                alerts: 0,
                last: (0, 0),
            });
            reason.add(&a, weight);
        }
        true
    })
    .map_err(SearchError::Store)?;
    drop(worked);
    if ask.kind == RiskKind::Account {
        partial |= known_only(ingest, &mut found, ask.until)?;
    }
    let mut all: Vec<(u64, pb::Risk)> = found.into_values().map(|o| risk(o, ask.kind)).collect();
    all.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.name.cmp(&y.name)));
    Ok((all.into_iter().map(|(_, r)| r).collect(), partial))
}

/// Leaves out of `found` the accounts of which nobody knows that they are
/// there: whoever guesses names tries thousands. Says whether there was no
/// time to ask every host.
fn known_only(
    ingest: &Ingest,
    found: &mut HashMap<String, One>,
    until: Instant,
) -> Result<bool, SearchError> {
    if found.keys().all(|n| ingest.habits.knows(n)) {
        return Ok(false);
    }
    let page = ingest.inventory.search(&inventory::Ask {
        part: InventoryPart::Accounts,
        hosts: &ingest.inventory.names(),
        words: &[],
        skip: 0,
        most: usize::MAX,
        until,
    });
    let page = page.map_err(unread)?;
    let told = page.items.into_iter().filter_map(|i| i.account);
    let told: HashSet<String> = told.map(|a| a.name.to_ascii_lowercase()).collect();
    found.retain(|n, _| told.contains(n) || ingest.habits.knows(n));
    Ok(page.partial)
}

/// What `one` comes to, with what it is sorted by.
fn risk(one: One, kind: RiskKind) -> (u64, pb::Risk) {
    let sum: u64 = one.reasons.values().map(Reason::points).sum();
    // Rounded down, so that one rule, however often it raises, stays below
    // twice what its alert weighs, and not to nothing.
    let points = |p: u64| u32::try_from((p / POINT).max(1)).unwrap_or(u32::MAX);
    let alerts = one
        .reasons
        .values()
        .fold(0u32, |n, r| n.saturating_add(r.alerts));
    let last = one.reasons.values().map(|r| r.last.0).max().unwrap_or(0);
    let mut reasons: Vec<(u64, pb::RiskReason)> = { one.reasons.into_iter() }
        .map(|(rule_id, r)| {
            let reason = pb::RiskReason {
                rule_id,
                points: points(r.points()),
                title: r.title,
                severity: r.severity,
                alerts: r.alerts,
                last_alert_id: r.last.1,
                last_unix_nanos: r.last.0,
            };
            (u64::from(reason.points), reason)
        })
        .collect();
    reasons.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.title.cmp(&y.title)));
    let score = points(sum).min(MOST);
    let risk = pb::Risk {
        kind,
        name: one.name,
        score,
        level: level(score),
        alerts,
        reasons: reasons.into_iter().map(|(_, r)| r).collect(),
        more_reasons: 0,
        last_unix_nanos: last,
    };
    (sum, risk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alert_weighs_less_each_day_and_nothing_after_a_week() {
        let hours = |h: i64| aged(weight(Severity::High), h * DAY / 24);
        assert_eq!((hours(0), hours(24)), (40_000, 40_000));
        assert_eq!(
            (hours(4 * 24), hours(7 * 24), hours(9 * 24)),
            (20_000, 0, 0)
        );
        assert_eq!(aged(weight(Severity::Info), 0), 0);
    }

    #[test]
    fn a_noisy_rule_adds_no_more_than_two_of_its_alerts() {
        let mut r = Reason {
            title: String::new(),
            severity: Severity::Low,
            weights: Vec::new(),
            alerts: 0,
            last: (0, 0),
        };
        for (i, severity) in [Severity::Low, Severity::High].into_iter().enumerate() {
            let a = pb::Alert {
                id: 7 + i as u64,
                severity,
                updated_unix_nanos: 5,
                ..Default::default()
            };
            r.add(&a, weight(severity) * POINT);
        }
        // The heaviest counts in full, whichever came first.
        assert_eq!(r.points(), 42_500);
        assert_eq!((r.severity, r.last), (Severity::High, (5, 8)));
        for _ in 0..1_000 {
            r.add(&pb::Alert::default(), 40_000);
        }
        assert!(r.points() < 80_000 && r.weights.len() == MAX_OF_ONE);
        assert_eq!(r.alerts, 1_002);
    }

    #[test]
    fn one_rule_alone_goes_no_further_than_the_level_above_its_alerts() {
        let reason = Reason {
            title: String::new(),
            severity: Severity::High,
            weights: vec![40 * POINT; MAX_OF_ONE],
            alerts: 9_000,
            last: (1, 1),
        };
        let one = |reasons| One {
            name: "web-01".to_owned(),
            reasons,
        };
        let noisy = one(HashMap::from([("r".to_owned(), reason)]));
        let (_, r) = risk(noisy, RiskKind::Host);
        assert_eq!((r.score, r.level), (79, Severity::High));
        // What is nearly over still counts for something, and no sum is
        // over a hundred.
        let of = |weight, n: usize| {
            let all = (0..n).map(|i| {
                let reason = Reason {
                    title: String::new(),
                    severity: Severity::Low,
                    weights: vec![weight],
                    alerts: 1,
                    last: (1, 1),
                };
                (i.to_string(), reason)
            });
            risk(one(all.collect()), RiskKind::Host).1.score
        };
        assert_eq!((of(1, 1), of(80 * POINT, 3)), (1, MOST));
    }

    #[test]
    fn an_alert_is_about_every_host_that_told_of_it_but_no_relay() {
        let fields = |all: &[(&str, &str)]| -> Vec<pb::Field> {
            let all = all.iter();
            all.map(|(n, v)| pb::Field {
                name: (*n).to_owned(),
                value: (*v).to_owned(),
            })
            .collect()
        };
        let whom = |about_it: &[(&str, &str)], involves: &[(&str, &str)], senders: &[&str]| {
            let a = pb::Alert {
                about: fields(about_it),
                involves: fields(involves),
                senders: senders.iter().map(|s| (*s).to_owned()).collect(),
                ..Default::default()
            };
            let of = |kind| {
                let mut out = Vec::new();
                about(&a, kind, &mut out);
                out.join(" ")
            };
            [of(RiskKind::Host), of(RiskKind::Account)]
        };
        let (host, user) = ("host.name", "user.name");
        // Of one host, whoever else sent.
        let one = whom(&[(host, "a"), (user, "Ann")], &[(user, "ann")], &["a", "b"]);
        assert_eq!(one, ["a", "Ann"]);
        // One address attacks three.
        let many = [(host, "a"), (user, "x"), ("user.audit.name", "ann")];
        let many = whom(&[("source.ip", "1.2.3.4")], &many, &["A", "b", "c"]);
        assert_eq!(many, ["a b c", "x ann"]);
        // A relay sends what a firewall says.
        let relay = whom(&[], &[(host, "fw-1")], &["relay"]);
        assert_eq!(relay, ["fw-1", ""]);
        assert_eq!(whom(&[], &[], &["a", "b"]), ["a b", ""]);
    }

    #[test]
    fn a_score_has_a_word() {
        let of = [1, 19, 20, 49, 50, 79, 80, 100].map(level);
        use Severity::{Critical as C, High as H, Low as L, Medium as M};
        assert_eq!(of, [L, L, M, M, H, H, C, C]);
    }
}
