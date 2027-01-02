// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Every rule the hub knows, and which of them run.
//!
//! Loading never fails as a whole: a rule that cannot run is kept with the
//! reason, so the console can show it, and the others run. A rule carries
//! its own test events and runs only if every attack among them matches and
//! nothing benign does.

use std::collections::HashMap;

use wardeon_core::{Event, Limits, Severity, audit, ecs, winlog};

use crate::correlate::{EventRef, TOTAL_BYTES, Table};
use crate::decode::{Spare, decode};
use crate::engine::{Engine, Matched, Scratch};
use crate::sigma::{self, Body, Case, Correlation, Expr, Field, Rule};

/// The most rules loaded.
pub const MAX_RULES: usize = 10_000;
/// The most correlations one match may set off in turn.
const MAX_CHAIN: usize = 64;

/// A file of rules.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    /// Where it came from, for the console: a path, or `built in`.
    pub origin: &'a str,
    /// Its text.
    pub text: &'a str,
}

/// Whether a rule runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// On every event.
    Running,
    /// Turned off by its author.
    Off,
    /// It cannot, for this reason.
    Failed(String),
}

/// A rule, as the console lists it.
#[derive(Clone, Debug)]
pub struct Info {
    /// The rule's id.
    pub id: String,
    /// What it detects.
    pub title: String,
    /// The same at length.
    pub description: String,
    /// How urgent a match is.
    pub level: Severity,
    /// Its tags.
    pub tags: Vec<String>,
    /// What else may cause a match.
    pub false_positives: Vec<String>,
    /// The file it came from.
    pub origin: String,
    /// That of the rule with the same id it took the place of.
    pub replaced: Option<String>,
    /// Whether it runs.
    pub state: State,
    /// How many attack cases it was tested on.
    pub attack_tests: usize,
    /// How many benign cases it was tested on.
    pub benign_tests: usize,
    /// Whether it follows other rules rather than events.
    pub correlation: bool,
    /// Whether a match raises an alert, rather than only feeding other
    /// rules.
    pub raises: bool,
    /// Whether nothing narrows down which events it is tried on.
    pub every_event: bool,
}

/// A rule that runs.
struct Running {
    info: usize,
    raises: bool,
    group_by: Vec<Field>,
    /// The correlations that follow it, and its place among their rules.
    feeds: Vec<(u32, usize)>,
}

/// The rules, compiled. Shared by every worker and never changed.
#[derive(Default)]
pub struct Ruleset {
    engine: Engine,
    /// Rules on events first, in the engine's order, then correlations.
    running: Vec<Running>,
    correlations: Vec<Correlation>,
    infos: Vec<Info>,
}

/// What the correlations have seen, one for the whole hub.
pub struct Memory {
    tables: Vec<Table>,
    chain: Vec<u32>,
}

/// A rule that matched.
#[derive(Clone, Copy, Debug)]
pub struct Match<'a> {
    /// The rule, for [`Ruleset::info`].
    pub rule: u32,
    /// How many events it took that no earlier match of the rule was about,
    /// so adding them up counts each once.
    pub count: u32,
    /// The latest of all it took, oldest first.
    pub behind: &'a [EventRef],
}

impl Ruleset {
    /// Loads `sources`. A later rule replaces an earlier one with the same
    /// id, so an operator's file can change or turn off a built-in rule.
    pub fn load(sources: &[Source<'_>]) -> Ruleset {
        Ruleset::switched(sources, &HashMap::new())
    }

    /// The same with the rules in `switches`, by id, on or off whatever
    /// their files say.
    pub fn switched(sources: &[Source<'_>], switches: &HashMap<String, bool>) -> Ruleset {
        let (mut infos, rules) = read(sources);
        for info in &mut infos {
            match (&info.state, switches.get(&info.id)) {
                (State::Failed(_), _) | (_, None) => {}
                (_, Some(true)) => info.state = State::Running,
                (_, Some(false)) => info.state = State::Off,
            }
        }
        // A rule that fails its tests may be one that others follow, so
        // this repeats until nothing more falls out. Each round but the
        // last fails at least one rule.
        let mut tested = vec![false; infos.len()];
        let mut set = loop {
            let mut set = Ruleset::build(&rules, &mut infos);
            let failed = set.test(&rules, &mut infos, &mut tested);
            if !failed {
                break set;
            }
        };
        for (i, r) in (0u32..).zip(&set.running) {
            if let Some(info) = infos.get_mut(r.info) {
                info.raises = r.raises;
                info.every_event = set.engine.is_always(i);
            }
        }
        set.infos = infos;
        set
    }

    /// Compiles the rules that can run, marking those that cannot.
    fn build(rules: &[Option<Rule>], infos: &mut [Info]) -> Ruleset {
        let order = resolve(rules, infos);
        let mut place = HashMap::new();
        let mut running = Vec::new();
        let mut exprs: Vec<&Expr> = Vec::new();
        let mut correlations = Vec::new();
        for &i in &order {
            let Some(Some(rule)) = rules.get(i) else {
                continue;
            };
            let at = running.len();
            place.insert(i, at);
            match &rule.body {
                Body::Event(e) => exprs.push(e),
                Body::Correlation(c) => correlations.push(c.clone()),
            }
            running.push(Running {
                info: i,
                // An informational match is context, not an alert.
                raises: rule.level > Severity::Info,
                group_by: match (&rule.group_by, &rule.body) {
                    (Some(g), _) => g.clone(),
                    (None, Body::Correlation(c)) => c.group_by.clone(),
                    (None, Body::Event(_)) => [ecs::HOST_NAME, ecs::USER_NAME, ecs::SOURCE_IP]
                        .iter()
                        .map(|n| Field::Named((*n).to_owned()))
                        .collect(),
                },
                feeds: Vec::new(),
            });
        }
        for &i in &order {
            let (Some(&at), Some(Some(rule))) = (place.get(&i), rules.get(i)) else {
                continue;
            };
            let (Body::Correlation(c), Ok(at)) = (&rule.body, u32::try_from(at)) else {
                continue;
            };
            for (n, name) in c.rules.iter().enumerate() {
                let follows = find(rules, name).and_then(|j| place.get(&j));
                if let Some(r) = follows.and_then(|j| running.get_mut(*j)) {
                    r.feeds.push((at, n));
                    r.raises &= c.generate;
                }
            }
        }
        // Each rule was checked as it was read, so only their sum can be too
        // much. Then none runs, and each says why.
        let engine = Engine::new(exprs).unwrap_or_else(|why| {
            for r in running.drain(..) {
                if let Some(info) = infos.get_mut(r.info) {
                    info.state = State::Failed(why.clone());
                }
            }
            correlations.clear();
            Engine::default()
        });
        Ruleset {
            engine,
            running,
            correlations,
            infos: Vec::new(),
        }
    }

    /// Runs the tests of every rule not yet tested. Returns whether any
    /// failed.
    fn test(&mut self, rules: &[Option<Rule>], infos: &mut [Info], tested: &mut [bool]) -> bool {
        let mut failed = false;
        for r in &self.running {
            let (Some(Some(rule)), Some(info), Some(done)) = (
                rules.get(r.info),
                infos.get_mut(r.info),
                tested.get_mut(r.info),
            ) else {
                continue;
            };
            if std::mem::replace(done, true) || (rule.attack.is_empty() && rule.benign.is_empty()) {
                continue;
            }
            if let Err(why) = try_cases(rule, rules) {
                info.state = State::Failed(why);
                failed = true;
            }
        }
        failed
    }

    /// Fresh memory for these rules' correlations.
    pub fn memory(&self) -> Memory {
        Memory {
            tables: self.correlations.iter().map(Table::new).collect(),
            chain: Vec::with_capacity(MAX_CHAIN),
        }
    }

    /// `m` for `next`, a later version of these rules: a correlation that is
    /// still the same goes on counting where it was.
    pub fn carry(&self, m: Memory, next: &Ruleset) -> Memory {
        let was = self.correlations.iter().zip(m.tables);
        let mut held: HashMap<&str, (&Correlation, Table)> = self.correlated().zip(was).collect();
        let tables = next.correlated().zip(&next.correlations);
        let tables = tables.map(|(id, c)| match held.remove(id) {
            Some((was, t)) if was == c => t,
            _ => Table::new(c),
        });
        Memory {
            tables: tables.collect(),
            chain: m.chain,
        }
    }

    /// The ids of the correlations that run, in order.
    fn correlated(&self) -> impl Iterator<Item = &str> {
        let events = self.running.len() - self.correlations.len();
        let of = |r: &Running| self.infos.get(r.info).map_or("", |i| i.id.as_str());
        self.running.iter().skip(events).map(of)
    }

    /// The rules that run and follow the rule with this id.
    pub fn followed_by<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a Info> {
        let of = |r: &Running| self.infos.get(r.info).is_some_and(|i| i.id == id);
        let feeds = self.running.iter().find(move |r| of(r)).map(|r| &r.feeds);
        let all = feeds.into_iter().flatten();
        all.filter_map(|(c, _)| self.info(*c))
    }

    /// Every rule known, running or not.
    pub fn infos(&self) -> &[Info] {
        &self.infos
    }

    /// How many rules run.
    pub fn running(&self) -> usize {
        self.running.len()
    }

    /// The rule a [`Match`] is of.
    pub fn info(&self, rule: u32) -> Option<&Info> {
        self.infos.get(self.running.get(rule as usize)?.info)
    }

    /// The running rule with this id.
    pub fn find(&self, id: &str) -> Option<u32> {
        let is = |r: &Running| self.infos.get(r.info).is_some_and(|i| i.id == id);
        u32::try_from(self.running.iter().position(is)?).ok()
    }

    /// Whether rule `rule` raises alerts.
    pub fn raises(&self, rule: u32) -> bool {
        self.running.get(rule as usize).is_some_and(|r| r.raises)
    }

    /// The fields rule `rule`'s alerts are grouped by.
    pub fn group_by(&self, rule: u32) -> &[Field] {
        self.running
            .get(rule as usize)
            .map_or(&[], |r| r.group_by.as_slice())
    }

    /// The rules on events that `e` matches, for [`Ruleset::follow`].
    /// Touches only `s`, so every worker can match at once.
    pub fn matches<'s>(&self, e: &Event, s: &'s mut Scratch) -> &'s [u32] {
        self.engine.run(e, s)
    }

    /// Whether anything comes of rule `rule` matching: an alert, or a
    /// correlation that follows it.
    pub fn matters(&self, rule: u32) -> bool {
        self.running
            .get(rule as usize)
            .is_some_and(|r| r.raises || !r.feeds.is_empty())
    }

    /// Takes in that `rule` matched `e`, and calls `f` for it and for each
    /// correlation that completes.
    pub fn follow(
        &self,
        rule: u32,
        e: &Event,
        at: EventRef,
        m: &mut Memory,
        mut f: impl FnMut(Match<'_>),
    ) {
        f(Match {
            rule,
            count: 1,
            behind: &[at],
        });
        let Memory { tables, chain } = m;
        let events = self.running.len() - self.correlations.len();
        chain.clear();
        chain.push(rule);
        let mut next = 0;
        while let Some(&r) = chain.get(next) {
            next += 1;
            let Some(r) = self.running.get(r as usize) else {
                break;
            };
            for &(c, place) in &r.feeds {
                let Some(t) = (c as usize)
                    .checked_sub(events)
                    .and_then(|i| tables.get_mut(i))
                else {
                    continue;
                };
                t.count(place, e, at, |count, behind| {
                    f(Match {
                        rule: c,
                        count,
                        behind,
                    });
                    // Correlations follow each other without cycles, but
                    // many may share a rule; the bound holds whatever the
                    // rules.
                    if chain.len() < MAX_CHAIN {
                        chain.push(c);
                    }
                });
            }
        }
    }

    /// The values that made `rule` match `e`: for a correlation, those of
    /// the rule it follows that `e` matches.
    pub fn explain(&self, rule: u32, e: &Event, s: &mut Scratch) -> Vec<Matched> {
        self.engine.run(e, s);
        let mut at = vec![rule];
        let mut out = Vec::new();
        for _ in 0..MAX_CHAIN {
            let Some(r) = at.pop() else { break };
            if (r as usize) < self.running.len() - self.correlations.len() {
                if s.matched(r) {
                    out.extend(self.engine.explain(r, e, s));
                }
                continue;
            }
            for (i, from) in (0u32..).zip(&self.running) {
                if from.feeds.iter().any(|(c, _)| *c == r) && !at.contains(&i) {
                    at.push(i);
                }
            }
        }
        out
    }
}

impl Memory {
    /// Groups thrown out of a full table while they still counted.
    pub fn evicted(&self) -> u64 {
        self.tables.iter().map(Table::evicted).sum()
    }
}

/// Reads every source: what the console shows of each rule, and the rule if
/// it could be read.
fn read(sources: &[Source<'_>]) -> (Vec<Info>, Vec<Option<Rule>>) {
    let mut infos: Vec<Info> = Vec::new();
    let mut rules: Vec<Option<Rule>> = Vec::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();
    for s in sources {
        for read in sigma::parse(s.text) {
            if infos.len() >= MAX_RULES {
                return (infos, rules);
            }
            let (info, rule) = match read {
                Ok(r) => (
                    Info {
                        id: r.id.clone(),
                        title: r.title.clone(),
                        description: r.description.clone(),
                        level: r.level,
                        tags: r.tags.clone(),
                        false_positives: r.false_positives.clone(),
                        origin: s.origin.to_owned(),
                        replaced: None,
                        state: if r.enabled {
                            State::Running
                        } else {
                            State::Off
                        },
                        attack_tests: r.attack.len(),
                        benign_tests: r.benign.len(),
                        correlation: matches!(r.body, Body::Correlation(_)),
                        raises: false,
                        every_event: false,
                    },
                    Some(r),
                ),
                Err(e) => (
                    Info {
                        state: State::Failed(e.to_string()),
                        id: e.id,
                        title: e.title,
                        description: String::new(),
                        level: Severity::Info,
                        tags: Vec::new(),
                        false_positives: Vec::new(),
                        origin: s.origin.to_owned(),
                        replaced: None,
                        attack_tests: 0,
                        benign_tests: 0,
                        correlation: false,
                        raises: false,
                        every_event: false,
                    },
                    None,
                ),
            };
            // Only a rule that was read replaces another: a typo in an
            // operator's copy must not silently turn the original off.
            let replaces = rule
                .as_ref()
                .and_then(|r| by_id.get(&r.id).copied())
                .and_then(|i| infos.get_mut(i).zip(rules.get_mut(i)));
            match replaces {
                Some((i, r)) => {
                    let replaced = Some(std::mem::take(&mut i.origin));
                    (*i, *r) = (Info { replaced, ..info }, rule);
                }
                None => {
                    if rule.is_some() {
                        by_id.insert(info.id.clone(), infos.len());
                    }
                    infos.push(info);
                    rules.push(rule);
                }
            }
        }
    }
    (infos, rules)
}

/// The rule a correlation means by `name`: an id or a name.
fn find(rules: &[Option<Rule>], name: &str) -> Option<usize> {
    rules
        .iter()
        .position(|r| r.as_ref().is_some_and(|r| r.id == name || r.name == name))
}

/// The rules that can run, those on events first and each correlation after
/// what it follows. Marks correlations that follow a rule that cannot.
fn resolve(rules: &[Option<Rule>], infos: &mut [Info]) -> Vec<usize> {
    let mut order = Vec::new();
    let mut waiting = Vec::new();
    for (i, (rule, info)) in rules.iter().zip(infos.iter()).enumerate() {
        match rule.as_ref().filter(|_| info.state == State::Running) {
            Some(r) if matches!(r.body, Body::Event(_)) => order.push(i),
            Some(_) => waiting.push(i),
            None => {}
        }
    }
    let mut memory = 0;
    loop {
        let before = waiting.len();
        waiting.retain(|&i| {
            let Some(Some(rule)) = rules.get(i) else {
                return false;
            };
            let Body::Correlation(c) = &rule.body else {
                return false;
            };
            let mut why = None;
            for name in &c.rules {
                match find(rules, name) {
                    Some(j) if order.contains(&j) => {}
                    // Not placed yet; may be later, unless it follows us.
                    Some(j) if infos.get(j).is_some_and(|i| i.state == State::Running) => {
                        return true;
                    }
                    _ => why = Some(format!("it follows `{name}`, which is not running")),
                }
            }
            memory += Table::bytes(c);
            if memory > TOTAL_BYTES {
                memory -= Table::bytes(c);
                why = Some("the correlations together need too much memory".to_owned());
            }
            match (why, infos.get_mut(i)) {
                (Some(why), Some(info)) => info.state = State::Failed(why),
                _ => order.push(i),
            }
            false
        });
        if waiting.is_empty() {
            return order;
        }
        if waiting.len() == before {
            for i in waiting {
                if let Some(info) = infos.get_mut(i) {
                    info.state = State::Failed("it follows itself through other rules".to_owned());
                }
            }
            return order;
        }
    }
}

/// Runs `rule`'s own cases, with only the rules it follows beside it.
fn try_cases(rule: &Rule, rules: &[Option<Rule>]) -> Result<(), String> {
    let mut with = vec![rule.clone()];
    let mut next = 0;
    while let Some(r) = with.get(next) {
        next += 1;
        if let Body::Correlation(c) = &r.body {
            for name in &c.rules.clone() {
                if let Some(Some(r)) = find(rules, name).and_then(|i| rules.get(i))
                    && !with.iter().any(|w| w.id == r.id)
                {
                    with.push(r.clone());
                }
            }
        }
    }
    let with: Vec<Option<Rule>> = with.into_iter().map(Some).collect();
    let mut infos: Vec<Info> = with
        .iter()
        .flatten()
        .map(|r| Info {
            id: r.id.clone(),
            title: String::new(),
            description: String::new(),
            level: r.level,
            tags: Vec::new(),
            false_positives: Vec::new(),
            origin: String::new(),
            replaced: None,
            state: State::Running,
            attack_tests: 0,
            benign_tests: 0,
            correlation: false,
            raises: false,
            every_event: false,
        })
        .collect();
    let mut set = Ruleset::build(&with, &mut infos);
    set.infos = infos;
    let mut scratch = Scratch::new();
    for (cases, want) in [(&rule.attack, true), (&rule.benign, false)] {
        for (n, case) in (1..).zip(cases) {
            if set.try_case(case, &rule.id, &mut scratch) != want {
                return Err(if want {
                    format!("its attack test {n} does not match")
                } else {
                    format!("its benign test {n} matches")
                });
            }
        }
    }
    Ok(())
}

impl Ruleset {
    /// Whether the rule with this id matches during `case`.
    fn try_case(&self, case: &Case, id: &str, scratch: &mut Scratch) -> bool {
        let mut memory = self.memory();
        let mut time = 1_767_000_000_000_000_000i64;
        let mut e = Event::new(time, "", Limits::DEFAULT);
        let mut windows = winlog::Reader::new(Limits::DEFAULT);
        let mut audit = audit::Reader::new("test-host", &[], Limits::DEFAULT);
        let mut matched = false;
        let mut seq = 0;
        for step in case {
            for n in 1..=step.repeat {
                let fill = |s: &str| s.replace("{n}", &n.to_string());
                e.reset(time, &step.source);
                e.set_severity(step.severity);
                e.set_message(&fill(&step.message));
                for (name, value) in &step.fields {
                    e.push_field(name, &fill(value));
                }
                if let Some(xml) = &step.windows
                    && let Some((read, _)) = windows.read(&fill(xml))
                {
                    e.clone_from(read);
                }
                if let Some(lines) = &step.audit {
                    let mut take = |read: &Event| e.clone_from(read);
                    for l in fill(lines).lines() {
                        audit.line(l.as_bytes(), false, &mut take);
                    }
                    audit.flush(take);
                }
                if e.field(ecs::HOST_NAME).is_none() {
                    e.push_field(ecs::HOST_NAME, "test-host");
                }
                decode(&mut e, &mut Spare::default());
                // A test's times are the ones it gives, whatever the line.
                e.set_time_unix_nanos(time);
                seq += 1;
                let hits = self.matches(&e, scratch).to_vec();
                for r in hits {
                    self.follow(r, &e, EventRef { time, id: seq }, &mut memory, |m| {
                        matched |= self.info(m.rule).is_some_and(|i| i.id == id);
                    });
                }
                time += step.every_nanos;
            }
        }
        matched
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const LOGIN: &str = "title: Failed login\nid: failed\nname: failed_login\nlevel: low\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  s:\n    - Failed password\n  condition: s\n";
    const OK: &str = "title: Login\nid: ok\nlevel: informational\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  s:\n    - Accepted password\n  condition: s\n";
    const BRUTE: &str = "title: Brute force\nid: brute\nlevel: high\ncorrelation:\n  type: event_count\n  rules: [failed_login]\n  group-by: [source.ip]\n  timespan: 1m\n  condition: {gte: 3}\nwardeon:\n  tests:\n    attack:\n      - source: sshd\n        message: Failed password for root from 10.0.0.1 port 1 ssh2\n        repeat: 3\n    benign:\n      - source: sshd\n        message: Failed password for root from 10.0.0.{n} port 1 ssh2\n        repeat: 9\n";
    const BROKEN_IN: &str = "title: Broken in\nid: in\nlevel: critical\ncorrelation:\n  type: temporal_ordered\n  rules: [brute, ok]\n  group-by: [source.ip]\n  timespan: 10m\n";

    fn load(texts: &[&str]) -> Ruleset {
        let sources: Vec<Source<'_>> = texts
            .iter()
            .map(|text| Source {
                origin: "test",
                text,
            })
            .collect();
        Ruleset::load(&sources)
    }

    fn state<'a>(s: &'a Ruleset, id: &str) -> &'a State {
        &s.infos().iter().find(|i| i.id == id).unwrap().state
    }

    fn event(message: &str) -> Event {
        let mut e = Event::new(0, "sshd", Limits::DEFAULT);
        e.set_message(message);
        decode(&mut e, &mut Spare::default());
        e
    }

    /// As the public rules for Sigma are written, in the names they use.
    #[test]
    fn a_rule_for_a_maker_sees_the_lines_of_its_devices() {
        let rule = |id: &str, log: &str, selection: &str| {
            format!(
                "title: {id}\nid: {id}\nlevel: low\nlogsource: {{{log}}}\ndetection:\n  s: {selection}\n  condition: s\n"
            )
        };
        let rules = [
            rule("aaa", "product: cisco, service: aaa", "['no logging']"),
            rule("asa", "product: cisco, service: asa", "['no logging']"),
            rule("ios", "product: cisco, service: ios", "['no logging']"),
            rule(
                "admin",
                "product: fortigate, service: event",
                "{action: Add, cfgpath: system.admin, user: ann}",
            ),
            rule(
                "telnet",
                "category: firewall",
                "{dst_port: 23, action: [accept, permitted]}",
            ),
            rule(
                "wall",
                "product: cisco, category: firewall",
                "{dst_ip: 10.0.0.2}",
            ),
            rule("any", "category: network_device", "{source: '*'}"),
            rule("sensor", "category: network_sensor", "{source: '*'}"),
            rule("suricata", "product: suricata", "{dst_port: 23}"),
            rule(
                "snort",
                "product: snort, category: firewall",
                "{dst_port: 23}",
            ),
            rule(
                "through",
                "category: firewall",
                "{dst_port: 23, event.type: allowed}",
            ),
        ];
        let set = load(&rules.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(set.running(), rules.len(), "{:?}", set.infos());
        let mut s = Scratch::new();
        let mut ids = |line: &str| {
            let mut e = Event::new(0, wardeon_core::source::SYSLOG, Limits::DEFAULT);
            e.set_message(line);
            decode(&mut e, &mut Spare::default());
            let all = set.matches(&e, &mut s).iter();
            let mut ids: Vec<_> = all.map(|r| set.info(*r).unwrap().id.as_str()).collect();
            ids.sort_unstable();
            ids
        };
        for (line, want) in [
            (
                "%ASA-5-111008: User 'a' executed the 'no logging enable' command.",
                &["aaa", "any", "asa"][..],
            ),
            (
                "%PARSER-5-CFGLOG_LOGGEDCMD: User:a  logged command:no logging on",
                &["aaa", "any", "ios"],
            ),
            (
                "%ASA-6-106100: access-list a permitted tcp in/10.0.0.1(9) -> out/10.0.0.2(23) hit-cnt 1",
                &["any", "telnet", "through", "wall"],
            ),
            // What a sensor let through, a firewall may have stopped.
            (
                "01/01/2027-10:59:59.009999  [**] [1:9:1] a [**] [Priority: 3] {TCP} 10.0.0.1:9 -> 10.0.0.2:23",
                &["sensor", "suricata"],
            ),
            (
                "01/01-10:59:59.009999  [**] [1:9:1] a [**] [Priority: 3] {TCP} 10.0.0.1:9 -> 10.0.0.2:23",
                &["sensor", "snort"],
            ),
            (
                r#"date=1 devid="F" logid="1" type="event" user="ann" action="Add" cfgpath="system.admin""#,
                &["admin", "any"],
            ),
            ("<1>Dec 29 12:00:01 a app: no logging, dst_port=23", &[]),
        ] {
            assert_eq!(ids(line), want, "{line}");
        }
        let odd = rule("odd", "product: cisco, category: proxy", "[x]");
        let set = load(&[&odd]);
        let why = format!("{:?}", state(&set, "odd"));
        assert!(why.contains("`proxy` is not a category"), "{why}");
    }

    #[test]
    fn a_chain_of_correlations_runs_end_to_end() {
        // Given out of order: what follows comes first.
        let set = load(&[BROKEN_IN, BRUTE, OK, LOGIN]);
        assert_eq!(set.running(), 4, "{:?}", set.infos());
        let (mut m, mut s) = (set.memory(), Scratch::new());
        let mut run = |msg: &str, t: i64| {
            let e = event(msg);
            let mut got = Vec::new();
            for r in set.matches(&e, &mut s).to_vec() {
                let at = EventRef {
                    time: t * 1_000_000_000,
                    id: t as u64,
                };
                set.follow(r, &e, at, &mut m, |x| {
                    got.push((set.info(x.rule).unwrap().id.clone(), x.behind.len()));
                });
            }
            got
        };
        let bad = "Failed password for root from 10.0.0.1 port 1 ssh2";
        let good = "Accepted password for root from 10.0.0.1 port 1 ssh2";
        assert_eq!(run(good, 0), [("ok".into(), 1)]);
        assert_eq!(run(bad, 1), [("failed".into(), 1)]);
        assert_eq!(run(bad, 2), [("failed".into(), 1)]);
        assert_eq!(run(bad, 3), [("failed".into(), 1), ("brute".into(), 3)]);
        assert_eq!(run(good, 4), [("ok".into(), 1), ("in".into(), 2)]);
        assert_eq!(
            run("Accepted password for root from 10.0.0.2 port 1 ssh2", 5),
            [("ok".into(), 1)]
        );
    }

    #[test]
    fn a_followed_rule_raises_nothing_itself_unless_asked() {
        let raises =
            |set: &Ruleset, id: &str| set.infos().iter().find(|i| i.id == id).unwrap().raises;
        let set = load(&[LOGIN, OK, BRUTE]);
        assert!(raises(&set, "brute") && !raises(&set, "failed"));
        assert!(!raises(&set, "ok"), "informational");
        let set = load(&[
            LOGIN,
            &BRUTE.replace("  timespan", "  generate: true\n  timespan"),
        ]);
        assert!(raises(&set, "failed"));
        assert!(raises(&load(&[LOGIN]), "failed"));
    }

    #[test]
    fn a_rule_that_fails_its_test_does_not_run_nor_what_follows_it() {
        let set = load(&[LOGIN, OK, &BRUTE.replace("gte: 3", "gte: 4"), BROKEN_IN]);
        assert_eq!(
            state(&set, "brute"),
            &State::Failed("its attack test 1 does not match".into())
        );
        assert_eq!(
            state(&set, "in"),
            &State::Failed("it follows `brute`, which is not running".into())
        );
        assert_eq!(state(&set, "failed"), &State::Running);
        let set = load(&[
            LOGIN,
            &BRUTE.replace("group-by: [source.ip]", "group-by: [user.name]"),
        ]);
        assert_eq!(
            state(&set, "brute"),
            &State::Failed("its benign test 1 matches".into())
        );
    }

    #[test]
    fn a_later_rule_replaces_or_turns_off_an_earlier_one() {
        let off = format!("{LOGIN}wardeon:\n  enabled: false\n");
        let set = load(&[LOGIN, BRUTE, &off]);
        assert_eq!(set.infos().len(), 2);
        assert_eq!(state(&set, "failed"), &State::Off);
        assert_eq!(set.running(), 0);
        // A copy with a mistake in it leaves the original running.
        let set = load(&[LOGIN, &LOGIN.replace("condition: s", "condition: x")]);
        assert_eq!(set.infos().len(), 2);
        assert_eq!(set.running(), 1);
    }

    #[test]
    fn rules_that_follow_each_other_do_not_run() {
        let a = BRUTE
            .replace("id: brute", "id: a")
            .replace("[failed_login]", "[b]");
        let b = BRUTE
            .replace("id: brute", "id: b")
            .replace("[failed_login]", "[a]");
        let set = load(&[&a, &b]);
        assert_eq!(set.running(), 0);
        assert!(matches!(state(&set, "a"), State::Failed(w) if w.contains("itself")));
    }

    #[test]
    fn a_correlation_is_explained_by_what_it_follows() {
        let set = load(&[LOGIN, BRUTE]);
        let rule = (0..2)
            .find(|r| set.info(*r).unwrap().id == "brute")
            .unwrap();
        let e = event("Failed password for root from 10.0.0.1 port 1 ssh2");
        let why = set.explain(rule, &e, &mut Scratch::new());
        let tests: Vec<_> = why.iter().map(|m| m.test.as_str()).collect();
        assert_eq!(tests, ["is sshd", "contains failed password"]);
    }

    #[test]
    fn a_rule_is_switched_whatever_its_file_says() {
        let off = format!("{LOGIN}wardeon:\n  enabled: false\n");
        let sources = |text| {
            [Source {
                origin: "test",
                text,
            }]
        };
        let to = |on| HashMap::from([("failed".to_owned(), on)]);
        let set = Ruleset::switched(&sources(&off), &to(true));
        assert_eq!(state(&set, "failed"), &State::Running);
        let set = Ruleset::switched(&sources(LOGIN), &to(false));
        assert_eq!(state(&set, "failed"), &State::Off);
        // Nobody can switch on what cannot be read.
        let broken = LOGIN.replace("condition: s", "condition: x");
        let set = Ruleset::switched(&sources(&broken), &to(true));
        assert!(matches!(state(&set, "failed"), State::Failed(_)));
    }

    #[test]
    fn a_rule_says_what_it_replaced() {
        let sources = [("first", LOGIN), ("second", LOGIN)];
        let set = Ruleset::load(&sources.map(|(origin, text)| Source { origin, text }));
        let i = set.infos().first().unwrap();
        assert_eq!(
            (i.origin.as_str(), i.replaced.as_deref()),
            ("second", Some("first"))
        );
    }

    #[test]
    fn a_correlation_that_stays_the_same_goes_on_counting() {
        let run = |set: &Ruleset, m: &mut Memory, t: i64| {
            let e = event("Failed password for root from 10.0.0.1 port 1 ssh2");
            let at = EventRef {
                time: t * 1_000_000_000,
                id: t as u64,
            };
            let mut fired = false;
            for r in set.matches(&e, &mut Scratch::new()).to_vec() {
                set.follow(r, &e, at, m, |x| {
                    fired |= set.info(x.rule).unwrap().id == "brute";
                });
            }
            fired
        };
        let three = load(&[LOGIN, BRUTE]);
        let mut m = three.memory();
        assert!(!run(&three, &mut m, 1) && !run(&three, &mut m, 2));
        // Another rule came, and the rules stand in another order.
        let more = load(&[BROKEN_IN, OK, BRUTE, LOGIN]);
        let mut m = three.carry(m, &more);
        assert!(run(&more, &mut m, 3));
        // One that counts otherwise begins anew.
        let mut m = three.memory();
        assert!(!run(&three, &mut m, 1) && !run(&three, &mut m, 2));
        let longer = load(&[LOGIN, &BRUTE.replace("timespan: 1m", "timespan: 2m")]);
        let mut m = three.carry(m, &longer);
        assert!(!run(&longer, &mut m, 3));
    }
}
