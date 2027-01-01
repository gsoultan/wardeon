// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What raises no alert although a rule matches it (ADR 0016).
//!
//! An exception is a hole in what Wardeon watches, so it is as small as
//! whoever makes it says: one rule, and conditions that all have to hold. The
//! event is stored and found as before. None of them covers that somebody
//! changes the exceptions, and one for every rule covers nothing about
//! Wardeon itself: whoever takes over an account could otherwise begin with
//! that.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};

use wardeon_core::{Event, source};
use wardeon_detect::correlate::value;
use wardeon_detect::network::{Network, cidr};
use wardeon_detect::pattern::{Part, Pattern};
use wardeon_detect::ruleset::Ruleset;
use wardeon_detect::sigma::{Field, field};

use crate::accounts::{Failed, replace};
use crate::alerts::{MAX_VALUE_BYTES, cut};
use crate::book::{self, Block};
use crate::proto::wardeon::v1 as pb;
use pb::Comparison;

const FILE: &str = "exceptions";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-exceptions 1";

/// The most exceptions, those included that hold no longer.
pub const MAX_EXCEPTIONS: usize = 500;
const MAX_CONDITIONS: usize = 5;
const MAX_FIELD_BYTES: usize = 128;
const MAX_REASON_CHARS: usize = 500;
/// The shortest part of a value to ask for. Anything shorter is in nearly
/// every value.
const MIN_PART_CHARS: usize = 3;
/// The furthest an end can be away.
const MAX_UNTIL: i64 = 10 * 366 * 24 * 3600 * 1_000_000_000;

/// What the hub's own events about exceptions have as their action, and the
/// rule that makes them alerts.
pub const ADDED: &str = "exception-added";
pub const REMOVED: &str = "exception-removed";
const WATCH: &str = "51e3689e-a8cd-49c8-aa2a-7d1926627b37";

/// Which comparisons there are, by their word in the file and in a sentence.
const COMPARISONS: [(&str, &str, Comparison); 5] = [
    ("is", "is", Comparison::Is),
    ("starts-with", "starts with", Comparison::StartsWith),
    ("ends-with", "ends with", Comparison::EndsWith),
    ("contains", "contains", Comparison::Contains),
    ("in-network", "is in", Comparison::InNetwork),
];

#[derive(Clone, Debug)]
enum Test {
    /// Compared with what an alert shows of the value.
    Whole(Pattern),
    Part(Pattern),
    Network(Network),
}

#[derive(Clone, Debug)]
struct Condition {
    field: Field,
    comparison: Comparison,
    value: String,
    test: Test,
}

/// Something that raises no alert.
pub struct Exception {
    pub id: u64,
    /// Empty for every rule.
    rule: String,
    conditions: Vec<Condition>,
    reason: String,
    by: String,
    created: i64,
    until: i64,
    held: AtomicU64,
    last: AtomicI64,
}

impl Condition {
    fn new(given: &pb::Condition) -> Result<Condition, String> {
        let name = given.field.trim();
        let ok = (1..=MAX_FIELD_BYTES).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_graphic());
        if !ok {
            return Err("name a field of the event, such as source.ip".into());
        }
        let value = match given.comparison {
            Comparison::InNetwork => given.value.trim(),
            // A space that was copied along would match no address.
            Comparison::Is if given.value.trim().parse::<IpAddr>().is_ok() => given.value.trim(),
            _ => given.value.as_str(),
        };
        if value.trim().is_empty() || value.len() > MAX_VALUE_BYTES {
            return Err(format!("a value is 1 to {MAX_VALUE_BYTES} bytes"));
        }
        let text = || Part::Text(value.to_owned());
        let parts = match given.comparison {
            Comparison::Unspecified => return Err("say how the value is compared".into()),
            Comparison::Is => vec![text()],
            Comparison::StartsWith => vec![text(), Part::Any],
            Comparison::EndsWith => vec![Part::Any, text()],
            Comparison::Contains => vec![Part::Any, text(), Part::Any],
            Comparison::InNetwork => Vec::new(),
        };
        let test = match given.comparison {
            Comparison::InNetwork => match cidr(value) {
                Some((_, 0)) => return Err(format!("every address is in {value}")),
                Some((a, bits)) => Test::Network(Network::new(a, bits)),
                None => {
                    return Err(format!("{value:?} is no network such as 10.0.0.0/8"));
                }
            },
            Comparison::Is if name.ends_with(".ip") && value.contains('/') => {
                return Err(format!(
                    "no address is {value:?}; for a network, choose in network"
                ));
            }
            Comparison::Is => Test::Whole(pattern(parts)?),
            _ if value.chars().count() < MIN_PART_CHARS => {
                return Err(format!(
                    "a part of a value is at least {MIN_PART_CHARS} characters; a shorter one is \
                     nearly everywhere"
                ));
            }
            _ => Test::Part(pattern(parts)?),
        };
        Ok(Condition {
            field: field(name),
            comparison: given.comparison,
            value: value.to_owned(),
            test,
        })
    }

    fn holds(&self, e: &Event) -> bool {
        value(&self.field, e).is_some_and(|v| match &self.test {
            Test::Whole(p) => p.matches(cut(v, MAX_VALUE_BYTES)),
            Test::Part(p) => p.matches(v),
            Test::Network(n) => n.has(v),
        })
    }

    fn told(&self) -> pb::Condition {
        pb::Condition {
            field: self.field.to_string(),
            comparison: self.comparison,
            value: self.value.clone(),
        }
    }
}

fn pattern(parts: Vec<Part>) -> Result<Pattern, String> {
    Pattern::new(parts, false)?.ok_or_else(|| "a value is missing".to_owned())
}

/// What an exception for the rule behind `a` can be about, with the values of
/// `a` and of its latest event.
pub fn fields(rules: &Ruleset, a: &pb::Alert, events: &[pb::Event]) -> Vec<pb::Field> {
    let Some(rule) = rules.find(&a.rule_id).filter(|_| a.rule_id != WATCH) else {
        return Vec::new();
    };
    let mut all: Vec<pb::Field> = Vec::new();
    let mut add = |name: &str, value: &str| {
        if !value.trim().is_empty() && !all.iter().any(|f| f.name == name) {
            all.push(pb::Field {
                name: name.to_owned(),
                value: cut(value, MAX_VALUE_BYTES).to_owned(),
            });
        }
    };
    a.about.iter().for_each(|f| add(&f.name, &f.value));
    let Some(last) = events.iter().max_by_key(|e| e.time_unix_nanos) else {
        return all;
    };
    let by = rules.group_by(rule);
    let any = !rules.info(rule).is_some_and(|i| i.correlation);
    let of = |name: &str| any || by.iter().any(|f| f.to_string() == name);
    if of("source") {
        add("source", &last.source);
    }
    for f in last.fields.iter().filter(|f| of(&f.name)) {
        add(&f.name, &f.value);
    }
    if of("message") {
        add("message", &last.message);
    }
    all
}

/// The words for a comparison, in the file and in a sentence.
fn words(c: Comparison) -> (&'static str, &'static str) {
    let found = COMPARISONS.iter().find(|(_, _, of)| *of == c);
    found.map_or(("", ""), |(word, text, _)| (word, text))
}

impl Exception {
    /// What was asked for as an exception.
    ///
    /// # Errors
    /// If it makes no sense, in words for whoever asked.
    fn new(given: &pb::Exception, id: u64, by: &str, created: i64) -> Result<Exception, String> {
        let n = given.conditions.len();
        if n == 0 || n > MAX_CONDITIONS {
            return Err(format!("an exception has 1 to {MAX_CONDITIONS} conditions"));
        }
        let reason = given.reason.trim();
        let chars = reason.chars().count();
        if chars == 0 || chars > MAX_REASON_CHARS {
            return Err(format!("say why, in 1 to {MAX_REASON_CHARS} characters"));
        }
        let conditions = given.conditions.iter().map(Condition::new);
        Ok(Exception {
            id,
            rule: given.rule_id.clone(),
            conditions: conditions.collect::<Result<_, _>>()?,
            reason: reason.to_owned(),
            by: by.to_owned(),
            created,
            until: given.until_unix_nanos.max(0),
            held: AtomicU64::new(0),
            last: AtomicI64::new(0),
        })
    }

    /// Whether it can be added at `now`.
    fn check(&self, rules: &Ruleset, now: i64) -> Result<(), String> {
        if self.until != 0 && self.until <= now {
            return Err("the end is in the past".into());
        }
        if self.until > now.saturating_add(MAX_UNTIL) {
            return Err("the end is at most ten years away; without one it stays".into());
        }
        self.of_rule(rules).map(|_| ())
    }

    /// Which rule it is for, by its place among `rules`; `None` if it is for
    /// every one.
    ///
    /// # Errors
    /// If it cannot cover anything with these rules, in words.
    fn of_rule(&self, rules: &Ruleset) -> Result<Option<u32>, String> {
        if self.rule.is_empty() {
            return Ok(None);
        }
        if self.rule == WATCH {
            return Err("that somebody changes the exceptions always raises an alert".into());
        }
        let rule = rules.find(&self.rule).filter(|r| rules.raises(*r));
        let rule = rule.ok_or("there is no such rule that raises alerts")?;
        if self.fits(rules, rule) {
            return Ok(Some(rule));
        }
        let about: Vec<String> = rules.group_by(rule).iter().map(Field::to_string).collect();
        if about.is_empty() {
            return Err(
                "this rule counts events of everything together, so nothing can be left \
                        out of it"
                    .into(),
            );
        }
        Err(format!(
            "this rule counts events, and an exception can only be about what it counts them by: {}",
            about.join(", ")
        ))
    }

    /// Whether what it asks for is the same for all events behind an alert of
    /// rule `rule`. Otherwise the event that happened to be the last would
    /// decide.
    fn fits(&self, rules: &Ruleset, rule: u32) -> bool {
        let by = rules.group_by(rule);
        !rules.info(rule).is_some_and(|i| i.correlation)
            || self.conditions.iter().all(|c| by.contains(&c.field))
    }

    /// Whether it still is in force.
    pub fn is_on(&self, now: i64) -> bool {
        self.until == 0 || now < self.until
    }

    /// Whether it covers `e`, which is counted if so.
    fn take(&self, e: &Event, now: i64) -> bool {
        // What costs least to compare goes first, and nearly always settles
        // it: there may be 500 to go through for an event.
        let is_part = |c: &&Condition| matches!(c.test, Test::Part(_));
        let (first, then) = (self.conditions.iter(), self.conditions.iter());
        let covers = self.is_on(now)
            && first.filter(|c| !is_part(c)).all(|c| c.holds(e))
            && then.filter(is_part).all(|c| c.holds(e));
        if covers {
            self.held.fetch_add(1, Relaxed);
            self.last.store(now, Relaxed);
        }
        covers
    }

    fn same(&self, other: &Exception) -> bool {
        let of = |e: &Exception| {
            let all = e.conditions.iter();
            let mut all: Vec<_> = all
                .map(|c| (c.field.clone(), words(c.comparison), c.value.clone()))
                .collect();
            all.sort();
            (e.rule.clone(), all)
        };
        of(self) == of(other)
    }

    /// What raises no alert, for a sentence.
    pub fn what(&self, rules: &Ruleset) -> String {
        let mut text = match self.title(rules) {
            _ if self.rule.is_empty() => "no rule raises an alert".to_owned(),
            Some(title) => format!("the rule {title:?} raises no alert"),
            None => format!("the rule {} raises no alert", self.rule),
        };
        let mut word = "where";
        for c in &self.conditions {
            let (field, how, value) = (&c.field, words(c.comparison).1, &c.value);
            let _ = write!(text, " {word} {field} {how} {value:?}");
            word = "and";
        }
        text
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn until(&self) -> i64 {
        self.until
    }

    fn title<'r>(&self, rules: &'r Ruleset) -> Option<&'r str> {
        let mut infos = rules.infos().iter();
        infos.find(|i| i.id == self.rule).map(|i| i.title.as_str())
    }

    /// What the console is told of it.
    fn told(&self, rules: &Ruleset) -> pb::Exception {
        pb::Exception {
            id: self.id,
            rule_id: self.rule.clone(),
            conditions: self.conditions.iter().map(Condition::told).collect(),
            reason: self.reason.clone(),
            until_unix_nanos: self.until,
            rule_title: self.title(rules).unwrap_or_default().to_owned(),
            by: self.by.clone(),
            created_unix_nanos: self.created,
            held: self.held.load(Relaxed),
            last_held_unix_nanos: self.last.load(Relaxed),
            problem: self.of_rule(rules).err().unwrap_or_default(),
        }
    }

    /// Its lines in the file.
    fn write(&self, out: &mut String) {
        let (id, rule, by) = (self.id, &self.rule, &self.by);
        let _ = writeln!(out, "exception {id}\nrule {rule}\nby {by}");
        let _ = writeln!(out, "made {}\nuntil {}", self.created, self.until);
        let _ = writeln!(out, "reason {}", one_line(&self.reason));
        for c in &self.conditions {
            let (word, _) = words(c.comparison);
            let _ = writeln!(out, "{word} {} {}", c.field, one_line(&c.value));
        }
    }

    fn read(block: &Block<'_>) -> Option<Exception> {
        let mut given = pb::Exception {
            rule_id: block.get("rule")?.to_owned(),
            reason: lines(block.get("reason")?),
            until_unix_nanos: block.get("until")?.parse().ok()?,
            ..pb::Exception::default()
        };
        for (word, rest) in &block.lines {
            if ["rule", "by", "made", "until", "reason"].contains(word) {
                continue;
            }
            // A condition this version does not know would make the
            // exception wider if it were left out.
            let (_, _, comparison) = COMPARISONS.iter().find(|(w, _, _)| w == word)?;
            let (field, value) = rest.split_once(' ')?;
            given.conditions.push(pb::Condition {
                field: field.to_owned(),
                comparison: *comparison,
                value: lines(value),
            });
        }
        let made = block.get("made")?.parse().ok()?;
        Exception::new(&given, block.id?, block.get("by")?, made).ok()
    }
}

/// `text` without line breaks, which [`lines`] puts back.
fn one_line(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\\' => match chars.next() {
                Some('n') => '\n',
                Some('r') => '\r',
                Some(c) => c,
                None => '\\',
            },
            c => c,
        });
    }
    out
}

/// What the file says.
#[derive(Clone, Default)]
struct Book {
    all: Vec<Arc<Exception>>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "exception")? {
            match Exception::read(&block) {
                Some(e) => book.all.push(Arc::new(e)),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        self.all.iter().for_each(|e| e.write(&mut s));
        s.extend(self.unread.iter().map(String::as_str));
        s
    }
}

/// The exceptions as they are looked for.
#[derive(Default)]
struct Live {
    book: Book,
    /// Those for one rule, by its place among the rules.
    of_rule: HashMap<u32, Vec<Arc<Exception>>>,
    of_all: Vec<Arc<Exception>>,
}

impl Live {
    fn new(book: Book, rules: &Ruleset) -> Live {
        let mut live = Live::default();
        for e in &book.all {
            match e.of_rule(rules) {
                Ok(None) => live.of_all.push(Arc::clone(e)),
                Ok(Some(r)) => live.of_rule.entry(r).or_default().push(Arc::clone(e)),
                // The rule was removed or changed since. The console shows it.
                Err(_) => {}
            }
        }
        live.book = book;
        live
    }
}

/// The exceptions, for the API and the thread that takes events.
pub struct Exceptions {
    data: PathBuf,
    live: RwLock<Live>,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
}

impl Exceptions {
    /// Reads the exceptions in the hub's folder.
    ///
    /// # Errors
    /// If the file with them is there and cannot be read.
    pub fn open(data: &Path, rules: &Ruleset) -> io::Result<Exceptions> {
        let book = book::open(data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            eprintln!(
                "wardeon-hub: {} exception(s) are not used: this version cannot read them",
                book.unread.len()
            );
        }
        Ok(Exceptions {
            data: data.to_owned(),
            live: RwLock::new(Live::new(book, rules)),
            changing: Mutex::default(),
        })
    }

    fn live(&self) -> RwLockReadGuard<'_, Live> {
        self.live.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `e`, which some rule matches, is to raise no alert whatever
    /// the rule. Then none that counts events may count it either: with
    /// others it would raise one. Counts it if so.
    pub fn cover_all(&self, e: &Event, now: i64) -> bool {
        e.source() != source::HUB && self.live().of_all.iter().any(|x| x.take(e, now))
    }

    /// Whether `e`, for which rule `rule` is about to raise an alert, is to
    /// raise none. Counts it if so.
    pub fn cover(&self, rule: u32, e: &Event, now: i64) -> bool {
        let live = self.live();
        live.of_rule
            .get(&rule)
            .is_some_and(|all| all.iter().any(|x| x.take(e, now)))
    }

    /// All of them, the latest first, and how many more there are that cannot
    /// be read.
    pub fn all(&self, rules: &Ruleset) -> (Vec<pb::Exception>, usize) {
        let live = self.live();
        let all = live.book.all.iter().rev().map(|e| e.told(rules)).collect();
        (all, live.book.unread.len())
    }

    /// Changes them, in the file first. Waits for the disk.
    fn change<T>(
        &self,
        rules: &Ruleset,
        change: impl FnOnce(&mut Book) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.live().book.clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &book.text()).map_err(Failed::File)?;
        let live = Live::new(book, rules);
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = live;
        Ok(done)
    }

    /// Adds one, which `by` asks for.
    ///
    /// # Errors
    /// If it makes no sense, or the file cannot be written.
    pub fn add(
        &self,
        rules: &Ruleset,
        given: &pb::Exception,
        by: &str,
        now: i64,
    ) -> Result<Arc<Exception>, Failed> {
        self.change(rules, |book| {
            let last = book.all.iter().map(|e| e.id).max().unwrap_or(0);
            let id = u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1);
            let new = Exception::new(given, id, by, now)?;
            new.check(rules, now)?;
            // One that holds no longer makes room for the same again.
            book.all.retain(|e| e.is_on(now) || !e.same(&new));
            if book.all.iter().any(|e| e.same(&new)) {
                return Err("there is this exception already".into());
            }
            if book.all.len() + book.unread.len() >= MAX_EXCEPTIONS {
                book.all.retain(|e| e.is_on(now));
            }
            if book.all.len() + book.unread.len() >= MAX_EXCEPTIONS {
                return Err(format!("there are {MAX_EXCEPTIONS} exceptions, the most"));
            }
            let new = Arc::new(new);
            book.all.push(Arc::clone(&new));
            Ok(new)
        })
    }

    /// Removes one.
    ///
    /// # Errors
    /// If there is none with this number, or the file cannot be written.
    pub fn remove(&self, rules: &Ruleset, id: u64) -> Result<Arc<Exception>, Failed> {
        self.change(rules, |book| {
            let at = book.all.iter().position(|e| e.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this exception is gone already".to_owned())
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use wardeon_core::{Limits, ecs};
    use wardeon_detect::ruleset::Source;

    use super::*;
    use crate::testing::Dir;
    use Comparison::{Contains, EndsWith, InNetwork, Is, StartsWith};

    const NOW: i64 = 1_800_000_000_000_000_000;
    const DAY: i64 = 24 * 3600 * 1_000_000_000;

    const RULES: &str = "\
title: Something odd
id: odd
level: high
logsource:
  product: linux
detection:
  sel:
    message|contains: odd
  condition: sel
wardeon:
  group-by: [host.name]
---
title: Many odd things
id: many-odd
level: high
correlation:
  type: event_count
  rules: [odd]
  group-by: [source.ip]
  timespan: 1m
  generate: true
  condition:
    gte: 3
---
title: One of many
id: part
level: low
logsource:
  product: linux
detection:
  sel:
    message|contains: part
  condition: sel
---
title: Many parts
id: many-parts
level: high
correlation:
  type: event_count
  rules: [part]
  timespan: 1m
  condition:
    gte: 3
";

    fn rules() -> Ruleset {
        let set = Ruleset::load(&[Source {
            origin: "test",
            text: RULES,
        }]);
        assert_eq!(set.running(), 4, "{:?}", set.infos());
        set
    }

    fn event(fields: &[(&str, &str)]) -> Event {
        let mut e = Event::new(NOW, "nginx", Limits::DEFAULT);
        e.set_message("something odd happened");
        for (k, v) in fields {
            e.push_field(k, v);
        }
        e
    }

    fn given(rule: &str, conditions: &[(&str, Comparison, &str)]) -> pb::Exception {
        let of = |(field, comparison, value): &(&str, Comparison, &str)| pb::Condition {
            field: (*field).into(),
            comparison: *comparison,
            value: (*value).into(),
        };
        pb::Exception {
            rule_id: rule.into(),
            conditions: conditions.iter().map(of).collect(),
            reason: "our own\nscanner \\n".into(),
            ..pb::Exception::default()
        }
    }

    struct World {
        dir: Dir,
        rules: Ruleset,
        all: Exceptions,
    }

    impl World {
        fn new() -> World {
            let (dir, rules) = (Dir::new(), rules());
            let all = Exceptions::open(dir.path(), &rules).unwrap();
            World { dir, rules, all }
        }

        fn add(&self, e: &pb::Exception) -> Result<u64, String> {
            self.all
                .add(&self.rules, e, "gembit", NOW)
                .map(|e| e.id)
                .map_err(|e| match e {
                    Failed::Asked(why) => why,
                    Failed::File(e) => e.to_string(),
                })
        }

        fn covers(&self, rule: &str, e: &Event, now: i64) -> bool {
            self.all.cover(self.rules.find(rule).unwrap(), e, now)
        }
    }

    #[test]
    fn one_covers_what_it_says_and_nothing_next_to_it() {
        let scanner = event(&[
            (ecs::SOURCE_IP, "10.1.2.3"),
            (ecs::URL_PATH, "/Admin/a.php"),
        ]);
        for (field, how, value, covers) in [
            (ecs::SOURCE_IP, Is, "10.1.2.3", true),
            (ecs::SOURCE_IP, Is, "10.1.2", false),
            (ecs::SOURCE_IP, Is, "10.1.2.33", false),
            (ecs::SOURCE_IP, InNetwork, "10.0.0.0/8", true),
            (ecs::SOURCE_IP, InNetwork, " ::ffff:10.1.2.3 ", true),
            (ecs::SOURCE_IP, InNetwork, "10.1.2.4", false),
            (ecs::SOURCE_IP, InNetwork, "10.2.0.0/16", false),
            (ecs::URL_PATH, Is, "/admin/A.php", true),
            (ecs::URL_PATH, StartsWith, "/admin/", true),
            (ecs::URL_PATH, StartsWith, "admin/", false),
            (ecs::URL_PATH, EndsWith, ".php", true),
            (ecs::URL_PATH, EndsWith, ".ph", false),
            (ecs::URL_PATH, Contains, "min/", true),
            (ecs::URL_PATH, Contains, "mine", false),
            // What a pattern would read as a wildcard is itself.
            (ecs::URL_PATH, Is, "/admin/*", false),
            ("source", Is, "nginx", true),
            ("message", Contains, "odd", true),
            (ecs::USER_NAME, Is, "root", false),
        ] {
            let w = World::new();
            w.add(&given("odd", &[(field, how, value)])).unwrap();
            let what = format!("{field} {how:?} {value}");
            assert_eq!(w.covers("odd", &scanner, NOW), covers, "{what}");
            // Another rule is not covered, whatever it matched.
            assert!(!w.covers("many-odd", &scanner, NOW), "{what}");
        }
    }

    #[test]
    fn all_conditions_have_to_hold() {
        let w = World::new();
        let both = [
            (ecs::SOURCE_IP, Is, "10.1.2.3"),
            (ecs::HOST_NAME, Is, "web-01"),
        ];
        w.add(&given("odd", &both)).unwrap();
        for (ip, host, covers) in [
            ("10.1.2.3", "web-01", true),
            ("10.1.2.3", "web-02", false),
            ("10.1.2.4", "web-01", false),
        ] {
            let e = event(&[(ecs::SOURCE_IP, ip), (ecs::HOST_NAME, host)]);
            assert_eq!(w.covers("odd", &e, NOW), covers, "{ip} {host}");
        }
        assert!(!w.covers("odd", &event(&[(ecs::SOURCE_IP, "10.1.2.3")]), NOW));
    }

    #[test]
    fn one_ends_when_it_says_and_counts_what_it_covered() {
        let w = World::new();
        let e = event(&[(ecs::SOURCE_IP, "10.1.2.3")]);
        let mut until = given("odd", &[(ecs::SOURCE_IP, Is, "10.1.2.3")]);
        until.until_unix_nanos = NOW + DAY;
        w.add(&until).unwrap();
        assert!(w.covers("odd", &e, NOW + 1) && w.covers("odd", &e, NOW + DAY - 1));
        assert!(!w.covers("odd", &e, NOW + DAY));
        let (all, _) = w.all.all(&w.rules);
        let one = all.first().unwrap();
        assert_eq!((one.held, one.last_held_unix_nanos), (2, NOW + DAY - 1));
        assert_eq!(one.rule_title, "Something odd");
        // The same again is refused while it holds, and takes its place after.
        assert!(w.add(&until).unwrap_err().contains("already"));
        until.until_unix_nanos = 0;
        let again = w.all.add(&w.rules, &until, "ann", NOW + DAY);
        assert_eq!(again.ok().unwrap().until(), 0);
        assert_eq!(w.all.all(&w.rules).0.len(), 1);
        assert!(w.covers("odd", &e, NOW + 1000 * DAY));
    }

    #[test]
    fn one_for_every_rule_covers_what_meets_it_but_nothing_about_wardeon() {
        let w = World::new();
        let ip = (ecs::SOURCE_IP, InNetwork, "10.1.2.0/24");
        let path = (ecs::URL_PATH, Contains, "/health");
        let copied = w.add(&given("odd", &[(ecs::SOURCE_IP, Is, " 10.1.2.3\t")]));
        let mut e = event(&[(ecs::SOURCE_IP, "10.1.2.3"), (ecs::URL_PATH, "/healthz")]);
        let other = event(&[(ecs::SOURCE_IP, "10.1.2.3"), (ecs::URL_PATH, "/login")]);
        let away = event(&[(ecs::SOURCE_IP, "10.1.9.3"), (ecs::URL_PATH, "/healthz")]);
        assert!(w.covers("odd", &e, NOW), "the space copied along with it");
        w.all.remove(&w.rules, copied.unwrap()).ok().unwrap();
        let id = w.add(&given("", &[path, ip])).unwrap();
        assert!(w.all.cover_all(&e, NOW));
        assert!(!w.all.cover_all(&other, NOW) && !w.all.cover_all(&away, NOW));
        // It is asked for once for an event, and not for each rule again.
        assert!(!w.covers("odd", &e, NOW));
        assert_eq!(w.all.all(&w.rules).0.first().unwrap().held, 1);
        e.set_source(source::HUB);
        assert!(!w.all.cover_all(&e, NOW));
        e.set_source("nginx");
        w.all.remove(&w.rules, id).ok().unwrap();
        assert!(!w.all.cover_all(&e, NOW));
    }

    #[test]
    fn what_makes_no_sense_is_refused_in_words() {
        let w = World::new();
        let ip = (ecs::SOURCE_IP, Is, "10.1.2.3");
        let long = "x".repeat(MAX_VALUE_BYTES + 1);
        let odd = |c: &[(&str, Comparison, &str)]| given("odd", c);
        let with = |f: &dyn Fn(&mut pb::Exception)| {
            let mut e = odd(&[ip]);
            f(&mut e);
            e
        };
        for (e, why) in [
            (odd(&[]), "1 to 5 conditions"),
            (odd(&[ip; 6]), "1 to 5 conditions"),
            (odd(&[("", Is, "a")]), "name a field"),
            (odd(&[("a b", Is, "a")]), "name a field"),
            (odd(&[("a\nrule", Is, "a")]), "name a field"),
            (odd(&[("a", Is, " ")]), "1 to 256"),
            (odd(&[("a", Is, &long)]), "1 to 256"),
            (
                odd(&[(ecs::SOURCE_IP, Is, "10.1.0.0/16")]),
                "choose in network",
            ),
            (odd(&[("a", Comparison::Unspecified, "a")]), "compared"),
            (odd(&[("a", Contains, "ab")]), "at least 3"),
            (odd(&[("a", StartsWith, "/")]), "at least 3"),
            (odd(&[("a", InNetwork, "0.0.0.0/0")]), "every address"),
            (odd(&[("a", InNetwork, "::/0")]), "every address"),
            (odd(&[("a", InNetwork, "web-01")]), "no network"),
            (odd(&[("a", InNetwork, "10.0.0.0/33")]), "no network"),
            (given("gone", &[ip]), "no such rule"),
            (given("part", &[ip]), "no such rule that raises"),
            (given("many-parts", &[ip]), "of everything together"),
            (given(WATCH, &[ip]), "always raises"),
            (
                given("many-odd", &[(ecs::HOST_NAME, Is, "web-01")]),
                "counts them by: source.ip",
            ),
            (with(&|e| e.reason = " \n".into()), "say why"),
            (with(&|e| e.reason = "é".repeat(501)), "say why"),
            (with(&|e| e.until_unix_nanos = NOW), "in the past"),
            (with(&|e| e.until_unix_nanos = i64::MAX), "ten years"),
        ] {
            let said = w.add(&e).unwrap_err();
            assert!(said.contains(why), "{said:?} does not say {why:?}");
        }
        assert!(w.all.all(&w.rules).0.is_empty());
    }

    #[test]
    fn they_are_read_as_they_were_written_and_what_is_unknown_is_kept_and_not_used() {
        let w = World::new();
        let breaks = "two\nlines \\n\\ and\rmore ";
        w.add(&given(
            "odd",
            &[
                (ecs::USER_AGENT, Is, breaks),
                (ecs::SOURCE_IP, InNetwork, "10.0.0.0/8"),
            ],
        ))
        .unwrap();
        w.add(&given("", &[(ecs::SOURCE_IP, StartsWith, "10.")]))
            .unwrap();
        let before = w.all.all(&w.rules).0;
        let path = w.dir.path().join(FILE);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A later version asks for more. Without that it would be wider.
        let later = "exception 9\nrule odd\nby ann\nmade 1\nuntil 0\nreason r\n\
                     is source.ip 10.9.9.9\nolder-than file.age 9\n";
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}{later}")).unwrap();
        let again = Exceptions::open(w.dir.path(), &w.rules).unwrap();
        assert_eq!(again.all(&w.rules), (before.clone(), 1));
        assert_eq!(
            before.last().unwrap().conditions.first().unwrap().value,
            breaks
        );
        let e = event(&[(ecs::SOURCE_IP, "9.9.9.9"), (ecs::USER_AGENT, breaks)]);
        let odd = w.rules.find("odd").unwrap();
        assert!(!again.cover(odd, &e, NOW) && !again.cover_all(&e, NOW));
        let one = given("odd", &[(ecs::USER_NAME, Is, "bob")]);
        again.add(&w.rules, &one, "ann", NOW).ok().unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().ends_with(later));

        std::fs::write(&path, "wardeon-exceptions 2\n").unwrap();
        let odd = Exceptions::open(w.dir.path(), &w.rules).err().unwrap();
        assert!(odd.to_string().contains("exceptions"), "{odd}");
    }

    /// Somebody changes a rule after there is an exception for it, or writes
    /// in the file what the console refuses.
    #[test]
    fn one_that_its_rule_no_longer_allows_covers_nothing_and_says_so() {
        let w = World::new();
        let host = (ecs::HOST_NAME, Is, "web-01");
        let mut text = format!("{HEAD}\n");
        for (id, rule) in [(1, "gone"), (2, WATCH), (3, "many-odd"), (4, "odd")] {
            let e = Exception::new(&given(rule, &[host]), id, "gembit", NOW).unwrap();
            e.write(&mut text);
        }
        std::fs::write(w.dir.path().join(FILE), text).unwrap();
        let all = Exceptions::open(w.dir.path(), &w.rules).unwrap();
        let e = event(&[(ecs::HOST_NAME, "web-01")]);
        let covers = |rule| all.cover(w.rules.find(rule).unwrap(), &e, NOW);
        assert_eq!((covers("odd"), covers("many-odd")), (true, false));
        let told = all.all(&w.rules).0;
        let told: Vec<_> = told.iter().map(|e| (e.id, &*e.problem)).collect();
        let whys = ["", "counts them by", "always raises", "no such rule"];
        assert_eq!(told.len(), whys.len());
        for ((id, said), (at, why)) in told.iter().zip(whys.iter().enumerate()) {
            assert_eq!(*id, 4 - u64::try_from(at).unwrap());
            assert!(
                said.contains(why) && said.is_empty() == why.is_empty(),
                "{said}"
            );
        }
    }

    #[test]
    fn there_are_never_more_than_the_most_and_old_ones_make_room() {
        let w = World::new();
        let one = |n: usize, until: i64| {
            let n = n.to_string();
            let mut e = given("odd", &[(ecs::USER_NAME, Is, &n)]);
            e.until_unix_nanos = until;
            e
        };
        // Written at once: one by one takes the disk a while.
        let mut text = format!("{HEAD}\n");
        for i in 0..MAX_EXCEPTIONS {
            let until = if i == 7 { NOW - 1 } else { 0 };
            let id = u64::try_from(i).unwrap() + 1;
            let e = Exception::new(&one(i, until), id, "gembit", NOW).unwrap();
            e.write(&mut text);
        }
        std::fs::write(w.dir.path().join(FILE), text).unwrap();
        let all = Exceptions::open(w.dir.path(), &w.rules).unwrap();
        all.add(&w.rules, &one(9000, 0), "gembit", NOW)
            .ok()
            .unwrap();
        let (told, _) = all.all(&w.rules);
        assert_eq!(told.len(), MAX_EXCEPTIONS);
        assert!(told.iter().all(|e| e.until_unix_nanos == 0));
        let full = all.add(&w.rules, &one(9001, 0), "gembit", NOW);
        assert!(matches!(full, Err(Failed::Asked(why)) if why.contains("500")));
    }
}
