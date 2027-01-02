// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! One check of how a host is set up: how it is written down, and what comes
//! of it for the settings of a host.

use std::collections::HashMap;

use wardeon_core::Severity;
use wardeon_detect::yaml::{self, Kind, Node};

use crate::proto::wardeon::v1::{CheckState, FoundSetting, Inventory, Setting};

/// The most checks in one file, and in all.
pub const MAX_CHECKS: usize = 1_000;
/// The largest file with checks.
const MAX_FILE_BYTES: usize = 1 << 20;
/// The most settings one check is about, and values one is compared with.
const MAX_EACH: usize = 50;
const MAX_ID: usize = 64;
const MAX_TITLE: usize = 200;
const MAX_TEXT: usize = 2_000;
/// The most that is told of what was found in one check.
const MAX_FOUND: usize = 50;

/// What a value has to be.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Test {
    Is(Vec<String>),
    IsNot(Vec<String>),
    AtLeast(i64),
    AtMost(i64),
    /// The rights to a file, of which it may have these and no others.
    Mode(u32),
    /// Words that must all be in it.
    Has(Vec<String>),
    /// What must not be in it, in no word.
    Lacks(Vec<String>),
}

/// Whether a setting has to be there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum There {
    Either,
    Must,
    MustNot,
}

/// What one setting has to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub setting: String,
    there: There,
    /// What holds if it is not set.
    unset: Option<String>,
    tests: Vec<Test>,
}

/// A check, in the words of whoever wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub area: String,
    pub severity: Severity,
    pub why: String,
    pub fix: String,
    pub controls: Vec<String>,
    /// All of these hold on a host it is about.
    pub applies: Vec<Condition>,
    /// One of each of these has to hold.
    pub expect: Vec<Vec<Condition>>,
}

/// How a host does in a check.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub state: CheckState,
    /// What is wrong, or if nothing is, what was looked at.
    pub found: Vec<FoundSetting>,
    pub more: usize,
}

/// What an agent told of its host, by name.
pub struct Told<'a> {
    all: HashMap<&'a str, Vec<&'a Setting>>,
    /// Whether that is all of it.
    whole: bool,
}

impl<'a> Told<'a> {
    pub fn new(of: &'a Inventory) -> Told<'a> {
        let mut all: HashMap<&str, Vec<&Setting>> = HashMap::new();
        for s in &of.settings {
            all.entry(s.name.as_str()).or_default().push(s);
        }
        Told {
            all,
            whole: of.left_out == 0,
        }
    }

    fn of(&self, name: &str) -> &[&'a Setting] {
        self.all.get(name).map_or(&[], Vec::as_slice)
    }
}

/// A number, or how long something takes, in seconds: "90", "2m", "1h30m".
fn number(text: &str) -> Option<i64> {
    let text = text.trim();
    if let Ok(n) = text.parse() {
        return Some(n);
    }
    let (mut all, mut n) = (0i64, None::<i64>);
    for b in text.bytes() {
        if b.is_ascii_digit() {
            let digit = i64::from(b - b'0');
            n = Some(n.unwrap_or(0).checked_mul(10)?.checked_add(digit)?);
            continue;
        }
        let unit = match b.to_ascii_lowercase() {
            b's' => 1,
            b'm' => 60,
            b'h' => 3_600,
            b'd' => 86_400,
            b'w' => 604_800,
            _ => return None,
        };
        all = all.checked_add(n.take()?.checked_mul(unit)?)?;
    }
    // A number without a unit at the end is one of seconds.
    (!text.is_empty()).then(|| all.checked_add(n.unwrap_or(0)))?
}

fn within(text: &str, part: &str) -> bool {
    crate::inventory::within(text, part)
}

impl Test {
    /// Whether `value` is right; `None` if it is nothing that could be.
    fn holds(&self, value: &str) -> Option<bool> {
        let value = value.trim();
        let same = |all: &[String]| all.iter().any(|v| v.eq_ignore_ascii_case(value));
        let word = |w: &String| {
            let words = value.split(|c: char| c == ',' || c.is_whitespace());
            { words }.any(|v| v.eq_ignore_ascii_case(w))
        };
        Some(match self {
            Test::Is(all) => same(all),
            Test::IsNot(all) => !same(all),
            Test::AtLeast(n) => number(value)? >= *n,
            Test::AtMost(n) => number(value)? <= *n,
            Test::Mode(most) => u32::from_str_radix(value, 8).ok()? & !most == 0,
            Test::Has(all) => all.iter().all(word),
            Test::Lacks(all) => !all.iter().any(|w| within(value, w)),
        })
    }
}

/// Whether all of `each` hold. One that is wrong settles it, whatever cannot
/// be told of the others.
fn all_hold(each: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut all = Some(true);
    for one in each {
        match one {
            Some(true) => {}
            Some(false) => return Some(false),
            None => all = None,
        }
    }
    all
}

/// What came of looking at some settings.
struct Look {
    state: CheckState,
    found: Vec<FoundSetting>,
}

fn found(s: &Setting) -> FoundSetting {
    FoundSetting {
        setting: s.name.clone(),
        value: s.value.clone(),
        unset: false,
        file: s.file.clone(),
        only: s.only.clone(),
        unread: s.unread,
    }
}

impl Condition {
    fn unset(&self) -> FoundSetting {
        FoundSetting {
            setting: self.setting.clone(),
            value: self.unset.clone().unwrap_or_default(),
            unset: true,
            ..FoundSetting::default()
        }
    }

    fn look(&self, told: &Told<'_>) -> Look {
        let all = told.of(&self.setting);
        // Of each, whether it is right and what it is.
        let mut each: Vec<(Option<bool>, FoundSetting)> = Vec::new();
        for s in all {
            let right = if s.unread {
                None
            } else if self.there == There::MustNot {
                Some(false)
            } else {
                all_hold(self.tests.iter().map(|t| t.holds(&s.value)))
            };
            each.push((right, found(s)));
        }
        // What is not set for all is as it is by itself.
        if !all.iter().any(|s| s.only.is_empty()) {
            match (&self.unset, self.there) {
                (Some(value), _) => {
                    let right = self.tests.iter().all(|t| t.holds(value) == Some(true));
                    each.push((Some(right), self.unset()));
                }
                (None, There::Must) if all.is_empty() => each.push((Some(false), self.unset())),
                (None, There::Either) if all.is_empty() => each.push((None, self.unset())),
                _ => {}
            }
        }
        let state = if each.iter().any(|(r, _)| *r == Some(false)) {
            CheckState::Failed
        } else if each.iter().any(|(r, _)| r.is_none()) {
            CheckState::Unknown
        } else {
            CheckState::Passed
        };
        let counts = |right: Option<bool>| match state {
            CheckState::Failed => right == Some(false),
            CheckState::Unknown => right.is_none(),
            _ => true,
        };
        each.retain(|(right, _)| counts(*right));
        Look {
            state,
            found: each.into_iter().map(|(_, f)| f).collect(),
        }
    }
}

/// What comes of `each`, of which one has to hold.
fn any(each: &[Condition], told: &Told<'_>) -> Look {
    let mut looks: Vec<Look> = each.iter().map(|c| c.look(told)).collect();
    for state in [CheckState::Passed, CheckState::Unknown] {
        if let Some(at) = looks.iter().position(|l| l.state == state) {
            return looks.swap_remove(at);
        }
    }
    Look {
        state: CheckState::Failed,
        found: looks.into_iter().flat_map(|l| l.found).collect(),
    }
}

impl Check {
    /// How the host does that `told` is of.
    pub fn judge(&self, told: &Told<'_>) -> Outcome {
        let is_about = |c: &Condition| c.look(told).state == CheckState::Passed;
        if !self.applies.iter().all(is_about) {
            return Outcome {
                state: CheckState::NotApplicable,
                found: Vec::new(),
                more: 0,
            };
        }
        let looks: Vec<Look> = self.expect.iter().map(|e| any(e, told)).collect();
        let is = |state| looks.iter().any(|l: &Look| l.state == state);
        let state = if is(CheckState::Failed) {
            CheckState::Failed
        } else if is(CheckState::Unknown) {
            CheckState::Unknown
        } else {
            CheckState::Passed
        };
        let of_it = looks.into_iter().filter(|l| l.state == state);
        let mut found: Vec<FoundSetting> = of_it.flat_map(|l| l.found).collect();
        let more = found.len().saturating_sub(MAX_FOUND);
        found.truncate(MAX_FOUND);
        // What did not fit may be what is wrong.
        let state = match state {
            CheckState::Passed if !told.whole => CheckState::Unknown,
            s => s,
        };
        Outcome { state, found, more }
    }
}

pub type Res<T> = Result<T, String>;

pub fn at<T>(n: &Node, what: impl std::fmt::Display) -> Res<T> {
    Err(format!("line {}: {what}", n.line))
}

pub fn text(n: &Node, most: usize) -> Res<String> {
    match n.text().map(str::trim) {
        Some(t) if (1..=most).contains(&t.len()) => Ok(t.to_owned()),
        _ => at(n, format_args!("this is text of 1 to {most} bytes")),
    }
}

/// The values in a list of `n`, or `n` itself as the only one.
pub fn several(n: &Node) -> Res<Vec<String>> {
    let all = match &n.kind {
        Kind::Seq(all) => all.iter().map(|n| text(n, MAX_TITLE)).collect(),
        _ => text(n, MAX_TITLE).map(|t| vec![t]),
    };
    all.and_then(|all: Vec<String>| match all.len() {
        1..=MAX_EACH => Ok(all),
        _ => at(n, format_args!("this is a list of 1 to {MAX_EACH}")),
    })
}

fn condition(n: &Node) -> Res<Condition> {
    let Kind::Map(all) = &n.kind else {
        // Its name alone asks for it to be there.
        return Ok(Condition {
            setting: text(n, MAX_TITLE)?,
            there: There::Must,
            unset: None,
            tests: Vec::new(),
        });
    };
    let mut c = Condition {
        setting: String::new(),
        there: There::Either,
        unset: None,
        tests: Vec::new(),
    };
    for (key, n) in all {
        let whole = || match n.text().and_then(|t| t.parse::<i64>().ok()) {
            Some(number) => Ok(number),
            None => at(n, "this is a whole number"),
        };
        match key.as_str() {
            "setting" => c.setting = text(n, MAX_TITLE)?,
            "unset" => c.unset = Some(text(n, MAX_TITLE)?),
            "present" | "absent" if n.text() != Some("yes") => {
                return at(n, format_args!("`{key}` is `yes` or left out"));
            }
            "present" if c.there == There::Either => c.there = There::Must,
            "absent" if c.there == There::Either => c.there = There::MustNot,
            "is" => c.tests.push(Test::Is(several(n)?)),
            "is-not" => c.tests.push(Test::IsNot(several(n)?)),
            "has" => c.tests.push(Test::Has(several(n)?)),
            "lacks" => c.tests.push(Test::Lacks(several(n)?)),
            "at-least" => c.tests.push(Test::AtLeast(whole()?)),
            "at-most" => c.tests.push(Test::AtMost(whole()?)),
            "mode" => match n.text().and_then(|t| u32::from_str_radix(t, 8).ok()) {
                Some(mode) if mode <= 0o7777 => c.tests.push(Test::Mode(mode)),
                _ => return at(n, "this is the rights to a file, such as 640"),
            },
            other => return at(n, format_args!("there is no `{other}` here")),
        }
    }
    if c.setting.is_empty() {
        return at(n, "name the `setting`");
    }
    match c.there {
        There::MustNot if !c.tests.is_empty() || c.unset.is_some() => {
            at(n, "what must not be there has no value to ask for")
        }
        There::Must if c.unset.is_some() => at(n, "what must be there is never unset"),
        There::Either if c.tests.is_empty() => at(n, "say what the setting has to be"),
        _ => Ok(c),
    }
}

fn expectation(n: &Node) -> Res<Vec<Condition>> {
    let Some(any) = n.get("any") else {
        return Ok(vec![condition(n)?]);
    };
    match (&n.kind, &any.kind) {
        (Kind::Map(all), Kind::Seq(each))
            if all.len() == 1 && (1..=MAX_EACH).contains(&each.len()) =>
        {
            each.iter().map(condition).collect()
        }
        _ => at(
            n,
            "`any` is a list of settings, and nothing stands beside it",
        ),
    }
}

fn list<T>(n: &Node, each: impl Fn(&Node) -> Res<T>) -> Res<Vec<T>> {
    match &n.kind {
        Kind::Seq(all) if (1..=MAX_EACH).contains(&all.len()) => all.iter().map(each).collect(),
        _ => at(n, format_args!("this is a list of 1 to {MAX_EACH}")),
    }
}

impl Check {
    fn read(doc: &Node) -> Res<Check> {
        let Kind::Map(all) = &doc.kind else {
            return at(doc, "a check is a list of names and values");
        };
        const KNOWN: &[&str] = &[
            "id", "title", "area", "level", "why", "fix", "controls", "applies", "expect",
        ];
        if let Some((key, n)) = all.iter().find(|(k, _)| !KNOWN.contains(&k.as_str())) {
            return at(n, format_args!("a check has no `{key}`"));
        }
        let get = |key: &str| match doc.get(key) {
            Some(n) => Ok(n),
            None => at(doc, format_args!("the check has no `{key}`")),
        };
        let id = text(get("id")?, MAX_ID)?;
        let fits = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if !id.bytes().all(fits) {
            return at(get("id")?, "an ID is made of a to z, 0 to 9 and -");
        }
        let level = get("level")?;
        let severity = match level.text().and_then(Severity::parse) {
            Some(s) if s > Severity::Info => s,
            _ => return at(level, "the level is low, medium, high or critical"),
        };
        Ok(Check {
            id,
            title: text(get("title")?, MAX_TITLE)?,
            area: text(get("area")?, MAX_ID)?,
            severity,
            why: text(get("why")?, MAX_TEXT)?,
            fix: text(get("fix")?, MAX_TEXT)?,
            controls: doc.get("controls").map_or(Ok(Vec::new()), several)?,
            // Without this, a host of another system would pass or fail for
            // what it cannot have.
            applies: list(get("applies")?, condition)?,
            expect: list(get("expect")?, expectation)?,
        })
    }
}

/// The checks in `text`, and what is wrong with the others.
pub fn read(text: &str) -> (Vec<Check>, Vec<String>) {
    if text.len() > MAX_FILE_BYTES {
        let why = format!("a file of checks is at most {MAX_FILE_BYTES} bytes");
        return (Vec::new(), vec![why]);
    }
    let docs = match yaml::parse(text) {
        Ok(docs) => docs,
        Err(e) => return (Vec::new(), vec![e.to_string()]),
    };
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for doc in &docs {
        match Check::read(doc) {
            Ok(c) => good.push(c),
            Err(why) => bad.push(why),
        }
    }
    (good, bad)
}
