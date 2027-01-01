// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads a record of what is vulnerable, as OSV gives them:
//! <https://ossf.github.io/osv-schema/>.

use std::collections::HashMap;

use wardeon_detect::json::{self, Broken, Spare, Value};
use wardeon_vuln::{Cve, Kind, Level, System, is_listed};

use crate::{cvss, systems};

/// What a record says.
#[derive(Debug, Default)]
pub struct Record {
    /// Its name, such as `RHSA-2024:2565`.
    pub id: String,
    /// What it is of.
    pub cves: Vec<Cve>,
    /// It is what is known of one vulnerability, and not news of what was
    /// fixed.
    pub own: bool,
    /// The day it was published, from 1970.
    pub published: Option<u16>,
    /// What it says.
    pub text: String,
    /// The CVSS score, and whether it is one of CVSS 4.
    pub score: Option<(bool, u8)>,
    /// How bad whoever publishes the system says it is.
    pub level: Option<Level>,
    /// Which packages have it.
    pub rows: Vec<Row>,
}

/// A package that has it.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    /// Of which system, by the name of its list.
    pub system: String,
    pub package: String,
    /// The version it is gone in.
    pub fixed: Option<String>,
    /// The module that is of.
    pub module: String,
    /// Only who pays for it has that.
    pub paid: bool,
}

/// Reads records.
#[derive(Default)]
pub struct Parser {
    outer: Spare,
    inner: Spare,
    /// What each name of a system comes to, which are few and come often.
    systems: HashMap<String, Option<(System, bool)>>,
}

impl Parser {
    /// What `text` says, if it is of a vulnerability and was not taken back.
    pub fn read(&mut self, text: &str) -> Result<Option<Record>, Broken> {
        let mut r = Record::default();
        let (mut withdrawn, mut summary) = (false, String::new());
        let (mut severity, mut affected) = ("[]", "[]");
        let mut names = ["[]"; 2];
        json::object(text, true, &mut self.outer, |name, value| {
            match (name, value) {
                ("id", Value::Text(v)) => v.clone_into(&mut r.id),
                ("withdrawn", Value::Text(_)) => withdrawn = true,
                ("published", Value::Text(v)) => r.published = day(v),
                ("summary", Value::Text(v)) => v.clone_into(&mut summary),
                ("details", Value::Text(v)) => v.clone_into(&mut r.text),
                ("severity", Value::Raw(v)) => severity = v,
                ("affected", Value::Raw(v)) => affected = v,
                ("upstream", Value::Raw(v)) => names[0] = v,
                ("related", Value::Raw(v)) => names[1] = v,
                _ => {}
            }
        })?;
        if withdrawn {
            return Ok(None);
        }
        let mut name = String::new();
        for item in names.into_iter().flat_map(json::items) {
            name.clear();
            json::string(item?, &mut name)?;
            r.cves.extend(name.parse::<Cve>());
        }
        r.cves.sort_unstable();
        r.cves.dedup();
        if r.cves.is_empty() {
            return Ok(None);
        }
        r.own = r.id.contains("-CVE-");
        self.severity(severity, &mut r)?;
        if !r.own {
            r.level = said(&summary, text);
        }
        let module = module(&summary);
        for item in json::items(affected) {
            self.affected(item?, module, &mut r.rows)?;
        }
        Ok(Some(r))
    }

    fn severity(&mut self, text: &str, r: &mut Record) -> Result<(), Broken> {
        for item in json::items(text) {
            let (mut kind, mut score) = (String::new(), String::new());
            json::object(item?, true, &mut self.inner, |name, value| {
                match (name, value) {
                    ("type", Value::Text(v)) => v.clone_into(&mut kind),
                    ("score", Value::Text(v)) => v.clone_into(&mut score),
                    _ => {}
                }
            })?;
            match kind.as_str() {
                // An advisory has the score of the worst it is about.
                "CVSS_V3" | "CVSS_V4" if r.own || r.cves.len() == 1 => {
                    let found = cvss::score(&score).map(|s| (kind == "CVSS_V4", s));
                    // Most say what CVSS 3 makes of it, and then all do.
                    r.score = match (r.score, found) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                }
                "Ubuntu" => r.level = level(&score),
                _ => {}
            }
        }
        Ok(())
    }

    fn affected(&mut self, text: &str, module: &str, rows: &mut Vec<Row>) -> Result<(), Broken> {
        let (mut package, mut ecosystem) = (String::new(), String::new());
        let (mut of, mut ranges, mut more) = ("{}", "[]", "{}");
        json::object(text, true, &mut self.inner, |name, value| {
            match (name, value) {
                ("package", Value::Raw(v)) => of = v,
                ("ranges", Value::Raw(v)) => ranges = v,
                ("ecosystem_specific", Value::Raw(v)) => more = v,
                _ => {}
            }
        })?;
        json::object(of, true, &mut self.inner, |name, value| {
            match (name, value) {
                ("name", Value::Text(v)) => v.clone_into(&mut package),
                ("ecosystem", Value::Text(v)) => v.clone_into(&mut ecosystem),
                _ => {}
            }
        })?;
        let known = self.systems.entry(ecosystem);
        let system = known.or_insert_with_key(|e| systems::of(e));
        let Some((system, paid)) = system else {
            return Ok(());
        };
        if package.is_empty() || !is_listed(system, &package) {
            return Ok(());
        }
        let mut minor = false;
        json::object(more, true, &mut self.inner, |name, value| {
            // Debian says so of what is a fault and no danger.
            minor |= name == "urgency" && value == Value::Text("unimportant");
        })?;
        if minor {
            return Ok(());
        }
        let mut row = |fixed: Option<&str>| {
            let of_module = fixed.is_some_and(|f| f.contains(".module"));
            rows.push(Row {
                system: system.name.clone(),
                package: package.clone(),
                fixed: fixed.map(str::to_owned),
                module: if of_module { module } else { "" }.to_owned(),
                paid: *paid,
            });
        };
        for range in json::items(ranges) {
            let mut events = "[]";
            json::object(range?, true, &mut self.inner, |name, value| {
                if let ("events", Value::Raw(v)) = (name, value) {
                    events = v;
                }
            })?;
            let mut fixed = None;
            for event in json::items(events) {
                json::object(event?, true, &mut self.inner, |name, value| {
                    if let ("fixed", Value::Text(v)) = (name, value) {
                        fixed = Some(v.to_owned());
                    }
                })?;
            }
            match (system.kind, fixed.as_deref()) {
                // Those of Red Hat for other processors, which have their own
                // numbers.
                (Kind::Rpm, Some(f)) if f.contains(".ael7") || f.contains(".el7a") => {}
                // No epoch is one of 0.
                (Kind::Rpm, Some(f)) => row(Some(f.strip_prefix("0:").unwrap_or(f))),
                (Kind::Deb, f) => row(f),
                (Kind::Rpm, None) => {}
            }
        }
        Ok(())
    }
}

/// How bad an advisory says it is: in front of what it is about, or as Red Hat
/// does in a link to what the word means.
fn said(summary: &str, text: &str) -> Option<Level> {
    let first = summary.split(':').next().and_then(level);
    first.or_else(|| {
        let (_, rest) = text.split_once("/classification/#")?;
        level(rest.split('"').next()?)
    })
}

fn level(word: &str) -> Option<Level> {
    Some(match word.to_ascii_lowercase().as_str() {
        "negligible" | "low" => Level::Low,
        "medium" | "moderate" => Level::Medium,
        "high" | "important" => Level::High,
        "critical" => Level::Critical,
        _ => return None,
    })
}

/// The module that an advisory of Red Hat is about, which is in front of what
/// it is: `nodejs:18 security update`. `*` if it is not said, or about several
/// that one cannot tell apart.
fn module(summary: &str) -> &str {
    let is = |w: &&str| {
        let all = |s: &str, more: &[u8]| {
            let ok = |b: u8| b.is_ascii_alphanumeric() || more.contains(&b);
            !s.is_empty() && s.bytes().all(ok)
        };
        w.split_once(':')
            .is_some_and(|(name, of)| all(name, b"._+-") && all(of, b"._-"))
    };
    let mut all = summary.split([' ', ',']).filter(is);
    match (all.next(), all.next()) {
        (Some(one), None) => one,
        _ => "*",
    }
}

/// The day `date` is, such as `2024-03-29T17:15:21Z`, from 1970.
fn day(date: &str) -> Option<u16> {
    let mut parts = date.get(..10)?.split('-').map(str::parse::<u32>);
    let mut next = || parts.next()?.ok();
    let (year, month, day) = (next()?, next()?, next()?);
    if !(1970..2149).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Years that begin in March have the odd day at their end.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + day;
    days.checked_sub(719_469)?.try_into().ok()
}
