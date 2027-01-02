// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A framework as it is written down: what each of its requirements is held
//! against.

use wardeon_detect::yaml::{self, Kind, Node};

use crate::configuration::read::{Res, at, several, text};
use crate::proto::wardeon::v1::ProofKind;
use crate::techniques;

/// The largest file with a framework.
const MAX_FILE_BYTES: usize = 1 << 20;
const MAX_REQUIREMENTS: usize = 500;
const MAX_ID: usize = 64;
const MAX_TITLE: usize = 200;
const MAX_TEXT: usize = 1_000;
/// Ten years.
const MAX_DAYS: u32 = 3_660;

/// What a proof is called where it is asked for.
pub(super) const PROOFS: [(&str, ProofKind); 6] = [
    ("heard", ProofKind::Heard),
    ("inventory", ProofKind::Inventory),
    ("compared", ProofKind::Compared),
    ("patched", ProofKind::Patched),
    ("told", ProofKind::Told),
    ("handled", ProofKind::Handled),
];

/// One thing a framework asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    pub id: String,
    pub title: String,
    pub area: String,
    /// The ids of checks, or controls of NIST SP 800-53 that stand for the
    /// checks that are part of them.
    pub checks: Vec<String>,
    /// Techniques that rules have to look for.
    pub watches: Vec<String>,
    pub proofs: Vec<ProofKind>,
    /// For how many days events have to be kept; 0 if it does not say.
    pub keeps_days: u32,
    /// What people have to show themselves.
    pub yours: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Framework {
    pub id: String,
    pub name: String,
    pub about: String,
    pub source: String,
    pub requirements: Vec<Requirement>,
}

/// The names and values of `n`, which has no others than `known`.
fn only(n: &Node, what: &str, known: &[&str]) -> Res<()> {
    let Kind::Map(all) = &n.kind else {
        return at(n, format_args!("{what} is a list of names and values"));
    };
    match all.iter().find(|(k, _)| !known.contains(&k.as_str())) {
        Some((key, n)) => at(n, format_args!("{what} has no `{key}`")),
        None => Ok(()),
    }
}

fn need(n: &Node, key: &str, most: usize) -> Res<String> {
    match n.get(key) {
        Some(n) => text(n, most),
        None => at(n, format_args!("there is no `{key}`")),
    }
}

fn list(n: &Node, key: &str) -> Res<Vec<String>> {
    n.get(key).map_or(Ok(Vec::new()), several)
}

impl Requirement {
    /// `stands` says whether there is a check, or a part of one, by a name.
    fn read(n: &Node, stands: &dyn Fn(&str) -> bool) -> Res<Requirement> {
        const KNOWN: &[&str] = &[
            "id",
            "title",
            "area",
            "checks",
            "watches",
            "proofs",
            "keeps-days",
            "yours",
        ];
        only(n, "a requirement", KNOWN)?;
        let checks = list(n, "checks")?;
        // One that is not there would hold for ever.
        if let Some(c) = checks.iter().find(|c| !stands(c)) {
            return at(n, format_args!("there is no check {c:?}"));
        }
        let watches = list(n, "watches")?;
        if let Some(t) = watches.iter().find(|t| !techniques::is(t)) {
            return at(n, format_args!("{t:?} is no technique, such as T1110"));
        }
        let mut proofs = Vec::new();
        for p in list(n, "proofs")? {
            match PROOFS.iter().find(|(name, _)| *name == p) {
                Some((_, kind)) if !proofs.contains(kind) => proofs.push(*kind),
                Some(_) => {}
                None => return at(n, format_args!("there is no proof {p:?}")),
            }
        }
        let keeps_days = match n.get("keeps-days") {
            None => 0,
            Some(d) => match d.text().and_then(|t| t.parse().ok()) {
                Some(days @ 1..=MAX_DAYS) => days,
                _ => return at(d, format_args!("this is a number of 1 to {MAX_DAYS}")),
            },
        };
        if checks.is_empty() && watches.is_empty() && proofs.is_empty() && keeps_days == 0 {
            return at(n, "say what it is held against");
        }
        Ok(Requirement {
            id: need(n, "id", MAX_ID)?,
            title: need(n, "title", MAX_TITLE)?,
            area: need(n, "area", MAX_ID)?,
            checks,
            watches,
            proofs,
            keeps_days,
            yours: n
                .get("yours")
                .map_or(Ok(String::new()), |n| text(n, MAX_TEXT))?,
        })
    }
}

impl Framework {
    fn of(doc: &Node, stands: &dyn Fn(&str) -> bool) -> Res<Framework> {
        const KNOWN: &[&str] = &["id", "name", "about", "source", "requirements"];
        only(doc, "a framework", KNOWN)?;
        let id = need(doc, "id", MAX_ID)?;
        let fits = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if !id.bytes().all(fits) {
            return at(doc, "an ID is made of a to z, 0 to 9 and -");
        }
        let source = need(doc, "source", MAX_TITLE)?;
        // The console makes a link of it.
        if !source.starts_with("https://") {
            return at(doc, "the source begins with https://");
        }
        let all = match doc.get("requirements").map(|n| &n.kind) {
            Some(Kind::Seq(all)) if (1..=MAX_REQUIREMENTS).contains(&all.len()) => all,
            _ => {
                let why = format_args!("`requirements` is a list of 1 to {MAX_REQUIREMENTS}");
                return at(doc, why);
            }
        };
        let mut requirements: Vec<Requirement> = Vec::with_capacity(all.len());
        for n in all {
            let r = Requirement::read(n, stands)?;
            if requirements.iter().any(|o| o.id == r.id) {
                return at(n, format_args!("there are two requirements {:?}", r.id));
            }
            requirements.push(r);
        }
        Ok(Framework {
            id,
            name: need(doc, "name", MAX_TITLE)?,
            about: need(doc, "about", MAX_TEXT)?,
            source,
            requirements,
        })
    }
}

/// The framework in `file`.
///
/// # Errors
/// If it makes no sense, in words for whoever wrote it.
pub fn read(file: &str, stands: &dyn Fn(&str) -> bool) -> Res<Framework> {
    if file.len() > MAX_FILE_BYTES {
        return Err(format!("a framework is at most {MAX_FILE_BYTES} bytes"));
    }
    match yaml::parse(file).map_err(|e| e.to_string())?.as_slice() {
        [one] => Framework::of(one, stands),
        _ => Err("a file has one framework".into()),
    }
}
