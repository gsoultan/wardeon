// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What of MITRE ATT&CK the rules look for, and what was seen of it. Rules
//! name techniques in their tags, as `attack.t1110.001`.
//!
//! ATT&CK 19 of April 2026 gave some of them another id. Rules go on naming
//! the old ones, so both are read as the one there is now.

use std::collections::{BTreeMap, HashSet};
use std::sync::RwLock;
use std::time::Instant;

use kinetio_http::protobuf::Message as _;
use talus::{Query, Talus, severity_at_least};
use wardeon_detect::ruleset::{Info, State};

use crate::alerts::rank;
use crate::alerts::work::{self, LEAST, Worked};
use crate::proto::wardeon::v1::{Alert, GetCoverageResponse, Technique, Verdict};

/// The most alerts counted.
const MAX_ALERTS: usize = 200_000;
/// How many go by between two looks at the clock.
const TURN: usize = 512;

/// What ATT&CK 19 revoked, and by what.
const MOVED: [(&str, &str); 17] = [
    ("T1070.001", "T1685.005"),
    ("T1070.002", "T1685.006"),
    ("T1562", "T1685"),
    ("T1562.001", "T1685"),
    ("T1562.002", "T1685.001"),
    ("T1562.003", "T1690"),
    ("T1562.004", "T1686"),
    ("T1562.006", "T1685"),
    ("T1562.007", "T1686.001"),
    ("T1562.008", "T1685.002"),
    ("T1562.009", "T1688"),
    ("T1562.010", "T1689"),
    ("T1562.011", "T1685.003"),
    ("T1562.012", "T1685.004"),
    ("T1562.013", "T1686.002"),
    ("T1656", "T1684.001"),
    ("T1672", "T1684.002"),
];

/// Whether `text` is the id of a technique, such as T1110 or T1110.001.
pub fn is(text: &str) -> bool {
    let digits = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let Some(rest) = text.strip_prefix(['T', 't']) else {
        return false;
    };
    match rest.split_once('.') {
        None => digits(rest, 4),
        Some((whole, part)) => digits(whole, 4) && digits(part, 3),
    }
}

/// The id that the technique `id` has now.
fn current(id: &str) -> &str {
    let moved = MOVED.iter().find(|(old, _)| old.eq_ignore_ascii_case(id));
    moved.map_or(id, |(_, new)| new)
}

/// The technique that `tag` names, if it names one, by the id it has now.
fn named(tag: &str) -> Option<&str> {
    let (attack, id) = tag.split_at_checked(7)?;
    (attack.eq_ignore_ascii_case("attack.") && is(id)).then(|| current(id))
}

/// Whether one of `tags` names `technique` or a part of it. Any do if that is
/// empty.
pub fn names(tags: &[String], technique: &str) -> bool {
    let technique = current(technique);
    technique.is_empty() || { tags.iter() }.filter_map(|t| named(t)).any(|id| {
        let at = id.split_at_checked(technique.len());
        at.is_some_and(|(whole, part)| {
            whole.eq_ignore_ascii_case(technique) && (part.is_empty() || part.starts_with('.'))
        })
    })
}

/// The techniques that `tags` name, and those they are parts of.
pub fn all_of(tags: &[String]) -> HashSet<String> {
    let mut all = HashSet::new();
    for id in tags.iter().filter_map(|t| named(t)) {
        let id = id.to_ascii_uppercase();
        if let Some((whole, _)) = id.split_once('.') {
            all.insert(whole.to_owned());
        }
        all.insert(id);
    }
    all
}

/// The techniques that `infos` name, with the alerts active since `after`
/// that tell of each. Stops counting at `deadline`, the latest counted first.
///
/// # Errors
/// If the store cannot be read.
pub fn coverage(
    infos: &[Info],
    worked: &RwLock<Worked>,
    db: &Talus,
    after: i64,
    deadline: Instant,
) -> talus::Result<GetCoverageResponse> {
    let mut all: BTreeMap<String, Technique> = BTreeMap::new();
    for i in infos {
        for id in all_of(&i.tags) {
            let t = all.entry(id).or_default();
            let n = if i.state == State::Running {
                &mut t.running
            } else {
                &mut t.idle
            };
            *n += 1;
        }
    }
    let mut out = GetCoverageResponse {
        after_unix_nanos: after,
        ..GetCoverageResponse::default()
    };
    let worked = work::read(worked);
    let mut seen = HashSet::new();
    let since = u64::try_from(after).unwrap_or(0);
    let alerts = severity_at_least(LEAST);
    let query = Query::range(since, u64::MAX).filter(&alerts).newest_first();
    let mut rows = 0;
    db.scan(&query, &mut db.scanner(), |row| {
        rows += 1;
        if seen.len() >= MAX_ALERTS || (rows % TURN == 0 && Instant::now() >= deadline) {
            out.after_unix_nanos = i64::try_from(row.ts).unwrap_or(i64::MAX);
            return false;
        }
        let Ok(a) = Alert::decode(row.body) else {
            return true;
        };
        if !seen.insert(a.id) || worked.of(a.id).verdict == Verdict::FalseAlarm {
            return true;
        }
        for id in all_of(&a.tags) {
            // A rule that is gone told of something all the same.
            let t = all.entry(id).or_default();
            t.alerts += 1;
            t.last_unix_nanos = t.last_unix_nanos.max(a.updated_unix_nanos);
            if rank(a.severity) > rank(t.severity) {
                t.severity = a.severity;
            }
        }
        true
    })?;
    let technique = |(id, t)| Technique { id, ..t };
    out.techniques = all.into_iter().map(technique).collect();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_names_a_technique_or_a_part_of_one() {
        let tags = |t: &[&str]| t.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        let all = tags(&["attack.credential-access", "attack.T1110.001", "cve.2026.1"]);
        for (technique, want) in [
            ("", true),
            ("T1110", true),
            ("t1110.001", true),
            ("T1110.002", false),
            ("T1078", false),
            ("T111", false),
        ] {
            assert_eq!(names(&all, technique), want, "{technique}");
        }
        assert!(!names(
            &tags(&["attack.t11100", "t1110", "attack."]),
            "T1110"
        ));
        // A rule written for an older ATT&CK, and who looks by an older id.
        let old = tags(&["attack.t1562.002"]);
        for (technique, want) in [
            ("T1685", true),
            ("T1685.001", true),
            ("T1562.002", true),
            ("T1562", true),
            ("T1686", false),
        ] {
            assert_eq!(names(&old, technique), want, "{technique}");
        }
        for (old, new) in MOVED {
            assert!(is(old) && is(new) && current(new) == new, "{old}");
        }
        let mut both: Vec<_> = all_of(&tags(&["attack.t1110.001", "attack.t1110"]))
            .into_iter()
            .collect();
        both.sort();
        assert_eq!(both, ["T1110", "T1110.001"]);
        for odd in [
            "",
            "T",
            "T11",
            "T1110.",
            "T1110.01",
            "T1110.0011",
            "X1110",
            "T111\u{e9}",
        ] {
            assert!(!is(odd), "{odd}");
        }
    }
}
