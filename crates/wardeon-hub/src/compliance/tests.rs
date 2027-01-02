// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! That every framework can be read and asks for what is there, and how a
//! requirement is judged by what is known.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use talus::WriteBatch;
use wardeon_detect::ruleset::Info;

use super::*;
use crate::access::Access;
use crate::config::Settings;
use crate::configuration::Configuration;
use crate::ingest::Ingest;
use crate::inventory::Inventories;
use crate::proto::wardeon::v1::{self as pb, Holding, ProofKind};
use crate::rules::Rules;
use crate::techniques;
use crate::testing::Dir;

fn any(_: &str) -> bool {
    true
}

/// A framework with one requirement, which has these lines too.
fn with(lines: &str) -> String {
    let lines: String = lines.lines().map(|l| format!("    {l}\n")).collect();
    format!(
        "id: own\nname: Own\nabout: A\nsource: https://example.org\nrequirements:\n  - id: \
         \"1\"\n    title: T\n    area: A\n{lines}"
    )
}

#[test]
fn every_framework_asks_for_what_there_is() {
    let dir = Dir::new();
    let known = Arc::new(Inventories::open(dir.path(), |_| true).unwrap());
    let checks = Configuration::open(dir.path(), None, known).unwrap();
    let settings = Settings::read(|name| {
        let data = dir.path().display().to_string();
        (name == "WARDEON_HUB_DATA").then_some(data)
    });
    let rules = Rules::open(&settings.unwrap()).unwrap();
    let rules = rules.now();
    for (name, text) in BUILT_IN {
        let f = framework::read(text, &|n| checks.stands(n));
        assert_eq!(f.as_ref().err(), None, "{name}");
        let f = f.unwrap();
        assert_eq!(format!("{}.yml", f.id), name);
        // The console shows those of one area together.
        let (mut areas, mut last) = (HashSet::new(), "");
        for r in &f.requirements {
            assert!(
                last == r.area || areas.insert(r.area.as_str()),
                "{name}: {} is apart from the others of {:?}",
                r.id,
                r.area
            );
            last = &r.area;
            // Nobody could do anything about one without a rule.
            for t in &r.watches {
                let is = |i: &&Info| i.raises && techniques::names(&i.tags, t);
                assert!(rules.infos().iter().any(|i| is(&i)), "{name}: {} {t}", r.id);
            }
        }
    }
    let all = Compliance::open(None, &|n| checks.stands(n)).unwrap();
    assert_eq!(all.all().len(), BUILT_IN.len());
}

#[test]
fn one_that_makes_no_sense_is_refused_in_words() {
    let good = with("checks: [a]");
    assert_eq!(framework::read(&good, &any).unwrap().requirements.len(), 1);
    for (file, why) in [
        (with(""), "say what it is held against"),
        (with("checks: [b]"), "there is no check \"b\""),
        (with("watches: [X1]"), "is no technique"),
        (with("proofs: [good]"), "there is no proof \"good\""),
        (with("keeps-days: 0"), "a number of 1 to 3660"),
        (with("check: [a]"), "a requirement has no `check`"),
        (good.replace("own", "O wn"), "an ID is made of"),
        (good.replace("https", "javascript"), "begins with https://"),
        (good.replace("about: A\n", ""), "there is no `about`"),
        (
            format!("{good}{}", &good[good.find("  - id").unwrap()..]),
            "two requirements",
        ),
        (format!("{good}---\n{good}"), "a file has one framework"),
        ("x".repeat(2 << 20), "at most"),
    ] {
        let said = framework::read(&file, &|n| n == "a").unwrap_err();
        assert!(said.contains(why), "{said} is not {why}");
    }
}

#[test]
fn ones_own_stand_beside_those_built_in_and_may_replace_them() {
    let dir = Dir::new();
    let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
    write("a.yml", &with("checks: [a]"));
    write("b.yml", &with("checks: [a]").replace("id: own", "id: gdpr"));
    write("c.yml", "nothing of sense");
    let all = Compliance::open(Some(dir.path()), &any).unwrap();
    assert_eq!(all.all().len(), BUILT_IN.len() + 1);
    assert_eq!(all.find("gdpr").unwrap().name, "Own");
    assert_eq!(all.find("own").unwrap().requirements.len(), 1);
    assert!(all.find("none").is_none());
    for i in 0..MAX_FRAMEWORKS {
        write(
            &format!("{i}.yml"),
            &with("checks: [a]").replace("id: own", &format!("id: n{i}")),
        );
    }
    let why = Compliance::open(Some(dir.path()), &any).err().unwrap();
    assert!(why.to_string().contains("more than 50"));
}

#[test]
fn what_speaks_against_it_counts_most_and_what_is_not_known_next() {
    use Holding::{Fails, Holds, Unknown, Unspecified};
    for (each, all) in [
        (&[][..], Unspecified),
        (&[Unspecified, Holds], Holds),
        (&[Holds, Unspecified, Holds], Holds),
        (&[Holds, Unknown, Holds], Unknown),
        (&[Unknown, Fails, Unknown], Fails),
        (&[Fails, Holds], Fails),
    ] {
        assert_eq!(facts::worst(each.iter().copied()), all, "{each:?}");
    }
}

/// So that nobody reads a name in the documentation that is not there, or
/// misses one that is.
#[test]
fn what_one_can_ask_for_is_written_down() {
    let doc = include_str!("../../../../doc/compliance.md");
    let rows = doc.lines().filter_map(|l| l.strip_prefix("| `"));
    let told: BTreeSet<&str> = rows.filter_map(|l| l.split('`').next()).collect();
    for (name, _) in framework::PROOFS {
        assert!(told.contains(name), "{name}");
    }
    let example = doc.split("```yaml\n").nth(1).unwrap();
    let example = example.split("```").next().unwrap();
    framework::read(example, &any).unwrap();
}

/// 2027, and a day.
const NOW: i64 = 1_800_000_000_000_000_000;
const DAY: i64 = 86_400 * 1_000_000_000;

#[test]
fn alerts_count_by_their_rule_and_severe_ones_have_to_be_taken_up_within_a_day() {
    use crate::alerts::{self, work};
    use pb::{AlertStatus, Severity, Verdict};
    let dir = Dir::new();
    let access = Arc::new(Access::open(dir.path()).unwrap());
    let ingest = Ingest::closed(&access, dir.path());
    let shared = &ingest.shared;
    let rules = shared.rules.now();
    let guess = { rules.infos().iter() }
        .find(|i| i.raises && techniques::names(&i.tags, "T1110"))
        .map(|i| i.id.clone())
        .unwrap();
    let store = |n: u64, opened: i64, severity: Severity, sender: &str| {
        let a = pb::Alert {
            id: alerts::id_at(opened) + n,
            rule_id: guess.clone(),
            severity,
            senders: vec![sender.into()],
            updated_unix_nanos: opened + n as i64,
            ..pb::Alert::default()
        };
        let mut rows = alerts::Versions::default();
        rows.push(&a).unwrap();
        rows.write(&shared.alerts).unwrap();
        a.id
    };
    let close = |id: u64, verdict: Verdict| {
        let ask = work::Ask {
            ids: &[id],
            status: AlertStatus::Closed,
            verdict,
            owner: None,
            note: "",
            by: "ann",
            now: NOW,
        };
        let done = work::change(&shared.worked, &shared.open, &shared.alerts, &ask);
        assert_eq!(done.map(|d| d.len()).ok(), Some(1));
    };
    let asked = Requirement {
        id: "1".into(),
        title: "T".into(),
        area: "A".into(),
        checks: Vec::new(),
        watches: vec!["T1110".into()],
        proofs: vec![ProofKind::Handled],
        keeps_days: 0,
        yours: String::new(),
    };
    // How many alerts there are since then, and what is said of waiting ones.
    let look = |words: &[&str], after: Option<i64>, until: Instant| {
        let scope = Scope {
            words,
            after,
            now: NOW,
            until,
        };
        let facts = Facts::gather(&ingest, &access, &scope).unwrap();
        let r = facts.judge(&asked);
        let waits = (r.proofs[0].state, r.proofs[0].found.clone());
        (r.rules.unwrap().alerts, waits, r.state)
    };
    let soon = || Instant::now() + Duration::from_secs(60);
    let all = |after| look(&[], after, soon());

    store(1, NOW - DAY / 2, Severity::High, "web-01");
    store(2, NOW - 2 * DAY, Severity::Medium, "web-01");
    store(3, NOW - 40 * DAY, Severity::High, "web-01");
    let (n, waits, _) = all(Some(0));
    assert_eq!((n, waits.0), (2, Holding::Holds), "{}", waits.1);
    assert_eq!(all(Some(NOW - DAY)).0, 1);
    assert_eq!(all(None).0, 0);

    let wrong = store(4, NOW - 3 * DAY, Severity::Critical, "web-01");
    let real = store(5, NOW - 3 * DAY, Severity::High, "db-01");
    for after in [None, Some(0)] {
        let (_, waits, state) = all(after);
        assert_eq!((waits.0, state), (Holding::Fails, Holding::Fails));
        assert!(waits.1.starts_with("2 alerts"), "{}", waits.1);
    }
    let (n, waits, _) = look(&["db"], Some(0), soon());
    assert_eq!(n, 1);
    assert!(waits.1.starts_with("1 alert of") && waits.1.contains(" waits "));
    close(wrong, Verdict::FalseAlarm);
    close(real, Verdict::Handled);
    let (n, waits, _) = all(Some(0));
    assert_eq!((n, waits.0), (3, Holding::Holds), "{}", waits.1);

    // Nothing holds that there was no time to look at.
    for i in 6..1200 {
        store(i, NOW - DAY / 2, Severity::High, "web-01");
    }
    let (_, waits, state) = look(&[], Some(0), Instant::now());
    assert_eq!((waits.0, state), (Holding::Unknown, Holding::Unknown));
    let late = Scope {
        words: &[],
        after: Some(0),
        now: NOW,
        until: Instant::now(),
    };
    let facts = Facts::gather(&ingest, &access, &late).unwrap();
    let only_kept = Requirement {
        watches: Vec::new(),
        proofs: Vec::new(),
        keeps_days: 1,
        ..asked
    };
    let kept = facts.judge(&only_kept);
    assert_eq!(kept.proofs[0].state, Holding::Holds);
    assert_eq!(kept.state, Holding::Unknown);
}

#[test]
fn a_disk_that_is_full_sooner_is_said() {
    let dir = Dir::new();
    let db = crate::events::open(dir.path(), 1 << 30, Duration::from_secs(90 * 86_400)).unwrap();
    let mut rows = WriteBatch::default();
    for days in [3, 1] {
        let at = u64::try_from(NOW - days * DAY).unwrap();
        rows.push(at, b"sshd", 1, &[7; 1000]).unwrap();
    }
    db.write(&rows).unwrap();
    db.flush().unwrap();
    let has = db.stats().file_bytes;
    assert!(has > 0);
    assert_eq!(facts::fits(&db, has * 2, NOW).unwrap(), None);
    assert_eq!(facts::fits(&db, has, NOW).unwrap(), Some(3));
}

#[test]
fn agents_that_are_silent_or_told_nothing_are_named() {
    use crate::proto::wardeon::v1::AgentState::{NotSeen, Reporting, Silent};
    use Holding::{Fails, Holds, Unknown};
    let all = |of: &[(&str, pb::AgentState)]| -> Vec<(String, pb::AgentState)> {
        of.iter().map(|(n, s)| ((*n).to_owned(), *s)).collect()
    };
    let good = all(&[("a", Reporting), ("b", Reporting)]);
    let gone = [
        ("a", Silent),
        ("b", Silent),
        ("c", Silent),
        ("d", Silent),
        ("e", NotSeen),
    ];
    for (agents, state, found) in [
        (&good, Holds, "All 2 agents report."),
        (&all(&gone), Fails, "Silent: a, b, c and 1 more."),
        (&all(&gone[4..]), Unknown, "Not heard of lately: e."),
        (&all(&[]), Unknown, "There is no agent."),
    ] {
        assert_eq!(facts::heard(agents), (state, found.to_owned()));
    }
    let hosts = ["a".to_owned(), "b".to_owned()];
    assert_eq!(facts::inventory(&good, &hosts).0, Holds);
    let (state, found) = facts::inventory(&good, &hosts[..1]);
    assert_eq!((state, found.as_str()), (Fails, "Not known what is on b."));
    assert_eq!(facts::inventory(&good, &[]).0, Unknown);
}
