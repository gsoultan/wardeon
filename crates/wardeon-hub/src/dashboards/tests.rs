// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::float_cmp,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use talus::{Talus, WriteBatch};
use wardeon_core::{Event, Limits, Severity as Level};

use super::count::{Ask, check, events};
use super::*;
use crate::events as store;
use crate::testing::Dir;

const NOW: i64 = 1_800_000_000_000_000_000;
const MINUTE: u64 = 60_000_000_000;
const HOUR: u64 = 60 * MINUTE;

fn question(search: &str, by: &str) -> Question {
    Question {
        subject: Subject::Events,
        search: search.into(),
        by: by.into(),
        ..Question::default()
    }
}

fn numbers(search: &str, by: &str, measure: Measure, field: &str) -> Question {
    Question {
        measure,
        field: field.into(),
        ..question(search, by)
    }
}

/// An event as the tests made it.
struct Made {
    time: u64,
    source: &'static str,
    level: Level,
    ip: Option<String>,
    bytes: Option<i64>,
}

/// Three days of events, one each minute or so, and a store with them.
fn stored(dir: &Dir) -> (Talus, Vec<Made>) {
    let db = store::open(dir.path(), 1 << 30, Duration::from_secs(90 * 86_400)).unwrap();
    let mut all = Vec::new();
    let mut x = 7u64;
    let (mut rows, mut text) = (WriteBatch::default(), String::new());
    for i in 0..4000u64 {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let r = x >> 33;
        let m = Made {
            time: NOW as u64 - i * 65_000_000_000,
            source: if r.is_multiple_of(3) { "nginx" } else { "sshd" },
            level: [Level::Info, Level::Low, Level::High][(r % 7 % 3) as usize],
            ip: (!r.is_multiple_of(5)).then(|| format!("203.0.113.{}", r % 97 % 40)),
            bytes: (!r.is_multiple_of(4)).then_some((r % 1000) as i64),
        };
        let mut e = Event::new(m.time as i64, m.source, Limits::DEFAULT);
        e.set_severity(m.level);
        e.set_message("something happened");
        if let Some(ip) = &m.ip {
            e.push_field("source.ip", ip);
        }
        if let Some(b) = m.bytes {
            e.push_field("source.bytes", &b.to_string());
        }
        store::put(&mut rows, &e, i + 1, "web-01", None, &mut text).unwrap();
        all.push(m);
        if i % 500 == 499 {
            db.write(&rows).unwrap();
            rows.clear();
        }
        if i == 3000 {
            // Some of it in a file and some in memory.
            db.flush().unwrap();
        }
    }
    db.write(&rows).unwrap();
    (db, all)
}

fn ask(q: &Question, hours: u64, over_time: bool, zone: i32) -> Ask<'_> {
    let before = NOW as u64 + 1;
    Ask {
        question: q,
        after: before - hours * HOUR,
        before,
        limit: 1000,
        over_time,
        zone,
        now: NOW as u64,
        deadline: Instant::now() + Duration::from_secs(60),
    }
}

/// What a count is to say, added up the slow way.
fn expected(all: &[Made], q: &Question, a: &Ask<'_>) -> (f64, BTreeMap<String, f64>) {
    let mut groups: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut total = Vec::new();
    for m in all
        .iter()
        .filter(|m| m.time >= a.after && m.time < a.before)
    {
        if q.search.contains("nginx") && m.source != "nginx" {
            continue;
        }
        let v = if q.field.is_empty() {
            0.0
        } else if let Some(b) = m.bytes {
            b as f64
        } else {
            continue;
        };
        total.push(v);
        let level = || match m.level {
            Level::Info => "info",
            Level::Low => "low",
            _ => "high",
        };
        let key = match q.by.as_str() {
            "" => continue,
            "source" => m.source.to_owned(),
            "level" => level().to_owned(),
            _ => match &m.ip {
                Some(ip) => ip.clone(),
                None => continue,
            },
        };
        groups.entry(key).or_default().push(v);
    }
    let of = |v: &Vec<f64>| match q.measure {
        Measure::Sum => v.iter().sum(),
        Measure::Average => v.iter().sum::<f64>() / v.len() as f64,
        Measure::Largest => v.iter().copied().fold(0.0, f64::max),
        _ => v.len() as f64,
    };
    (
        of(&total),
        groups.iter().map(|(k, v)| (k.clone(), of(v))).collect(),
    )
}

#[test]
fn a_count_is_what_adding_up_every_event_gives() {
    let dir = Dir::new();
    let (db, all) = stored(&dir);
    let mut told = 0;
    for q in [
        question("", ""),
        question("source = nginx", ""),
        question("", "level"),
        question("source = nginx", "level"),
        question("", "source"),
        question("", "source.ip"),
        question("source = nginx", "source.ip"),
        numbers("", "", Measure::Sum, "source.bytes"),
        numbers("", "level", Measure::Largest, "source.bytes"),
        numbers("", "source.ip", Measure::Average, "source.bytes"),
        numbers("source = nginx", "source", Measure::Sum, "source.bytes"),
    ] {
        for (hours, zone) in [(1, 0), (24, 420), (24, -210), (72, 330)] {
            let a = ask(&q, hours, true, zone);
            let (total, groups) = expected(&all, &q, &a);
            let r = events(&db, &a).unwrap();
            let sum = r.total.as_ref().unwrap();
            assert!((sum.number - total).abs() < 1e-6, "{q:?} {hours}");
            let got: BTreeMap<String, f64> = r
                .groups
                .iter()
                .map(|g| (g.value.clone(), g.number))
                .collect();
            assert_eq!(got.len(), groups.len(), "{q:?} {hours}");
            for (k, n) in &groups {
                assert!((got[k] - n).abs() < 1e-6, "{q:?} {hours} {k}");
            }
            assert_eq!(r.group_count as usize, groups.len());
            assert!(r.groups.is_sorted_by(|a, b| a.number >= b.number), "{q:?}");
            assert_eq!(r.counted_after_unix_nanos as u64, a.after);
            assert!(!r.approximate);
            let grouped: f64 = r.groups.iter().map(|g| g.count).sum();
            if !q.by.is_empty() {
                assert_eq!(grouped + r.ungrouped, sum.count, "{q:?}");
            }
            told += groups.len();
            let none = ask(&q, hours, false, zone);
            let none = events(&db, &none).unwrap();
            assert_eq!(none.step_nanos, 0);
            assert!(none.total.unwrap().steps.is_empty());
        }
    }
    assert!(told > 100, "{told}");
}

#[test]
fn a_step_of_time_has_what_happened_in_it_and_begins_with_the_day() {
    let dir = Dir::new();
    let (db, all) = stored(&dir);
    for (q, by_ip) in [
        (question("", "level"), false),
        (question("", "source.ip"), true),
    ] {
        for (hours, zone, each) in [
            (1, 0, MINUTE),
            (24, 0, 30 * MINUTE),
            (24, 345, 30 * MINUTE),
            (72, 420, 3 * HOUR),
            (72, -300, 3 * HOUR),
            (24 * 30, 330, 12 * HOUR),
        ] {
            let a = ask(&q, hours, true, zone);
            let r = events(&db, &a).unwrap();
            assert_eq!(r.step_nanos as u64, each, "{hours}");
            let first = r.first_step_unix_nanos as u64;
            let ahead = i64::from(zone) * MINUTE as i64;
            assert_eq!((first as i64 + ahead) as u64 % each, 0, "{hours} {zone}");
            assert!(first <= a.after && a.after - first < each);
            let steps = &r.total.as_ref().unwrap().steps;
            assert!(steps.len() <= 62, "{}", steps.len());
            for (i, n) in steps.iter().enumerate() {
                let start = first + i as u64 * each;
                let inside = |m: &&Made| {
                    m.time >= start.max(a.after) && m.time < (start + each).min(a.before)
                };
                let want = all.iter().filter(inside).count();
                assert_eq!(*n as usize, want, "{hours} {zone} {i} {by_ip}");
            }
            let all_steps: f64 = steps.iter().sum();
            assert_eq!(all_steps, r.total.as_ref().unwrap().number);
            let g = &r.groups[0];
            assert_eq!(g.steps.iter().sum::<f64>(), g.number);
        }
    }
}

#[test]
fn a_count_that_is_out_of_time_says_how_far_back_it_got() {
    let dir = Dir::new();
    let (db, all) = stored(&dir);
    for by in ["", "source.ip"] {
        let q = question("", by);
        let late = Ask {
            deadline: Instant::now(),
            ..ask(&q, 64, true, 0)
        };
        let r = events(&db, &late).unwrap();
        let from = r.counted_after_unix_nanos as u64;
        assert_eq!(from, late.before - 2 * HOUR, "{by}");
        let since = all.iter().filter(|m| m.time >= from).count();
        assert_eq!(r.total.unwrap().number as usize, since);
        assert!(since > 50);
    }
}

#[test]
fn a_search_that_has_times_of_its_own_narrows_the_count() {
    let dir = Dir::new();
    let (db, all) = stored(&dir);
    let q = question("range=2h", "");
    let r = events(&db, &ask(&q, 24, false, 0)).unwrap();
    let now = NOW as u64;
    let want = all
        .iter()
        .filter(|m| m.time >= now - 2 * HOUR && m.time <= now);
    assert_eq!(r.total.unwrap().number as usize, want.count());
}

#[test]
fn what_cannot_be_answered_is_refused_in_words() {
    let now = NOW as u64;
    let alerts = |by: &str| Question {
        subject: Subject::Alerts,
        by: by.into(),
        ..Question::default()
    };
    let bad = [
        (Question::default(), "events or alerts"),
        (question("level >=", ""), "at character"),
        (question("nginx | count", ""), "follow |"),
        (question("nginx | limit 5", ""), "follow |"),
        (question("", "message"), "grouped by a field"),
        (question("", "two words"), "no name of a field"),
        (question("", &"x".repeat(200)), "no name of a field"),
        (numbers("", "", Measure::Sum, ""), "name the field"),
        (numbers("", "", Measure::Count, "source.bytes"), "no field"),
        (
            Question {
                min_severity: Severity::High,
                ..question("", "")
            },
            "part of the search",
        ),
        (
            Question {
                search: "nginx".into(),
                ..alerts("")
            },
            "chosen by their level",
        ),
        (
            Question {
                measure: Measure::Sum,
                field: "source.bytes".into(),
                ..alerts("")
            },
            "only be counted",
        ),
    ];
    for (q, why) in bad {
        let e = check(&q, now).unwrap_err();
        assert!(e.contains(why), "{q:?}: {e}");
    }
    for q in [question("  ", "level"), alerts("rule"), alerts("host.name")] {
        assert_eq!(check(&q, now), Ok(()));
    }
}

#[test]
fn every_dashboard_that_comes_with_the_hub_can_be_read_and_asked() {
    let dir = Dir::new();
    let blocks = BUILT_IN.lines().filter(|l| l.starts_with("dashboard "));
    let all = built_in();
    assert_eq!(all.len(), blocks.count());
    assert!(all.len() >= 6);
    let (db, _) = stored(&dir);
    let mut text = format!("{HEAD}\n");
    for d in &all {
        assert!(d.id.parse::<u64>().is_err(), "{} is a number", d.id);
        write(d, &mut text);
        for p in &d.panels {
            let q = p.question.as_ref().unwrap();
            if q.subject == Subject::Events {
                events(&db, &ask(q, 24, true, 0)).unwrap();
            }
            assert_eq!(
                p.look == Look::Events,
                p.look == Look::Events && p.wide,
                "{}",
                p.title
            );
        }
    }
    // Written and read again it is the same: the file keeps all of it.
    let again = book::blocks(&text, HEAD, "dashboard").unwrap();
    for (block, d) in again.iter().zip(&all) {
        let back = read(block, &d.id).unwrap();
        assert_eq!(
            Dashboard {
                built_in: true,
                ..back
            },
            *d
        );
    }
}

fn board(name: &str) -> Dashboard {
    let search = "user.name = \"one\ntwo\"";
    let q = numbers(search, "source.ip", Measure::Sum, "source.bytes");
    let alerts = Question {
        subject: Subject::Alerts,
        min_severity: Severity::High,
        by: "rule".into(),
        measure: Measure::Count,
        ..Question::default()
    };
    Dashboard {
        name: name.into(),
        description: "two\nlines".into(),
        panels: vec![
            Panel {
                title: "Bytes".into(),
                look: Look::Top,
                question: Some(q),
                limit: 20,
                wide: true,
            },
            Panel {
                title: "Alerts".into(),
                look: Look::Time,
                question: Some(alerts),
                ..Panel::default()
            },
        ],
        ..Dashboard::default()
    }
}

fn why<T: std::fmt::Debug>(r: Result<T, Failed>) -> String {
    match r.unwrap_err() {
        Failed::Asked(why) => why,
        Failed::File(e) => panic!("{e}"),
    }
}

#[test]
fn a_dashboard_is_kept_changed_and_removed() {
    let dir = Dir::new();
    let all = Dashboards::open(dir.path()).unwrap();
    let new = all.save(&board(" Mine "), "ann", NOW).unwrap();
    assert_eq!((&*new.name, &*new.changed_by), ("Mine", "ann"));
    let twice = why(all.save(&board("MINE"), "bob", NOW));
    assert!(twice.contains("already"), "{twice}");
    let built = why(all.save(&board("security AT a glance"), "bob", NOW));
    assert!(built.contains("already"), "{built}");

    // It is there after a start, whole.
    drop(all);
    let all = Dashboards::open(dir.path()).unwrap();
    assert_eq!(all.get(&new.id).unwrap(), new);
    let (list, unread) = all.list();
    assert_eq!((list.len(), unread), (built_in().len() + 1, 0));
    assert!(list.iter().all(|d| d.panels.is_empty()));
    assert!(list[0].built_in && !list.last().unwrap().built_in);

    // Of two changes that began with the same, the second is refused.
    let changed = Dashboard {
        name: "Ours".into(),
        ..new.clone()
    };
    let changed = all.save(&changed, "bob", NOW).unwrap();
    assert!(changed.changed_unix_nanos > new.changed_unix_nanos);
    let late = why(all.save(&new, "ann", NOW + 1));
    assert!(late.contains("bob changed it"), "{late}");
    assert_eq!(all.get(&new.id).unwrap().name, "Ours");

    let copy = Dashboard {
        id: "security".into(),
        ..board("Another")
    };
    assert!(why(all.save(&copy, "ann", NOW)).contains("comes with the hub"));
    assert!(why(all.remove("security")).contains("comes with the hub"));
    all.remove(&new.id).unwrap();
    assert!(why(all.remove(&new.id)).contains("gone"));
    assert!(why(all.save(&changed, "ann", NOW)).contains("gone"));
    let all = Dashboards::open(dir.path()).unwrap();
    assert_eq!(all.list().0.len(), built_in().len());
}

#[test]
fn there_are_so_many_dashboards_and_no_more() {
    let dir = Dir::new();
    let all = Dashboards::open(dir.path()).unwrap();
    for i in 0..MAX_DASHBOARDS {
        all.save(&board(&format!("Number {i}")), "ann", NOW)
            .unwrap();
    }
    let more = why(all.save(&board("One more"), "ann", NOW));
    assert!(more.contains("the most"), "{more}");
    // One that is there can still be changed.
    let (list, _) = all.list();
    let mine = all.get(&list.last().unwrap().id).unwrap();
    all.save(&mine, "ann", NOW).unwrap();
}

#[test]
fn a_dashboard_that_cannot_be_shown_is_refused() {
    let dir = Dir::new();
    let all = Dashboards::open(dir.path()).unwrap();
    let with = |change: &dyn Fn(&mut Dashboard)| {
        let mut d = board("Mine");
        change(&mut d);
        why(all.save(&d, "ann", NOW))
    };
    type Change = &'static dyn Fn(&mut Dashboard);
    let bad: [(Change, &str); 9] = [
        (&|d| d.name = "  ".into(), "has a name"),
        (&|d| d.name = "a\nb".into(), "has a name"),
        (&|d| d.description = "x".repeat(501), "description"),
        (&|d| d.panels.clear(), "1 to 20 panels"),
        (
            &|d| d.panels = vec![d.panels[0].clone(); 21],
            "1 to 20 panels",
        ),
        (&|d| d.panels[1].limit = 7, "at most 6"),
        (&|d| d.panels[0].look = Look::Number, "no groups"),
        (&|d| d.panels[0].look = Look::Events, "search alone"),
        (&|d| d.panels[1].title = String::new(), "every panel"),
    ];
    for (change, words) in bad {
        let e = with(change);
        assert!(e.contains(words), "{e}");
    }
    assert_eq!(all.list().0.len(), built_in().len());
}

#[test]
fn what_a_later_version_wrote_is_kept() {
    let dir = Dir::new();
    let later = "dashboard 7\nname Later\nby ann\nchanged 1\nabout \npanel A\nlook pie\nevents \n";
    std::fs::write(dir.path().join(FILE), format!("{HEAD}\n{later}")).unwrap();
    let all = Dashboards::open(dir.path()).unwrap();
    assert_eq!(all.list().1, 1);
    all.save(&board("Mine"), "ann", NOW).unwrap();
    let text = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
    assert!(text.ends_with(later), "{text}");
}

#[test]
fn a_search_is_kept_changed_and_removed() {
    let dir = Dir::new();
    let all = Dashboards::open(dir.path()).unwrap();
    let given = |name: &str, search: &str| SavedSearch {
        name: name.into(),
        search: search.into(),
        ..SavedSearch::default()
    };
    let one = all
        .save_search(
            &given("Failed", "\"Failed password\" | limit 5"),
            "ann",
            NOW,
        )
        .unwrap();
    let two = all
        .save_search(&given("again", "level >= high"), "ann", NOW)
        .unwrap();
    assert_ne!(one.id, two.id);
    for (g, words) in [
        (given("FAILED", "x"), "already"),
        (given("", "x"), "has a name"),
        (given("Empty", " "), "1 to"),
        (given("Wrong", "level >="), "at character"),
        (given("Counts", "x | count"), "follow |"),
    ] {
        let e = why(all.save_search(&g, "ann", NOW));
        assert!(e.contains(words), "{e}");
    }
    let all = Dashboards::open(dir.path()).unwrap();
    assert_eq!(all.searches(), (vec![two.clone(), one.clone()], 0));
    let changed = SavedSearch {
        search: "level = critical".into(),
        ..two.clone()
    };
    all.save_search(&changed, "bob", NOW).unwrap();
    assert!(why(all.save_search(&two, "ann", NOW)).contains("bob changed it"));
    all.remove_search(one.id).unwrap();
    assert!(why(all.remove_search(one.id)).contains("gone"));
    let left = Dashboards::open(dir.path()).unwrap().searches().0;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].search, "level = critical");
}
