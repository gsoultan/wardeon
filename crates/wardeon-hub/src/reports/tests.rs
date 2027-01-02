// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use super::*;
use crate::testing::Dir;
use wardeon_core::time::parse;

fn at(t: &str) -> i64 {
    parse(t).unwrap()
}

fn given(name: &str) -> Report {
    Report {
        name: name.into(),
        enabled: true,
        dashboard_id: "security".into(),
        channel_id: 3,
        every: Every::Week,
        day: 1,
        minute: 480,
        zone_minutes: 420,
        ..Report::default()
    }
}

/// Friday.
const NOW: &str = "2027-01-01T05:00:00Z";
/// The Monday after, at eight in Jakarta.
const DUE: &str = "2027-01-04T01:00:00Z";

fn open(dir: &Dir) -> Arc<Reports> {
    Reports::open(dir.path()).unwrap().0
}

fn saved(r: &Reports, name: &str) -> Report {
    r.save(&given(name), "ann", at(NOW)).unwrap().0
}

#[test]
fn a_report_is_sent_once_when_it_is_due() {
    let dir = Dir::new();
    let r = open(&dir);
    assert_eq!(r.next(at(NOW)), Next::Nothing);
    let one = saved(&r, "Weekly");
    // What was due before it was there is nobody's.
    assert_eq!(r.next(at(NOW)), Next::At(at(DUE)));
    let send = Next::Send(Box::new(one.clone()), at(DUE));
    assert_eq!(r.next(at(DUE)), send);
    assert!(
        !r.taken(one.id, at(DUE), String::new(), at(DUE) + 5)
            .unwrap()
    );
    let after = Next::At(at("2027-01-11T01:00:00Z"));
    assert_eq!(r.next(at(DUE) + 5), after);
    // Also after a start, and of the many that were due since only the last.
    let r = open(&dir);
    assert_eq!(r.next(at(DUE) + 5), after);
    assert_eq!(r.all().0.first().unwrap().sent, at(DUE) + 5);
    let late = at("2027-03-03T00:00:00Z");
    let last = at("2027-03-01T01:00:00Z");
    assert_eq!(r.next(late), Next::Send(Box::new(one), last));
}

#[test]
fn what_was_due_while_it_was_off_is_not_made_up_for() {
    let dir = Dir::new();
    let r = open(&dir);
    let mut one = saved(&r, "Weekly");
    let change = |one: &Report, now: &str| r.save(one, "ann", at(now)).unwrap().0;
    one.enabled = false;
    one = change(&one, "2027-01-02T00:00:00Z");
    assert_eq!(r.next(at(DUE)), Next::Nothing);
    one.enabled = true;
    one = change(&one, "2027-01-05T00:00:00Z");
    let now = at("2027-01-05T00:00:00Z");
    assert_eq!(r.next(now), Next::At(at("2027-01-11T01:00:00Z")));
    // Nor does one that is sent earlier from now on go at once.
    (one.every, one.day) = (Every::Day, 0);
    one = change(&one, "2027-01-05T02:00:00Z");
    let now = at("2027-01-05T02:00:00Z");
    assert_eq!(r.next(now), Next::At(at("2027-01-06T01:00:00Z")));
    // Another name does not put it off.
    one.name = "Daily".into();
    one = change(&one, "2027-01-06T02:00:00Z");
    let due = at("2027-01-06T01:00:00Z");
    assert_eq!(
        r.next(at("2027-01-06T02:00:00Z")),
        Next::Send(Box::new(one), due)
    );
}

#[test]
fn a_failing_report_waits_longer_each_time_and_alarms_once() {
    let dir = Dir::new();
    let r = open(&dir);
    let one = saved(&r, "Weekly");
    let mut now = at(DUE);
    let mut waits = Vec::new();
    let mut alarms = Vec::new();
    for _ in 0..6 {
        assert!(matches!(r.next(now), Next::Send(..)));
        alarms.push(r.failed(&one, "the server is away".into(), 0, now));
        let s = r.all().0.pop().unwrap();
        assert_eq!(s.problem, "the server is away");
        assert_eq!(r.next(now), Next::At(s.retry));
        waits.push((s.retry - now) / MINUTE);
        now = s.retry;
    }
    assert_eq!(waits, [1, 5, 15, 60, 60, 60]);
    assert_eq!(alarms, [false, false, false, true, false, false]);
    // That it works again is told, since that it did not was.
    assert!(r.taken(one.id, at(DUE), String::new(), now).unwrap());
    assert_eq!(r.all().0.pop().unwrap().problem, "");

    // A server may ask for more, but not for ever.
    for (asked, want) in [(30 * MINUTE, 30), (i64::MAX, 60)] {
        r.failed(&one, String::new(), asked, now);
        let retry = r.all().0.pop().unwrap().retry;
        assert_eq!((retry - now) / MINUTE, want);
        r.taken(one.id, at(DUE), String::new(), now).unwrap();
    }
    // What came of one that was changed since says nothing.
    let mut old = one.clone();
    old.channel_id = 4;
    assert!(!r.failed(&old, "no".into(), 0, now));
    assert_eq!(r.all().0.pop().unwrap().problem, "");
}

#[test]
fn a_change_has_what_failed_tried_again_at_once() {
    let dir = Dir::new();
    let r = open(&dir);
    let mut one = saved(&r, "Weekly");
    r.failed(&one, "no".into(), 0, at(DUE));
    one.channel_id = 5;
    let one = r.save(&one, "ann", at(DUE) + 1).unwrap().0;
    assert_eq!(r.next(at(DUE) + 1), Next::Send(Box::new(one), at(DUE)));
}

#[test]
fn what_some_did_not_take_is_told_and_not_sent_again() {
    let dir = Dir::new();
    let r = open(&dir);
    let one = saved(&r, "Weekly");
    let but = "not taken for a@example.com: 550".to_owned();
    r.taken(one.id, at(DUE), but, at(DUE)).unwrap();
    let s = r.all().0.pop().unwrap();
    assert_eq!(
        s.problem,
        "the last one was sent, but not taken for a@example.com: 550"
    );
    assert!(matches!(r.next(at(DUE) + 1), Next::At(_)));
}

#[test]
fn reports_are_read_as_they_were_written_and_others_are_kept() {
    let dir = Dir::new();
    let later = "report 9\nname Later\nevery fortnight 1 2\n";
    std::fs::write(dir.path().join(FILE), format!("{HEAD}\n{later}")).unwrap();
    let r = open(&dir);
    let all: Vec<_> = [(Every::Day, 0), (Every::Week, 7), (Every::Month, 28)]
        .into_iter()
        .map(|(every, day)| {
            let mut one = given(&format!("{every:?}"));
            (one.every, one.day, one.zone_minutes) = (every, day, -210);
            one.enabled = every != Every::Day;
            r.save(&one, "ann", at(NOW)).unwrap().0
        })
        .collect();
    let read = open(&dir);
    for one in &all {
        assert_eq!(read.get(one.id).as_ref(), Some(one));
    }
    assert_eq!((read.all().0.len(), read.all().1), (3, 1));
    read.remove(all.first().unwrap().id).unwrap();
    let text = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
    assert!(text.ends_with(later), "{text}");
}

#[test]
fn there_are_so_many_reports_and_no_more() {
    let dir = Dir::new();
    let r = open(&dir);
    for i in 0..MAX_REPORTS {
        saved(&r, &i.to_string());
    }
    let more = r.save(&given("one more"), "ann", at(NOW));
    assert!(matches!(more, Err(Failed::Asked(why)) if why.contains("50 reports")));
}

#[test]
fn one_that_makes_no_sense_is_refused() {
    let with = |change: &dyn Fn(&mut Report)| {
        let mut r = given("x");
        change(&mut r);
        report(&r).unwrap_err()
    };
    for day in [0, 8] {
        assert!(with(&|r| r.day = day).contains("Monday"));
    }
    for day in [0, 29] {
        assert!(with(&|r| (r.every, r.day) = (Every::Month, day)).contains("28"));
    }
    assert!(with(&|r| r.every = Every::Day).contains("no day"));
    assert!(with(&|r| r.every = Every::Unspecified).contains("how often"));
    for zone in [7, 855, -855] {
        assert!(with(&|r| r.zone_minutes = zone).contains("15 minutes"));
    }
    assert!(with(&|r| r.zone_minutes = i32::MIN).contains("15 minutes"));
    for id in ["", "a b", "a\nb", &"x".repeat(65)] {
        assert!(with(&|r| r.dashboard_id = id.into()).contains("which dashboard"));
    }
    assert!(with(&|r| r.channel_id = 0).contains("which channel"));
    assert!(with(&|r| r.name = " ".into()).contains("name"));
}
