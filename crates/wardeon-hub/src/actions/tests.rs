// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What becomes of an action, step by step, without a network.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use crate::proto::wardeon::v1::{ActionOutcome, StandingAction};
use crate::testing::Dir;

const NOW: i64 = 1_800_000_000 * SECOND;
const KINDS_ALL: [Kind; 4] = [
    Kind::BlockAddress,
    Kind::StopProcess,
    Kind::LockAccount,
    Kind::IsolateHost,
];

fn open(dir: &Dir) -> Actions {
    let all = Actions::open(dir.path()).unwrap();
    for host in ["web-01", "web-02"] {
        drop(all.desk.wait(host, &KINDS_ALL).unwrap());
    }
    all
}

fn block(host: &str, minutes: u32) -> StartActionRequest {
    StartActionRequest {
        hosts: vec![host.into()],
        kind: Kind::BlockAddress,
        target: "203.0.113.9".into(),
        minutes,
        reason: "it guesses\npasswords".into(),
        ..StartActionRequest::default()
    }
}

fn start(all: &Actions, req: &StartActionRequest, role: Role, now: i64) -> Result<Action, String> {
    let asked = Asked::new(req, "ann", role)?;
    match all.start(&asked, now) {
        Ok((new, _)) => Ok(new[0].clone()),
        Err(Failed::Asked(why)) => Err(why),
        Err(Failed::File(e)) => Err(format!("not stored: {e}")),
    }
}

/// What the agent of `web-01` is told and the hub learns when it calls.
fn call(
    all: &Actions,
    standing: &[(u64, u64)],
    outcomes: &[(u64, &str)],
    now: i64,
) -> (Vec<u64>, Vec<u64>, Vec<Came>) {
    let req = TakeActionsRequest {
        sender: "web-01".into(),
        able: KINDS_ALL.into(),
        standing: { standing.iter() }
            .map(|&(id, seconds)| StandingAction { id, seconds })
            .collect(),
        outcomes: { outcomes.iter() }
            .map(|&(id, problem)| ActionOutcome {
                id,
                problem: problem.into(),
            })
            .collect(),
    };
    let (res, news) = all.take(&req, now).unwrap();
    let begin = res.begin.iter().map(|a| a.id).collect();
    (begin, res.end, news.into_iter().map(|(c, _)| c).collect())
}

fn state(all: &Actions, id: u64, now: i64) -> State {
    all.all(now, |a| a.id == id).0[0].state
}

#[test]
fn a_block_goes_from_the_asking_to_its_end() {
    let dir = Dir::new();
    let all = open(&dir);
    let a = start(&all, &block("web-01", 60), Role::Analyst, NOW).unwrap();
    assert_eq!(a.state, State::Asked);
    assert_eq!(
        start(&all, &block("web-01", 5), Role::Admin, NOW).unwrap_err(),
        "that is asked for or in force already"
    );
    // It is told again until the host says what came of it.
    assert_eq!(call(&all, &[], &[], NOW), (vec![a.id], vec![], vec![]));
    assert_eq!(call(&all, &[], &[], NOW), (vec![a.id], vec![], vec![]));
    // The hub is started again in between.
    let all = open(&dir);
    let later = NOW + 5 * SECOND;
    let got = call(&all, &[(a.id, 3600)], &[(a.id, "")], later);
    assert_eq!(got, (vec![], vec![], vec![Came::Done]));
    let (now, _) = all.all(later, |_| true);
    assert_eq!(
        (now[0].state, now[0].until_unix_nanos),
        (State::InForce, later + 60 * MINUTE)
    );
    assert_eq!(now[0].reason, "it guesses\npasswords");
    // Said twice, it is heard once.
    let got = call(&all, &[(a.id, 3590)], &[(a.id, "")], later + 10 * SECOND);
    assert_eq!(got, (vec![], vec![], vec![]));
    let over = later + 61 * MINUTE;
    assert_eq!(
        call(&all, &[], &[], over),
        (vec![], vec![], vec![Came::Ended])
    );
    assert_eq!(state(&all, a.id, over), State::Ended);
}

#[test]
fn what_stops_work_on_a_host_waits_for_an_administrator() {
    let dir = Dir::new();
    let all = open(&dir);
    for kind in [Kind::StopProcess, Kind::LockAccount, Kind::IsolateHost] {
        let mut req = block("web-01", if kind == Kind::StopProcess { 0 } else { 60 });
        (req.kind, req.target) = (kind, "bob".into());
        (req.pid, req.started_unix_nanos) = (7, 1);
        let a = start(&all, &req, Role::Analyst, NOW).unwrap();
        assert_eq!(a.state, State::Waiting, "{kind:?}");
        assert_eq!(call(&all, &[], &[], NOW).0, [0; 0], "{kind:?}");
        all.decide(a.id, true, "root", NOW).unwrap();
        assert_eq!(call(&all, &[], &[], NOW).0, [a.id]);
        assert!(all.decide(a.id, false, "root", NOW).is_err());
        call(&all, &[], &[(a.id, "no")], NOW);
        // An administrator asks nobody.
        let a = start(&all, &req, Role::Admin, NOW).unwrap();
        assert_eq!(a.state, State::Asked, "{kind:?}");
        call(&all, &[], &[(a.id, "no")], NOW);
        let a = start(&all, &req, Role::Analyst, NOW).unwrap();
        all.decide(a.id, false, "root", NOW).unwrap();
        assert_eq!(state(&all, a.id, NOW), State::Declined);
        assert_eq!(call(&all, &[], &[], NOW).0, [0; 0]);
    }
}

#[test]
fn what_was_undone_is_told_until_the_host_lists_it_no_more() {
    let dir = Dir::new();
    let all = open(&dir);
    let a = start(&all, &block("web-01", 60), Role::Analyst, NOW).unwrap();
    call(&all, &[], &[], NOW);
    call(&all, &[(a.id, 3600)], &[(a.id, "")], NOW);
    let (b, _) = all.end(a.id, "bob", Role::Analyst, NOW).unwrap();
    assert_eq!((b.state, b.ended_by.as_str()), (State::Ending, "bob"));
    for _ in 0..2 {
        assert_eq!(call(&all, &[(a.id, 3000)], &[], NOW).1, [a.id]);
    }
    assert_eq!(
        call(&all, &[], &[], NOW),
        (vec![], vec![], vec![Came::Ended])
    );
    assert!(all.end(a.id, "bob", Role::Admin, NOW).is_err());
    // Nobody was told yet.
    let a = start(&all, &block("web-01", 60), Role::Analyst, NOW).unwrap();
    let (b, _) = all.end(a.id, "bob", Role::Analyst, NOW).unwrap();
    assert_eq!(b.state, State::Dropped);
    assert_eq!(call(&all, &[], &[], NOW), (vec![], vec![], vec![]));
    // The host is at it, and hears that it is to be undone when it did it.
    let a = start(&all, &block("web-01", 60), Role::Analyst, NOW).unwrap();
    call(&all, &[], &[], NOW);
    let (b, _) = all.end(a.id, "bob", Role::Analyst, NOW).unwrap();
    assert_eq!(b.state, State::Ending);
    assert_eq!(call(&all, &[(a.id, 3600)], &[(a.id, "")], NOW).1, [a.id]);
}

#[test]
fn only_an_administrator_undoes_what_one_has_to_agree_to() {
    let dir = Dir::new();
    let all = open(&dir);
    let mut req = block("web-01", 60);
    req.kind = Kind::IsolateHost;
    let a = start(&all, &req, Role::Admin, NOW).unwrap();
    assert!(all.end(a.id, "ann", Role::Analyst, NOW).is_err());
    assert_eq!(state(&all, a.id, NOW), State::Asked);
    all.end(a.id, "root", Role::Admin, NOW).unwrap();
    // What waits is nobody's yet.
    let a = start(&all, &req, Role::Analyst, NOW).unwrap();
    all.end(a.id, "ann", Role::Analyst, NOW).unwrap();
}

#[test]
fn what_nobody_can_see_here_is_undone_there() {
    let dir = Dir::new();
    let all = open(&dir);
    let other = start(&all, &block("web-02", 60), Role::Admin, NOW).unwrap();
    // Neither what the hub never asked for nor what it asked of another.
    let got = call(&all, &[(99, 60), (other.id, 60)], &[(other.id, "")], NOW);
    assert_eq!(got, (vec![], vec![99, other.id], vec![]));
    assert_eq!(state(&all, other.id, NOW), State::Asked);
}

#[test]
fn nothing_waits_for_ever() {
    let dir = Dir::new();
    let all = open(&dir);
    let a = start(&all, &block("web-01", 60), Role::Admin, NOW).unwrap();
    let late = NOW + TAKEN;
    assert_eq!(state(&all, a.id, late - 1), State::Asked);
    assert_eq!(state(&all, a.id, late), State::Dropped);
    assert_eq!(
        call(&all, &[], &[], late),
        (vec![], vec![], vec![Came::Dropped])
    );
    // Cut off by what it did, a host says so only now.
    let a = start(&all, &block("web-01", 60), Role::Admin, NOW).unwrap();
    call(&all, &[], &[], NOW);
    assert_eq!(call(&all, &[], &[], late).2, [Came::Dropped]);
    let got = call(&all, &[(a.id, 1800)], &[], late + 1);
    assert_eq!(got, (vec![], vec![], vec![Came::Done]));
    let (now, _) = all.all(late + 1, |x| x.id == a.id);
    assert_eq!(now[0].until_unix_nanos, late + 1 + 30 * MINUTE);
    // A host that is off says nothing, and what it did is over.
    assert_eq!(state(&all, a.id, late + 33 * MINUTE), State::Ended);
    let mut req = block("web-01", 60);
    req.kind = Kind::LockAccount;
    let a = start(&all, &req, Role::Analyst, NOW).unwrap();
    assert_eq!(state(&all, a.id, NOW + DECIDED - 1), State::Waiting);
    assert_eq!(state(&all, a.id, NOW + DECIDED), State::Dropped);
}

type Change<'a> = &'a dyn Fn(&mut StartActionRequest);

/// A failure that is gone from the page at once looks like a success.
#[test]
fn what_was_not_done_is_shown_for_a_day() {
    let day = 86_400 * SECOND;
    let of = |state| Action {
        state,
        changed_unix_nanos: NOW,
        ..Action::default()
    };
    for (state, soon, later) in [
        (State::Failed, true, false),
        (State::Dropped, true, false),
        (State::InForce, true, true),
        (State::Done, false, false),
        (State::Ended, false, false),
        (State::Declined, false, false),
    ] {
        let a = of(state);
        let seen = (concerns(&a, NOW + day - 1), concerns(&a, NOW + day));
        assert_eq!(seen, (soon, later), "{state:?}");
    }
}

#[test]
fn what_makes_no_sense_is_refused() {
    let dir = Dir::new();
    let all = open(&dir);
    let good = block("web-01", 60);
    let cases: [(&str, Change); 13] = [
        ("say what", &|r| r.kind = Kind::Unspecified),
        ("name one address", &|r| r.target = "203.0.113.0/24".into()),
        ("for how long", &|r| r.minutes = 0),
        ("for how long", &|r| r.minutes = MAX_MINUTES + 1),
        ("say why", &|r| r.reason = "  ".into()),
        ("say why", &|r| r.reason = "x".repeat(MAX_REASON_CHARS + 1)),
        ("hosts", &|r| r.hosts.clear()),
        ("hosts", &|r| r.hosts = vec!["web-01".into(); MAX_HOSTS + 1]),
        ("does not let", &|r| r.hosts.push("db-01".into())),
        ("what it is about", &|r| {
            (r.kind, r.target) = (Kind::LockAccount, "a\nb".into());
        }),
        ("what it is about", &|r| {
            (r.kind, r.target) = (Kind::LockAccount, String::new());
        }),
        ("by its number", &|r| {
            (r.kind, r.minutes) = (Kind::StopProcess, 0)
        }),
        ("for good", &|r| {
            (r.kind, r.pid, r.started_unix_nanos) = (Kind::StopProcess, 1, 1);
        }),
    ];
    for (why, change) in cases {
        let mut req = good.clone();
        change(&mut req);
        let e = start(&all, &req, Role::Admin, NOW).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }
    assert!(all.all(NOW, |_| true).0.is_empty());
    let mut req = good.clone();
    req.target = " ::ffff:203.0.113.9 ".into();
    assert_eq!(
        start(&all, &req, Role::Admin, NOW).unwrap().target,
        "203.0.113.9"
    );
}

#[test]
fn the_oldest_that_are_over_make_room_and_no_other() {
    let dir = Dir::new();
    let all = open(&dir);
    let first = start(&all, &block("web-02", 60), Role::Admin, NOW).unwrap();
    {
        let mut book = all.live.write().unwrap();
        let old = book.all[0].clone();
        for id in 1..MAX_ACTIONS as u64 {
            let mut k = old.clone();
            (k.a.id, k.a.state) = (id, State::Ended);
            book.all.push(k);
        }
    }
    let new = start(&all, &block("web-01", 60), Role::Admin, NOW).unwrap();
    let (now, _) = all.all(NOW, |_| true);
    assert_eq!(now.len(), MAX_ACTIONS);
    assert!(now.iter().any(|a| a.id == first.id) && now.iter().any(|a| a.id == new.id));
    assert!(now.iter().all(|a| a.id != 1));
    for k in &mut all.live.write().unwrap().all {
        k.a.state = State::InForce;
        k.a.until_unix_nanos = NOW + MINUTE;
    }
    let mut req = block("web-01", 60);
    req.target = "203.0.113.10".into();
    let e = start(&all, &req, Role::Admin, NOW).unwrap_err();
    assert!(e.contains("the most"), "{e}");
}

#[test]
fn what_a_newer_hub_wrote_is_kept_as_it_is() {
    let dir = Dir::new();
    let strange = "action 9\nkind erase\nhost web-01\nstate asked\n";
    let file = dir.path().join(FILE);
    std::fs::write(&file, format!("{HEAD}\n{strange}")).unwrap();
    let all = open(&dir);
    start(&all, &block("web-01", 60), Role::Admin, NOW).unwrap();
    assert!(std::fs::read_to_string(&file).unwrap().ends_with(strange));
    std::fs::write(&file, "wardeon-actions 2\n").unwrap();
    assert!(Actions::open(dir.path()).is_err());
}

#[test]
fn a_removed_agent_leaves_nothing_to_do() {
    let dir = Dir::new();
    let all = open(&dir);
    let a = start(&all, &block("web-01", 60), Role::Admin, NOW).unwrap();
    let other = start(&all, &block("web-02", 60), Role::Admin, NOW).unwrap();
    all.forget("web-01", NOW).unwrap();
    assert_eq!(state(&all, a.id, NOW), State::Dropped);
    assert_eq!(state(&all, other.id, NOW), State::Asked);
    assert!(start(&all, &block("web-01", 60), Role::Admin, NOW).is_err());
    assert_eq!(call(&all, &[], &[], NOW).0, [0; 0]);
}

fn follow(all: &Actions, p: &Playbook, target: &str, alert: u64, now: i64) -> Followed {
    let req = StartActionRequest {
        target: target.into(),
        alert_id: alert,
        ..block("web-01", 60)
    };
    all.follow(&Asked::by_playbook(&req, p).unwrap(), now)
        .unwrap()
        .0
}

#[test]
fn a_playbook_does_not_do_again_what_somebody_undid() {
    let dir = Dir::new();
    let all = open(&dir);
    let p = Playbook {
        id: 7,
        name: "Keep \n out".into(),
        most_per_hour: 2,
        ..Playbook::default()
    };
    let Followed::Asked(new) = follow(&all, &p, "203.0.113.1", 1, NOW) else {
        panic!("it was not asked for");
    };
    assert_eq!(new[0].state, State::Asked);
    assert_eq!(follow(&all, &p, "203.0.113.1", 2, NOW), Followed::Stands);
    all.end(new[0].id, "ann", Role::Admin, NOW).unwrap();
    // The hub is started again.
    let all = open(&dir);
    let kept = all.all(NOW, |_| true).0;
    assert_eq!(
        (kept[0].playbook_id, kept[0].playbook.as_str()),
        (7, "Keep \n out")
    );
    let against = Followed::Against("ann".into());
    assert_eq!(follow(&all, &p, "203.0.113.1", 3, NOW), against);
    assert_eq!(follow(&all, &p, "203.0.113.1", 3, NOW + DAY - 1), against);
    let asked = |f| matches!(f, Followed::Asked(_));
    assert!(asked(follow(&all, &p, "203.0.113.1", 3, NOW + DAY)));
    // Twice within an hour and no more, however many hosts one is about.
    let at = NOW + 2 * DAY;
    assert!(asked(follow(&all, &p, "203.0.113.2", 4, at)));
    assert!(asked(follow(&all, &p, "203.0.113.3", 5, at)));
    assert_eq!(follow(&all, &p, "203.0.113.4", 6, at), Followed::Enough);
    assert!(asked(follow(&all, &p, "203.0.113.4", 5, at)));
    assert!(asked(follow(&all, &p, "203.0.113.5", 7, at + 60 * MINUTE)));
    // One whose administrator did not agree.
    let careful = Playbook {
        id: 8,
        asks: true,
        ..p
    };
    let Followed::Asked(new) = follow(&all, &careful, "203.0.113.9", 9, at) else {
        panic!("it was not asked for");
    };
    assert_eq!(new[0].state, State::Waiting);
    all.decide(new[0].id, false, "gembit", at).unwrap();
    assert_eq!(
        follow(&all, &careful, "203.0.113.9", 10, at),
        Followed::Against("gembit".into())
    );
}

/// A block undone on the host, or lifted on the gateway, is a decision too: the
/// playbook would put it back at the next alert.
#[test]
fn a_playbook_does_not_do_again_what_was_undone_on_the_host() {
    let dir = Dir::new();
    let all = open(&dir);
    let p = Playbook {
        id: 7,
        most_per_hour: 20,
        ..Playbook::default()
    };
    let asked = |f: &Followed| matches!(f, Followed::Asked(_));
    // In force, until the host lists it no more.
    let blocked = |target: &str, at: i64, over: i64| {
        let Followed::Asked(new) = follow(&all, &p, target, 1, at) else {
            panic!("it was not asked for");
        };
        call(&all, &[], &[], at);
        call(&all, &[(new[0].id, 3600)], &[(new[0].id, "")], at);
        call(&all, &[], &[], over);
        assert_eq!(state(&all, new[0].id, over), State::Ended);
    };
    let early = NOW + 20 * MINUTE;
    blocked("203.0.113.1", NOW, early);
    let against = Followed::Against("somebody on web-01".into());
    assert_eq!(follow(&all, &p, "203.0.113.1", 2, early + MINUTE), against);
    assert!(asked(&follow(&all, &p, "203.0.113.1", 2, early + DAY)));
    // One that was over when it was to be.
    let at = early + DAY;
    blocked("203.0.113.2", at, at + 60 * MINUTE);
    let again = follow(&all, &p, "203.0.113.2", 3, at + 61 * MINUTE);
    assert!(asked(&again), "{again:?}");
}

#[test]
fn playbooks_leave_room_for_people() {
    let dir = Dir::new();
    let all = open(&dir);
    let p = Playbook {
        id: 7,
        most_per_hour: 200,
        ..Playbook::default()
    };
    for n in 0..MAX_BY_PLAYBOOKS {
        let at = NOW + i64::try_from(n).unwrap() * SECOND;
        let book = &mut *all.live.write().unwrap();
        let req = StartActionRequest {
            target: format!("10.0.{}.{}", n / 256, n % 256),
            ..block("web-01", 600)
        };
        let asked = Asked::by_playbook(&req, &p).unwrap();
        book.start(&asked, &req.hosts, at);
    }
    let req = block("web-01", 60);
    let at = NOW + i64::try_from(MAX_BY_PLAYBOOKS).unwrap() * SECOND;
    let asked = Asked::by_playbook(&req, &p).unwrap();
    let Err(Failed::Asked(why)) = all.follow(&asked, at) else {
        panic!("there was room");
    };
    assert!(why.contains("too much"), "{why}");
    start(&all, &req, Role::Analyst, at).unwrap();
}
