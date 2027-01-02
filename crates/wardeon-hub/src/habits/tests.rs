// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used)]

use wardeon_core::Limits;

use super::*;
use crate::testing::Dir;

/// The day the hub met everybody.
const START: i64 = 20_000 * DAY;

struct World {
    habits: Arc<Habits>,
    dir: Dir,
    id: u64,
}

impl World {
    fn new() -> World {
        let dir = Dir::new();
        let habits = Habits::open(dir.path()).unwrap().0;
        World { habits, dir, id: 0 }
    }

    /// What is new in `e`, on the day `day` at `hour`.
    fn see(&mut self, mut e: Event, day: i64, hour: i64) -> Vec<String> {
        let now = START + day * DAY + hour * HOUR;
        e.set_time_unix_nanos(now);
        self.id += 1;
        self.habits.mark(&mut e, self.id, now);
        first(&e)
    }

    /// The same for somebody who signs in over SSH.
    fn login(&mut self, user: &str, host: &str, from: &str, day: i64, hour: i64) -> Vec<String> {
        self.see(login(user, host, from), day, hour)
    }

    /// Lets `user` work on `host` from Germany, from 8 to 9 on twenty days.
    fn settle(&mut self, user: &str, host: &str) {
        for day in 0..20 {
            for hour in [8, 9] {
                let new = self.login(user, host, "DE", day, hour);
                assert!(new.is_empty(), "{user} {host} {day}: {new:?}");
            }
        }
    }
}

fn first(e: &Event) -> Vec<String> {
    let all = e.field(FIRST).into_iter().flat_map(|v| v.split(", "));
    all.map(str::to_owned).collect()
}

fn event(source: &str, fields: &[(&str, &str)]) -> Event {
    let mut e = Event::new(START, source, Limits::DEFAULT);
    for (n, v) in fields {
        e.push_field(n, v);
    }
    e
}

fn login(user: &str, host: &str, from: &str) -> Event {
    let mut e = event(
        "sshd",
        &[
            (ecs::EVENT_ACTION, "ssh-login"),
            (ecs::EVENT_OUTCOME, "success"),
            (ecs::USER_NAME, user),
            (ecs::HOST_NAME, host),
        ],
    );
    if !from.is_empty() {
        e.push_field(ecs::SOURCE_COUNTRY, from);
    }
    e
}

fn run(host: &str, path: &str) -> Event {
    let fields = [
        (ecs::HOST_NAME, host),
        (ecs::PROCESS_EXECUTABLE, path),
        (ecs::PROCESS_COMMAND_LINE, "x"),
        (ecs::USER_NAME, "root"),
    ];
    event("auditd", &fields)
}

#[test]
fn what_an_account_never_did_is_new_once() {
    let mut w = World::new();
    w.settle("ann", "web-1");
    w.settle("bob", "db-1");
    let none: [&str; 0] = [];
    assert_eq!(w.login("ann", "web-1", "DE", 20, 7), none, "an hour early");
    assert_eq!(w.login("ann", "web-1", "RU", 20, 8), ["country"]);
    assert_eq!(w.login("ANN", "WEB-1", "RU", 20, 8), none, "now it did");
    assert_eq!(w.login("ann", "db-1", "DE", 20, 8), ["host"]);
    assert_eq!(w.login("ann", "web-1", "DE", 20, 3), ["hour"]);
    assert_eq!(
        w.login("bob", "web-1", "US", 20, 23),
        ["country", "host", "hour"]
    );
    // From within nobody says where that is.
    assert_eq!(w.login("ann", "web-1", "", 20, 8), none);
    assert!(w.habits.knows("Ann") && !w.habits.knows("eve"));
}

#[test]
fn who_or_what_is_new_itself_has_no_habits() {
    let mut w = World::new();
    w.settle("ann", "web-1");
    let none: [&str; 0] = [];
    // An account that is new, and one that was there on few days.
    assert_eq!(w.login("eve", "web-1", "RU", 20, 3), none);
    for day in [0, 10, 20, 30] {
        w.login("rare", "web-1", "DE", day, 8);
    }
    assert_eq!(w.login("rare", "web-1", "RU", 31, 3), none);
    // On a host that is new.
    assert_eq!(w.login("ann", "web-2", "DE", 20, 8), none);
    // The countries were turned on later than the hub.
    let mut w = World::new();
    for day in 0..20 {
        w.login("ann", "web-1", "", day, 8);
    }
    assert_eq!(w.login("ann", "web-1", "DE", 20, 8), none);
}

#[test]
fn what_was_long_ago_is_new_again_and_so_is_whoever_was_away() {
    let mut w = World::new();
    w.settle("ann", "web-1");
    w.login("ann", "web-1", "FR", 20, 8);
    for day in 21..120 {
        w.login("ann", "web-1", "DE", day, 8);
    }
    assert_eq!(w.login("ann", "web-1", "FR", 111, 8), ["country"]);
    // Back after half a year, one has to be learned again.
    let none: [&str; 0] = [];
    assert_eq!(w.login("ann", "web-1", "US", 300, 2), none);
    assert_eq!(w.login("ann", "web-1", "BR", 300, 2), none);
}

#[test]
fn only_people_who_get_in_teach_something() {
    let mut w = World::new();
    w.settle("ann", "web-1");
    let mut failed = login("ann", "web-1", "RU");
    failed.remove_field(ecs::EVENT_OUTCOME);
    failed.push_field(ecs::EVENT_OUTCOME, "failure");
    assert!(w.see(failed, 20, 3).is_empty());
    assert_eq!(w.login("ann", "web-1", "RU", 20, 8), ["country"]);

    let windows = |user: &str, kind: &str, code: &str| {
        event(
            "Security",
            &[
                ("event.provider", "Microsoft-Windows-Security-Auditing"),
                (ecs::EVENT_CODE, code),
                ("winlog.event_data.LogonType", kind),
                (ecs::USER_NAME, user),
                (ecs::HOST_NAME, "win-1"),
            ],
        )
    };
    let signed = |user, kind, code| who(&windows(user, kind, code)).is_some();
    assert!(signed("bob", "10", "4624") && signed("bob", "2", "4624"));
    assert!(!signed("bob", "5", "4624") && !signed("bob", "10", "4625"));
    assert!(!signed("WIN-1$", "3", "4624") && !signed("anonymous logon", "3", "4624"));
    // Nor what only says that it is the hub's.
    let mut forged = login("ann", "web-1", "CN");
    forged.set_source(source::FORGED);
    assert!(w.see(forged, 20, 8).is_empty());
    assert_eq!(w.login("ann", "web-1", "CN", 20, 8), ["country"]);
}

#[test]
fn a_program_is_new_on_a_host_but_not_in_its_next_version() {
    let mut w = World::new();
    let none: [&str; 0] = [];
    for day in 0..20 {
        assert_eq!(w.see(run("web-1", "/opt/app-1.9/bin/app"), day, 8), none);
    }
    assert_eq!(w.see(run("web-1", "/opt/app-12.10/bin/app"), 20, 8), none);
    assert_eq!(
        w.see(run("web-1", "/opt/app-1.9/bin/other"), 20, 3),
        ["program"]
    );
    assert_eq!(w.see(run("web-1", "/opt/app-1.9/bin/other"), 20, 3), none);
    assert_eq!(w.see(run("web-2", "/tmp/x"), 20, 8), none, "a new host");
}

#[test]
fn what_was_not_stored_is_new_when_it_comes_again() {
    let mut w = World::new();
    w.settle("ann", "web-1");
    w.habits.begin();
    let new = |w: &mut World| w.login("ann", "web-1", "RU", 20, 8);
    assert_eq!(new(&mut w), ["country"]);
    let id = w.id;
    // The same event, read again once it is stored.
    let again = |w: &World, id| {
        let mut e = login("ann", "web-1", "RU");
        w.habits.mark_again(&mut e, id);
        first(&e)
    };
    assert_eq!(again(&w, id), ["country"]);
    assert!(again(&w, id + 1).is_empty());
    w.habits.undo(id + 1);
    assert!(new(&mut w).is_empty());
    w.habits.undo(id);
    assert_eq!(new(&mut w), ["country"]);
}

#[test]
fn a_restart_forgets_nothing_and_a_damaged_file_stops_nobody() {
    let mut w = World::new();
    w.settle("ann", "web-1");
    w.habits.save(w.dir.path()).unwrap();
    let file = w.dir.path().join(FILE);
    let bytes = std::fs::read(&file).unwrap();
    // Who they are is not in there.
    let has = |text: &[u8]| bytes.windows(text.len()).any(|p| p == text);
    assert!(has(b"wardeon-habits") && !has(b"ann") && !has(b"web-1"));
    // Nothing changed, so nothing is written.
    std::fs::remove_file(&file).unwrap();
    w.habits.save(w.dir.path()).unwrap();
    assert!(!file.exists());

    std::fs::write(&file, &bytes).unwrap();
    w.habits = Habits::open(w.dir.path()).unwrap().0;
    assert_eq!(w.login("ann", "web-1", "RU", 20, 3), ["country", "hour"]);
    let cut = bytes.split_last().unwrap().1;
    for bad in [cut, b"", b"wardeon-habits 2\n"] {
        std::fs::write(&file, bad).unwrap();
        let all = Habits::open(w.dir.path()).unwrap().0;
        assert!(!all.knows("ann"));
    }
}

#[test]
fn a_flood_of_names_takes_no_more_room_and_what_is_used_stays() {
    let mut t = Table::new(64);
    for day in 1..30 {
        let (known, _) = t.meet(1, day, 8);
        assert_eq!(known.is_some(), day > 1, "{day}");
        for other in 2..40 {
            t.meet(u64::from(day) * 1_000 + other, day - 1, 8);
        }
    }
    let mut out = Vec::new();
    t.write(&mut out);
    assert_eq!(out.len(), table::most_bytes(64));
    let mut rest = out.as_slice();
    let again = Table::read(64, &mut rest).unwrap();
    assert!(rest.is_empty() && again.find(1) == t.find(1));
    // One of a version with more room is read as far as there is some.
    let small = Table::read(16, &mut out.as_slice()).unwrap();
    assert!(small.find(1).is_some());

    let w = World::new();
    w.habits.begin();
    let mut all = w.habits.all();
    all.news.resize_with(MAX_NEWS, || News {
        event: 1,
        marks: Marks::HOST,
        learned: [0; 4],
    });
    drop(all);
    w.habits.mark(&mut login("ann", "web-1", "DE"), 2, START);
    assert!(!w.habits.knows("ann"), "it is left for later");
}

#[test]
fn a_hash_is_the_same_with_every_compiler() {
    // From the paper: the key and the text are 0, 1, 2 and so on.
    let key = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let mut h = Hash::new(&key);
    (0..15).for_each(|b| h.byte(b));
    assert_eq!(h.end(), 0xa129_ca61_49be_45e5);
}
