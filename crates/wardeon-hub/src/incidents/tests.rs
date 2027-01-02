// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::alerts::work::{Ask, Show};
use crate::testing::Dir;
use pb::Severity::{Critical, High, Low, Medium};
use wardeon_core::{Event, Limits};
use wardeon_detect::correlate::EventRef;
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::{Match, Ruleset, Source};

const MIN: i64 = 60 * 1_000_000_000;
const NOW: i64 = 1_800_000_000 * 1_000_000_000;

/// An alert of the rule `title`, whose event says what `of` says.
fn alert(id: u64, title: &str, severity: pb::Severity, of: &[(&str, &str)], now: i64) -> pb::Alert {
    pb::Alert {
        id,
        title: title.to_owned(),
        severity,
        tags: vec!["attack.t1110".into(), format!("attack.{title}")],
        involves: of
            .iter()
            .map(|(n, v)| pb::Field {
                name: (*n).to_owned(),
                value: (*v).to_owned(),
            })
            .collect(),
        first_unix_nanos: now - 5,
        last_unix_nanos: now,
        updated_unix_nanos: now,
        ..pb::Alert::default()
    }
}

const HOST: &str = ecs::HOST_NAME;
const USER: &str = ecs::USER_NAME;
const FROM: &str = ecs::SOURCE_IP;
const TO: &str = ecs::DESTINATION_IP;

/// Whether an alert about `new`, `later` than one about `old`, is part of
/// the same incident.
fn joins(old: &[(&str, &str)], new: &[(&str, &str)], later: i64) -> bool {
    let mut all = Incidents::default();
    all.see(&alert(1, "a", Medium, old, NOW));
    all.see(&alert(2, "b", Medium, new, NOW + later));
    let shown = all.list(&every(), &Worked::default()).incidents;
    match shown.as_slice() {
        [] => false,
        [one] => one.alerts == [1, 2],
        more => unreachable_many(more),
    }
}

fn unreachable_many(all: &[pb::Incident]) -> bool {
    assert!(all.len() < 2, "{all:?}");
    false
}

fn every() -> List {
    List {
        limit: 200,
        min_severity: pb::Severity::Unspecified,
        before: 0,
        after: 0,
        show: Show::default(),
        technique: String::new(),
    }
}

#[test]
fn alerts_of_one_attack_are_found_by_address_host_and_account() {
    let ip = (FROM, "203.0.113.7");
    let (web, db) = ((HOST, "web-01"), (HOST, "db-01"));
    // The same address, on any host, for a day.
    assert!(joins(&[ip, web], &[ip, db], 23 * HOUR));
    assert!(!joins(&[ip, web], &[ip, db], 25 * HOUR));
    // Somebody came in, and a program then talks to where they came from.
    assert!(joins(&[ip, web], &[(TO, "203.0.113.7"), db], HOUR));
    // What happens on a host after that, which has no address.
    assert!(joins(&[ip, web], &[web], 59 * MIN));
    assert!(!joins(&[ip, web], &[web], 61 * MIN));
    assert!(joins(&[web], &[ip, web], MIN));
    assert!(!joins(&[ip, web], &[db], MIN));
    // Two attackers of one host, as a gateway sees them all day.
    assert!(!joins(&[ip, web], &[(FROM, "198.51.100.4"), web], MIN));
    // An account on another host, unless every host has it.
    let eve = (USER, "eve");
    assert!(joins(&[eve, web], &[eve, db], MIN));
    assert!(joins(&[eve, web], &[(audit::LOGIN_NAME, "eve"), db], MIN));
    for name in ["root", "SYSTEM", "Administrator", "WEB-01$"] {
        assert!(!joins(&[(USER, name), web], &[(USER, name), db], MIN));
    }
    // An address that says nothing, and a server in the own network.
    for own in [
        (FROM, "127.0.0.1"),
        (FROM, "::1"),
        (TO, "10.0.0.5"),
        (TO, "fd00::5"),
    ] {
        assert!(!joins(&[own, web], &[own, db], MIN), "{own:?}");
    }
    // Who comes from there is somebody, though.
    assert!(joins(
        &[(FROM, "10.0.0.5"), web],
        &[(FROM, "10.0.0.5"), db],
        MIN
    ));
}

#[test]
fn an_incident_has_two_rules_and_only_attacks() {
    let mut all = Incidents::default();
    let worked = Worked::default();
    let web = [(HOST, "web-01"), (FROM, "203.0.113.7")];
    all.see(&alert(1, "a", Medium, &web, NOW));
    all.see(&alert(2, "a", Medium, &web, NOW + MIN));
    assert!(all.list(&every(), &worked).incidents.is_empty());
    assert!(all.of(1, &worked).is_none());
    let mut mend = alert(3, "update", High, &web, NOW + MIN);
    mend.tags = vec!["cve.2026".into()];
    all.see(&mend);
    assert!(all.list(&every(), &worked).incidents.is_empty());
    all.see(&alert(4, "b", High, &web[..1], NOW + 2 * MIN));
    // Told again, as by another host.
    all.see(&alert(4, "b", High, &web[..1], NOW + 3 * MIN));
    let got = all.list(&every(), &worked).incidents;
    assert_eq!(got.len(), 1);
    let i = &got[0];
    assert_eq!(i.alerts, [1, 2, 4]);
    assert_eq!(i.rules, ["a", "b"]);
    assert_eq!((i.title.as_str(), i.severity), ("b", High));
    assert_eq!(i.tags, ["attack.t1110", "attack.a", "attack.b"]);
    assert_eq!(i.involves.len(), 2);
    assert_eq!(i.first_unix_nanos, NOW - 5);
    assert_eq!(i.last_unix_nanos, NOW + 2 * MIN);
    assert_eq!((i.left, i.by_hand), (3, false));
    assert_eq!(all.of(1, &worked).unwrap().id, i.id);
    assert!(all.of(3, &worked).is_none());
}

#[test]
fn of_several_it_goes_on_with_the_one_that_fits_best() {
    let worked = Worked::default();
    let mut all = Incidents::default();
    let ip = |n: u8| format!("203.0.113.{n}");
    let gateway = (HOST, "edge-1");
    all.see(&alert(1, "a", High, &[gateway, (FROM, &ip(1))], NOW));
    all.see(&alert(2, "a", Low, &[gateway, (FROM, &ip(2))], NOW + MIN));
    // By host: with the worse, and not with the latest.
    all.see(&alert(3, "b", Medium, &[gateway], NOW + 2 * MIN));
    assert_eq!(all.of(3, &worked).unwrap().alerts, [1, 3]);
    // By address, over one that only has the host.
    all.see(&alert(
        4,
        "b",
        Medium,
        &[gateway, (FROM, &ip(2))],
        NOW + 3 * MIN,
    ));
    assert_eq!(all.of(4, &worked).unwrap().alerts, [2, 4]);
    // Even if that one is worse.
    let other = (HOST, "edge-2");
    all.see(&alert(5, "a", Critical, &[other], NOW));
    all.see(&alert(6, "a", Low, &[(FROM, &ip(3))], NOW));
    all.see(&alert(7, "b", Medium, &[other, (FROM, &ip(3))], NOW));
    assert_eq!(all.of(7, &worked).unwrap().alerts, [6, 7]);
}

#[test]
fn a_flood_keeps_memory_bounded_and_the_incidents_that_are_shown() {
    let worked = Worked::default();
    let mut all = Incidents::default();
    let one = [(HOST, "web-01"), (FROM, "203.0.113.7")];
    all.see(&alert(1, "a", High, &one, NOW));
    all.see(&alert(2, "b", High, &one, NOW));
    for n in 0..MAX_INCIDENTS as u64 + 500 {
        let ip = format!("10.{}.{}.1", n / 256, n % 256);
        all.see(&alert(10 + n, "a", Low, &[(FROM, &ip)], NOW + 1));
    }
    let most = MAX_INCIDENTS - MAKE_ROOM..=MAX_INCIDENTS;
    assert!(most.contains(&all.all.len()), "{}", all.all.len());
    assert_eq!(all.list(&every(), &worked).incidents.len(), 1);
    // And one has an end, too.
    for n in 0..MAX_ALERTS as u64 + 50 {
        all.see(&alert(90_000 + n, "c", Low, &one, NOW + 2));
    }
    let big = all.of(1, &worked).unwrap();
    assert_eq!(big.alerts.len(), MAX_ALERTS);
    assert!(!big.alerts.contains(&90_240));
    assert!(all.place(90_240).is_some());
}

/// The stores, and rules that raise real alerts.
struct World {
    _dir: Dir,
    rules: Ruleset,
    db: Talus,
    open: Mutex<Alerts>,
    worked: RwLock<Worked>,
    incidents: Mutex<Incidents>,
    versions: alerts::Versions,
    scratch: Scratch,
    events: u64,
}

const RULES: &str = "title: Failed\nid: failed\nlevel: medium\ntags: [attack.t1110]\n\
    logsource:\n  product: linux\ndetection:\n  s:\n    message|contains: failed\n  condition: s\n\
    wardeon:\n  group-by: [source.ip, host.name]\n---\n\
    title: Shell\nid: shell\nlevel: critical\ntags: [attack.t1059]\n\
    logsource:\n  product: linux\ndetection:\n  s:\n    message|contains: shell\n  condition: s\n\
    wardeon:\n  group-by: [host.name]\n";

impl World {
    fn new() -> World {
        let dir = Dir::new();
        let rules = Ruleset::load(&[Source {
            origin: "test",
            text: RULES,
        }]);
        assert_eq!(rules.running(), 2);
        World {
            db: alerts::open(dir.path()).unwrap(),
            _dir: dir,
            rules,
            open: Mutex::default(),
            worked: RwLock::default(),
            incidents: Mutex::default(),
            versions: alerts::Versions::default(),
            scratch: Scratch::new(),
            events: 0,
        }
    }

    /// Something happens. Gives the alert it raised or added to.
    fn event(&mut self, message: &str, host: &str, ip: &str, now: i64) -> u64 {
        let mut e = Event::new(now, "sshd", Limits::DEFAULT);
        e.set_message(message);
        e.push_field(HOST, host);
        if !ip.is_empty() {
            e.push_field(FROM, ip);
        }
        self.events += 1;
        let behind = [EventRef {
            time: now,
            id: self.events,
        }];
        let m = Match {
            rule: self.rules.matches(&e, &mut self.scratch)[0],
            count: 1,
            behind: &behind,
        };
        let at = alerts::Raise {
            rules: &self.rules,
            event: &e,
            sender: host,
            now,
        };
        let mut open = alerts::lock(&self.open);
        open.raise(&at, &m, &mut self.scratch, &mut self.versions)
            .unwrap();
        self.versions.write(&self.db).unwrap();
        let mut all = lock(&self.incidents);
        open.met(|a, _| all.see(a));
        all.write(&self.db).unwrap();
        open.last_id()
    }

    fn close(&self, ids: &[u64], verdict: Verdict) {
        let ask = Ask {
            ids,
            status: AlertStatus::Closed,
            verdict,
            owner: None,
            note: "seen",
            by: "gembit",
            now: NOW + MIN,
        };
        work::change(&self.worked, &self.open, &self.db, &ask).unwrap();
        let worked = work::read(&self.worked);
        lock(&self.incidents).settle(&worked);
    }

    fn restart(&mut self, now: i64) {
        let worked = Worked::load(&self.db).unwrap();
        let open = Alerts::load(&self.db, &self.rules, &worked, now).unwrap();
        let incidents = Incidents::load(&self.db, &worked, now).unwrap();
        (self.worked, self.open) = (RwLock::new(worked), Mutex::new(open));
        self.incidents = Mutex::new(incidents);
    }

    fn shift(&self, ids: &[u64], to: To) -> Result<Option<pb::Incident>, Unmoved> {
        let now = NOW + 30 * MIN;
        change(
            &self.incidents,
            &self.worked,
            &self.open,
            &self.db,
            ids,
            to,
            now,
        )
    }

    fn list(&self) -> Vec<pb::Incident> {
        let worked = work::read(&self.worked);
        lock(&self.incidents).list(&every(), &worked).incidents
    }

    fn of(&self, id: u64) -> Option<pb::Incident> {
        let worked = work::read(&self.worked);
        lock(&self.incidents).of(id, &worked)
    }
}

const IP: &str = "203.0.113.7";

#[test]
fn a_restart_knows_the_incidents_and_goes_on_with_them() {
    let mut w = World::new();
    let a = w.event("failed", "web-01", IP, NOW);
    w.event("failed", "web-01", IP, NOW + 1);
    // One that waits by itself is not stored, and is found again.
    w.restart(NOW + MIN);
    assert!(w.list().is_empty());
    let b = w.event("shell", "web-01", "", NOW + MIN);
    let before = w.list();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].alerts, [a, b]);
    assert_eq!(
        (before[0].title.as_str(), before[0].severity),
        ("Shell", Critical)
    );
    w.restart(NOW + 2 * MIN);
    assert_eq!(w.list(), before);
    let c = w.event("failed", "db-01", IP, NOW + 2 * MIN);
    assert_eq!(w.of(c).unwrap().alerts, [a, b, c]);
    // The newest version is the one that counts.
    w.restart(NOW + 3 * MIN);
    assert_eq!(w.of(a).unwrap().alerts, [a, b, c]);
    assert_eq!(w.list().len(), 1);
}

#[test]
fn it_stands_as_its_alerts_do_and_a_closed_one_is_over() {
    let mut w = World::new();
    let a = w.event("failed", "web-01", IP, NOW);
    let b = w.event("shell", "web-01", "", NOW + 1);
    let stands = |w: &World| {
        let i = w.of(a).unwrap();
        let s = i.work.unwrap();
        (s.status, s.verdict, s.owner, i.left)
    };
    let (none, me) = (String::new(), "gembit".to_owned());
    use AlertStatus::{Closed, InProgress, New};
    assert_eq!(stands(&w), (New, Verdict::Unspecified, none.clone(), 2));
    w.close(&[a], Verdict::Handled);
    assert_eq!(
        stands(&w),
        (InProgress, Verdict::Unspecified, none.clone(), 1)
    );
    // It is not over: more of it is part of it.
    let c = w.event("failed", "db-01", IP, NOW + 2);
    assert_eq!(w.of(c).unwrap().alerts, [a, b, c]);
    w.close(&[b, c], Verdict::Handled);
    assert_eq!(stands(&w), (Closed, Verdict::Handled, me, 0));
    let only = |statuses: &[AlertStatus], owner: &str| {
        let mut q = every();
        q.show.statuses = statuses.to_vec();
        owner.clone_into(&mut q.show.owner);
        let worked = work::read(&w.worked);
        lock(&w.incidents).list(&q, &worked).incidents.len()
    };
    assert_eq!((only(&[New, InProgress], ""), only(&[Closed], "")), (0, 1));
    assert_eq!((only(&[], "gembit"), only(&[], "ann")), (1, 0));
    // What people did at once is one thing.
    let history = work::history_of(&w.db, &[a, b, c]).unwrap();
    let who: Vec<_> = history.iter().map(|h| h.alerts.len()).collect();
    assert_eq!(who, [1, 2]);
    assert_eq!(history[0].alerts, [a]);
    for restarted in [false, true] {
        if restarted {
            w.restart(NOW + 20 * MIN);
        }
        let now = NOW + 20 * MIN + i64::from(restarted);
        let host = if restarted { "app-02" } else { "app-01" };
        let d = w.event("failed", host, IP, now);
        assert!(w.of(d).is_none(), "the old one is over");
    }
}

#[test]
fn alerts_are_moved_by_hand_and_stay_where_they_were_put() {
    let mut w = World::new();
    let a = w.event("failed", "web-01", IP, NOW);
    let b = w.event("shell", "web-01", "", NOW + 1);
    let c = w.event("failed", "db-01", IP, NOW + 2);
    let other = w.event("failed", "app-01", "198.51.100.4", NOW + 3);
    let first = w.of(a).unwrap().id;
    // One alert may be an incident, if somebody says so.
    let made = w.shift(&[other], To::New).unwrap().unwrap();
    assert_eq!((made.alerts.as_slice(), made.by_hand), (&[other][..], true));
    // What is left is put together again: the worst is gone.
    let made = w.shift(&[b], To::Incident(made.id)).unwrap().unwrap();
    assert_eq!(made.alerts, [other, b]);
    assert_eq!((made.title.as_str(), made.severity), ("Shell", Critical));
    assert!(w.of(a).is_none(), "one rule alone is no incident");
    let back = w.shift(&[b], To::Incident(made.id)).unwrap().unwrap();
    assert_eq!(back.alerts, [other, b], "moved to where it was");
    for restarted in [false, true] {
        if restarted {
            w.restart(NOW + 30 * MIN);
        }
        assert_eq!(w.of(other).unwrap().alerts, [other, b]);
        assert!(w.of(a).is_none());
    }
    assert!(matches!(
        w.shift(&[a], To::Incident(first)),
        Err(Unmoved::Incident)
    ));
    assert!(matches!(w.shift(&[a, 5], To::New), Err(Unmoved::Alert(5))));
    assert!(w.of(a).is_none());

    // In none, and then nothing goes on with them, and not after a restart.
    assert_eq!(w.shift(&[b, a], To::None).unwrap(), None);
    w.restart(NOW + 31 * MIN);
    assert!(w.of(b).is_none());
    assert_eq!(w.of(other).unwrap().alerts, [other]);
    let d = w.event("shell", "web-02", IP, NOW + 31 * MIN);
    let goes = w.of(d).unwrap();
    assert_eq!(goes.alerts, [c, d], "with the one that was left");
    // Both again. An incident that lost all is gone.
    let both = w.shift(&[other], To::Incident(goes.id)).unwrap().unwrap();
    assert_eq!(both.alerts, [c, d, other]);
    assert_eq!(w.list().len(), 1);
    w.restart(NOW + 32 * MIN);
    assert_eq!(w.list().len(), 1);
}

#[test]
fn pages_join_and_an_incident_is_never_overfull() {
    let worked = Worked::default();
    let mut all = Incidents::default();
    for n in 0..25u64 {
        let ip = format!("10.0.0.{}", n + 1);
        for (k, title) in ["a", "b"].iter().enumerate() {
            let severity = if n == 3 { Critical } else { Low };
            all.see(&alert(
                n * 2 + k as u64 + 1,
                title,
                severity,
                &[(FROM, &ip)],
                NOW,
            ));
        }
    }
    let (mut ids, mut q) = (Vec::new(), every());
    q.limit = 4;
    loop {
        let page = all.list(&q, &worked);
        ids.extend(page.incidents.iter().map(|i| i.id));
        q.before = page.next_before_unix_nanos;
        if q.before == 0 {
            break;
        }
    }
    assert_eq!(ids.len(), 25);
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), 25);
    q = every();
    q.min_severity = High;
    assert_eq!(all.list(&q, &worked).incidents.len(), 1);

    let mut w = World::new();
    let ids: Vec<u64> = (0..MAX_ALERTS as i64 / 2 - 1)
        .map(|n| w.event("failed", "web-01", &format!("10.0.1.{n}"), NOW + n))
        .collect();
    let i = w.shift(&ids, To::New).unwrap().unwrap();
    assert_eq!(i.alerts.len(), ids.len());
    lock(&w.incidents).all.iter_mut().for_each(|g| {
        if g.row.id == i.id {
            g.row.alerts.extend(1..=101);
        }
    });
    // It is full, and has room for what is in it.
    assert!(w.shift(&ids[..2], To::Incident(i.id)).is_ok());
    let one = w.event("shell", "db-01", "", NOW + MIN);
    assert!(matches!(
        w.shift(&[one], To::Incident(i.id)),
        Err(Unmoved::Full)
    ));
}

#[test]
fn a_restart_takes_up_nothing_that_is_closed_and_forgets_nothing_it_was_told() {
    let mut w = World::new();
    let a = w.event("failed", "web-01", IP, NOW);
    w.close(&[a], Verdict::Expected);
    w.restart(NOW + MIN);
    let b = w.event("shell", "web-01", IP, NOW + MIN);
    assert!(w.of(b).is_none(), "the other one was closed");

    // One that is not shown any more, and that another alert joins.
    let c = w.event("failed", "db-01", IP, NOW + 2 * MIN);
    assert_eq!(w.of(c).unwrap().alerts, [b, c]);
    w.shift(&[b], To::None).unwrap();
    let d = w.event("failed", "app-01", IP, NOW + 40 * MIN);
    w.restart(NOW + 40 * MIN + 2 * SAME_ADDRESS);
    let all = lock(&w.incidents);
    assert!(all.place(c).is_some());
    assert_eq!(all.place(d), all.place(c));
}

#[test]
fn a_page_cannot_end_between_two_that_changed_at_once() {
    let mut w = World::new();
    let mut moved = Vec::new();
    for host in ["web-01", "web-02", "web-03"] {
        let ip = format!("203.0.113.{}", moved.len() + 1);
        moved.push(w.event("failed", host, &ip, NOW));
        w.event("failed", "db-01", &ip, NOW + 1);
        w.event("shell", host, "", NOW + 2);
    }
    w.shift(&moved, To::New).unwrap();
    let all = w.list();
    assert_eq!(all.len(), 4);
    let times: HashSet<i64> = all.iter().map(|i| i.updated_unix_nanos).collect();
    assert_eq!(times.len(), 4);
}
