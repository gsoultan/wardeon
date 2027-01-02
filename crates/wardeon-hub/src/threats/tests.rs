// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use wardeon_core::Limits;

use super::read::published;
use super::*;
use crate::testing::Dir;

const NOW: i64 = 1_800_000_000_000_000_000;
const URL: &str = "https://lists.example/files/a-key-of-somebody/all.csv";

fn web(name: &str) -> ThreatList {
    ThreatList {
        name: name.into(),
        enabled: true,
        is_web: true,
        url: URL.into(),
        hours: 24,
        ..ThreatList::default()
    }
}

fn here(name: &str, entries: &str) -> ThreatList {
    ThreatList {
        name: name.into(),
        enabled: true,
        entries: entries.into(),
        ..ThreatList::default()
    }
}

fn open(dir: &Dir) -> Arc<Threats> {
    Threats::open(dir.path()).unwrap().0
}

fn set(all: &Threats, l: &ThreatList) -> Result<u64, String> {
    match all.set(l, "gembit", NOW) {
        Ok(c) => Ok(c.id),
        Err(Failed::Asked(why)) => Err(why),
        Err(Failed::File(e)) => panic!("{e}"),
    }
}

/// The list that the address `ip` is on.
fn on(all: &Threats, ip: &str) -> String {
    let mut e = Event::new(NOW, "app", Limits::DEFAULT);
    e.push_field(ecs::SOURCE_IP, ip);
    all.known().mark(&mut e, &mut String::new());
    e.field(ecs::THREAT_LIST).unwrap_or_default().to_owned()
}

fn told(all: &Threats, id: u64) -> ThreatListStatus {
    let of = |s: &ThreatListStatus| s.list.as_ref().unwrap().id == id;
    all.all().0.into_iter().find(of).unwrap()
}

#[test]
fn a_list_that_is_written_here_is_looked_for_at_once_and_after_a_start() {
    let dir = Dir::new();
    let all = open(&dir);
    assert!(all.known().is_empty());
    let text = "203.0.113.0/24 # seen in May\r\n\nbad.example.com\n";
    let id = set(&all, &here("Mine", text)).unwrap();
    assert_eq!(on(&all, "203.0.113.9"), "Mine");
    all.known().count(0, NOW);
    let t = told(&all, id);
    assert_eq!((t.networks, t.names, t.hashes, t.hits), (1, 1, 0, 1));
    assert_eq!((t.got_unix_nanos, &*t.by), (0, "gembit"));
    assert_eq!(all.entries(id).ok().unwrap(), text);

    // What is not said again stays, and so does how often it was met.
    let renamed = ThreatList {
        id,
        ..here("Ours", "")
    };
    set(&all, &renamed).unwrap();
    assert_eq!(on(&all, "203.0.113.9"), "Ours");
    assert_eq!(told(&all, id).hits, 1);
    let off = ThreatList {
        enabled: false,
        ..renamed.clone()
    };
    set(&all, &off).unwrap();
    assert_eq!(on(&all, "203.0.113.9"), "");
    assert_eq!(told(&all, id).networks, 1);
    set(&all, &renamed).unwrap();

    let again = open(&dir);
    assert_eq!(on(&again, "203.0.113.9"), "Ours");
    assert_eq!(again.remove(id).ok().unwrap(), "Ours");
    assert_eq!(on(&again, "203.0.113.9"), "");
    let left = std::fs::read_dir(dir.path().join(FOLDER)).unwrap();
    assert_eq!(left.count(), 0);
    assert!(again.remove(id).is_err());
}

#[test]
fn a_list_that_others_publish_is_got_when_it_is_due_and_kept_if_it_cannot_be() {
    let dir = Dir::new();
    let (all, mut woken) = Threats::open(dir.path()).unwrap();
    assert_eq!(all.due(), (None, None));
    let id = set(&all, &web("Botnets")).unwrap();
    assert!(woken.try_recv().unwrap().is_some());
    assert!(told(&all, id).is_getting);
    assert_eq!(all.due(), (Some((id, URL.to_owned())), None));
    // It is being got, which nobody does twice.
    assert_eq!(all.due(), (None, None));
    assert!(all.refresh(id).unwrap_err().contains("at it already"));
    all.got(
        id,
        URL,
        published(b"1.1.1.1\n10.0.0.1\nhttps://a.example/x", 9),
    );
    let t = told(&all, id);
    assert_eq!((t.networks, t.left_out, &*t.problem), (1, 2, ""));
    assert!(!t.is_getting && t.got_unix_nanos > 0);
    assert_eq!(on(&all, "1.1.1.1"), "Botnets");
    let wait = all.due().1.unwrap();
    assert!(wait > Duration::from_secs(23 * 3600), "{wait:?}");

    // It cannot be had, which is no reason to forget it. What the hub says
    // of that has nothing in it that is nobody's business.
    all.refresh(id).unwrap();
    assert!(all.due().0.is_some());
    let why = format!("{URL}: it answered with status 500");
    all.got(id, URL, Err(why));
    let t = told(&all, id);
    assert_eq!(
        t.problem,
        "https://lists.example: it answered with status 500"
    );
    assert_eq!((t.networks, on(&all, "1.1.1.1").as_str()), (1, "Botnets"));
    let wait = all.due().1.unwrap();
    assert!(wait <= AGAIN && wait > AGAIN / 2, "{wait:?}");

    // After a start it is as old as it is.
    let again = open(&dir);
    assert_eq!(on(&again, "1.1.1.1"), "Botnets");
    assert_eq!(told(&again, id).left_out, 2);
    assert_eq!(again.due(), (None, None));
    again.begin(Duration::ZERO);
    let wait = again.due().1.unwrap();
    assert!(wait > Duration::from_secs(23 * 3600), "{wait:?}");

    // From another address it is another list, and what comes of the old one
    // too late is not it.
    let other = ThreatList {
        id,
        url: "https://other.example/all".into(),
        ..web("Botnets")
    };
    set(&again, &other).unwrap();
    assert_eq!(on(&again, "1.1.1.1"), "");
    again.got(id, URL, published(b"2.2.2.2", 9));
    assert_eq!(on(&again, "2.2.2.2"), "");
    // Without an address it is the one there was.
    let hourly = ThreatList {
        url: String::new(),
        hours: 1,
        ..other
    };
    set(&again, &hourly).unwrap();
    assert_eq!(
        again.due().0,
        Some((id, "https://other.example/all".into()))
    );
    let t = told(&again, id);
    let l = t.list.unwrap();
    assert_eq!((&*t.origin, &*l.url), ("https://other.example", ""));
}

#[test]
fn a_list_that_is_off_is_not_got() {
    let dir = Dir::new();
    let all = open(&dir);
    let off = ThreatList {
        enabled: false,
        ..web("Botnets")
    };
    let id = set(&all, &off).unwrap();
    assert_eq!(all.due(), (None, None));
    assert!(all.refresh(id).unwrap_err().contains("is off"));
    all.begin(Duration::ZERO);
    assert_eq!(all.due(), (None, None));
    let on = ThreatList {
        id,
        url: String::new(),
        ..web("Botnets")
    };
    set(&all, &on).unwrap();
    assert_eq!(all.due().0, Some((id, URL.to_owned())));
    // It was turned off while it was got.
    set(&all, &ThreatList { id, ..off }).unwrap();
    all.got(id, URL, published(b"1.1.1.1", 9));
    assert_eq!(all.due(), (None, None));
    assert_eq!(super::tests::on(&all, "1.1.1.1"), "");
}

#[test]
fn what_makes_no_sense_is_refused_in_words() {
    let dir = Dir::new();
    let all = open(&dir);
    set(&all, &here("Mine", "1.1.1.1")).unwrap();
    let with = |change: &dyn Fn(&mut ThreatList)| {
        let mut l = web("Botnets");
        change(&mut l);
        set(&all, &l).unwrap_err()
    };
    for (got, want) in [
        (with(&|l| l.name = " ".into()), "1 to 60 characters"),
        (with(&|l| l.name = "MINE".into()), "already"),
        (with(&|l| l.url = String::new()), "https://"),
        (with(&|l| l.url = "ftp://a.example/x".into()), "https://"),
        (
            with(&|l| l.url = "https://u:p@a.example/".into()),
            "https://",
        ),
        (with(&|l| l.hours = 0), "how often"),
        (with(&|l| l.hours = 169), "how often"),
        (with(&|l| l.id = 7), "gone"),
        (set(&all, &here("B", "")).unwrap_err(), "at least one"),
        (set(&all, &here("B", "1.1.1.1\nx")).unwrap_err(), "line 2"),
        (
            set(&all, &here("B", &"#".repeat(MAX_WRITTEN_BYTES + 1))).unwrap_err(),
            "256 KiB",
        ),
    ] {
        assert!(got.contains(want), "{got}");
    }
    for n in 1..MAX_LISTS {
        set(&all, &here(&format!("{n}"), "1.1.1.1")).unwrap();
    }
    let got = set(&all, &here("one more", "1.1.1.1")).unwrap_err();
    assert!(got.contains("20 lists"), "{got}");
}

#[test]
fn lists_that_do_not_fit_together_are_not_used_and_say_so() {
    let dir = Dir::new();
    let all = open(&dir);
    let (a, b) = (set(&all, &web("A")).unwrap(), set(&all, &web("B")).unwrap());
    let many = |from: u32, n: u32| {
        let text: String = (from..from + n)
            .map(|i| format!("{}\n", std::net::Ipv4Addr::from(i)))
            .collect();
        published(text.as_bytes(), MAX_ENTRIES)
    };
    let most = u32::try_from(MAX_ENTRIES).unwrap();
    assert!(many(0x0101_0000, most + 1).is_err());
    all.got(a, URL, many(0x0101_0000, most));
    all.got(b, URL, many(0x0501_0000, 1));
    assert_eq!(
        (on(&all, "1.1.0.9"), on(&all, "5.1.0.0")),
        ("A".into(), String::new())
    );
    let problem = told(&all, b).problem;
    assert!(problem.contains("more than 500000 entries"), "{problem}");
    all.remove(a).ok().unwrap();
    assert_eq!(
        (on(&all, "5.1.0.0"), told(&all, b).problem),
        ("B".into(), String::new())
    );
}

#[test]
fn what_a_later_version_wrote_is_kept_and_not_used() {
    let dir = Dir::new();
    let later = "wardeon-threat-lists 1\nlist 1\nname A\non yes\nby x\nchanged 1\n\
                 list 2\nname B\non yes\nby x\nchanged 1\nif monday\n";
    std::fs::write(dir.path().join(FILE), later).unwrap();
    let all = open(&dir);
    assert_eq!((all.all().0.len(), all.all().1), (1, 1));
    set(&all, &here("C", "1.1.1.1")).unwrap();
    let kept = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
    assert!(kept.ends_with("list 2\nname B\non yes\nby x\nchanged 1\nif monday\n"));
    std::fs::write(dir.path().join(FILE), "wardeon-threat-lists 2\n").unwrap();
    assert!(Threats::open(dir.path()).is_err());
}

#[test]
fn an_event_says_which_list_something_in_it_is_on() {
    let dir = Dir::new();
    let all = open(&dir);
    set(&all, &here("Mine", "bad.example.com")).unwrap();
    let mut e = Event::new(NOW, "app", Limits::DEFAULT);
    e.push_field(ecs::DNS_QUESTION, "a.bad.example.com");
    let mut buffer = "left".to_owned();
    assert_eq!(all.known().mark(&mut e, &mut buffer), Some(0));
    let f = |n| e.field(n).unwrap();
    assert_eq!(f(ecs::THREAT_LIST), "Mine");
    assert_eq!(f(ecs::THREAT_FIELD), ecs::DNS_QUESTION);
    assert_eq!(f(ecs::THREAT_VALUE), "a.bad.example.com");
    let mut other = Event::new(NOW, "app", Limits::DEFAULT);
    assert_eq!(all.known().mark(&mut other, &mut buffer), None);
    assert_eq!(other.field_count(), 0);
}
