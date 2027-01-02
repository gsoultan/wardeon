// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is found on a host, what is told of it, and which lists are believed.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use kinetio_http::protobuf::Message as _;
use wardeon_core::wire::{Batch, decode_event};
use wardeon_core::{Event, Limits, source};
use wardeon_vuln::{ABOUT, INDEX, Level};

use super::look::{Look, Looking};
use super::testing::Published;
use super::*;
use crate::configuration::Configuration;
use crate::proto::wardeon::v1::{Inventory, Package, System as Os};
use crate::testing::Dir;

const NOW: i64 = 1_798_000_000_000_000_000;
const SEC: i64 = 1_000_000_000;

/// A hub's folder, and one with the lists that are published.
struct Hub {
    dir: Dir,
    lists: PathBuf,
    inventory: Arc<Inventories>,
    all: Arc<Vulnerabilities>,
}

impl Hub {
    fn new() -> Hub {
        let dir = Dir::new();
        let (data, lists) = (dir.path().join("data"), dir.path().join("lists"));
        let inventory = Arc::new(Inventories::open(&data, |_| true).unwrap());
        let (from, known) = (Source::Folder(lists.clone()), Arc::clone(&inventory));
        let (all, _) = Vulnerabilities::open(&data, from, Keys::default(), known).unwrap();
        Hub {
            dir,
            lists,
            inventory,
            all,
        }
    }

    /// Publishes `all` in place of what was, and has the hub get it.
    fn publish(&self, all: &Published) {
        let _ = std::fs::remove_dir_all(&self.lists);
        all.write(&self.lists);
        self.refresh().unwrap();
    }

    fn refresh(&self) -> Result<(), String> {
        let (all, needed) = (&self.all, self.all.needed().unwrap());
        let got = all.folder.refresh(&all.from, &all.keys, &needed);
        let got = got.map_err(|p| p.words())?;
        all.live().index = Arc::new(got);
        all.take_stock().unwrap();
        Ok(())
    }

    fn tell(&self, host: &str, part: InventoryPart, all: &Inventory) {
        let taking = self.inventory.begin(host, part).unwrap();
        let (new, _) = taking
            .compare(
                &all.encode_to_vec(),
                &Configuration::built_in(&self.inventory),
                NOW,
            )
            .unwrap();
        taking.keep(&new).unwrap();
        self.all.changed(host, part);
    }

    /// Has `host` with these packages, each with a version and what it was
    /// built from.
    fn host(&self, host: &str, os: (&str, &str), packages: &[(&str, &str, &str)]) {
        let system = Os {
            os_id: os.0.into(),
            os_version: os.1.into(),
            kernel: "6.12.57+deb13-amd64".into(),
            ..Os::default()
        };
        let system = Inventory {
            system: Some(system),
            ..Inventory::default()
        };
        self.tell(host, InventoryPart::System, &system);
        let of = |(name, version, source): &(&str, &str, &str)| Package {
            name: (*name).into(),
            version: (*version).into(),
            source: (*source).into(),
            format: "deb".into(),
            ..Package::default()
        };
        let packages = Inventory {
            packages: packages.iter().map(of).collect(),
            ..Inventory::default()
        };
        self.tell(host, InventoryPart::Packages, &packages);
    }

    fn look(&self, host: &str, now: i64) -> Look {
        let index = self.all.live().index.clone();
        let looking = Looking {
            inventory: &self.inventory,
            folder: &self.all.folder,
            index: &index,
            host,
            old: Found::read(&self.all.path(host)).unwrap(),
            now,
        };
        looking.look().unwrap()
    }

    /// Compares `host` and keeps what is found. Gives what is told.
    fn compare(&self, host: &str, now: i64) -> Vec<(String, String)> {
        let done = match self.look(host, now) {
            Look::Done(done) => Some(done),
            _ => None,
        };
        let (found, events) = *done.unwrap();
        self.all.keep(host, &found).unwrap();
        told(&events)
    }

    fn find(&self, hosts: &[&str], words: &[&str], change: impl Fn(&mut Ask<'_>)) -> Page {
        let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
        let mut ask = Ask {
            hosts: &hosts,
            words,
            min_level: Level::Unknown,
            exploited: false,
            fixable: false,
            skip: 0,
            most: 10,
            until: Instant::now() + Duration::from_secs(60),
        };
        change(&mut ask);
        let page = self.all.list(&ask).unwrap();
        Page {
            total: page.total,
            partial: page.partial,
            all: page.all.iter().map(line).collect(),
        }
    }
}

/// A page as the tests compare it.
#[derive(Debug, PartialEq)]
struct Page {
    total: usize,
    partial: bool,
    all: Vec<String>,
}

fn line(s: &Sum) -> String {
    let what = s.packages.join(",");
    format!("{} {what} on {}, {} fixable", s.cve, s.hosts, s.fixable)
}

fn page(all: &[&str]) -> Page {
    Page {
        total: all.len(),
        partial: false,
        all: all.iter().map(|l| (*l).to_owned()).collect(),
    }
}

/// What each event says, and how bad it is with its fields after the first.
fn told(events: &Batch) -> Vec<(String, String)> {
    assert_eq!(events.sender(), crate::accounts::HUB);
    let mut event = Event::new(0, "", Limits::DEFAULT);
    let read = |raw: Result<&[u8], _>| {
        assert_eq!(decode_event(raw.unwrap(), &mut event).unwrap(), 0);
        assert_eq!(event.source(), source::VULNERABILITY);
        assert_eq!(event.field("event.category"), Some("vulnerability"));
        let fields: Vec<String> = { event.fields().skip(1) }
            .map(|(n, v)| format!("{n}={v}"))
            .collect();
        let fields = format!("{:?} {}", event.severity(), fields.join(" "));
        (event.message().to_owned(), fields)
    };
    events.events().map(read).collect()
}

fn says(told: &[(String, String)]) -> Vec<&str> {
    told.iter().map(|(text, _)| text.as_str()).collect()
}

const DEBIAN: (&str, &str) = ("debian", "13");

fn first() -> Published {
    Published::new(1_798_000_000)
        .about(&[
            ("CVE-2026-1001", 98, false),
            ("CVE-2026-1002", 55, true),
            ("CVE-2026-1003", 91, false),
            ("CVE-2026-1004", 78, false),
            ("CVE-2026-1005", 0, false),
        ])
        .list(
            "debian-13",
            &[
                ("openssl", "CVE-2026-1001", "3.5.1-1+deb13u2"),
                ("openssl", "CVE-2026-1002", ""),
                ("openssl", "CVE-2026-1003", ""),
                ("zlib", "CVE-2026-1004", "1:1.3-2"),
                ("zlib", "CVE-2026-1005", ""),
                ("curl", "CVE-2026-1001", ""),
            ],
        )
        .list("debian-12", &[("zlib", "CVE-2026-1004", "")])
}

const PACKAGES: [(&str, &str, &str); 4] = [
    ("libssl3t64", "3.5.1-1+deb13u1", "openssl"),
    ("openssl", "3.5.1-1+deb13u1", ""),
    ("zlib1g", "1:1.3-1", "zlib"),
    ("bash", "5.2", ""),
];

#[test]
fn the_first_time_only_what_to_do_something_about_is_told() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    hub.publish(&first());
    let told = hub.compare("web-1", NOW);
    assert_eq!(
        told,
        [
            (
                "web-1 was compared with the list of known vulnerabilities for the first time: \
                 it has 5, of which 2 can be fixed, and attackers use 1"
                    .to_owned(),
                "Info event.action=host-compared host.name=web-1 event.count=5".to_owned()
            ),
            (
                "web-1 has CVE-2026-1002, which attackers use, in libssl3t64, openssl \
                 3.5.1-1+deb13u1; there is no fix yet"
                    .to_owned(),
                "Critical event.action=vulnerability-found host.name=web-1 vulnerability.id=CVE-2026-1002 \
                 vulnerability.severity=medium vulnerability.score.base=5.5 \
                 vulnerability.exploited=yes vulnerability.fix=none package.name=openssl \
                 package.version=3.5.1-1+deb13u1"
                    .to_owned()
            ),
            (
                "web-1 has CVE-2026-1001 in libssl3t64, openssl 3.5.1-1+deb13u1; \
                 3.5.1-1+deb13u2 fixes it"
                    .to_owned(),
                "Critical event.action=vulnerability-found host.name=web-1 vulnerability.id=CVE-2026-1001 \
                 vulnerability.severity=critical vulnerability.score.base=9.8 \
                 vulnerability.exploited=no vulnerability.fix=update package.name=openssl \
                 package.version=3.5.1-1+deb13u1 package.fixed_version=3.5.1-1+deb13u2"
                    .to_owned()
            ),
        ]
    );
    // Told once.
    assert!(hub.compare("web-1", NOW + SEC).is_empty());
}

#[test]
fn what_is_new_is_told_and_what_is_gone() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    hub.publish(&first());
    hub.compare("web-1", NOW);
    let since = |at: &Hub, cve: &str| {
        let hosts = ["web-1".to_owned()];
        let (sum, ..) = at.all.one(cve.parse().unwrap(), &hosts, 1).unwrap();
        sum.map(|s| i64::from(s.since) * SEC)
    };
    // openssl is updated, and zlib is not.
    let mut packages = PACKAGES;
    packages[0].1 = "3.5.1-1+deb13u2";
    packages[1].1 = "3.5.1-1+deb13u2";
    hub.host("web-1", DEBIAN, &packages);
    let told = hub.compare("web-1", NOW + 60 * SEC);
    assert_eq!(
        says(&told),
        ["web-1 no longer has CVE-2026-1001, which was in libssl3t64, openssl 3.5.1-1+deb13u1"]
    );
    assert!(!told[0].1.contains("fix"), "{told:?}");
    assert_eq!(since(&hub, "CVE-2026-1001"), None);
    assert_eq!(since(&hub, "CVE-2026-1003"), Some(NOW));

    // The next day attackers use one, one can be fixed, and there is another.
    let next = Published::new(1_798_086_400)
        .about(&[
            ("CVE-2026-1002", 55, true),
            ("CVE-2026-1003", 91, false),
            ("CVE-2026-1004", 78, true),
            ("CVE-2026-1005", 0, false),
            ("CVE-2026-2001", 40, false),
        ])
        .list(
            "debian-13",
            &[
                ("openssl", "CVE-2026-1002", "3.5.1-1+deb13u3$"),
                ("openssl", "CVE-2026-1003", "3.5.1-1+deb13u3"),
                ("zlib", "CVE-2026-1004", "1:1.3-2"),
                ("zlib", "CVE-2026-1005", ""),
                ("bash", "CVE-2026-2001", "5.3$"),
            ],
        );
    hub.publish(&next);
    let told = hub.compare("web-1", NOW + 120 * SEC);
    assert_eq!(
        says(&told),
        [
            "Attackers now use CVE-2026-1004, which web-1 has in zlib1g 1:1.3-1; 1:1.3-2 fixes it",
            "CVE-2026-1003 can be fixed on web-1 now: 3.5.1-1+deb13u3 fixes it in libssl3t64, \
             openssl 3.5.1-1+deb13u2",
            "web-1 has CVE-2026-2001 in bash 5.2; 5.3 fixes it, for those who pay for longer \
             support",
        ]
    );
    assert_eq!(since(&hub, "CVE-2026-1003"), Some(NOW));
    assert_eq!(since(&hub, "CVE-2026-2001"), Some(NOW + 120 * SEC));
}

#[test]
fn a_new_kernel_that_does_not_run_yet_asks_for_a_restart() {
    let hub = Hub::new();
    let kernel = |name, version| (name, version, "linux-signed-amd64");
    let old = kernel("linux-image-6.12.57+deb13-amd64", "6.12.57-1");
    let new = kernel("linux-image-6.12.60+deb13-amd64", "6.12.60-1");
    hub.host("web-1", DEBIAN, &[old, new]);
    let list = Published::new(1_798_000_000)
        .about(&[("CVE-2026-1001", 98, false), ("CVE-2026-1002", 95, false)])
        .list(
            "debian-13",
            &[
                ("linux", "CVE-2026-1001", "6.12.60-1"),
                ("linux", "CVE-2026-1002", "6.12.63-1"),
            ],
        );
    hub.publish(&list);
    let told = hub.compare("web-1", NOW);
    let image = "linux-image-6.12.57+deb13-amd64 6.12.57-1";
    assert_eq!(
        says(&told)[1..],
        [
            format!(
                "web-1 has CVE-2026-1001 in {image}; 6.12.60-1 fixes it and is installed, so \
                 restart the host"
            ),
            format!("web-1 has CVE-2026-1002 in {image}; 6.12.63-1 fixes it"),
        ]
    );
    let head = Found::head(&hub.all.path("web-1")).unwrap().unwrap();
    assert_eq!((head.total, head.fixable, head.restart), (2, 2, 1));
}

#[test]
fn of_very_many_the_worst_are_told_and_how_many_more_there_are() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    hub.publish(&first());
    hub.compare("web-1", NOW);
    let names: Vec<String> = (0..700).map(|n| format!("CVE-2026-{}", 3000 + n)).collect();
    let about: Vec<_> = { names.iter().enumerate() }
        .map(|(i, n)| (n.as_str(), 50, i == 600))
        .collect();
    let rows: Vec<_> = names.iter().map(|n| ("bash", n.as_str(), "")).collect();
    let more = Published::new(1_798_086_400)
        .about(&about)
        .list("debian-13", &rows);
    hub.publish(&more);
    let told = hub.compare("web-1", NOW);
    // What is gone goes first.
    assert_eq!(told.len(), 501);
    assert!(told[0].0.contains("CVE-2026-3600, which attackers use"));
    assert!(told[1].0.contains("CVE-2026-3699"));
    let last = "205 more changes of what is known of web-1 are not told of";
    assert_eq!(told[500].0, last);
    assert!(told[500].1.ends_with("event.count=205"));
}

#[test]
fn a_new_host_tells_of_a_hundred_at_most() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    let names: Vec<String> = (0..150).map(|n| format!("CVE-2026-{}", 3000 + n)).collect();
    let about: Vec<_> = names.iter().map(|n| (n.as_str(), 50, true)).collect();
    let rows: Vec<_> = names.iter().map(|n| ("bash", n.as_str(), "")).collect();
    let list = Published::new(1_798_000_000).about(&about);
    hub.publish(&list.list("debian-13", &rows));
    let told = hub.compare("web-1", NOW);
    assert_eq!(told.len(), 102);
    assert!(told[101].0.starts_with("50 more changes"), "{told:?}");
}

/// What did not fit may have been there before, or be there still.
#[test]
fn of_what_did_not_fit_nobody_says_that_it_is_new_or_gone() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    let number = |n: usize| format!("CVE-2026-{}", 1000 + n);
    let many: Vec<String> = (0..wardeon_vuln::MAX_MATCHES + 10).map(number).collect();
    let last = number(wardeon_vuln::MAX_MATCHES + 5);
    let compare = |names: &[String]| {
        let rows: Vec<_> = names.iter().map(|n| ("bash", n.as_str(), "")).collect();
        hub.publish(
            &Published::new(1_798_000_000)
                .about(&[])
                .list("debian-13", &rows),
        );
        let told = hub.compare("web-1", NOW);
        let of = |what: &str| told.iter().filter(|(t, _)| t.starts_with(what)).count();
        let left = told.last().map(|(t, _)| t.clone()).unwrap_or_default();
        (of("web-1 has"), of("web-1 no longer has"), left)
    };
    compare(&many);
    let head = Found::head(&hub.all.path("web-1")).unwrap().unwrap();
    assert_eq!(head.left_out, 10);
    let few = [number(0), last.clone()];
    let more = |n: usize| format!("{n} more changes of what is known of web-1 are not told of");
    let most = wardeon_vuln::MAX_MATCHES;
    assert_eq!(compare(&few), (0, 500, more(most - 1 - 500)));
    assert_eq!(compare(&many), (500, 0, more(most - 1 - 500)));
}

#[test]
fn a_package_is_compared_with_its_own_module() {
    let hub = Hub::new();
    hub.host("web-1", ("almalinux", "9.4"), &[]);
    let php = Package {
        name: "php".into(),
        version: "8.2.5-1.module_el9.4.0".into(),
        module: "php:8.2".into(),
        format: "rpm".into(),
        ..Package::default()
    };
    let packages = Inventory {
        packages: vec![php],
        ..Inventory::default()
    };
    hub.tell("web-1", InventoryPart::Packages, &packages);
    let list = Published::new(1_798_000_000)
        .about(&[("CVE-2026-1001", 98, true), ("CVE-2026-1002", 98, true)])
        .list(
            "almalinux-9",
            &[
                ("php", "CVE-2026-1001", "8.2.9-1.module_el9.4.0|php:8.2"),
                ("php", "CVE-2026-1002", "8.3.9-1.module_el9.4.0|php:8.3"),
            ],
        );
    hub.publish(&list);
    let told = hub.compare("web-1", NOW);
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(told[1].0.contains("CVE-2026-1001"));
}

#[test]
fn a_host_is_compared_again_when_it_or_its_list_changed() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    hub.host("old-1", ("debian", "12"), &PACKAGES);
    hub.host("other", ("arch", ""), &PACKAGES);
    let due = || {
        let mut live = hub.all.live();
        let all = std::mem::take(&mut live.due);
        all.into_iter().collect::<Vec<_>>()
    };
    due();
    hub.publish(&first());
    assert_eq!(due(), ["old-1", "other", "web-1"]);
    hub.compare("web-1", NOW);
    hub.compare("old-1", NOW);
    assert!(matches!(hub.look("other", NOW), Look::NotListed));
    hub.all.take_stock().unwrap();
    assert_eq!(due(), ["other"]);
    let compared = |h: &str| matches!(hub.all.seen(h), Some(Seen::Compared(_)));
    assert!(compared("web-1") && compared("old-1") && !compared("other"));

    // The list of Debian 12 has something new, and that of 13 has not.
    let of_12 = [("zlib", "CVE-2026-1004", ""), ("bash", "CVE-2026-1004", "")];
    let mut next = first();
    next.index.lists.retain(|(name, _)| name != "debian-12");
    let next = next.list("debian-12", &of_12);
    hub.publish(&next);
    assert_eq!(due(), ["old-1", "other"]);
    hub.compare("old-1", NOW);

    hub.host("web-1", DEBIAN, &PACKAGES[1..]);
    assert_eq!(due(), ["web-1"]);
    // As if the hub had stopped before it came to that.
    hub.all.take_stock().unwrap();
    assert_eq!(due(), ["other", "web-1"]);
}

#[test]
fn what_is_over_or_has_nothing_to_do_with_it_is_not_looked_at() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    hub.publish(&first());
    hub.compare("web-1", NOW);
    hub.all.take_stock().unwrap();
    hub.all.live().due.clear();
    hub.tell("web-1", InventoryPart::Ports, &Inventory::default());
    assert!(hub.all.live().due.is_empty());

    // The same list, and something else is known of what is in it.
    let mut next = first();
    next.index.lists.retain(|(name, _)| name != ABOUT);
    hub.publish(&next.about(&[("CVE-2026-1001", 98, true)]));
    assert!(hub.all.live().due.contains("web-1"));
    hub.all.remove("web-1").unwrap();
    assert!(hub.all.live().due.is_empty());

    hub.all.check().unwrap();
    assert_eq!(hub.all.check().unwrap_err(), "the hub is at it already");

    // A host that was removed while its file was written leaves it behind.
    let (data, kept) = (hub.dir.path().join("data"), hub.all.path("web-1"));
    hub.compare("web-1", NOW);
    let left = hub.all.path("ghost");
    std::fs::copy(&kept, &left).unwrap();
    let inventory = Arc::clone(&hub.inventory);
    Vulnerabilities::open(&data, Source::Off, Keys::default(), inventory).unwrap();
    assert!(kept.exists() && !left.exists());
}

#[test]
fn a_host_waits_for_what_its_agent_has_not_told_and_for_its_list() {
    let hub = Hub::new();
    hub.publish(&first());
    let system = Inventory {
        system: Some(Os {
            os_id: "debian".into(),
            os_version: "13".into(),
            ..Os::default()
        }),
        ..Inventory::default()
    };
    hub.tell("web-1", InventoryPart::System, &system);
    assert!(matches!(hub.look("web-1", NOW), Look::Untold));
    hub.host("web-1", DEBIAN, &PACKAGES);
    // Nobody had Debian 13 when the lists came.
    assert!(matches!(hub.look("web-1", NOW), Look::Away));
    hub.refresh().unwrap();
    assert!(matches!(hub.look("web-1", NOW), Look::Done(_)));
    assert_eq!(hub.all.seen("web-1"), None);
}

#[test]
fn only_the_lists_that_are_needed_are_kept() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    let files = || {
        let all = std::fs::read_dir(hub.dir.path().join("data/vulnerabilities/lists")).unwrap();
        let mut all: Vec<String> = all
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    };
    hub.publish(&first());
    let is = |name: &str| first().index.list(name).unwrap().name.clone();
    assert_eq!(files(), [is(ABOUT), is("debian-13"), INDEX.to_owned()]);
    // One that changed takes the place of the other.
    let next = Published::new(1_798_086_400)
        .about(&[("CVE-2026-1002", 55, true)])
        .list("debian-13", &[("openssl", "CVE-2026-1002", "")]);
    hub.publish(&next);
    let named = |name: &str| next.index.list(name).unwrap().name.clone();
    assert_ne!(named("debian-13"), is("debian-13"));
    assert_eq!(
        files(),
        [named(ABOUT), named("debian-13"), INDEX.to_owned()]
    );

    // One that is not what its name says stays away, and the rest as it was.
    let bad = first();
    bad.write(&hub.lists);
    std::fs::write(hub.lists.join(is("debian-13")), b"something else").unwrap();
    let why = hub.refresh().unwrap_err();
    assert!(why.contains("was changed"), "{why}");
    assert_eq!(*hub.all.live().index, next.index);
    assert_eq!(hub.all.folder.index(), Some(next.index.clone()));
    std::fs::remove_file(hub.lists.join(INDEX)).unwrap();
    let why = hub.refresh().unwrap_err();
    assert!(why.contains("there is no such file"), "{why}");
}

#[test]
fn what_several_packages_of_a_host_have_is_counted_once() {
    let hub = Hub::new();
    let packages = [
        ("curl", "1", ""),
        ("libssl3t64", "1", "openssl"),
        ("zlib1g", "1", "zlib"),
    ];
    hub.host("web-1", DEBIAN, &packages);
    hub.host("web-2", DEBIAN, &packages);
    let list = Published::new(1_798_000_000)
        .about(&[("CVE-2026-1001", 98, false), ("CVE-2026-1002", 55, false)])
        .list(
            "debian-13",
            &[
                ("curl", "CVE-2026-1001", ""),
                ("openssl", "CVE-2026-1001", "2"),
                ("zlib", "CVE-2026-1001", "2"),
                ("zlib", "CVE-2026-1002", "2"),
            ],
        );
    hub.publish(&list);
    hub.compare("web-1", NOW + 5 * SEC);
    hub.compare("web-2", NOW);
    let both = ["web-1", "web-2"];
    let all = [
        "CVE-2026-1001 curl,openssl,zlib on 2, 2 fixable",
        "CVE-2026-1002 zlib on 2, 2 fixable",
    ];
    assert_eq!(hub.find(&both, &[], |_| {}), page(&all));
    let of = hub.find(&both, &["openssl"], |_| {});
    assert_eq!(of.all, ["CVE-2026-1001 openssl on 2, 2 fixable"]);
    let cve = "CVE-2026-1001".parse().unwrap();
    let (sum, ..) = hub.all.one(cve, &both.map(str::to_owned), 9).unwrap();
    assert_eq!(i64::from(sum.unwrap().since) * SEC, NOW);
}

#[test]
fn what_is_on_the_hosts_is_found_by_any_word_and_the_worst_first() {
    let hub = Hub::new();
    hub.host("web-1", DEBIAN, &PACKAGES);
    hub.host("web-2", DEBIAN, &[("curl", "8.14", ""), PACKAGES[2]]);
    hub.publish(&first());
    hub.compare("web-1", NOW);
    hub.compare("web-2", NOW + 5 * SEC);
    let (both, one) = (&["web-1", "web-2"], &["web-2"]);
    let of_1 = "CVE-2026-1001 openssl,curl on 2, 1 fixable";
    let of_2 = "CVE-2026-1002 openssl on 1, 0 fixable";
    let of_3 = "CVE-2026-1003 openssl on 1, 0 fixable";
    let of_4 = "CVE-2026-1004 zlib on 2, 2 fixable";
    let of_5 = "CVE-2026-1005 zlib on 2, 0 fixable";
    let any = |_: &mut Ask<'_>| {};
    assert_eq!(
        hub.find(both, &[], any),
        page(&[of_2, of_1, of_4, of_3, of_5])
    );
    assert_eq!(
        hub.find(both, &[], |a| a.fixable = true),
        page(&["CVE-2026-1001 openssl on 1, 1 fixable", of_4])
    );
    assert_eq!(hub.find(both, &[], |a| a.exploited = true), page(&[of_2]));
    assert_eq!(
        hub.find(both, &[], |a| a.min_level = Level::Critical),
        page(&[of_1, of_3])
    );
    let paged = hub.find(both, &[], |a| (a.skip, a.most) = (1, 2));
    assert_eq!((paged.total, paged.all), (5, page(&[of_1, of_4]).all));
    let on_2 = [
        "CVE-2026-1004 zlib on 1, 1 fixable",
        "CVE-2026-1001 curl on 1, 0 fixable",
        "CVE-2026-1005 zlib on 1, 0 fixable",
    ];
    assert_eq!(hub.find(one, &[], any), page(&on_2));
    // By the host, a package, the number and the description.
    assert_eq!(hub.find(both, &["WEB-2"], any), page(&on_2));
    assert_eq!(hub.find(both, &["libssl", "1003"], any), page(&[of_3]));
    assert_eq!(hub.find(both, &["Parser", "1005"], any), page(&[of_5]));
    assert_eq!(hub.find(both, &["web-2", "curl", "größen"], any).total, 1);
    assert_eq!(hub.find(both, &["nothing"], any), page(&[]));
    let late = hub.find(both, &[], |a| a.until = Instant::now());
    assert!(late.partial && late.all.is_empty());

    let hosts = both.map(str::to_owned);
    let cve = "CVE-2026-1001".parse().unwrap();
    let (sum, on, total) = hub.all.one(cve, &hosts, 10).unwrap();
    let sum = sum.unwrap();
    assert_eq!(line(&sum), of_1);
    assert_eq!(sum.about.text, "A flaw of 98 tenths, in a parser of Größen");
    assert_eq!((total, i64::from(sum.since) * SEC), (2, NOW));
    let on: Vec<_> = on
        .iter()
        .map(|o| (o.host.as_str(), o.name.as_str(), o.fixed.as_str()))
        .collect();
    let want = [
        ("web-1", "openssl", "3.5.1-1+deb13u2"),
        ("web-2", "curl", ""),
    ];
    assert_eq!(on, want);
    assert_eq!(hub.all.one(cve, &hosts, 1).unwrap().1.len(), 1);
    let none = hub.all.one("CVE-1999-0001".parse().unwrap(), &hosts, 1);
    assert!(none.unwrap().0.is_none());
}
