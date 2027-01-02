// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is made of what an agent sends, and what is told of each change.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::time::Duration;

use wardeon_core::wire::decode_event;
use wardeon_core::{Event, Limits, source};

use super::*;
use crate::proto::wardeon::v1::{Disk, NetworkInterface, PasswordState};
use crate::testing::Dir;

const NOW: i64 = 1_700_000_000_000_000_000;

fn package(name: &str, version: &str) -> Package {
    Package {
        name: name.into(),
        version: version.into(),
        architecture: "amd64".into(),
        format: "deb".into(),
        ..Package::default()
    }
}

fn port(number: u32, user: &str) -> Port {
    Port {
        transport: "tcp".into(),
        address: "0.0.0.0".into(),
        port: number,
        user: user.into(),
        ..Port::default()
    }
}

fn account(name: &str, id: u32) -> LocalAccount {
    LocalAccount {
        name: name.into(),
        id: id.to_string(),
        home: format!("/home/{name}"),
        shell: "/bin/bash".into(),
        groups: vec![name.into()],
        password: PasswordState::Set,
        can_sign_in: true,
        ..LocalAccount::default()
    }
}

fn packages(all: &[Package]) -> Inventory {
    Inventory {
        packages: all.to_vec(),
        ..Inventory::default()
    }
}

fn open(dir: &Dir) -> Arc<Inventories> {
    Arc::new(Inventories::open(dir.path(), |_| true).unwrap())
}

/// What is told when `web-1` sends `all` as `part`, which is then kept: of
/// each event what it says, and all of its fields.
fn send(at: &Arc<Inventories>, part: InventoryPart, all: &Inventory) -> Vec<(String, String)> {
    let taking = at.begin("web-1", part).unwrap();
    let (new, events) = taking
        .compare(&all.encode_to_vec(), &Configuration::built_in(at), NOW)
        .unwrap();
    taking.keep(&new).unwrap();
    assert_eq!(events.sender(), "web-1");
    let mut event = Event::new(0, "", Limits::DEFAULT);
    let read = |raw: Result<&[u8], _>| {
        assert_eq!(decode_event(raw.unwrap(), &mut event).unwrap(), 0);
        assert_eq!(event.source(), source::INVENTORY);
        assert_eq!(event.time_unix_nanos(), NOW);
        let fields: Vec<String> = event.fields().map(|(n, v)| format!("{n}={v}")).collect();
        (event.message().to_owned(), fields.join(" "))
    };
    events.events().map(read).collect()
}

fn says(all: &[(String, String)]) -> Vec<&str> {
    all.iter().map(|(text, _)| text.as_str()).collect()
}

#[test]
fn packages_that_come_change_and_go_are_told_and_the_first_are_not() {
    let dir = Dir::new();
    let at = open(&dir);
    let part = InventoryPart::Packages;
    let first = [
        package("bash", "5.1"),
        package("linux-image", "6.1"),
        package("linux-image", "6.2"),
        package("nginx", "1.24"),
        package("telnetd", "0.17"),
    ];
    assert!(send(&at, part, &packages(&first)).is_empty());
    assert!(send(&at, part, &packages(&first)).is_empty());
    let then = [
        // In no order, and one of them twice.
        package("zip", "3.0"),
        package("nginx", "1.26"),
        package("linux-image", "6.2"),
        package("linux-image", "6.3"),
        package("linux-image", "6.4"),
        package("bash", "5.1"),
        package("bash", "5.1"),
    ];
    let told = send(&at, part, &packages(&then));
    let text = [
        "linux-image 6.1 was removed",
        "linux-image 6.3 was installed",
        "linux-image 6.4 was installed",
        "nginx was updated from 1.24 to 1.26",
        "telnetd 0.17 was removed",
        "zip 3.0 was installed",
    ];
    assert_eq!(says(&told), text);
    assert_eq!(
        told[3].1,
        "event.category=package event.action=package-updated package.name=nginx \
         package.version=1.26 package.previous_version=1.24 package.architecture=amd64 \
         package.type=deb"
    );
    assert!(told[4].1.contains("event.action=package-removed"));
    assert!(told[5].1.contains("event.action=package-installed"));
    let kept = at.read("web-1", part).unwrap().unwrap().packages;
    let kept: Vec<String> = kept
        .iter()
        .map(|p| format!("{} {}", p.name, p.version))
        .collect();
    let all = [
        "bash 5.1",
        "linux-image 6.2",
        "linux-image 6.3",
        "linux-image 6.4",
        "nginx 1.26",
    ];
    assert_eq!(kept[..5], all);
    assert_eq!(kept.len(), 6);
}

#[test]
fn ports_are_told_with_who_opened_them() {
    let dir = Dir::new();
    let at = open(&dir);
    let all = |ports: &[Port]| Inventory {
        ports: ports.to_vec(),
        ..Inventory::default()
    };
    let part = InventoryPart::Ports;
    assert!(send(&at, part, &all(&[port(22, "root"), port(80, "www-data")])).is_empty());
    let named = Port {
        process: "sshd".into(),
        ..port(22, "root")
    };
    let other = Port {
        address: "::".into(),
        process: "nc".into(),
        ..port(4444, "www-data")
    };
    // That a program has a name now is no news.
    let told = send(&at, part, &all(&[named, port(80, "eve"), other]));
    let text = [
        "www-data no longer listens on TCP port 80 of every address",
        "eve listens on TCP port 80 of every address",
        "www-data listens on TCP port 4444 of every address, over IPv6 too, with nc",
    ];
    assert_eq!(says(&told), text);
    assert_eq!(
        told[2].1,
        "event.category=network event.action=port-opened network.transport=tcp server.ip=:: \
         server.port=4444 user.name=www-data process.name=nc"
    );
    assert!(told[0].1.contains("event.action=port-closed"));
}

#[test]
fn accounts_are_told_with_what_changed_in_them() {
    let dir = Dir::new();
    let at = open(&dir);
    let all = |accounts: &[LocalAccount]| Inventory {
        accounts: accounts.to_vec(),
        ..Inventory::default()
    };
    let part = InventoryPart::Accounts;
    let service = LocalAccount {
        shell: "/usr/sbin/nologin".into(),
        password: PasswordState::Unspecified,
        can_sign_in: false,
        ..account("www-data", 33)
    };
    let before = [account("ann", 1000), account("bob", 1001), service.clone()];
    assert!(send(&at, part, &all(&before)).is_empty());
    let ann = LocalAccount {
        groups: vec!["sudo".into(), "ann".into(), "docker".into()],
        administrator: true,
        password: PasswordState::None,
        ..account("ann", 1000)
    };
    let service = LocalAccount {
        shell: String::new(),
        password: PasswordState::Locked,
        can_sign_in: true,
        groups: Vec::new(),
        ..service
    };
    let told = send(&at, part, &all(&[service, ann, account("eve", 0)]));
    let text = [
        "the account bob was removed",
        "the account eve was added, with ID 0, in eve, and the shell /bin/bash",
        "the account ann is now in docker,sudo; has no password any more",
        "the account www-data is no longer in www-data; has the shell /bin/sh and had \
         /usr/sbin/nologin",
    ];
    assert_eq!(says(&told), text);
    assert_eq!(
        told[2].1,
        "event.category=iam event.action=account-changed user.name=ann user.id=1000 \
         user.groups=ann,docker,sudo user.shell=/bin/bash user.home=/home/ann user.password=none \
         user.administrator=yes user.can_sign_in=yes \
         user.changed=groups,password,administrator user.added_to=docker,sudo"
    );
    assert!(
        told[3]
            .1
            .ends_with("user.changed=groups,shell user.removed_from=www-data")
    );
}

#[test]
fn accounts_of_windows_are_told_as_windows_has_them() {
    let dir = Dir::new();
    let at = open(&dir);
    let one = |name: &str, number: u32, groups: &[&str]| LocalAccount {
        name: name.into(),
        id: format!("S-1-5-21-1-2-3-{number}"),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        administrator: groups.contains(&"Administrators"),
        can_sign_in: true,
        ..LocalAccount::default()
    };
    let tell = |accounts: &[LocalAccount]| {
        let accounts = accounts.to_vec();
        let all = Inventory {
            accounts,
            ..Inventory::default()
        };
        send(&at, InventoryPart::Accounts, &all)
    };
    let guest = LocalAccount {
        can_sign_in: false,
        ..one("Guest", 501, &["Guests"])
    };
    // The servers of its domain were away when the agent was started.
    let far = LocalAccount {
        name: "S-1-5-21-1-2-3-4000".into(),
        ..one("", 4000, &["Administrators"])
    };
    let before = [one("Administrator", 500, &["Administrators"]), guest, far];
    assert!(tell(&before).is_empty());
    let root = LocalAccount {
        home: r"C:\Users\root".into(),
        ..one("root", 500, &["Administrators"])
    };
    let after = [
        root,
        one("Guest", 501, &["Administrators", "Guests"]),
        one(r"CORP\ann", 4000, &["Administrators"]),
        one("eve", 1002, &["Users"]),
    ];
    let told = tell(&after);
    let text = [
        "the account eve was added, with ID S-1-5-21-1-2-3-1002, in Users",
        "the account Guest is now in Administrators; can sign in now",
        r"the account root was called Administrator; has its home in C:\Users\root now",
    ];
    assert_eq!(says(&told), text);
    let ends = [
        "user.administrator=no user.can_sign_in=yes",
        "user.changed=groups,can_sign_in,administrator user.added_to=Administrators",
        "user.changed=name,home",
    ];
    for ((_, fields), end) in told.iter().zip(ends) {
        assert!(fields.ends_with(end), "{fields}");
    }
    // And nobody has a name while they are away again.
    assert!(tell(&before).iter().all(|(t, _)| !t.contains("4000")));
}

#[test]
fn a_program_of_one_account_is_told_with_whose_it_is() {
    let dir = Dir::new();
    let at = open(&dir);
    let of = |user: &str, version: &str| Package {
        user: user.into(),
        ..package("Notes", version)
    };
    let tell = |all: &[Package]| send(&at, InventoryPart::Packages, &packages(all));
    assert!(tell(&[of("ann", "1"), of("bob", "1")]).is_empty());
    let told = tell(&[of("", "1"), of("ann", "2"), of("bob", "1")]);
    let text = [
        "Notes 1 was installed",
        "Notes was updated from 1 to 2 for ann",
    ];
    assert_eq!(says(&told), text);
    assert!(!told[0].1.contains("user.name") && told[1].1.ends_with("user.name=ann"));
    assert_eq!(
        says(&tell(&[of("", "1"), of("ann", "2")])),
        ["Notes 1 was removed for bob"]
    );
}

#[test]
fn what_did_not_fit_is_neither_gone_nor_new() {
    let dir = Dir::new();
    let at = open(&dir);
    let part = InventoryPart::Packages;
    let list = |names: &[&str], left_out| Inventory {
        left_out,
        ..packages(&names.iter().map(|n| package(n, "1")).collect::<Vec<_>>())
    };
    send(&at, part, &list(&["a", "b"], 0));
    assert_eq!(
        says(&send(&at, part, &list(&["a", "c"], 1))),
        ["c 1 was installed"]
    );
    assert_eq!(
        says(&send(&at, part, &list(&["a", "d"], 0))),
        ["c 1 was removed"]
    );
}

#[test]
fn more_changes_than_anybody_reads_are_counted() {
    let dir = Dir::new();
    let at = open(&dir);
    let part = InventoryPart::Packages;
    send(&at, part, &packages(&[]));
    let many: Vec<Package> = (0..2005)
        .map(|i| package(&format!("p{i:05}"), "1"))
        .collect();
    let told = send(&at, part, &packages(&many));
    assert_eq!(told.len(), 2001);
    let (text, fields) = told.last().unwrap();
    assert_eq!(
        text,
        "5 more changes of this host's inventory are not told of"
    );
    assert!(fields.contains("event.action=changes-left-out event.count=5"));
}

/// Why `part` is not taken from `bytes`.
fn refused(part: InventoryPart, bytes: &[u8]) -> String {
    item::take(part, bytes).unwrap_err()
}

#[test]
fn what_no_host_has_is_refused_before_it_takes_memory() {
    // Each is two bytes, and would be a hundred in memory.
    let many = [42, 0].repeat(10_001);
    let part = InventoryPart::Packages;
    assert_eq!(refused(part, &many), "more than 10000 packages on one host");
    assert!(item::take(part, &many[2..]).is_ok());
    // In a part that has none they are not looked at.
    assert_eq!(
        item::take(InventoryPart::Ports, &many).unwrap(),
        Inventory::default()
    );
    let much = vec![0; 65 * 1024];
    assert!(refused(InventoryPart::System, &much).starts_with("more than 65536 bytes"));
    for bytes in [
        &b"\x2a\x05ab"[..],
        b"\xff",
        b"\x2a\x02\x0a\x05",
        b"\x2a\x03\x0a\x01\xff",
    ] {
        assert_eq!(refused(part, bytes), "malformed inventory", "{bytes:?}");
    }
    assert!(refused(InventoryPart::Unspecified, b"").starts_with("say which part"));
}

#[test]
fn text_is_cut_and_stays_on_one_line() {
    let long = "é".repeat(2000);
    let all = Inventory {
        told_unix_nanos: 5,
        packages: vec![package("a\nb\u{9b}\0c", &long)],
        ..Inventory::default()
    };
    let p = item::take(InventoryPart::Packages, &all.encode_to_vec()).unwrap();
    // Nor does an agent say when the hub was told.
    assert_eq!(p.told_unix_nanos, 0);
    assert_eq!(p.packages[0].name, "a b  c");
    assert_eq!(p.packages[0].version, "é".repeat(128));
    let all = Inventory {
        system: Some(System {
            os: long.clone(),
            disks: vec![
                Disk {
                    name: long.clone(),
                    ..Disk::default()
                };
                3
            ],
            ..System::default()
        }),
        ..Inventory::default()
    };
    let s = item::take(InventoryPart::System, &all.encode_to_vec()).unwrap();
    let s = s.system.unwrap();
    assert_eq!((s.os.len(), s.disks[2].name.len()), (256, 256));
    let all = Inventory {
        network: Some(Network {
            interfaces: vec![NetworkInterface {
                addresses: vec![long; 3],
                ..NetworkInterface::default()
            }],
            ..Network::default()
        }),
        ..Inventory::default()
    };
    let n = item::take(InventoryPart::Network, &all.encode_to_vec()).unwrap();
    assert_eq!(n.network.unwrap().interfaces[0].addresses[2].len(), 256);
}

fn find(at: &Inventories, part: InventoryPart, hosts: &[String], words: &[&str]) -> Page {
    at.search(&Ask {
        part,
        hosts,
        words,
        skip: 0,
        most: 10,
        until: Instant::now() + Duration::from_secs(5),
    })
    .unwrap()
}

#[test]
fn things_are_found_by_what_they_are_and_where() {
    let dir = Dir::new();
    let at = open(&dir);
    let hosts = ["db-1", "web-1", "web-2"].map(str::to_owned);
    for host in &hosts[1..] {
        let all = Inventory {
            ports: vec![port(22, "root"), port(2222, "ann"), port(80, "www-data")],
            ..Inventory::default()
        };
        let taking = at.begin(host, InventoryPart::Ports).unwrap();
        let new = taking
            .compare(&all.encode_to_vec(), &Configuration::built_in(&at), NOW)
            .unwrap()
            .0;
        taking.keep(&new).unwrap();
    }
    let ports = |words: &[&str]| -> Vec<(String, u32)> {
        let page = find(&at, InventoryPart::Ports, &hosts, words);
        assert_eq!(page.total, page.items.len());
        let of = |i: InventoryItem| (i.host, i.port.unwrap().port);
        page.items.into_iter().map(of).collect()
    };
    let (one, two) = ("web-1".to_owned(), "web-2".to_owned());
    // A number is the whole port.
    assert_eq!(ports(&["22"]), [(one.clone(), 22), (two.clone(), 22)]);
    assert_eq!(ports(&["WWW"]), [(one.clone(), 80), (two.clone(), 80)]);
    assert_eq!(ports(&["web-2", "Root"]), [(two.clone(), 22)]);
    assert!(ports(&["root", "www"]).is_empty());
    assert_eq!(ports(&[]).len(), 6);
    let page = |skip, most, until| {
        at.search(&Ask {
            part: InventoryPart::Ports,
            hosts: &hosts,
            words: &[],
            skip,
            most,
            until,
        })
        .unwrap()
    };
    let soon = Instant::now() + Duration::from_secs(5);
    let p = page(2, 2, soon);
    assert_eq!((p.items.len(), p.total, p.partial), (2, 6, false));
    assert_eq!(
        (p.items[0].host.as_str(), p.items[1].host.as_str()),
        ("web-1", "web-2")
    );
    // With no time left it says so.
    let p = page(0, 10, Instant::now());
    assert_eq!((p.items.len(), p.total, p.partial), (0, 0, true));
}

#[test]
fn one_part_is_taken_once_at_a_time_and_few_at_once() {
    let dir = Dir::new();
    let at = open(&dir);
    let first = at.begin("web-1", InventoryPart::Ports).unwrap();
    assert!(at.begin("web-1", InventoryPart::Ports).is_none());
    let second = at.begin("web-1", InventoryPart::Packages).unwrap();
    assert!(at.begin("web-2", InventoryPart::Ports).is_none());
    drop(first);
    assert!(at.begin("web-2", InventoryPart::Ports).is_some());
    drop(second);
    assert!(at.state().busy.is_empty());
}

#[test]
fn a_host_is_asked_until_it_has_told_and_when_somebody_wants_it() {
    let dir = Dir::new();
    let at = open(&dir);
    assert!(at.wants("web-1") && !at.ask("web-1"));
    send(&at, InventoryPart::Packages, &packages(&[]));
    assert!(at.wants("web-1") && !at.knows("web-1"));
    send(&at, InventoryPart::System, &Inventory::default());
    assert!(!at.wants("web-1") && at.knows("web-1"));
    assert!(at.ask("web-1") && at.wants("web-1"));
    send(&at, InventoryPart::Ports, &Inventory::default());
    assert!(at.wants("web-1"));
    send(&at, InventoryPart::System, &Inventory::default());
    assert!(!at.wants("web-1"));
    // Known after a start, and forgotten with the agent.
    let again = open(&dir);
    assert!(again.knows("web-1"));
    again.remove("web-1").unwrap();
    assert!(!again.knows("web-1") && again.lists("web-1").unwrap().is_empty());
    again.remove("web-1").unwrap();
    assert!(!open(&dir).knows("web-1"));
}

#[test]
fn files_of_hosts_that_are_none_are_deleted_at_the_start() {
    let dir = Dir::new();
    let at = open(&dir);
    for name in ["web-1", "..", "gone"] {
        for part in [InventoryPart::System, InventoryPart::Packages] {
            let taking = at.begin(name, part).unwrap();
            let new = taking
                .compare(b"", &Configuration::built_in(&at), NOW)
                .unwrap()
                .0;
            taking.keep(&new).unwrap();
        }
    }
    let folder = dir.path().join("inventory/packages");
    std::fs::write(folder.join("web-1.pb.new"), "half").unwrap();
    let at = Inventories::open(dir.path(), |n| n != "gone").unwrap();
    assert!(at.knows("web-1") && at.knows("..") && !at.knows("gone"));
    let left = std::fs::read_dir(folder).unwrap().count();
    assert_eq!(left, 2);
}

#[test]
fn a_damaged_file_is_as_good_as_none() {
    let dir = Dir::new();
    let at = open(&dir);
    let part = InventoryPart::Packages;
    send(&at, part, &packages(&[package("a", "1")]));
    let file = dir.path().join("inventory/packages/web-1.pb");
    for content in [&b""[..], &[0; 40], b"\x2a\x7f"] {
        std::fs::write(&file, content).unwrap();
        let hosts = ["web-1".to_owned()];
        assert!(at.lists("web-1").unwrap().is_empty(), "{content:?}");
        assert_eq!(find(&at, part, &hosts, &[]).total, 0);
        // Not a thousand packages that seem to be new.
        assert!(send(&at, part, &packages(&[package("b", "1")])).is_empty());
    }
    let list = &at.lists("web-1").unwrap()[0];
    assert_eq!(
        (list.part, list.count, list.told_unix_nanos),
        (part, 1, NOW)
    );
}
