// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Looks at the Windows the tests run on.

#![allow(clippy::unwrap_used)]

use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use kinetio_http::protobuf::Message;
use wardeon_windows::eventlog::is_wine;
use wardeon_windows::process::Process as Running;

use super::super::{Found, Known, Look, Part};
use super::*;

/// A host whose files are watched, without containers.
fn known() -> Known {
    Known {
        integrity: true,
        containers: PathBuf::from(r"C:\no-such-folder"),
    }
}

// What the tests need of `wardeon.v1.Inventory`. A test in the hub reads what
// is written with the types made from the contract.

#[derive(Message, Default)]
struct Inventory {
    #[proto(2)]
    left_out: u32,
    #[proto(3)]
    system: Option<System>,
    #[proto(4)]
    network: Option<Network>,
    #[proto(5)]
    packages: Vec<Package>,
    #[proto(6)]
    ports: Vec<Port>,
    #[proto(7)]
    processes: Vec<Process>,
    #[proto(8)]
    accounts: Vec<Account>,
}

#[derive(Message, Clone, Default, Debug)]
struct System {
    #[proto(1)]
    os: String,
    #[proto(3)]
    os_version: String,
    #[proto(6)]
    cpu: String,
    #[proto(7)]
    cpus: u32,
    #[proto(8)]
    memory_bytes: u64,
    #[proto(9)]
    vendor: String,
    #[proto(10)]
    model: String,
    #[proto(12)]
    started: i64,
    #[proto(13)]
    disks: Vec<Disk>,
}

#[derive(Message, Clone, Default, Debug)]
struct Disk {
    #[proto(1)]
    name: String,
    #[proto(2)]
    model: String,
    #[proto(3)]
    bytes: u64,
}

#[derive(Message, Clone, Default, Debug)]
struct Network {
    #[proto(1)]
    interfaces: Vec<Interface>,
    #[proto(2)]
    gateways: Vec<String>,
    #[proto(3)]
    dns: Vec<String>,
}

#[derive(Message, Clone, Default, Debug)]
struct Interface {
    #[proto(1)]
    name: String,
    #[proto(2)]
    mac: String,
    #[proto(3)]
    addresses: Vec<String>,
    #[proto(4)]
    up: bool,
}

#[derive(Message, Clone, Default, Debug)]
struct Package {
    #[proto(1)]
    name: String,
    #[proto(2)]
    version: String,
    #[proto(3)]
    architecture: String,
    #[proto(4)]
    vendor: String,
    #[proto(6)]
    format: String,
    #[proto(7)]
    installed: i64,
    #[proto(8)]
    user: String,
}

#[derive(Message, Clone, Default, Debug)]
struct Port {
    #[proto(1)]
    transport: String,
    #[proto(2)]
    address: String,
    #[proto(3)]
    port: u32,
    #[proto(4)]
    user: String,
    #[proto(5)]
    process: String,
}

#[derive(Message, Clone, Default, Debug)]
struct Process {
    #[proto(1)]
    pid: u32,
    #[proto(3)]
    name: String,
    #[proto(4)]
    user: String,
    #[proto(5)]
    command: String,
    #[proto(6)]
    started: i64,
}

#[derive(Message, Clone, Default, Debug)]
struct Account {
    #[proto(1)]
    name: String,
    #[proto(2)]
    id: String,
    #[proto(4)]
    home: String,
    #[proto(6)]
    groups: Vec<String>,
    #[proto(7)]
    password: u32,
    #[proto(8)]
    administrator: bool,
    #[proto(9)]
    can_sign_in: bool,
}

/// What is told of `part` in one look.
fn told(look: &mut Look, all: bool, part: Part) -> Option<Inventory> {
    let mut found: Vec<Found> = Vec::new();
    look.look(all, |f| found.push(f));
    found.iter().for_each(|f| look.took(f));
    let it = found.iter().find(|f| f.part == part)?;
    Some(Inventory::decode(&it.bytes).unwrap())
}

pub fn run(command: &str, arguments: &[&str]) {
    let done = Command::new(command).args(arguments).output().unwrap();
    assert!(done.status.success(), "{arguments:?}: {done:?}");
}

/// A key that is there for one test.
struct Key(String);

impl Key {
    fn new(path: String, values: &[[&str; 3]]) -> Key {
        let key = Key(path);
        run("reg", &["add", &key.0, "/f"]);
        for [name, kind, data] in values {
            run(
                "reg",
                &["add", &key.0, "/v", name, "/t", kind, "/d", data, "/f"],
            );
        }
        key
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // With what is in it. It may be gone already.
        let delete = ["delete", &self.0, "/f"];
        let _ = Command::new("reg").args(delete).output();
    }
}

/// The registry is one for all tests, and a change that one makes is a change that
/// the other sees: only one of them at a time.
fn alone() -> MutexGuard<'static, ()> {
    static REGISTRY: Mutex<()> = Mutex::new(());
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

fn me() -> String {
    let me = Running::open(std::process::id()).unwrap();
    me.owner().unwrap().to_string()
}

/// Prints what there is and what it costs to look, for who wants to see it.
#[test]
fn this_host_is_found_as_it_is() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    // Only one that was asked for is one somebody listens on.
    let free = UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr());
    let udp = UdpSocket::bind(free.unwrap()).unwrap();
    let mut look = Look::new(Host::new(None), known());
    let begun = Instant::now();
    let mut found = Vec::new();
    look.look(true, |f| found.push(f));
    // Two of them it waits between two looks at who listens.
    println!("a look at everything: {:?}", begun.elapsed());
    let mut all = Inventory::default();
    for f in &found {
        look.took(f);
        let one = Inventory::decode(&f.bytes).unwrap();
        println!("{}: {} bytes", f.part.word(), f.bytes.len());
        assert_eq!(one.left_out, 0);
        all.system = all.system.or(one.system);
        all.network = all.network.or(one.network);
        all.packages.extend(one.packages);
        all.ports.extend(one.ports);
        all.processes.extend(one.processes);
        all.accounts.extend(one.accounts);
    }
    let begun = Instant::now();
    look.look(false, |_| {});
    println!("a look at what may have changed: {:?}", begun.elapsed());

    let own = std::env::current_exe().unwrap();
    let own = own.file_name().unwrap().to_str().unwrap();
    let own = |p: &&Process| p.pid == std::process::id() && p.name == own;
    let mine = all.processes.iter().find(own).unwrap();
    println!("{mine:#?}\n{} processes", all.processes.len());
    assert!(mine.started > 0 && !mine.user.is_empty());

    let system = all.system.unwrap();
    println!("{system:#?}");
    assert!(system.os.starts_with("Windows"), "{}", system.os);
    assert!(system.cpus > 0 && system.memory_bytes > 1 << 20 && system.started > 0);

    for p in &all.ports {
        println!("{p:?}");
    }
    for (transport, at) in [("tcp", tcp.local_addr()), ("udp", udp.local_addr())] {
        let at = at.unwrap();
        if is_wine() && transport == "udp" {
            // It does not say what was asked for.
            continue;
        }
        let is = |p: &&Port| p.transport == transport && p.port == u32::from(at.port());
        let port = all.ports.iter().find(is).unwrap();
        assert_eq!(port.address, "127.0.0.1");
        if !is_wine() {
            assert_eq!((&port.process, &port.user), (&mine.name, &mine.user));
        }
    }
    println!("{:#?}", all.network);
    for a in &all.accounts {
        println!("{a:?}");
    }
    let formats = ["msi", "exe", "appx", "update"];
    for f in formats {
        let some = all.packages.iter().filter(|p| p.format == f);
        println!("{} of {f}, such as", some.clone().count());
        some.take(8).for_each(|p| println!("  {p:?}"));
    }
    if is_wine() {
        return;
    }
    assert!(!mine.command.is_empty() && !system.cpu.is_empty());
    assert!(system.disks.iter().any(|d| d.bytes > 1 << 30));
    assert!(
        all.network
            .is_some_and(|n| n.interfaces.iter().any(|i| i.up))
    );
    // Every Windows has that one, whatever it is called.
    let first = |a: &&Account| a.id.ends_with("-500");
    let first = all.accounts.iter().find(first).unwrap();
    assert!(first.administrator && !first.groups.is_empty());
    assert!(all.packages.iter().any(|p| p.format == "update"));
    assert!(all.packages.iter().all(|p| !p.name.is_empty()));
}

#[test]
fn a_program_that_comes_and_goes_is_told_once_it_is_settled() {
    let _alone = alone();
    let id = format!("wardeon-test-{}", std::process::id());
    let path = format!(r"HKU\{}\{}\{id}", me(), packages::UNINSTALL);
    if is_wine() {
        // It does not list who signs in.
        let person = format!(r"{}\{}", accounts::PEOPLE, me());
        run("reg", &["add", &person, "/f"]);
    }
    let mut look = Look::new(Host::new(None), known());
    let find = |all: &Inventory| all.packages.iter().find(|p| p.name == id).cloned();
    assert!(find(&told(&mut look, true, Part::Packages).unwrap()).is_none());
    assert!(told(&mut look, false, Part::Packages).is_none());

    let key = Key::new(
        path,
        &[
            ["DisplayName", "REG_SZ", &id],
            ["DisplayVersion", "REG_SZ", "1.2"],
            ["Publisher", "REG_SZ", "Somebody"],
            ["InstallDate", "REG_SZ", "20240315"],
            ["WindowsInstaller", "REG_DWORD", "1"],
        ],
    );
    // It may be one that is being installed.
    assert!(told(&mut look, false, Part::Packages).is_none());
    let found = find(&told(&mut look, false, Part::Packages).unwrap()).unwrap();
    assert_eq!((&*found.version, &*found.vendor), ("1.2", "Somebody"));
    assert_eq!(found.format, "msi");
    assert_eq!(found.installed, 1_710_460_800_000_000_000);
    assert!(!found.user.is_empty(), "nobody has it");

    drop(key);
    assert!(told(&mut look, false, Part::Packages).is_none());
    assert!(find(&told(&mut look, false, Part::Packages).unwrap()).is_none());
}

#[test]
fn what_somebody_has_who_signed_out_is_still_there() {
    let _alone = alone();
    let dir = std::env::temp_dir().join(format!("wardeon-people-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let saved = dir.join("programs");
    let id = format!("S-1-5-21-1-2-3-{}", std::process::id());
    let key = format!(r"{}\{id}", accounts::PEOPLE);
    let program = |look: &mut Look, all| {
        let all = told(look, all, Part::Packages)?;
        Some(all.packages.into_iter().find(|p| p.user == id))
    };

    packages::tests::save(&saved, &id, "Theirs");
    let profile = Key::new(key, &[]);
    let mut look = Look::new(Host::new(Some(saved.clone())), known());
    let found = program(&mut look, true).unwrap().unwrap();
    assert_eq!(found.name, "Theirs");
    // Who is gone from this host has nothing on it.
    drop(profile);
    assert!(program(&mut look, false).is_none());
    assert!(program(&mut look, false).unwrap().is_none());
    // And is not remembered.
    let kept = std::fs::read(&saved).unwrap();
    assert!(!String::from_utf8_lossy(&kept).contains("Theirs"));
    std::fs::remove_dir_all(&dir).unwrap();
}
