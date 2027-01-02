// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A host made of files, as the kernel and the systems the agent runs on
//! write them.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;

use kinetio_http::protobuf::Message;

use super::super::*;

#[derive(Message, Default, Debug)]
struct Told {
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
    #[proto(9)]
    settings: Vec<Setting>,
}

#[derive(Message, Default, Debug)]
struct Setting {
    #[proto(1)]
    name: String,
    #[proto(2)]
    value: String,
}

#[derive(Message, Default, Debug)]
struct System {
    #[proto(1)]
    os: String,
    #[proto(2)]
    os_id: String,
    #[proto(3)]
    os_version: String,
    #[proto(4)]
    kernel: String,
    #[proto(6)]
    cpu: String,
    #[proto(7)]
    cpus: u32,
    #[proto(8)]
    memory: u64,
    #[proto(9)]
    vendor: String,
    #[proto(10)]
    model: String,
    #[proto(11)]
    serial: String,
    #[proto(12)]
    started: i64,
    #[proto(13)]
    disks: Vec<Disk>,
}

#[derive(Message, Default, Debug)]
struct Disk {
    #[proto(1)]
    name: String,
    #[proto(2)]
    model: String,
    #[proto(3)]
    bytes: u64,
}

#[derive(Message, Default, Debug)]
struct Network {
    #[proto(1)]
    interfaces: Vec<Interface>,
    #[proto(2)]
    gateways: Vec<String>,
    #[proto(3)]
    dns: Vec<String>,
}

#[derive(Message, Default, Debug)]
struct Interface {
    #[proto(1)]
    name: String,
    #[proto(2)]
    mac: String,
    #[proto(3)]
    addresses: Vec<String>,
    #[proto(4)]
    up: bool,
    #[proto(5)]
    promiscuous: bool,
}

#[derive(Message, Default, Debug)]
struct Package {
    #[proto(1)]
    name: String,
    #[proto(2)]
    version: String,
    #[proto(3)]
    architecture: String,
    #[proto(4)]
    vendor: String,
    #[proto(5)]
    source: String,
    #[proto(6)]
    format: String,
    #[proto(7)]
    installed: i64,
    #[proto(9)]
    source_version: String,
    #[proto(10)]
    module: String,
}

#[derive(Message, Default, Debug)]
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

#[derive(Message, Default, Debug)]
struct Process {
    #[proto(1)]
    pid: u32,
    #[proto(2)]
    parent: u32,
    #[proto(3)]
    name: String,
    #[proto(4)]
    user: String,
    #[proto(5)]
    command: String,
    #[proto(6)]
    started: i64,
}

#[derive(Message, Default, Debug)]
struct Account {
    #[proto(1)]
    name: String,
    #[proto(2)]
    id: String,
    #[proto(3)]
    full_name: String,
    #[proto(4)]
    home: String,
    #[proto(5)]
    shell: String,
    #[proto(6)]
    groups: Vec<String>,
    #[proto(7)]
    password: u32,
    #[proto(8)]
    administrator: bool,
    #[proto(9)]
    can_sign_in: bool,
}

/// A host in a folder, which is deleted in the end.
pub(super) struct Host(pub(super) PathBuf);

impl Host {
    /// What looks at it.
    fn agent(&self) -> Look {
        Look::new(super::Host::new(&self.0), self.known(true))
    }

    fn known(&self, integrity: bool) -> Known {
        Known {
            integrity,
            containers: self.0.join("var/lib/docker/containers"),
        }
    }

    pub(super) fn new(name: &str) -> Host {
        let dir = std::env::temp_dir().join(format!("wardeon-host-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Host(dir)
    }

    pub(super) fn with(&self, path: &str, text: impl AsRef<[u8]>) -> &Host {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        self
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a look at `host` finds, and the hub takes all of it.
fn look(look: &mut Look, all: bool) -> BTreeMap<u8, Told> {
    let mut found = Vec::new();
    look.look(all, |f| found.push(f));
    let mut told = BTreeMap::new();
    for f in found {
        look.took(&f);
        assert!(
            told.insert(f.part as u8, Told::decode(&f.bytes).unwrap())
                .is_none()
        );
    }
    told
}

fn parts(told: &BTreeMap<u8, Told>) -> Vec<u8> {
    told.keys().copied().collect()
}

const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
# a remark
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
ann:x:1000:1000:Ann Smith,Room 1,,:/home/ann:/bin/bash
bob::1001:1001::/home/bob:/bin/sh
eve:x:0:1002::/:/bin/sh
broken:x
svc:x:998:998::/:
";
const GROUP: &str = "\
root:x:0:
sudo:x:27:ann
docker:x:999:bob,svc
ann:x:1000:
users:x:100:annabel,ann
";
const SHADOW: &str = "\
root:*:19000:0:99999:7:::
www-data:!:19000::::::
ann:$y$j9T$salt$hash:19000:0:99999:7:::
eve::19000::::::
";

#[test]
fn accounts_say_who_can_sign_in_and_become_root() {
    let host = Host::new("accounts");
    host.with("etc/passwd", PASSWD).with("etc/group", GROUP);
    host.with("etc/shadow", SHADOW);
    let mut at = host.agent();
    let told = look(&mut at, true);
    let told = &told[&(Part::Accounts as u8)].accounts;
    let names: Vec<&str> = told.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        names,
        ["root", "daemon", "www-data", "ann", "bob", "eve", "svc"]
    );
    let of = |name: &str| told.iter().find(|a| a.name == name).unwrap();
    let ann = of("ann");
    assert_eq!(
        (ann.id.as_str(), ann.full_name.as_str()),
        ("1000", "Ann Smith")
    );
    assert_eq!(
        (ann.home.as_str(), ann.shell.as_str()),
        ("/home/ann", "/bin/bash")
    );
    assert_eq!(ann.groups, ["sudo", "ann", "users"]);
    assert!(ann.administrator && ann.can_sign_in);
    // None, locked and set are told, and never what it is.
    let passwords = ["root", "daemon", "www-data", "ann", "bob", "eve"].map(|n| of(n).password);
    assert_eq!(passwords, [2, 0, 2, 3, 1, 1]);
    assert!(!format!("{told:?}").contains("hash"));
    let administrators = ["root", "daemon", "www-data", "bob", "eve", "svc"];
    let administrators = administrators.map(|n| of(n).administrator);
    assert_eq!(administrators, [true, false, false, true, true, true]);
    // The shell of an account without one is `/bin/sh`.
    assert!(of("svc").can_sign_in && !of("www-data").can_sign_in && !of("daemon").can_sign_in);
}

const STATUS: &str = "\
Package: bash
Status: install ok installed
Priority: required
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 5.2.21-2ubuntu4
Description: GNU Bourne Again SHell
 Version: not this one

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: libc6
Status: hold ok installed
Architecture: amd64
Source: glibc (2.39-0ubuntu8)
Version: 2.39-0ubuntu8.4

Package: half
Status: install ok half-configured
Architecture: all
Version: 2";

#[test]
fn packages_are_those_that_dpkg_has_installed() {
    let host = Host::new("dpkg");
    host.with("var/lib/dpkg/status", STATUS);
    host.with("var/lib/dpkg/info/bash.list", "/.\n");
    host.with("var/lib/dpkg/info/libc6:amd64.list", "/.\n");
    let mut at = host.agent();
    let told = look(&mut at, true);
    let told = &told[&(Part::Packages as u8)].packages;
    let all: Vec<[&str; 6]> = told
        .iter()
        .map(|p| {
            [
                &p.name,
                &p.version,
                &p.architecture,
                &p.vendor,
                &p.source,
                &p.format,
            ]
        })
        .map(|p| p.map(String::as_str))
        .collect();
    let bash = [
        "bash",
        "5.2.21-2ubuntu4",
        "amd64",
        "Ubuntu Developers",
        "",
        "deb",
    ];
    let libc = ["libc6", "2.39-0ubuntu8.4", "amd64", "", "glibc", "deb"];
    assert_eq!(all, [bash, libc, ["half", "2", "all", "", "", "deb"]]);
    let built: Vec<_> = told.iter().map(|p| &*p.source_version).collect();
    assert_eq!(built, ["", "2.39-0ubuntu8", ""]);
    let known: Vec<bool> = told
        .iter()
        .map(|p| p.installed > 1_700_000_000 * 1_000_000_000)
        .collect();
    assert_eq!(known, [true, true, false]);
}

/// Puts a program in the place of `rpm`.
fn rpm(host: &Host, script: &str) {
    host.with("usr/bin/rpm", format!("#!/bin/sh\n{script}\n"));
    let program = host.0.join("usr/bin/rpm");
    std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn rpm_is_asked_for_its_packages_and_again_if_it_fails() {
    let host = Host::new("rpm");
    host.with("var/lib/rpm/rpmdb.sqlite", "1");
    rpm(&host, "exit 1");
    let mut at = host.agent();
    assert!(!look(&mut at, true).contains_key(&(Part::Packages as u8)));
    rpm(
        &host,
        "case \"$*\" in *MODULARITYLABEL*) exit 1;; esac\n\
         printf 'bash\\t5.1.8-9.el9\\tx86_64\\tRocky\\tbash-5.1.8-9.el9.src.rpm\\t1700000000\\n'\n\
         printf 'gpg-pubkey\\t1-2\\t(none)\\t(none)\\t(none)\\t1\\n'\n\
         printf 'bind-libs\\t32:9.16-1\\tx86_64\\t(none)\\t(none)\\t7\\n'",
    );
    let told = look(&mut at, false);
    let told = &told[&(Part::Packages as u8)].packages;
    let all: Vec<_> = told
        .iter()
        .map(|p| (&*p.name, &*p.version, &*p.vendor, &*p.source))
        .collect();
    let bash = ("bash", "5.1.8-9.el9", "Rocky", "bash");
    assert_eq!(all, [bash, ("bind-libs", "32:9.16-1", "", "")]);
    assert_eq!(told[0].installed, 1_700_000_000 * 1_000_000_000);
    assert_eq!(told[0].format, "rpm");
    assert!(look(&mut at, false).is_empty());
}

#[test]
fn rpm_says_what_a_package_was_built_from_and_its_module() {
    let host = Host::new("module");
    host.with("var/lib/rpm/Packages", "1");
    rpm(
        &host,
        "printf 'perl-libs\\t4:5.26-1\\tx86_64\\tR\\tperl-5.26-1.src.rpm\\t7\\t(none)\\n'\n\
         printf 'perl-Encode\\t4:2.97-3\\tx86_64\\tR\\tperl-5.26-1.src.rpm\\t7\\t(none)\\n'\n\
         printf 'npm\\t1:9-1\\tx86_64\\tR\\tnodejs-18-1.nosrc.rpm\\t7\\tnodejs:18:809:a7\\n'\n\
         printf 'odd\\t1-1\\tx86_64\\tR\\t1.src.rpm\\t7\\todd\\n'",
    );
    let told = look(&mut host.agent(), true);
    let told = &told[&(Part::Packages as u8)].packages;
    let all: Vec<_> = told
        .iter()
        .map(|p| (&*p.name, &*p.source, &*p.source_version, &*p.module))
        .collect();
    assert_eq!(
        all,
        [
            ("perl-libs", "perl", "", ""),
            ("perl-Encode", "perl", "5.26-1", ""),
            ("npm", "nodejs", "18-1", "nodejs:18"),
            ("odd", "", "", "odd"),
        ]
    );
}

const TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 21 1 0 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 22 1 0 100 0 0 10 0
   2: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 23 1 0 100 0 0 10 0
   3: 0500000A:0050 0900000A:C001 01 00000000:00000000 00:00000000 00000000    33        0 24 1 0 100 0 0 10 0
   4: 00000000:0051 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 25 1 0 100 0 0 10 0
";
const TCP6: &str = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31 1 0 100 0 0 10 0
   1: B80D0120000000000000000001000000:0017 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 32 1 0 100 0 0 10 0
";

/// Sockets over UDP: one for names, and one that has asked something.
fn udp(last: &str) -> String {
    format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
         \x20 1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 41 2 0 0\n\
         \x20 2: 0500000A:B001 0900000A:0035 01 00000000:00000000 00:00000000 00000000     0        0 42 2 0 0\n{last}"
    )
}

#[test]
#[cfg(target_endian = "little")]
fn ports_are_those_that_somebody_listens_on() {
    let host = Host::new("ports");
    let asks = "  3: 00000000:C002 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 43 2 0 0\n";
    host.with("etc/passwd", PASSWD).with("etc/group", GROUP);
    host.with("proc/net/tcp", TCP);
    host.with("proc/net/tcp6", TCP6)
        .with("proc/net/udp", udp(asks));
    let mut at = host.agent();
    // Meanwhile somebody asks with another one.
    let waiting = std::thread::spawn({
        let (path, asks) = (
            host.0.join("proc/net/udp"),
            udp(&asks.replace("C002", "C003")),
        );
        move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            std::fs::write(path, asks).unwrap();
        }
    });
    let told = look(&mut at, true);
    waiting.join().unwrap();
    let list = |told: &BTreeMap<u8, Told>| -> Vec<String> {
        let ports = &told[&(Part::Ports as u8)].ports;
        let text = |p: &Port| format!("{} {} {} {}", p.transport, p.address, p.port, p.user);
        ports.iter().map(text).collect()
    };
    let mut all = vec![
        "tcp :: 22 root",
        "tcp 2001:db8::1 23 root",
        "tcp 0.0.0.0 80 www-data",
        "tcp 127.0.0.1 5432 999",
        "udp 127.0.0.53 53 101",
    ];
    assert_eq!(list(&told), all);
    // Nothing is said again that is as it was, and whoever asks is no change.
    host.with("proc/net/udp", udp(""));
    assert!(look(&mut at, false).is_empty());
    // One that is gone may be back in a moment, so it is waited for.
    host.with("proc/net/tcp", TCP.replace("1538", "1F90"));
    let told = list(&look(&mut at, false));
    let is = |n| told.iter().any(|p| p.contains(n));
    assert!(is(" 5432 ") && is(" 8080 "));
    all[3] = "tcp 127.0.0.1 8080 999";
    assert_eq!(list(&look(&mut at, false)), all);
    // The same service with another socket is the same.
    host.with(
        "proc/net/tcp",
        TCP.replace("1538", "1F90").replace("0 21 1", "0 99 1"),
    );
    assert!(look(&mut at, false).is_empty() && look(&mut at, false).is_empty());
}

#[test]
fn a_port_has_its_program_if_that_may_be_seen() {
    for (rights, name) in [("0000000000000004", ""), ("0000000000080004", "nginx")] {
        let host = Host::new(&format!("owner{name}"));
        host.with("proc/self/status", format!("Name:\ta\nCapEff:\t{rights}\n"));
        host.with("proc/net/tcp", TCP)
            .with("proc/812/comm", "nginx\n");
        host.with("proc/812/fd/0", "");
        symlink("socket:[22]", host.0.join("proc/812/fd/6")).unwrap();
        let told = look(&mut host.agent(), true);
        let ports = &told[&(Part::Ports as u8)].ports;
        let web = ports.iter().find(|p| p.port == 80).unwrap();
        assert_eq!(web.process, name);
    }
}

/// A process as the kernel shows it.
fn process(host: &Host, pid: u64, parent: u64, name: &str, user: u64, line: &str) {
    let stat =
        format!("{pid} ({name}) S {parent} 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 250 9 9\n");
    host.with(&format!("proc/{pid}/stat"), stat);
    let status = format!("Name:\t{name}\nUmask:\t0022\nUid:\t{user}\t{user}\t{user}\t{user}\n");
    host.with(&format!("proc/{pid}/status"), status);
    host.with(
        &format!("proc/{pid}/cmdline"),
        line.replace(' ', "\0") + "\0",
    );
}

#[test]
fn processes_are_told_without_the_passwords_in_them() {
    let host = Host::new("processes");
    host.with("etc/passwd", PASSWD);
    host.with("proc/stat", "cpu 1 2 3\nbtime 1700000000\nprocesses 3\n");
    process(&host, 1, 0, "systemd", 0, "/sbin/init");
    process(&host, 2, 0, "kthreadd", 0, "");
    process(&host, 9, 2, "kworker/0:1", 0, "");
    process(&host, 20, 1, "odd) S 7 (", 33, "odd");
    for (i, line) in [
        "mysql --password=hunter2 -u root",
        "tool --api-key hunter2 --verbose",
        "env DB_PASSWORD=hunter2 TOKEN=hunter2 app",
        "curl https://ann:hunter2@example.org/a@b",
        "curl -H X-Api-Key:hunter2 https://example.org:80/a",
        "sudo --bypass all --pass hunter2 --no-password --quiet",
        "ssh ann@example.org",
    ]
    .iter()
    .enumerate()
    {
        process(&host, 30 + i as u64, 1, "x", 1000, line);
    }
    let told = look(&mut host.agent(), true);
    let told = &told[&(Part::Processes as u8)].processes;
    assert_eq!(
        told.iter().map(|p| p.pid).take(3).collect::<Vec<_>>(),
        [1, 20, 30]
    );
    let (init, odd) = (&told[0], &told[1]);
    assert_eq!(
        (&*init.name, &*init.user, &*init.command),
        ("systemd", "root", "/sbin/init")
    );
    assert_eq!(init.started, 1_700_000_002_500_000_000);
    assert_eq!(
        (&*odd.name, odd.parent, &*odd.user),
        ("odd) S 7 (", 1, "www-data")
    );
    let lines: Vec<&str> = told.iter().skip(2).map(|p| p.command.as_str()).collect();
    assert_eq!(
        lines,
        [
            "mysql --password=*** -u root",
            "tool --api-key *** --verbose",
            "env DB_PASSWORD=*** TOKEN=*** app",
            "curl https://ann:***@example.org/a@b",
            "curl -H X-Api-Key:*** https://example.org:80/a",
            "sudo --bypass all --pass *** --no-password --quiet",
            "ssh ann@example.org",
        ]
    );
}

#[test]
fn the_system_and_the_machine_are_told() {
    let host = Host::new("system");
    host.with(
        "etc/os-release",
        "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n",
    );
    host.with("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    host.with(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: AMD EPYC 7543\n\nprocessor\t: 1\n",
    );
    host.with(
        "proc/meminfo",
        "MemTotal:        2014228 kB\nMemFree: 1 kB\n",
    );
    host.with("proc/stat", "btime 1700000000\n");
    host.with("sys/devices/system/cpu/online", "0-1,4\n");
    host.with("sys/class/dmi/id/sys_vendor", "QEMU\n");
    host.with(
        "sys/class/dmi/id/product_name",
        "Standard PC (i440FX + PIIX, 1996)\n",
    );
    host.with("sys/class/dmi/id/product_serial", "Not Specified\n");
    host.with("sys/block/vda/size", "83886080\n")
        .with("sys/block/loop0/size", "8\n");
    host.with("sys/block/nvme0n1/size", "2048\n");
    host.with("sys/block/nvme0n1/device/model", "Samsung SSD 980   \n");
    let told = look(&mut host.agent(), true);
    let s = told[&(Part::System as u8)].system.as_ref().unwrap();
    assert_eq!(
        (&*s.os, &*s.os_id, &*s.os_version),
        ("Ubuntu 24.04.1 LTS", "ubuntu", "24.04")
    );
    assert_eq!(
        (&*s.kernel, &*s.cpu, s.cpus),
        ("6.8.0-45-generic", "AMD EPYC 7543", 3)
    );
    assert_eq!(
        (s.memory, s.started),
        (2_014_228 * 1024, 1_700_000_000_000_000_000)
    );
    let machine = (&*s.vendor, &*s.model, &*s.serial);
    assert_eq!(machine, ("QEMU", "Standard PC (i440FX + PIIX, 1996)", ""));
    let disks: Vec<_> = s
        .disks
        .iter()
        .map(|d| (&*d.name, &*d.model, d.bytes))
        .collect();
    assert_eq!(
        disks,
        [
            ("nvme0n1", "Samsung SSD 980", 1 << 20),
            ("vda", "", 40 << 30)
        ]
    );
}

const ROUTE: &str = "\
Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0100000A	0003	0	0	100	00000000	0	0	0
eth0	0000000A	00000000	0001	0	0	100	00FFFFFF	0	0	0
docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
";
const TRIE: &str = "\
Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.0
           /24 link UNICAST
        |-- 10.0.0.5
           /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 172.17.0.1
        /32 host LOCAL
     |-- 203.0.113.9
        /32 host LOCAL
Local:
        |-- 10.0.0.5
           /32 host LOCAL
";
const INET6: &str = "\
00000000000000000000000000000001 01 80 10 80       lo
20010db8000000000000000000000005 02 40 00 80     eth0
20010db800000000aaaabbbbccccdddd 02 40 00 01     eth0
";
const ROUTE6: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
";

#[test]
#[cfg(target_endian = "little")]
fn the_network_has_its_addresses_gateways_and_resolvers() {
    let host = Host::new("network");
    for (name, flags, mac) in [
        ("lo", "0x9", "00:00:00:00:00:00"),
        ("eth0", "0x1103", "52:54:00:12:34:56"),
        ("docker0", "0x1002", "02:42:00:00:00:01"),
        ("veth12", "0x1003", "02:42:00:00:00:02"),
    ] {
        host.with(&format!("sys/class/net/{name}/flags"), flags);
        host.with(&format!("sys/class/net/{name}/address"), mac);
    }
    host.with("sys/class/net/bonding_masters", "")
        .with("proc/net/route", ROUTE);
    host.with("proc/net/fib_trie", TRIE)
        .with("proc/net/if_inet6", INET6);
    host.with("proc/net/ipv6_route", ROUTE6);
    host.with(
        "etc/resolv.conf",
        "# by systemd\nnameserver 127.0.0.53\noptions edns0\n",
    );
    host.with(
        "run/systemd/resolve/resolv.conf",
        "nameserver 9.9.9.9\nnameserver 10.0.0.1\n",
    );
    let told = look(&mut host.agent(), true);
    let n = told[&(Part::Network as u8)].network.as_ref().unwrap();
    assert_eq!(n.gateways, ["10.0.0.1", "fe80::1"]);
    assert_eq!(n.dns, ["9.9.9.9", "10.0.0.1"]);
    let names: Vec<&str> = n.interfaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["docker0", "eth0", "lo"]);
    let [docker, eth, lo] = [0, 1, 2].map(|i| &n.interfaces[i]);
    assert_eq!(docker.addresses, ["172.17.0.1/16"]);
    assert!(!docker.up && !docker.promiscuous);
    // An address of its own is on the interface everything else goes through.
    assert_eq!(
        eth.addresses,
        ["10.0.0.5/24", "203.0.113.9/32", "2001:db8::5/64"]
    );
    assert!(eth.up && eth.promiscuous);
    assert_eq!(eth.mac, "52:54:00:12:34:56");
    assert_eq!(
        (lo.addresses.as_slice(), &*lo.mac),
        (&["127.0.0.1/8".into(), "::1/128".into()][..], "")
    );
}

#[test]
fn only_what_changed_is_told_until_the_hub_asks_for_all() {
    let host = Host::new("changes");
    host.with("etc/passwd", PASSWD).with("etc/group", GROUP);
    host.with("var/lib/dpkg/status", STATUS)
        .with("proc/net/tcp", TCP);
    let mut at = host.agent();
    assert_eq!(parts(&look(&mut at, true)), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(look(&mut at, false).is_empty());
    // Written again, and the same.
    host.with("etc/passwd", PASSWD);
    assert!(look(&mut at, false).is_empty());
    host.with(
        "etc/passwd",
        PASSWD.to_owned() + "new:x:1005:1005::/home/new:/bin/bash\n",
    );
    assert_eq!(parts(&look(&mut at, false)), [6]);
    host.with(
        "var/lib/dpkg/status",
        STATUS.replace("5.2.21-2ubuntu4", "5.2.21-2ubuntu5"),
    );
    assert_eq!(parts(&look(&mut at, false)), [3]);
    assert!(look(&mut at, true).is_empty());
    // What the hub did not take is told again.
    host.with("etc/group", "root:x:0:\n");
    let mut found = Vec::new();
    at.look(false, |f| found.push(f.part));
    assert_eq!(found, [Part::Accounts]);
    assert_eq!(parts(&look(&mut at, false)), [6]);
    at.forget();
    assert_eq!(parts(&look(&mut at, true)), [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn a_host_that_shows_nothing_is_no_error() {
    let host = Host::new("empty");
    let mut at = host.agent();
    let told = look(&mut at, true);
    // That nobody has an account there cannot be.
    assert_eq!(parts(&told), [1, 2, 3, 4, 5, 8]);
    assert!(
        told.values()
            .all(|t| t.left_out == 0 && t.packages.is_empty())
    );
    host.with("etc/passwd", PASSWD).with("etc/group", GROUP);
    assert_eq!(parts(&look(&mut at, false)), [6, 7]);
    std::fs::remove_file(host.0.join("etc/passwd")).unwrap();
    assert!(look(&mut at, true).is_empty());
}

/// The hub has a check for it, and no other way to know.
#[test]
fn it_is_told_whether_files_are_watched() {
    let host = Host::new("watched");
    host.with("etc/passwd", PASSWD).with("etc/group", GROUP);
    for (integrity, value) in [(true, "on"), (false, "off")] {
        let mut at = Look::new(super::Host::new(&host.0), host.known(integrity));
        let told = look(&mut at, true);
        let told = told[&(Part::Settings as u8)].settings.iter();
        let of: Vec<_> = told.filter(|s| s.name == "wardeon.integrity").collect();
        assert_eq!((of.len(), of[0].value.as_str()), (1, value));
        // And only once, as long as it stays so.
        let again = look(&mut at, false);
        assert!(!again.contains_key(&(Part::Settings as u8)), "{again:?}");
    }
}
