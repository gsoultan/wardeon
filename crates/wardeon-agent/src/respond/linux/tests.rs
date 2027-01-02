// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::rc::Rc;

use super::*;
use crate::respond::helper::{MAX_SECONDS, NANOS, host_of};
use crate::respond::standing::{self, Standing};
use crate::respond::{Allowed, Network, Way};

const NOW: i64 = 1_800_000_000 * NANOS;
const HOUR: u64 = 3600;
/// When the process 812 of the host of a test began.
const BEGAN: i64 = (1_700_000_000 + 50) * NANOS;

/// Writes down what it is told, and does to the files what programs would.
#[derive(Clone)]
struct Fake {
    root: PathBuf,
    told: Rc<RefCell<Vec<String>>>,
    /// What fails.
    broken: Rc<RefCell<&'static str>>,
}

impl Fake {
    fn tell(&self, what: String) -> Result<(), String> {
        let broken = *self.broken.borrow();
        let fails = !broken.is_empty() && what.starts_with(broken);
        self.told.borrow_mut().push(what);
        if fails {
            return Err("it is broken".into());
        }
        Ok(())
    }
}

impl Tools for Fake {
    fn lacks(&self, kind: Kind) -> Option<&'static str> {
        (*self.broken.borrow() == kind.word()).then_some("something")
    }

    fn wall(&self, script: &str) -> Result<(), String> {
        self.tell(format!("nft {script}"))
    }

    fn signal(&self, pid: u32, signal: &str) -> Result<(), String> {
        self.tell(format!("kill {pid} {signal}"))?;
        let stat = self.root.join(format!("proc/{pid}/stat"));
        if signal == "KILL" {
            fs::remove_file(stat).unwrap();
        } else if *self.broken.borrow() == "another" {
            write_stat(&self.root, pid, "nginx", 1, 9000);
        }
        Ok(())
    }

    fn ends(&self, name: &str, on: &str) -> Result<(), String> {
        self.tell(format!("chage {name} {on}"))?;
        let file = self.root.join("etc/shadow");
        let text = fs::read_to_string(&file).unwrap();
        let on = if on == "-1" { "" } else { on };
        let line = |l: &str| {
            let mut parts: Vec<&str> = l.split(':').collect();
            if parts.first() == Some(&name) {
                *parts.get_mut(7).unwrap() = on;
            }
            parts.join(":") + "\n"
        };
        fs::write(file, text.lines().map(line).collect::<String>()).unwrap();
        Ok(())
    }

    fn sign_out(&self, name: &str) {
        let _ = self.tell(format!("sign out {name}"));
    }
}

fn write_stat(root: &Path, pid: u32, name: &str, parent: u32, since: u64) {
    let dir = root.join(format!("proc/{pid}"));
    fs::create_dir_all(&dir).unwrap();
    let zeros = "0 ".repeat(17);
    fs::write(
        dir.join("stat"),
        format!("{pid} ({name}) S {parent} {zeros}{since} 0 0\n"),
    )
    .unwrap();
}

/// A host at 192.0.2.10 behind 192.0.2.1, which asks 192.0.2.53 for names.
struct Host {
    root: PathBuf,
    fake: Fake,
    rules: Rules,
}

impl Host {
    fn new(name: &str) -> Host {
        let root =
            std::env::temp_dir().join(format!("wardeon-respond-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["etc", "proc/net", "state"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let put = |file: &str, text: &str| fs::write(root.join(file), text).unwrap();
        put(
            "etc/passwd",
            "root:x:0:0::/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\n\
             eve:x:1001:1001::/home/eve:/bin/sh\ntoor:x:0:0::/:/bin/sh\n-x:x:7:7::/:/bin/sh\n",
        );
        put(
            "etc/shadow",
            "root:*:19000:0:99999:7:::\nbob:$y$x:19000:0:99999:7:::\n\
             eve:$y$x:19000:0:99999:7::21000:\n-x:*:19000:0:99999:7:::\n",
        );
        put("etc/resolv.conf", "nameserver 192.0.2.53\n");
        put(
            "proc/net/route",
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
             eth0 00000000 010200C0 0003 0 0 0 00000000 0 0 0\n\
             eth0 000200C0 00000000 0001 0 0 0 00FFFFFF 0 0 0\n",
        );
        put(
            "proc/net/fib_trie",
            "Local:\n  |-- 127.0.0.1\n   /32 host LOCAL\n  |-- 192.0.2.10\n   /32 host LOCAL\n",
        );
        put("proc/stat", "cpu 1\nbtime 1700000000\n");
        write_stat(&root, 812, "nc -l) S 1", 700, 5000);
        write_stat(&root, 1, "systemd", 0, 1);
        write_stat(&root, 30, "kworker/0:1", 2, 1);
        write_stat(&root, 900, "wardeon-agent", 1, 100);
        Host {
            fake: Fake {
                root: root.clone(),
                told: Rc::default(),
                broken: Rc::default(),
            },
            root,
            rules: Rules {
                allowed: Allowed {
                    kinds: Kind::ALL.into(),
                    keep: vec!["198.51.100.0/24".parse::<Network>().unwrap()],
                },
                hub: "https://203.0.113.5:7880".into(),
            },
        }
    }

    fn helper(&self) -> Helper<Linux<Fake>> {
        let dir = self.root.join("state");
        let linux = Linux::new(&self.root, self.fake.clone());
        Helper::new(linux, &dir, self.rules.clone())
    }

    fn ask(&self, ask: &str, at: i64) -> Answer {
        let answer = self.helper().answer(&Ask::parse(ask).unwrap(), at);
        // It arrives as it was sent.
        let mut read = Answer::parse(&answer.to_string()).unwrap();
        read.problem.clone_from(&answer.problem);
        assert_eq!(read, answer);
        answer
    }

    /// What it was told since the last time.
    fn told(&self) -> Vec<String> {
        std::mem::take(&mut self.fake.told.borrow_mut())
    }

    /// The day on which the account `name` ends.
    fn ends(&self, name: &str) -> String {
        let text = fs::read_to_string(self.root.join("etc/shadow")).unwrap();
        let line = text.lines().find(|l| l.split(':').next() == Some(name));
        line.unwrap().split(':').nth(7).unwrap().to_owned()
    }

    fn breaks(&self, what: &'static str) {
        *self.fake.broken.borrow_mut() = what;
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn later(seconds: i64) -> i64 {
    NOW + seconds * NANOS
}

fn problem(a: &Answer) -> &str {
    a.problem.as_deref().unwrap_or("")
}

#[test]
fn an_address_is_blocked_until_its_time_is_over() {
    let h = Host::new("block");
    let a = h.ask("do 7 3600 block 203.0.113.9", NOW);
    assert_eq!((problem(&a), &a.stands[..]), ("", &[(7, HOUR)][..]));
    let told = h.told();
    assert!(
        told.concat()
            .contains("elements = { 203.0.113.9 timeout 3600s }")
    );
    // The table that was there is replaced in the same step.
    assert!(
        told.concat()
            .starts_with("nft add table inet wardeon\ndelete table inet wardeon\n")
    );
    // The host is started again: what is left of it is put back.
    let a = h.ask("look", later(600));
    assert_eq!(a.stands, [(7, 3000)]);
    assert!(h.told().concat().contains("203.0.113.9 timeout 3000s"));
    // The agent did not hear of it and asks again: nothing is longer for it.
    assert_eq!(
        h.ask("do 7 3600 block 203.0.113.9", later(600)).stands,
        [(7, 3000)]
    );
    h.told();
    let a = h.ask("look", later(3600));
    assert!(a.stands.is_empty());
    assert_eq!(h.told(), [format!("nft {}", wall::NONE)]);
    // And then there is nothing to do.
    h.ask("look", later(3700));
    assert!(h.told().is_empty());
}

#[test]
fn what_is_blocked_twice_is_so_until_the_last_of_both_is_over() {
    let h = Host::new("twice");
    h.ask("do 7 3600 block 203.0.113.9", NOW);
    h.ask("do 8 60 block 203.0.113.9", NOW);
    h.ask("do 9 60 block 2001:db8::9", NOW);
    let told = h.told();
    let last = told.last().unwrap();
    assert!(last.contains("{ 203.0.113.9 timeout 3600s }"), "{last}");
    assert!(last.contains("{ 2001:db8::9 timeout 60s }"), "{last}");
    assert_eq!(h.ask("end 7", later(10)).stands, [(8, 50), (9, 50)]);
    let told = h.told();
    assert!(told.last().unwrap().contains("{ 203.0.113.9 timeout 50s }"));
    assert_eq!(problem(&h.ask("end 7", later(10))), "");
    assert!(h.ask("end 8", later(10)).stands.len() == 1);
    assert!(!h.told().last().unwrap().contains("203.0.113.9"));
}

#[test]
fn what_the_host_needs_is_never_blocked() {
    let h = Host::new("needs");
    for (ip, why) in [
        ("127.0.0.1", "this host itself"),
        ("::1", "this host itself"),
        ("0.0.0.0", "this host itself"),
        ("::ffff:127.0.0.1", "this host itself"),
        ("224.0.0.1", "no single host"),
        ("255.255.255.255", "no single host"),
        ("192.0.2.10", "an address of this host"),
        ("192.0.2.1", "sends what is for others"),
        ("192.0.2.53", "asks for names"),
        ("203.0.113.5", "is the hub"),
        ("198.51.100.77", "WARDEON_AGENT_RESPOND_KEEP"),
    ] {
        let a = h.ask(&format!("do 7 60 block {ip}"), NOW);
        assert!(problem(&a).contains(why), "{ip}: {a:?}");
        assert!(a.stands.is_empty());
    }
    assert!(h.told().is_empty());
}

#[test]
fn nothing_is_done_that_the_host_does_not_allow() {
    let mut h = Host::new("allow");
    h.rules.allowed.kinds = vec![Kind::Block];
    for ask in [
        "do 7 60 lock bob".to_owned(),
        "do 7 60 isolate".to_owned(),
        format!("do 7 0 stop 812 {BEGAN} nc -l) S 1"),
    ] {
        let a = h.ask(&ask, NOW);
        assert!(problem(&a).contains("does not allow"), "{ask}: {a:?}");
        assert_eq!(a.able, [Kind::Block]);
    }
    assert!(h.told().is_empty());
    // What was done while it was allowed can be undone.
    h.rules.allowed.kinds = vec![Kind::Lock];
    h.ask("do 8 60 lock bob", NOW);
    h.rules.allowed.kinds.clear();
    assert!(h.ask("end 8", NOW).stands.is_empty());
    assert_eq!(h.ends("bob"), "");
}

#[test]
fn nothing_is_done_without_an_end() {
    let h = Host::new("end");
    for seconds in [0, MAX_SECONDS + 1] {
        for what in ["block 203.0.113.9", "lock bob", "isolate"] {
            let a = h.ask(&format!("do 7 {seconds} {what}"), NOW);
            assert!(problem(&a).contains("an end"), "{a:?}");
        }
    }
    assert!(h.told().is_empty());
}

#[test]
fn an_account_is_locked_and_ends_again_when_it_was_to() {
    let h = Host::new("lock");
    h.ask("do 7 60 lock bob", NOW);
    h.ask("do 8 60 lock eve", NOW);
    assert_eq!(
        h.told(),
        ["chage bob 1", "sign out bob", "chage eve 1", "sign out eve"]
    );
    // Locked twice, it still is as it was before the first time.
    h.ask("do 9 120 lock eve", NOW);
    h.ask("look", later(60));
    assert_eq!((h.ends("bob"), h.ends("eve")), (String::new(), "1".into()));
    h.ask("look", later(120));
    assert_eq!(h.ends("eve"), "21000");
    // What somebody else set meanwhile stays.
    h.ask("do 10 60 lock bob", NOW);
    h.fake.ends("bob", "20500").unwrap();
    h.ask("end 10", later(1));
    assert_eq!(h.ends("bob"), "20500");
}

#[test]
fn an_account_that_cannot_be_opened_is_tried_again() {
    let h = Host::new("again");
    h.ask("do 7 60 lock bob", NOW);
    h.breaks("chage");
    let a = h.ask("look", later(61));
    assert_eq!(a.stands, [(7, 0)]);
    // That is no reason not to do something else.
    assert_eq!(problem(&h.ask("do 8 60 block 203.0.113.9", later(61))), "");
    h.breaks("");
    assert_eq!(h.ask("look", later(62)).stands, [(8, 59)]);
    assert_eq!(h.ends("bob"), "");
}

#[test]
fn nobody_is_locked_out_for_good() {
    let h = Host::new("root");
    for (name, why) in [
        ("root", "is root"),
        ("toor", "is root"),
        ("-x", "never locked"),
        ("nobody-here", "no account"),
    ] {
        let a = h.ask(&format!("do 7 60 lock {name}"), NOW);
        assert!(problem(&a).contains(why), "{name}: {a:?}");
    }
    assert!(h.told().is_empty());
}

#[test]
fn a_process_is_stopped_and_no_other_one() {
    let h = Host::new("stop");
    let ask = |id: u32, pid: u32, at: i64, name: &str| format!("do {id} 0 stop {pid} {at} {name}");
    let name = "nc -l) S 1";
    for (pid, at, of, why) in [
        (813, BEGAN, name, "has ended"),
        (812, BEGAN, "nc", "has ended"),
        (812, BEGAN + 60 * NANOS, name, "has ended"),
        (1, 1_700_000_000 * NANOS, "systemd", "does not run"),
        (30, 1_700_000_000 * NANOS, "kworker/0:1", "the kernel"),
        (900, 1_700_000_001 * NANOS, "wardeon-agent", "the agent"),
    ] {
        let a = h.ask(&ask(7, pid, at, of), NOW);
        assert!(problem(&a).contains(why), "{pid}: {a:?}");
    }
    assert!(h.told().is_empty());
    // The clock was set since the hub was told.
    let a = h.ask(&ask(7, 812, BEGAN + 2 * NANOS, name), NOW);
    assert_eq!((problem(&a), &a.did[..]), ("", &[7][..]));
    assert!(a.stands.is_empty());
    assert_eq!(h.told(), ["kill 812 STOP", "kill 812 KILL"]);
    // Asked again, it was done and did not fail.
    let a = h.ask(&ask(7, 812, BEGAN, name), later(5));
    assert_eq!((problem(&a), &a.did[..]), ("", &[7][..]));
    assert!(h.ask("look", later(2 * 24 * 3600)).did.is_empty());
}

#[test]
fn a_process_that_took_the_number_goes_on() {
    let h = Host::new("number");
    h.breaks("another");
    let a = h.ask(&format!("do 7 0 stop 812 {BEGAN} nc -l) S 1"), NOW);
    assert!(problem(&a).contains("has ended"), "{a:?}");
    assert_eq!(h.told(), ["kill 812 STOP", "kill 812 CONT"]);
}

#[test]
fn a_host_that_is_cut_off_still_reaches_the_hub() {
    let mut h = Host::new("alone");
    let a = h.ask("do 7 600 isolate", NOW);
    assert_eq!((problem(&a), &a.stands[..]), ("", &[(7, 600)][..]));
    let told = h.told().concat();
    for line in [
        "elements = { ipv4 timeout 600s, ipv6 timeout 600s }",
        "ip saddr 203.0.113.5 tcp sport 7880 tcp flags & (syn|ack) != syn accept",
        "ip daddr 203.0.113.5 tcp dport 7880 accept",
        "ip saddr 198.51.100.0/24 accept",
        "ip daddr 198.51.100.0/24 accept",
    ] {
        assert!(told.contains(line), "{line}\n{told}");
    }
    // The hub has an address and no name, so nobody has to be asked for it.
    assert!(!told.contains("192.0.2.53"));
    // The name of the hub is not asked for when it is put back: there may be
    // nobody to ask yet.
    h.rules.hub = "https://hub.invalid".into();
    h.ask("look", later(1));
    let told = h.told().concat();
    assert!(told.contains("ip daddr 203.0.113.5 tcp dport 7880 accept"));
    assert!(told.contains("ip daddr 192.0.2.53 udp dport 53 accept"));
    h.ask("end 7", later(2));
    let a = h.ask("do 8 600 isolate", NOW);
    assert!(problem(&a).contains("not known"), "{a:?}");
    // By whatever address: all others could not reach it any more.
    for hub in ["http://localhost:7880", "http://192.0.2.10:7880"] {
        h.rules.hub = hub.into();
        let a = h.ask("do 8 600 isolate", NOW);
        assert!(problem(&a).contains("on this host"), "{hub}: {a:?}");
    }
}

#[test]
fn what_failed_is_not_said_to_be_in_force() {
    let h = Host::new("failed");
    h.breaks("nft");
    for what in ["block 203.0.113.9", "isolate"] {
        let a = h.ask(&format!("do 7 60 {what}"), NOW);
        assert_eq!((problem(&a), a.stands.len()), ("it is broken", 0));
    }
    h.breaks("chage");
    let a = h.ask("do 7 60 lock bob", NOW);
    assert_eq!((problem(&a), a.stands.len()), ("it is broken", 0));
    // Nobody tries what cannot be done.
    h.breaks("isolate");
    h.told();
    let a = h.ask("do 7 60 isolate", NOW);
    assert_eq!(a.able, [Kind::Block, Kind::Stop, Kind::Lock]);
    assert_eq!(a.lacks, "isolate needs something");
    assert!(problem(&a).contains("missing") && h.told().is_empty());
}

#[test]
fn a_damaged_file_stops_everything_and_is_kept() {
    let h = Host::new("damaged");
    h.ask("do 7 60 lock bob", NOW);
    let file = h.root.join("state/standing");
    let text = fs::read_to_string(&file).unwrap();
    for bad in ["", "wardeon-standing 2\n", &format!("{text}8 what\n")] {
        fs::write(&file, bad).unwrap();
        let a = h.ask("do 8 60 block 203.0.113.9", NOW);
        assert!(problem(&a).contains("damaged"), "{a:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), bad);
    }
}

#[test]
fn there_is_never_more_in_force_than_the_most() {
    let h = Host::new("most");
    let mut all = Standing::open(&h.root.join("state")).unwrap();
    for id in 0..standing::MAX as u64 {
        let way = Way::Blocked(IpAddr::from([11, 0, (id >> 8) as u8, id as u8]));
        let until = later(3600);
        all.add(Stand { id, until, way });
    }
    all.save().unwrap();
    drop(all);
    let a = h.ask("do 99999 60 block 203.0.113.9", NOW);
    assert!(problem(&a).contains("too much"), "{a:?}");
    assert_eq!(a.stands.len(), standing::MAX);
}

/// The folder was missing, and whoever looked was told of a file that is not
/// there and not that nothing is in force.
#[test]
fn a_host_that_never_did_anything_has_nothing_in_force() {
    let h = Host::new("never");
    fs::remove_dir(h.root.join("state")).unwrap();
    let none = "nothing is blocked, locked or cut off\n";
    assert_eq!(h.helper().list(NOW).unwrap(), none);
    h.helper().undo().unwrap();
    assert!(h.told().is_empty());
}

#[test]
fn a_person_can_see_and_undo_it_all() {
    let h = Host::new("undo");
    h.ask("do 7 3600 block 203.0.113.9", NOW);
    h.ask("do 8 60 lock bob", NOW);
    h.ask("do 9 60 isolate", NOW);
    let list = h.helper().list(NOW).unwrap();
    assert!(
        list.contains("203.0.113.9 is blocked, for 60 minutes more"),
        "{list}"
    );
    assert!(
        list.contains("sign in as bob") && list.contains("cut off"),
        "{list}"
    );
    h.told();
    h.helper().undo().unwrap();
    assert_eq!(
        h.told(),
        ["chage bob -1".to_owned(), format!("nft {}", wall::NONE)]
    );
    assert!(h.ask("look", NOW).stands.is_empty());
    assert!(h.helper().list(NOW).unwrap().starts_with("nothing"));
}

#[test]
fn the_hub_is_found_in_its_url() {
    for (url, host) in [
        ("https://hub.example.com", Some(("hub.example.com", 443))),
        ("http://10.0.0.5", Some(("10.0.0.5", 80))),
        ("https://hub:7880/x?y", Some(("hub", 7880))),
        ("https://[2001:db8::1]:7880", Some(("2001:db8::1", 7880))),
        ("https://[2001:db8::1]", Some(("2001:db8::1", 443))),
        ("https://10.0.0.1@hub:1", Some(("hub", 1))),
        ("https://hub:no", None),
        ("hub", None),
    ] {
        let got = host_of(url);
        let got = got.as_ref().map(|(h, p)| (h.as_str(), *p));
        assert_eq!(got, host, "{url}");
    }
}
