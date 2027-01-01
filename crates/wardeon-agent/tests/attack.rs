// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Does to a real Windows what attackers do, and checks that the rules find
//! it in what the agent sends: that Windows writes these events as the rules
//! take it that it does, and that the agent reads them so.
//!
//! It adds accounts, services and tasks, turns the firewall off and clears a
//! log, so it is only for a machine that is thrown away afterwards:
//!
//! ```text
//! cargo test -p wardeon-agent --test attack -- --ignored --nocapture
//! ```

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use wardeon_core::{Event, ecs};
use wardeon_detect::builtin;
use wardeon_detect::correlate::EventRef;
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::{Memory, Ruleset};

use hub::{Hub, KEY};
use ports::free_address;

mod hub;
#[path = "../../wardeon-hub/tests/ports/mod.rs"]
mod ports;

/// The longest for a rule to find what was done. The registry of people is
/// looked at every 10 s.
const LONG: Duration = Duration::from_secs(60);

const RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const OPTIONS: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const DIGEST: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
const AUDIT: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit";
const SCRIPTS: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";

/// The rules, and what they found so far.
struct Watch {
    from: Receiver<Event>,
    rules: Ruleset,
    memory: Memory,
    scratch: Scratch,
    /// What was found since the last step, and in which event.
    found: BTreeMap<String, String>,
    /// What was to be found and was not.
    missed: Vec<String>,
    all: Vec<String>,
}

impl Watch {
    fn new(from: Receiver<Event>) -> Watch {
        let rules = Ruleset::load(&builtin::sources().collect::<Vec<_>>());
        Watch {
            memory: rules.memory(),
            from,
            rules,
            scratch: Scratch::new(),
            found: BTreeMap::new(),
            missed: Vec::new(),
            all: Vec::new(),
        }
    }

    /// Takes in the next event, if one comes within `wait`.
    fn next(&mut self, wait: Duration) -> Option<Event> {
        let e = self.from.recv_timeout(wait).ok()?;
        self.all.push(format!("{}: {}", e.source(), e.message()));
        let at = EventRef {
            time: e.time_unix_nanos(),
            id: self.all.len() as u64,
        };
        let hits = self.rules.matches(&e, &mut self.scratch).to_vec();
        for r in hits {
            self.rules.follow(r, &e, at, &mut self.memory, |m| {
                let title = self.rules.info(m.rule).map(|i| i.title.clone());
                let event = self.all.last().cloned().unwrap_or_default();
                self.found.extend(title.map(|t| (t, event)));
            });
        }
        Some(e)
    }

    /// Waits until each of `rules` has found something.
    fn expect(&mut self, what: &str, rules: &[&str]) {
        let began = Instant::now();
        let all = |w: &Watch| rules.iter().all(|r| w.found.contains_key(*r));
        while !all(self) && began.elapsed() < LONG {
            self.next(Duration::from_millis(200));
        }
        println!("{what}, after {:?}:", began.elapsed());
        for rule in rules {
            if let Some(event) = self.found.get(*rule) {
                println!("  {rule}: {event}");
            } else {
                println!("  {rule}: NOT FOUND");
                self.missed.push((*rule).to_owned());
            }
        }
        for (rule, event) in &self.found {
            if !rules.contains(&rule.as_str()) {
                println!("  also {rule}: {event}");
            }
        }
        self.found.clear();
    }
}

/// Runs a command, and says what it said if it did not work.
fn run(program: &str, args: &[&str]) {
    let done = Command::new(program).args(args).output().unwrap();
    if !done.status.success() {
        let said = [done.stdout, done.stderr].concat();
        println!("{program} {args:?}: {}", String::from_utf8_lossy(&said));
    }
}

fn set(key: &str, name: &str, kind: &str, data: &str) {
    run(
        "reg",
        &["add", key, "/v", name, "/t", kind, "/d", data, "/f"],
    );
}

fn start(dir: &Path, addr: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_wardeon-agent"))
        .env("WARDEON_AGENT_HUB", format!("http://{addr}"))
        .env("WARDEON_AGENT_KEY", KEY)
        .env("WARDEON_AGENT_NAME", "web-01")
        .env("WARDEON_AGENT_STATE", dir.join("positions"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
#[ignore = "changes the host: only for one that is thrown away"]
fn what_is_done_to_this_host_is_found() {
    // What an administrator turns on to have more written down.
    for part in [
        "0CCE922B-69AE-11D9-BED3-505054503030", // programs started
        "0CCE9215-69AE-11D9-BED3-505054503030", // sign-ins
        "0CCE9227-69AE-11D9-BED3-505054503030", // tasks
    ] {
        let part = format!("/subcategory:{{{part}}}");
        run(
            "auditpol",
            &["/set", &part, "/success:enable", "/failure:enable"],
        );
    }
    set(
        AUDIT,
        "ProcessCreationIncludeCmdLine_Enabled",
        "REG_DWORD",
        "1",
    );
    set(SCRIPTS, "EnableScriptBlockLogging", "REG_DWORD", "1");

    let dir = std::env::temp_dir().join("wardeon-attack");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let addr = free_address();
    let (to, from) = channel();
    let _hub = Hub::watching(&addr, &to);
    let mut agent = start(&dir, &addr);
    let mut w = Watch::new(from);
    // It has to know what the files and the registry were like before.
    let (began, mut known) = (Instant::now(), 0);
    while known < 2 {
        assert!(
            began.elapsed() < LONG,
            "the agent did not begin: {:?}",
            w.all
        );
        if let Some(e) = w.next(Duration::from_millis(200))
            && e.field(ecs::EVENT_ACTION) == Some("baseline")
        {
            known += 1;
        }
    }
    println!("the agent knows the host after {:?}", began.elapsed());

    run("net", &["user", "wd_eve", "Wd-9f!x22-Qz", "/add"]);
    w.expect("an account", &["Account created on Windows"]);
    run("net", &["localgroup", "Administrators", "wd_eve", "/add"]);
    w.expect(
        "an administrator",
        &["Windows account given administrator rights"],
    );
    run(
        "net",
        &["localgroup", "Remote Desktop Users", "wd_eve", "/add"],
    );
    w.expect(
        "remote desktop",
        &["Windows account may now sign in from elsewhere"],
    );
    run("net", &["user", "Guest", "/active:yes"]);
    run("net", &["user", "Guest", "/active:no"]);
    w.expect("the guest", &["Guest account turned on"]);

    run(
        "sc.exe",
        &["create", "wd_svc", "binPath=", "cmd.exe /c echo 1"],
    );
    w.expect(
        "a service",
        &[
            "Service installed on Windows",
            "Service that runs a command",
            "Service of Windows set to run a command",
        ],
    );
    run(
        "sc.exe",
        &["config", "wd_svc", "binPath=", r"C:\Windows\wd.exe"],
    );
    w.expect(
        "its program",
        &["Service of Windows runs another program than before"],
    );
    let task = ["/create", "/tn", "wd_task", "/sc", "daily", "/f"];
    let program = ["/tr", r"C:\Users\Public\wd.exe"];
    run("schtasks", &[&task[..], &program[..]].concat());
    w.expect(
        "a task",
        &[
            "Something runs on a schedule that did not before",
            "Scheduled task that runs a command",
        ],
    );

    set(RUN, "wd", "REG_SZ", r"C:\Users\Public\wd.exe");
    w.expect(
        "a start at sign-in",
        &["Something starts at sign-in that did not before"],
    );
    set(
        &format!(r"{OPTIONS}\wd.exe"),
        "Debugger",
        "REG_SZ",
        "cmd.exe",
    );
    w.expect(
        "a debugger",
        &["Windows starts something else than it is asked to"],
    );
    set(DIGEST, "UseLogonCredential", "REG_DWORD", "1");
    w.expect(
        "readable passwords",
        &["A protection of passwords in Windows turned off"],
    );
    let open = r"HKCU\Software\Classes\ms-settings\shell\open\command";
    run("reg", &["add", open, "/ve", "/d", "cmd.exe", "/f"]);
    w.expect(
        "a way around consent",
        &["A way around the consent of an administrator"],
    );
    run(
        "netsh",
        &["advfirewall", "set", "publicprofile", "state", "off"],
    );
    run(
        "netsh",
        &["advfirewall", "set", "publicprofile", "state", "on"],
    );
    run(
        "netsh",
        &["advfirewall", "set", "privateprofile", "state", "off"],
    );
    w.expect("the firewall", &["Firewall of Windows turned off"]);

    let hosts = r"C:\Windows\System32\drivers\etc\hosts";
    let mut text = std::fs::read(hosts).unwrap();
    text.extend(b"\r\n203.0.113.7 update.example.com\r\n");
    std::fs::write(hosts, text).unwrap();
    w.expect("the hosts file", &["Where names lead on this host changed"]);

    for n in 0..12 {
        let user = format!("/user:wd_nobody{n}");
        let share = Command::new("net")
            .args(["use", r"\\127.0.0.1\IPC$", "wrong", &user])
            .output();
        assert!(!share.unwrap().status.success());
    }
    w.expect(
        "guessed passwords",
        &[
            "Windows passwords being guessed",
            "One address trying many Windows accounts",
        ],
    );

    run("cmd", &["/c", "echo vssadmin delete shadows /all /quiet"]);
    w.expect("deleted copies", &["Ways to undo damage removed"]);
    // "exit 0", and something to make it long enough.
    let hidden = "ZQB4AGkAdAAgADAAOwAgACMAIABhAGEAYQBhAGEAYQBhAGEA";
    run("powershell", &["-NoProfile", "-EncodedCommand", hidden]);
    w.expect(
        "a hidden command",
        &["PowerShell with a command that cannot be read"],
    );
    run(
        "powershell",
        &["-NoProfile", "-Command", "'Find-LocalAdminAccess'"],
    );
    w.expect("a known tool", &["Attack tool run in PowerShell"]);
    for program in ["whoami", "hostname", "ipconfig", "tasklist", "arp", "klist"] {
        run(program, if program == "arp" { &["-a"] } else { &[] });
    }
    run("net", &["user"]);
    w.expect(
        "questions",
        &["Someone is looking around on a Windows host"],
    );

    // Signing out: nothing here needs it.
    let part = "/subcategory:{0CCE9216-69AE-11D9-BED3-505054503030}";
    run("auditpol", &["/set", part, "/success:enable"]);
    run("auditpol", &["/set", part, "/success:disable"]);
    w.expect(
        "less written down",
        &["Windows writes less down than it did"],
    );
    run("wevtutil", &["cl", "Application"]);
    w.expect("a cleared log", &["Windows event log cleared"]);

    agent.kill().unwrap();
    agent.wait().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    if !w.missed.is_empty() {
        for line in &w.all {
            println!("{line}");
        }
    }
    assert!(w.missed.is_empty(), "not found: {:#?}", w.missed);
}
