// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent as a process of its own, shipping to a hub that only takes
//! note: how soon a line arrives, what waiting costs, and that none is lost.

#![cfg(any(target_os = "linux", windows))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::env::consts::OS;
#[cfg(target_os = "linux")]
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread::sleep;
use std::time::{Duration, Instant};

use kinetio_http::tls::ServerConfig;

use hub::{Hub, KEY, LONG};
use ports::free_address;

mod hub;
#[path = "../../wardeon-hub/tests/ports/mod.rs"]
mod ports;

/// How long a log file has to be there for the agent to see it, and how often
/// a test then makes another. On Windows it looks for one every 2 s.
const SEEN: Duration = Duration::from_millis(if cfg!(windows) { 2500 } else { 50 });
const ROTATIONS: usize = if cfg!(windows) { 2 } else { 5 };

/// What the hub says of an agent with nothing to send: who it is.
fn beat(name: &str) -> String {
    let (version, arch) = (wardeon_core::VERSION, wardeon_update::arch());
    format!("(nothing from {name}, Bearer {KEY}, wardeon-agent/{version} ({OS} {arch}))")
}

/// Certificates made for tests and trusted nowhere.
fn fixture(name: &str) -> String {
    let at = env!("CARGO_MANIFEST_DIR");
    format!("{at}/../wardeon-hub/tests/tls/{name}")
}

/// An agent that follows `app.log` in a folder of its own.
struct Agent {
    child: Child,
    dir: PathBuf,
    url: String,
    /// Whether it checks `etc` and the `.ssh` in each folder of `home`, both
    /// in its own folder.
    checks: bool,
    /// What it checks in the registry, where it checks files.
    registry: String,
}

fn spawn(dir: &Path, url: &str, checks: bool, registry: &str) -> Child {
    let paths = format!("{0}/etc,{0}/home/*/.ssh", dir.display());
    let mut agent = Command::new(env!("CARGO_BIN_EXE_wardeon-agent"));
    // A group of its own can be asked to stop, and nobody else then is.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut agent, 0x200);
    agent
        // Where it would look for settings.
        .env("ProgramData", dir)
        .env("WARDEON_AGENT_HUB", url)
        .env("WARDEON_AGENT_CA", fixture("ca.pem"))
        .env("WARDEON_AGENT_NAME", "web-01")
        .env("WARDEON_AGENT_KEY", KEY)
        .env("WARDEON_AGENT_FILES", dir.join("app.log"))
        .env("WARDEON_AGENT_JOURNALD", "off")
        // Not there in most tests, and then waited for.
        .env("WARDEON_AGENT_AUDIT", audit_log(dir))
        .env("WARDEON_AGENT_EVENT_LOGS", "")
        // Nor is this.
        .env("WARDEON_AGENT_CONTAINER_LOGS", "c-*")
        .env("WARDEON_AGENT_CONTAINER_FOLDER", dir.join("containers"))
        .env("WARDEON_AGENT_INTEGRITY", if checks { "on" } else { "off" })
        .env("WARDEON_AGENT_INTEGRITY_PATHS", paths)
        .env("WARDEON_AGENT_REGISTRY_PATHS", registry)
        // The file may be there before the agent looks.
        .env("WARDEON_AGENT_START", "beginning")
        .env("WARDEON_AGENT_STATE", dir.join("positions"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Where an agent in `dir` looks for what Linux's audit writes.
fn audit_log(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        return "off".into();
    }
    dir.join("audit.log")
}

impl Agent {
    fn start(name: &str, addr: &str) -> Agent {
        Agent::with(name, &format!("http://{addr}"))
    }

    fn with(name: &str, url: &str) -> Agent {
        let dir = folder(name);
        Agent {
            child: spawn(&dir, url, false, ""),
            dir,
            url: url.to_owned(),
            checks: false,
            registry: String::new(),
        }
    }

    /// One that checks files, of which there are two and two folders.
    fn checking(name: &str, addr: &str) -> Agent {
        Agent::checking_with(name, addr, String::new())
    }

    fn checking_with(name: &str, addr: &str, registry: String) -> Agent {
        let (dir, url) = (folder(name), format!("http://{addr}"));
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::create_dir_all(dir.join("home/eve/.ssh")).unwrap();
        std::fs::write(dir.join("etc/passwd"), "root\n").unwrap();
        std::fs::write(dir.join("home/eve/.ssh/authorized_keys"), "").unwrap();
        Agent {
            child: spawn(&dir, &url, true, &registry),
            dir,
            url,
            checks: true,
            registry,
        }
    }

    /// Ends it as systemd does, or Ctrl+C. Says how long that took.
    fn stop(&mut self) -> Duration {
        let pid = self.child.id();
        let asked = Instant::now();
        #[cfg(unix)]
        {
            let pid = pid.to_string();
            let kill = Command::new("kill").args(["-TERM", &pid]).status();
            assert!(kill.unwrap().success());
        }
        #[cfg(windows)]
        {
            if wardeon_windows::eventlog::is_wine() {
                // It does not pass that on. The agent has saved by then what
                // it would at its end.
                sleep(Duration::from_millis(1500));
                self.crash();
                return Duration::ZERO;
            }
            wardeon_windows::console::ask_to_stop(pid).unwrap();
        }
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(asked.elapsed() < LONG, "it did not stop");
            sleep(Duration::from_millis(5));
        };
        assert!(status.success(), "{status}");
        asked.elapsed()
    }

    /// Ends it as a crash would.
    fn crash(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    fn start_again(&mut self) {
        self.child = spawn(&self.dir, &self.url, self.checks, &self.registry);
    }

    fn log(&self) -> PathBuf {
        self.dir.join("app.log")
    }

    /// Checks that it has nothing to do. On Windows it does not sleep: it
    /// asks a log file that it keeps open how long it is.
    #[cfg(windows)]
    fn rests(&self) {
        let it = wardeon_windows::process::Process::open(self.child.id()).unwrap();
        let busy = || it.times().unwrap().1;
        // The other tests keep it busy: there is more to hear of than on Linux.
        let rests = (0..12).any(|_| {
            let before = busy();
            sleep(Duration::from_secs(3));
            let more = busy() - before;
            println!("busy for {more:?}");
            // Windows counts in steps of 15.6 ms.
            more < Duration::from_millis(32)
        });
        assert!(rests, "it works with nothing to do");
    }

    /// Checks that it sleeps. It is on the lookout in the folder that all
    /// tests are in, so one that starts or ends wakes it: then it has
    /// another go.
    #[cfg(target_os = "linux")]
    fn rests(&self) {
        let sleeps = (0..6).any(|_| {
            let before = self.cost();
            sleep(Duration::from_secs(3));
            let after = self.cost();
            let (wakes, ticks) = (woken(&before.0, &after.0), after.1 - before.1);
            println!("{wakes:?} wakes, {ticks} ticks");
            wakes.is_some_and(|w| w <= 8) && ticks <= 1
        });
        assert!(sleeps, "it wakes or works with nothing to do");
    }

    #[cfg(target_os = "linux")]
    /// How often each of its threads has woken, and the CPU it has used, in
    /// 10 ms ticks.
    fn cost(&self) -> (BTreeMap<OsString, u64>, u64) {
        let read = |f: &str| std::fs::read_to_string(format!("/proc/{}/{f}", self.child.id()));
        let mut wakes = BTreeMap::new();
        for t in std::fs::read_dir(format!("/proc/{}/task", self.child.id())).unwrap() {
            let t = t.unwrap();
            // It may end between being listed and being looked at.
            let Ok(status) = std::fs::read_to_string(t.path().join("status")) else {
                continue;
            };
            let line = status
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"));
            wakes.insert(t.file_name(), line.unwrap().trim().parse().unwrap());
        }
        let stat = read("stat").unwrap();
        let after_name = stat.rsplit(") ").next().unwrap();
        let ticks = after_name.split(' ').skip(11).take(2);
        (wakes, ticks.map(|t| t.parse::<u64>().unwrap()).sum())
    }
}

/// How often threads have woken from one look at them to the next. `None` if one
/// has ended since: how often that did is gone with it, and it was not resting.
#[cfg(target_os = "linux")]
fn woken(before: &BTreeMap<OsString, u64>, after: &BTreeMap<OsString, u64>) -> Option<u64> {
    let stayed = before.keys().all(|t| after.contains_key(t));
    let since = |(t, n): (&OsString, &u64)| n - before.get(t).unwrap_or(&0);
    stayed.then(|| after.iter().map(since).sum())
}

#[cfg(target_os = "linux")]
#[test]
fn a_thread_that_ends_does_not_look_like_rest() {
    let of = |all: &[(&str, u64)]| all.iter().map(|(t, n)| ((*t).into(), *n)).collect();
    let before = of(&[("1", 10), ("2", 500)]);
    assert_eq!(woken(&before, &of(&[("1", 12)])), None);
    assert_eq!(woken(&before, &of(&[("1", 12), ("2", 500)])), Some(2));
    assert_eq!(
        woken(&before, &of(&[("1", 10), ("2", 501), ("3", 4)])),
        Some(5)
    );
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// An empty one. Not in the system's folder for such: an agent watches the
/// folders above what it checks, and there other programs would wake it.
fn folder(name: &str) -> PathBuf {
    let all = std::path::absolute(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let dir = all.join(format!("wardeon-ship-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn append(path: &Path, line: &str) {
    let f = OpenOptions::new().create(true).append(true).open(path);
    f.unwrap()
        .write_all(format!("{line}\n").as_bytes())
        .unwrap();
}

/// The next line the hub got, and when. That the agent said it is there is
/// not one.
fn line(from: &Receiver<(Instant, String)>, wait: Duration) -> Option<(Instant, String)> {
    let got = || from.recv_timeout(wait).ok();
    std::iter::from_fn(got).find(|(_, l)| *l != beat("web-01"))
}

/// The next `n` lines the hub got.
fn lines(from: &Receiver<(Instant, String)>, n: usize) -> Vec<String> {
    let line = |_| line(from, LONG).expect("a line did not arrive").1;
    (0..n).map(line).collect()
}

#[test]
fn an_agent_says_who_it_is_before_it_has_anything_to_send() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::start("beat", &addr);
    let (_, first) = got.recv_timeout(LONG).unwrap();
    assert_eq!(first, beat("web-01"));
    append(&agent.log(), "line");
    let (_, second) = got.recv_timeout(LONG).unwrap();
    assert_eq!(second, "line");
}

#[test]
fn over_tls_an_agent_ships_to_the_hub_it_was_told_to_trust_and_to_no_other() {
    let addr = free_address();
    let (to, got) = channel();
    let read = |n| std::fs::read_to_string(fixture(n)).unwrap();
    let tls = ServerConfig::from_pem(&read("hub.pem"), &read("hub.key"))
        .and_then(|c| c.alpn(&[b"h2"]))
        .unwrap();
    let _hub = Hub::with(&addr, &to, Some(tls));
    let port = addr.rsplit(':').next().unwrap();
    let agent = Agent::with("tls", &format!("https://localhost:{port}"));
    append(&agent.log(), "over tls");
    assert_eq!(lines(&got, 1), ["over tls"]);
    drop(agent);
    while got.try_recv().is_ok() {}
    // The certificate is of localhost and 127.0.0.1, not of this name for
    // the same address.
    let agent = Agent::with("other", &format!("https://127.0.0.2:{port}"));
    append(&agent.log(), "not for you");
    let any = got.recv_timeout(Duration::from_secs(2));
    assert!(any.is_err(), "{any:?}");
}

#[test]
fn a_quiet_agent_sleeps_and_still_ships_a_line_at_once() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::start("quiet", &addr);
    append(&agent.log(), "first");
    assert_eq!(lines(&got, 1), ["first"]);

    sleep(Duration::from_millis(200));
    agent.rests();

    let mut delays: Vec<_> = (0..20u64)
        .map(|i| {
            sleep(Duration::from_millis(40 + i * 7));
            let written = Instant::now();
            append(&agent.log(), "line");
            let (at, line) = line(&got, LONG).unwrap();
            assert_eq!(line, "line");
            at - written
        })
        .collect();
    delays.sort_unstable();
    println!("a line took {:?}, {:?} at worst", delays[10], delays[19]);
    // Looking every 100 ms would make it about 50 ms.
    let soon = if cfg!(windows) { 120 } else { 15 };
    assert!(delays[10] < Duration::from_millis(soon), "{delays:?}");
}

#[test]
fn no_line_is_lost_or_sent_twice_while_the_file_rotates_and_the_hub_is_away() {
    let addr = free_address();
    let (to, got) = channel();
    let hub = Hub::start(&addr, &to);
    let agent = Agent::start("lossless", &addr);
    let log = agent.log();
    append(&log, "start");
    assert_eq!(lines(&got, 1), ["start"]);
    let mut sent = 0;
    let mut write = |n: usize| {
        for _ in 0..n {
            append(&log, &format!("line {sent}"));
            sent += 1;
        }
    };
    // Written line by line, and moved away while more are on their way.
    for i in 0..ROTATIONS {
        write(200);
        std::fs::rename(&log, agent.dir.join(format!("app.log.{i}"))).unwrap();
        write(200);
        sleep(SEEN);
    }
    drop(hub);
    write(500);
    sleep(Duration::from_millis(300));
    write(500);
    let _hub = Hub::start(&addr, &to);
    write(10);
    let want: Vec<_> = (0..sent).map(|i| format!("line {i}")).collect();
    assert_eq!(lines(&got, sent), want);
    let more = line(&got, Duration::from_millis(300));
    assert!(more.is_none(), "sent twice: {more:?}");
}

/// Makes the container `n` as Docker does. Gives its log.
fn container(dir: &Path, n: u32) -> PathBuf {
    let id = format!("{n:064x}");
    let at = dir.join("containers").join(&id);
    std::fs::create_dir_all(&at).unwrap();
    let config = format!(r#"{{"Name":"/c-{n}","Config":{{"Image":"i"}}}}"#);
    std::fs::write(at.join("config.v2.json"), config).unwrap();
    at.join(format!("{id}-json.log"))
}

/// Has a container write `line`.
fn write_in(log: &Path, line: &str) {
    let time = "2027-01-02T07:30:00.5Z";
    append(
        log,
        &format!(r#"{{"log":"{line}\n","stream":"stdout","time":"{time}"}}"#),
    );
}

#[test]
fn what_containers_write_is_sent_once_while_they_come_and_go() {
    let addr = free_address();
    let (to, from) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::start("containers", &addr);
    let first = container(&agent.dir, 1);
    write_in(&first, "one");
    assert_eq!(lines(&from, 1), ["one"]);
    write_in(&first, "two");
    assert_eq!(lines(&from, 1), ["two"]);
    // The last thing a container writes is the one worth reading.
    write_in(&first, "its last words");
    std::fs::remove_dir_all(first.parent().unwrap()).unwrap();
    // The next has the place of the one before it, and nothing else of it.
    for n in 2..5 {
        let log = container(&agent.dir, n);
        write_in(&log, &format!("first of {n}"));
        let want = match n {
            2 => vec!["its last words".to_owned(), "first of 2".to_owned()],
            _ => vec![format!("first of {n}")],
        };
        assert_eq!(lines(&from, want.len()), want);
        if n < 4 {
            std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
            // It looks every 2 s, and lets go one look later.
            sleep(Duration::from_millis(4500));
        }
    }
    agent.stop();
    let saved = std::fs::read_to_string(agent.dir.join("positions")).unwrap();
    assert_eq!(saved.matches("-json.log").count(), 1, "{saved}");
    let last = agent.dir.join("containers").join(format!("{:064x}", 4));
    let last = last.join(format!("{:064x}-json.log", 4));
    write_in(&last, "while nobody read");
    agent.start_again();
    assert_eq!(lines(&from, 1), ["while nobody read"]);
}

#[test]
fn a_crash_and_a_rotation_together_skip_no_line() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::start("crash", &addr);
    let log = agent.log();
    let mut sent = 0;
    let mut write = |n: usize| {
        for _ in 0..n {
            append(&log, &format!("line {sent}"));
            sent += 1;
        }
    };
    write(100);
    let mut all = lines(&got, 100);
    // Time for a save, and then lines whose positions are not saved.
    sleep(Duration::from_millis(1300));
    write(100);
    all.extend(lines(&got, 50));
    agent.crash();
    write(100);
    std::fs::rename(&log, agent.dir.join("app.log.1")).unwrap();
    write(100);
    agent.start_again();
    let last = format!("line {}", sent - 1);
    while all.last() != Some(&last) {
        all.extend(lines(&got, 1));
    }
    for i in 0..sent {
        assert!(all.contains(&format!("line {i}")), "line {i} was skipped");
    }
    // Only what was sent after the last save comes twice.
    assert!(all.len() <= sent + 100, "{} for {sent}", all.len());
}

#[cfg(unix)]
#[test]
fn the_audit_is_told_event_by_event_and_a_crash_cuts_none_in_half() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::start("audit", &addr);
    let log = audit_log(&agent.dir);
    let record = |n: u32, kind: &str, rest: &str| {
        let line = format!("type={kind} msg=audit(1798852887.405:{n}): {rest}");
        append(&log, &line);
    };
    let call = "arch=c000003e syscall=59 success=yes pid=7 auid=1000 uid=0 comm=\"id\" \
                exe=\"/usr/bin/id\"\u{1d}SYSCALL=execve AUID=\"eve\" UID=\"root\"";
    // One that says where it ends, and one that only falls silent.
    record(1, "SYSCALL", call);
    record(1, "EXECVE", "argc=2 a0=\"id\" a1=\"-u\"");
    record(1, "PROCTITLE", "proctitle=6964");
    assert_eq!(lines(&got, 1), ["eve as root ran id -u"]);
    record(2, "SYSCALL", call);
    record(2, "EXECVE", "argc=2 a0=\"id\" a1=\"-g\"");
    assert_eq!(lines(&got, 1), ["eve as root ran id -g"]);
    // And soon, not when it next looks at every file.
    let mut delays: Vec<_> = (10..15)
        .map(|n| {
            record(n, "SYSCALL", call);
            let written = Instant::now();
            line(&got, LONG).expect("nothing was told").0 - written
        })
        .collect();
    delays.sort_unstable();
    assert!(delays[2] < Duration::from_millis(900), "{delays:?}");

    // Positions are saved while one is half told, and then it crashes.
    record(3, "SYSCALL", call);
    for i in 0..30 {
        append(&agent.log(), &format!("line {i}"));
        record(3, "PATH", "item=0 name=\"/usr/bin/id\" nametype=NORMAL");
        sleep(Duration::from_millis(50));
    }
    agent.crash();
    record(3, "EXECVE", "argc=2 a0=\"id\" a1=\"-n\"");
    record(3, "PROCTITLE", "proctitle=6964");
    agent.start_again();
    loop {
        let line = lines(&got, 1).remove(0);
        if line == "eve as root ran id -n" {
            break;
        }
        // What was told after the last save may come again, whole.
        let again = [
            "eve as root ran id -u",
            "eve as root ran id -g",
            "eve as root called execve from /usr/bin/id",
        ];
        let whole = line.starts_with("line ") || again.contains(&&*line);
        assert!(whole, "cut in half: {line}");
    }

    // Told to stop, it sends what there is.
    record(4, "SYSCALL", call);
    sleep(Duration::from_millis(60));
    agent.stop();
    let last = lines(&got, 1).remove(0);
    assert!(last.starts_with("eve as root"), "{last}");
}

#[test]
fn a_stop_signal_ends_a_quiet_agent_at_once() {
    // Wine ends one thread of the program and never asks the program.
    #[cfg(windows)]
    if wardeon_windows::eventlog::is_wine() {
        return;
    }
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::start("stop", &addr);
    File::create(agent.log()).unwrap();
    append(&agent.log(), "ready");
    assert_eq!(lines(&got, 1), ["ready"]);
    sleep(Duration::from_millis(100));
    let took = agent.stop();
    assert!(took < Duration::from_millis(500), "took {took:?} to stop");
}

#[test]
fn a_setting_that_cannot_be_used_is_named() {
    let dir = folder("wrong");
    for (key, ca, names) in [
        ("", "ca.pem", "WARDEON_AGENT_KEY"),
        (KEY, "none.pem", "none.pem"),
    ] {
        let wrong = Command::new(env!("CARGO_BIN_EXE_wardeon-agent"))
            .env("ProgramData", &dir)
            .env("WARDEON_AGENT_HUB", format!("https://{}", free_address()))
            .env("WARDEON_AGENT_KEY", key)
            .env("WARDEON_AGENT_CA", fixture(ca))
            .env("WARDEON_AGENT_STATE", "off")
            .output()
            .unwrap();
        // Not to be started again with.
        assert_eq!(wrong.status.code(), Some(78), "{names}");
        let said = String::from_utf8(wrong.stderr).unwrap();
        assert!(said.contains(names), "{said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the installer does, and what Windows then runs.
#[cfg(windows)]
#[test]
fn an_agent_that_was_set_up_needs_nothing_else() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let dir = folder("setup");
    append(&dir.join("app log"), "line");
    let agent = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_wardeon-agent"));
        c.env("ProgramData", &dir);
        c
    };
    let setup = agent()
        .arg("setup")
        .arg(format!("WARDEON_AGENT_HUB=http://{addr}"))
        .arg(format!("WARDEON_AGENT_KEY={KEY}"))
        .arg("WARDEON_AGENT_NAME=web-01")
        .arg("WARDEON_AGENT_START=beginning")
        .arg("WARDEON_AGENT_INTEGRITY=off")
        .arg("WARDEON_AGENT_EVENT_LOGS=")
        .arg(format!(
            "WARDEON_AGENT_FILES={}",
            dir.join("app log").display()
        ))
        .status();
    assert!(setup.unwrap().success());
    let mut child = agent().stderr(Stdio::null()).spawn().unwrap();
    let sent = std::panic::catch_unwind(|| lines(&got, 1));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(sent.unwrap(), ["line"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Writes `text` to the log of Windows that every program may write to.
#[cfg(windows)]
fn write_event(text: &str) {
    let made = Command::new("eventcreate")
        .args(["/L", "APPLICATION", "/SO", "wardeon-test"])
        .args(["/T", "WARNING", "/ID", "77", "/D", text])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

/// Also those that are written while the agent is not there, before it has
/// seen any of that log.
#[cfg(windows)]
#[test]
fn events_of_windows_are_sent_once_and_none_is_missed() {
    if wardeon_windows::eventlog::is_wine() {
        return;
    }
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let dir = folder("events");
    let start = || {
        let mut agent = Command::new(env!("CARGO_BIN_EXE_wardeon-agent"));
        agent
            .env("ProgramData", &dir)
            .env("WARDEON_AGENT_HUB", format!("http://{addr}"))
            .env("WARDEON_AGENT_KEY", KEY)
            .env("WARDEON_AGENT_NAME", "web-01")
            .env("WARDEON_AGENT_INTEGRITY", "off")
            .env("WARDEON_AGENT_STATE", dir.join("positions"))
            .env("WARDEON_AGENT_EVENT_LOGS", "Application,Contoso/None")
            .stderr(Stdio::null());
        agent.spawn().unwrap()
    };
    let id = std::process::id();
    // Others write to this log too.
    let next = || loop {
        let (at, text) = line(&got, LONG).expect("an event did not arrive");
        if text.contains(&format!("of {id}")) {
            return (at, text);
        }
    };
    write_event(&format!("before of {id}"));
    let mut agent = start();
    assert_eq!(got.recv_timeout(LONG).unwrap().1, beat("web-01"));
    // It notes where the logs end before it says that it is there, or soon
    // after: then nothing has been read yet.
    let started = Instant::now();
    while !dir.join("positions").exists() {
        assert!(started.elapsed() < LONG, "it did not note where it is");
        sleep(Duration::from_millis(10));
    }
    agent.kill().unwrap();
    agent.wait().unwrap();
    write_event(&format!("while it was away of {id}"));
    let mut agent = start();
    assert_eq!(next().1, format!("while it was away of {id}"));
    write_event(&format!("now of {id}"));
    let written = Instant::now();
    let (heard, text) = next();
    assert_eq!(text, format!("now of {id}"));
    // `eventcreate` takes a moment to end after it has written.
    let took = heard.saturating_duration_since(written);
    assert!(took < Duration::from_millis(500), "took {took:?}");
    agent.kill().unwrap();
    agent.wait().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The hub may be away when a host starts, so systemd is not made to wait
/// for it.
#[cfg(target_os = "linux")]
#[test]
fn systemd_hears_when_the_agent_is_up() {
    let dir = std::env::temp_dir().join(format!("wardeon-ready-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let on = std::os::unix::net::UnixDatagram::bind(dir.join("notify")).unwrap();
    on.set_read_timeout(Some(LONG)).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_wardeon-agent"))
        .env("WARDEON_AGENT_HUB", format!("https://{}", free_address()))
        .env("WARDEON_AGENT_KEY", KEY)
        .env("WARDEON_AGENT_CA", fixture("ca.pem"))
        .env("WARDEON_AGENT_JOURNALD", "off")
        .env("WARDEON_AGENT_STATE", "off")
        .env("NOTIFY_SOCKET", dir.join("notify"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut buf = [0; 64];
    let heard = on.recv(&mut buf).map(|n| buf.get(..n));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(heard.unwrap(), Some(&b"READY=1"[..]));
}

/// The next change the agent told of, with its own folder left out, and when.
fn change(
    agent: &Agent,
    from: &Receiver<(Instant, String)>,
    wait: Duration,
) -> Option<(Instant, String)> {
    let dir = agent.dir.join("").display().to_string();
    line(from, wait).map(|(at, l)| (at, l.replace(&dir, "").replace('\\', "/")))
}

#[test]
fn a_change_to_a_file_is_told_soon_and_once() {
    let addr = free_address();
    let (to, got) = channel();
    let hub = Hub::start(&addr, &to);
    let mut agent = Agent::checking("integrity", &addr);
    let dir = agent.dir.clone();
    let at = |p: &str| dir.join(p);
    let (passwd, new) = (at("etc/passwd"), at("etc/passwd.new"));
    let next = |a: &Agent| change(a, &got, LONG).expect("a change was not told").1;
    let none = |a: &Agent| {
        let more = change(a, &got, Duration::from_millis(1500));
        assert!(more.is_none(), "{more:?}");
    };
    let began = "Began to check 4 files and folders, in etc, home/*/.ssh";
    assert_eq!(next(&agent), began);

    // As an editor does it: it is one change, and nothing about the other.
    std::fs::write(&new, "root\neve\n").unwrap();
    // Under Wine not while the agent reads the one before.
    let replaced = (0..100).any(|_| {
        sleep(Duration::from_millis(5));
        std::fs::rename(&new, &passwd).is_ok()
    });
    assert!(replaced);
    let written = Instant::now();
    let (heard, what) = change(&agent, &got, LONG).unwrap();
    let told = "etc/passwd was changed: its content, from 5 to 9 bytes";
    assert_eq!(what, told);
    let took = heard - written;
    assert!(took < Duration::from_secs(2), "took {took:?}");
    none(&agent);
    // Nobody writes to a file to do this to it.
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        std::fs::set_permissions(&passwd, mode).unwrap();
        let told = next(&agent);
        let mode = "etc/passwd was changed: its mode";
        assert!(
            told.starts_with(mode) && told.ends_with(" to 0600"),
            "{told}"
        );
    }
    #[cfg(windows)]
    {
        let rights = "D:P(A;;FA;;;WD)";
        wardeon_windows::file::set_rights(&passwd, rights).unwrap();
        let told = next(&agent);
        let who = "etc/passwd was changed: who may do what with it";
        assert!(told.starts_with(who), "{told}");
    }

    // Somebody new, whose folder was not there to be watched.
    std::fs::create_dir_all(at("home/bob/.ssh")).unwrap();
    std::fs::write(at("home/bob/.ssh/authorized_keys"), "key").unwrap();
    assert_eq!(next(&agent), "home/bob/.ssh was created");
    let keys = "home/bob/.ssh/authorized_keys was created";
    assert_eq!(next(&agent), keys);

    let took = agent.stop();
    assert!(took < Duration::from_millis(500), "took {took:?} to stop");
    std::fs::remove_file(at("home/bob/.ssh/authorized_keys")).unwrap();
    agent.start_again();
    // While it was not there, and only that.
    let gone = "home/bob/.ssh/authorized_keys was deleted";
    assert_eq!(next(&agent), gone);
    none(&agent);

    // The hub was away, and so was the agent before the hub came back.
    drop(hub);
    std::fs::write(&passwd, "").unwrap();
    sleep(Duration::from_secs(1));
    agent.crash();
    let _hub = Hub::start(&addr, &to);
    agent.start_again();
    let told = "etc/passwd was changed: its content, from 9 to 0 bytes";
    assert_eq!(next(&agent), told);
    none(&agent);

    agent.rests();
}

/// Reading all the programs of a host for the first time takes minutes, and
/// whoever changes a file does not wait for that.
#[test]
fn a_change_is_told_while_there_is_much_to_read() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::checking("much", &addr);
    let large = agent.dir.join("etc/large");
    agent.crash();
    // At 25 MiB a second.
    File::create(&large).unwrap().set_len(100 << 20).unwrap();
    let times = std::fs::metadata(&large).unwrap().modified().unwrap();
    let _ = std::fs::remove_file(agent.dir.join("baseline"));
    let started = Instant::now();
    agent.start_again();
    let next = |a: &Agent| change(a, &got, LONG).expect("a change was not told").1;
    while next(&agent) != "Began to check 5 files and folders, in etc, home/*/.ssh" {}
    std::fs::write(agent.dir.join("etc/passwd"), "x").unwrap();
    assert!(next(&agent).starts_with("etc/passwd was changed"));
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "took {took:?}");
    let took = agent.stop();
    assert!(took < Duration::from_millis(500), "took {took:?} to stop");

    // Read to its end, it is known by more than its size and times.
    agent.start_again();
    let asked = Instant::now();
    let is_read = || {
        let known = std::fs::read_to_string(agent.dir.join("baseline")).unwrap_or_default();
        let line = known.lines().rfind(|l| l.ends_with("large"));
        line.is_some_and(|l| l.split(' ').nth(8).is_some_and(|hash| !hash.is_empty()))
    };
    while !is_read() {
        assert!(asked.elapsed() < LONG, "it was not read");
        sleep(Duration::from_millis(100));
    }
    agent.rests();
    let file = File::options().write(true).open(&large).unwrap();
    std::io::Write::write_all(&mut &file, b"x").unwrap();
    file.set_modified(times).unwrap();
    drop(file);
    assert!(next(&agent).starts_with("etc/large was changed: its content"));
}

/// A watch is of a folder and not of its name.
#[test]
fn what_takes_the_place_of_a_folder_is_watched_as_it_was() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::checking("place", &addr);
    assert!(lines(&got, 1)[0].starts_with("Began"));
    let ssh = agent.dir.join("home/eve/.ssh");
    let next = || change(&agent, &got, LONG).expect("a change was not told").1;
    let keys = "home/eve/.ssh/authorized_keys";
    std::fs::rename(&ssh, agent.dir.join("home/eve/before")).unwrap();
    let gone = [
        "home/eve/.ssh was deleted",
        &format!("{keys} was deleted")[..],
    ]
    .map(String::from);
    let mut told = [next(), next()];
    told.sort_unstable();
    assert_eq!(told, gone);
    std::fs::create_dir(&ssh).unwrap();
    assert_eq!(next(), "home/eve/.ssh was created");
    std::fs::write(ssh.join("authorized_keys"), "key").unwrap();
    assert_eq!(next(), format!("{keys} was created"));
    // Nobody hears of the one before by the name it had.
    std::fs::write(agent.dir.join("home/eve/before/authorized_keys"), "key").unwrap();
    std::fs::write(ssh.join("config"), "x").unwrap();
    assert_eq!(next(), "home/eve/.ssh/config was created");
}

#[test]
fn many_changes_at_once_are_told_at_once() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::checking("many", &addr);
    assert!(lines(&got, 1)[0].starts_with("Began"));
    let mut want: Vec<_> = (0..900)
        .map(|i| {
            std::fs::write(agent.dir.join(format!("etc/{i}")), "").unwrap();
            format!("etc/{i} was created")
        })
        .collect();
    let written = Instant::now();
    let mut told: Vec<_> = (0..want.len())
        .map(|_| change(&agent, &got, LONG).unwrap().1)
        .collect();
    let took = written.elapsed();
    want.sort_unstable();
    told.sort_unstable();
    assert_eq!(told, want);
    assert!(took < Duration::from_secs(3), "took {took:?}");
}

/// A stop waits for what the hub took to be saved, and that does not wait
/// for a file that never rests to do so.
#[test]
fn a_file_that_never_rests_does_not_hold_up_a_stop() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let mut agent = Agent::checking("restless", &addr);
    assert!(lines(&got, 1)[0].starts_with("Began"));
    let (stop, stopped) = channel::<()>();
    let file = agent.dir.join("etc/passwd");
    let writer = std::thread::spawn(move || {
        for n in 0.. {
            std::fs::write(&file, format!("{n}\n")).unwrap();
            if stopped.recv_timeout(Duration::from_micros(100)).is_ok() {
                return;
            }
        }
    });
    for _ in 0..3 {
        assert!(change(&agent, &got, LONG).is_some());
    }
    // Not at the end of a pause, when it would be saved anyway.
    sleep(Duration::from_millis(100));
    let took = agent.stop();
    stop.send(()).unwrap();
    writer.join().unwrap();
    assert!(took < Duration::from_millis(250), "took {took:?} to stop");
}

/// The kernel keeps so many changes for a watcher and drops the rest, and a
/// user can make as many as they like in a folder of their own.
#[test]
fn a_user_cannot_drown_out_a_change_to_the_host() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let agent = Agent::checking("drown", &addr);
    assert!(lines(&got, 1)[0].starts_with("Began"));
    let (stop, stopped) = channel::<()>();
    let noise = [agent.dir.join("home/eve/.ssh"), agent.dir.join("home/eve")];
    let eve = std::thread::spawn(move || {
        let mut n = 0u64;
        while stopped.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
            let file = noise[usize::from(n % 2 == 1)].join(format!("noise{}", n % 4000));
            if File::create(&file).is_ok() && !n.is_multiple_of(3) {
                let _ = std::fs::remove_file(&file);
            }
            n += 1;
        }
        n
    });
    sleep(Duration::from_secs(2));
    for i in 0..5 {
        std::fs::write(agent.dir.join("etc/passwd"), "x".repeat(10 + i)).unwrap();
        let written = Instant::now();
        let heard = loop {
            let (at, what) = change(&agent, &got, LONG).unwrap();
            if what.starts_with("etc/passwd was changed") {
                break at;
            }
        };
        let took = heard - written;
        assert!(took < Duration::from_secs(3), "took {took:?}");
    }
    stop.send(()).unwrap();
    let made = eve.join().unwrap();
    // Or this shows nothing.
    let many = if cfg!(windows) { 4_000 } else { 40_000 };
    assert!(made > many, "only {made} changes");
}

/// Runs `reg` of Windows, as somebody would who changes something.
#[cfg(windows)]
fn reg(args: &[&str]) {
    let done = Command::new("reg").args(args).output().unwrap();
    assert!(done.status.success(), "{args:?}: {done:?}");
}

/// Keys of a test, gone at its end.
#[cfg(windows)]
struct Keys([String; 2]);

#[cfg(windows)]
impl Drop for Keys {
    fn drop(&mut self) {
        for key in &self.0 {
            let _ = Command::new("reg").args(["delete", key, "/f"]).output();
        }
    }
}

#[cfg(windows)]
#[test]
fn a_change_to_the_registry_is_told_soon_and_once() {
    let addr = free_address();
    let (to, got) = channel();
    let _hub = Hub::start(&addr, &to);
    let name = format!("wardeon-test-{}", std::process::id());
    let keys = Keys([
        format!(r"HKLM\SOFTWARE\{name}"),
        format!(r"HKCU\Software\{name}"),
    ]);
    let at = &*keys.0[0];
    let (run, deep, off) = (
        format!(r"{at}\Run"),
        format!(r"{at}\a\b"),
        format!(r"{at}\Off"),
    );
    let add = |key: &str, name: &str, kind: &str, data: &str| {
        reg(&["add", key, "/v", name, "/t", kind, "/d", data, "/f"]);
    };
    add(&run, "one", "REG_SZ", "1");
    let paths = format!(r"{run},{at}\a\**,{off}:Switch,HKU\*\Software\{name}");
    let mut agent = Agent::checking_with("registry", &addr, paths);
    let mut began = lines(&got, 2);
    began.sort_unstable();
    assert_eq!(
        began[0],
        "Began to check 1 value of the registry, in 4 places"
    );

    let soon = |what: &str| {
        let changed = Instant::now();
        let (heard, told) = line(&got, LONG).expect("a change was not told");
        assert_eq!(told, what);
        let took = heard - changed;
        assert!(took < Duration::from_secs(2), "took {took:?}");
    };
    let none = || {
        let more = line(&got, Duration::from_millis(1500));
        assert!(more.is_none(), "{more:?}");
    };
    add(&run, "two", "REG_SZ", "evil.exe");
    soon(&format!(r"{run}\two was created: evil.exe"));
    none();
    // In keys that were not there.
    add(&deep, "three", "REG_DWORD", "3");
    soon(&format!(r"{deep}\three was created: DWORD (0x00000003)"));
    add(&off, "Other", "REG_DWORD", "1");
    add(&off, "Switch", "REG_DWORD", "1");
    soon(&format!(r"{off}\Switch was created: DWORD (0x00000001)"));
    add(&off, "Switch", "REG_DWORD", "0");
    soon(&format!(
        r"{off}\Switch was changed, from DWORD (0x00000001) to DWORD (0x00000000)"
    ));
    // With the key that they are in, which is then another.
    reg(&["delete", &off, "/f"]);
    soon(&format!(
        r"{off}\Switch was deleted; it was DWORD (0x00000000)"
    ));
    add(&off, "Switch", "REG_DWORD", "2");
    soon(&format!(r"{off}\Switch was created: DWORD (0x00000002)"));
    none();

    // What is somebody's is not listened to.
    add(&keys.0[1], "mine", "REG_SZ", "4");
    let (_, told) = line(&got, LONG).expect("a change was not told");
    assert!(
        told.starts_with(r"HKU\S-1-5-21-") && told.ends_with(r"\mine was created: 4"),
        "{told}"
    );

    agent.stop();
    reg(&["delete", &run, "/v", "one", "/f"]);
    agent.start_again();
    soon(&format!(r"{run}\one was deleted; it was 1"));
    none();
    agent.rests();
}
