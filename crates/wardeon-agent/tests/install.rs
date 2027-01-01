// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent on a Windows that had none: its installer, the service, an
//! update from the hub, one that does not work, and how it goes away again.
//!
//! `WARDEON_MADE` names a folder with installers of three versions and the key
//! that they believe, which `packaging/windows/test-programs.sh` and
//! `test-installers.sh` made, as well as this test. Only for a machine that is
//! thrown away afterwards:
//!
//! ```text
//! install.exe --ignored --nocapture
//! ```

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use wardeon_agent::respond::windows::Windows;
use wardeon_agent::respond::{Allowed, Ask, Helper, Kind, Rules, What};
use wardeon_update::testing::{Signer, release};
use wardeon_update::{Outcome, Report, arch, command};
use wardeon_windows::control::{Service, State};
use wardeon_windows::file::{self, Security};
use wardeon_windows::process::Process;
use wardeon_windows::{account, eventlog, firewall, registry};

use hub::{HostAction, Hub, KEY, Offer, Offers, TakeActionsRequest};
use ports::free_address;

mod hub;
#[path = "../../wardeon-hub/tests/ports/mod.rs"]
mod ports;

const AGENT: &str = "wardeon-agent";
/// The versions there are, that which does not work aside. There is only an
/// installer of the one in between.
const FIRST: &str = "0.0.1";
const BETWEEN: &str = "0.0.2";
const NEXT: &str = "0.0.3";
const BROKEN: &str = "0.0.4";
const LONG: Duration = Duration::from_secs(90);
/// What Windows Installer says when there is a later version already.
const REFUSED: i32 = 1603;

/// Where the agent is, and where its settings are.
fn program() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles").unwrap()).join(r"Wardeon\wardeon-agent.exe")
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap()).join("Wardeon")
}

/// Runs Windows Installer, and gives what it ended with.
fn installer(what: &str, package: &Path, more: &[String]) -> i32 {
    let log = std::env::temp_dir().join("wardeon-install.log");
    let _ = std::fs::remove_file(&log);
    let done = Command::new("msiexec")
        .args([what, &package.display().to_string(), "/qn", "/l*v"])
        .arg(&log)
        .args(more)
        .status()
        .unwrap();
    let code = done.code().unwrap();
    let text = std::fs::read(&log).unwrap_or_default();
    let letters: Vec<u16> = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    let text = if text.starts_with(&[0xff, 0xfe]) {
        String::from_utf16_lossy(&letters)
    } else {
        String::from_utf8_lossy(&text).into_owned()
    };
    println!("msiexec {what} {}: {code}", package.display());
    if code != 0 {
        println!("{text}");
    }
    // Wine knows of nothing that it should not say.
    if !eventlog::is_wine() {
        let telling: Vec<&str> = text.lines().filter(|l| l.contains(KEY)).collect();
        assert!(telling.is_empty(), "the key is in the log: {telling:?}");
    }
    code
}

struct Host {
    from: Receiver<(Instant, String)>,
    offers: Offers,
    signer: Signer,
    attempt: u64,
    /// When the last report was written.
    reported: i64,
}

impl Host {
    /// Waits for the hub to hear of an agent of `version` that can update
    /// itself.
    fn hears(&self, version: &str) {
        let who = format!("Bearer {KEY}, wardeon-agent/{version} (windows amd64 exe)");
        let began = Instant::now();
        while self.offers.lock().unwrap().heard != who {
            if began.elapsed() > LONG {
                let heard = self.offers.lock().unwrap().heard.clone();
                let log = std::fs::read_to_string(home().join("agent.log"));
                panic!("nothing from {version} but {heard:?}: {log:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        println!("{version} is there after {:?}", began.elapsed());
    }

    /// Forgets what was heard before.
    fn forget(&self) {
        while self.from.try_recv().is_ok() {}
        self.offers.lock().unwrap().heard.clear();
    }

    /// Has the hub offer `program` as `version`.
    fn offer(&mut self, version: &str, program: &Path) {
        let package = std::fs::read(program).unwrap();
        let text = release(version, &[(AGENT, arch(), &package)]).to_string();
        let signature = self.signer.sign(&text).into_bytes();
        self.attempt += 1;
        *self.offers.lock().unwrap() = Offer {
            attempt: self.attempt,
            version: version.to_owned(),
            signed: (text.into_bytes(), signature),
            package,
            ..Offer::default()
        };
        // The hub says so when it is sent something.
        self.tells(&format!("offer-{}", self.attempt));
    }

    /// Does something that each part of the agent is to tell of, and waits
    /// until the hub has heard of all of it.
    fn tells(&self, what: &str) {
        let name = format!("wardeon-{what}");
        let start = PathBuf::from(std::env::var("ProgramData").unwrap())
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        std::fs::create_dir_all(&start).unwrap();
        std::fs::write(start.join(format!("{name}.txt")), "").unwrap();
        let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        run("reg", &["add", key, "/v", &name, "/d", "cmd", "/f"]);
        let mut all = vec![format!("{name}.txt"), format!(r"Run\{name}")];
        if !eventlog::is_wine() {
            // In the Security log, which not everybody can read.
            run("net", &["user", &name, "Nobody-knows-7", "/add"]);
            all.push(format!("The account {name} was created"));
        }
        self.hears_all(all);
    }

    /// Waits until each of `all` is in something that the hub heard.
    fn hears_all(&self, mut all: Vec<String>) {
        let (began, mut others) = (Instant::now(), Vec::new());
        while !all.is_empty() {
            let left = LONG.saturating_sub(began.elapsed());
            let Ok((_, said)) = self.from.recv_timeout(left) else {
                let log = std::fs::read_to_string(home().join("agent.log"));
                panic!("not heard of: {all:?}, but of {others:#?}: {log:?}");
            };
            let count = all.len();
            all.retain(|one| !said.contains(one.as_str()));
            if all.len() < count {
                println!("after {:?}: {said}", began.elapsed());
            } else {
                others.push(said);
            }
        }
    }

    /// Waits until the hub has every part of what is on this host, and looks
    /// whether the service saw there what only it can see.
    fn has_all(&self) {
        let began = Instant::now();
        let parts = loop {
            let parts = self.offers.lock().unwrap().inventory.clone();
            if (1..=6).all(|part| parts.iter().any(|(p, _)| *p == part)) {
                break parts;
            }
            let came: Vec<u32> = parts.iter().map(|(p, _)| *p).collect();
            assert!(began.elapsed() < LONG, "only these came: {came:?}");
            std::thread::sleep(Duration::from_millis(200));
        };
        for (part, bytes) in &parts {
            println!("part {part} of the inventory: {} bytes", bytes.len());
        }
        println!("all of it after {:?}", began.elapsed());
        if eventlog::is_wine() {
            return;
        }
        // The numbers are those of the parts.
        for (part, what) in [
            (1, "Windows"),
            (2, "Ethernet"),
            (3, "Wardeon"),
            (3, "Cumulative Update"),
            (4, "svchost.exe ("),
            (5, r"C:\Windows\system32\svchost.exe -k"),
            (6, "Administrators"),
        ] {
            let has = |bytes: &[u8]| {
                let found = bytes.windows(what.len());
                found
                    .into_iter()
                    .any(|w| w.eq_ignore_ascii_case(what.as_bytes()))
            };
            let all = parts.iter().filter(|(p, _)| *p == part);
            assert!(all.into_iter().any(|(_, b)| has(b)), "no {what} in {part}");
        }
        let ask = "Get-Process wardeon-agent | Format-List CPU, WorkingSet64, \
                   PrivateMemorySize64, PeakWorkingSet64";
        let done = Command::new("powershell")
            .args(["-NoProfile", "-Command", ask])
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&done.stdout).trim());
    }

    /// Waits until the host says something of what was done there that
    /// `right` is true of.
    fn says(&self, what: &str, right: impl Fn(&TakeActionsRequest) -> bool) -> TakeActionsRequest {
        let began = Instant::now();
        loop {
            let said = self.offers.lock().unwrap().acts.clone();
            if let Some(said) = said.as_ref().filter(|s| right(s)) {
                println!("{what} after {:?}", began.elapsed());
                return said.clone();
            }
            let log = || std::fs::read_to_string(home().join("agent.log"));
            assert!(
                began.elapsed() < LONG,
                "{what}: {:?}: {:?}",
                said.map(|s| {
                    let stands: Vec<u64> = s.standing.iter().map(|s| s.id).collect();
                    let came = s.outcomes.into_iter().map(|o| (o.id, o.problem));
                    (s.able, stands, came.collect::<Vec<_>>())
                }),
                log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Has the host do something, and gives why it did not; empty if it did.
    fn acts(&self, a: HostAction) -> String {
        let id = a.id;
        self.offers.lock().unwrap().asks.begin.push(a);
        let came = |s: &TakeActionsRequest| s.outcomes.iter().any(|o| o.id == id);
        let said = self.says(&format!("the action {id} came to something"), came);
        let mut all = said.outcomes.into_iter();
        all.find(|o| o.id == id).unwrap().problem
    }

    /// Lets the hub act on this host, which it does.
    fn responds(&self) {
        run(
            &program().display().to_string(),
            &["setup", "WARDEON_AGENT_RESPOND=all"],
        );
        service().stop(LONG).unwrap();
        self.forget();
        starts();
        self.says("the host allows it all", |s| s.able == [1, 2, 3, 4]);

        // An address, in the middle of a connection.
        let far = far();
        let (mut open, mut other) = (begin(far).unwrap(), begin(far).unwrap());
        assert!(answers(&mut other), "{far} does not answer");
        let block = |id, ip: IpAddr| HostAction {
            id,
            kind: 1,
            target: ip.to_string(),
            seconds: 600,
            ..HostAction::default()
        };
        assert_eq!(self.acts(block(1, far.ip())), "");
        assert_ne!(firewall::count().unwrap(), 0);
        assert!(!answers(&mut open) && begin(far).is_err());
        self.offers.lock().unwrap().asks.end.push(1);
        self.says("the block is over", |s| s.standing.is_empty());
        assert_eq!(firewall::count().unwrap(), 0);
        assert!(answers(&mut begin(far).unwrap()));
        let why = self.acts(block(2, [127, 0, 0, 1].into()));
        assert!(why.contains("this host itself"), "{why}");

        // A process.
        let mut child = Command::new("ping")
            .args(["-t", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (started, _) = Process::open(child.id()).unwrap().times().unwrap();
        let mut stop = HostAction {
            id: 3,
            kind: 2,
            target: "PING.EXE".into(),
            pid: child.id(),
            started: started - 5_000_000_000,
            ..HostAction::default()
        };
        assert!(self.acts(stop.clone()).contains("ended already"));
        assert!(child.try_wait().unwrap().is_none());
        (stop.id, stop.started) = (4, started);
        assert_eq!(self.acts(stop), "");
        assert!(child.try_wait().unwrap().is_some());

        // The host, which the hub is on.
        let cut = HostAction {
            id: 5,
            kind: 4,
            seconds: 600,
            ..HostAction::default()
        };
        assert!(self.acts(cut).contains("the hub is on this host"));

        // An account. It stays so, as does a block, until the agent is gone.
        run("net", &["user", LOCKED, "Nobody-knows-7", "/add"]);
        let lock = HostAction {
            id: 6,
            kind: 3,
            target: format!(r"{}\{LOCKED}", std::env::var("COMPUTERNAME").unwrap()),
            seconds: 600,
            ..HostAction::default()
        };
        assert_eq!(self.acts(lock), "");
        assert!(is_locked());
        assert_eq!(self.acts(block(7, far.ip())), "");
        let list = Command::new(program()).args(["respond", "--list"]).output();
        let list = String::from_utf8(list.unwrap().stdout).unwrap();
        println!("{list}");
        assert!(list.contains(LOCKED) && list.contains(&far.ip().to_string()));
        // The kernel does not need the agent for it, and it goes on.
        service().stop(LONG).unwrap();
        assert!(begin(far).is_err());
        self.offers.lock().unwrap().acts = None;
        starts();
        self.says("the next one knows of both", |s| s.standing.len() == 2);
        assert!(begin(far).is_err());
    }

    /// Waits for what comes of an update.
    fn report(&mut self) -> Report {
        let (began, at) = (Instant::now(), command::report_of(AGENT));
        loop {
            if let Some(r) = Report::read(&at).filter(|r| r.at > self.reported) {
                println!("{r:?} after {:?}", began.elapsed());
                self.reported = r.at;
                return r;
            }
            assert!(began.elapsed() < LONG, "nobody says what came of it");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Waits until the hub is told why an update did not work.
    fn problem(&self) -> String {
        let began = Instant::now();
        loop {
            if let Some(why) = self.offers.lock().unwrap().problem.clone() {
                println!("{why:?} after {:?}", began.elapsed());
                return why;
            }
            assert!(began.elapsed() < LONG, "the hub is not told");
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// An account that is locked here.
const LOCKED: &str = "wardeon-locked";

fn is_locked() -> bool {
    let mut is = None;
    account::accounts(|a| {
        if a.name == LOCKED {
            is = Some(a.flags & account::DISABLED != 0);
        }
        true
    })
    .unwrap();
    is.unwrap()
}

/// A computer far away that answers, and the same one every time: its name
/// leads elsewhere a moment later.
fn far() -> SocketAddr {
    static FAR: OnceLock<SocketAddr> = OnceLock::new();
    *FAR.get_or_init(|| {
        let mut all = ("www.microsoft.com", 80).to_socket_addrs().unwrap();
        all.find(SocketAddr::is_ipv4).unwrap()
    })
}

fn begin(to: SocketAddr) -> std::io::Result<TcpStream> {
    let wait = Duration::from_secs(5);
    let stream = TcpStream::connect_timeout(&to, wait)?;
    stream.set_read_timeout(Some(wait))?;
    stream.set_write_timeout(Some(wait))?;
    Ok(stream)
}

/// Whether there is an answer to a question.
fn answers(to: &mut TcpStream) -> bool {
    let ask = b"HEAD / HTTP/1.1\r\nHost: www.microsoft.com\r\n\r\n";
    to.write_all(ask).is_ok() && to.read(&mut [0; 16]).is_ok_and(|n| n > 0)
}

/// Cuts this host off for a moment from all but one computer far away, as if
/// that were the hub.
fn cuts_itself_off() {
    let hub = far();
    let Some(other) = ("github.com", 443)
        .to_socket_addrs()
        .unwrap()
        .find(SocketAddr::is_ipv4)
    else {
        panic!("nobody else is there");
    };
    let dir = std::env::temp_dir().join("wardeon-cut");
    std::fs::create_dir_all(&dir).unwrap();
    let rules = Rules {
        allowed: Allowed {
            kinds: vec![Kind::Isolate],
            ..Allowed::default()
        },
        hub: format!("http://{hub}"),
    };
    /// Whatever goes wrong: nobody could reach this host otherwise.
    struct Undo(Helper<Windows>);
    impl Drop for Undo {
        fn drop(&mut self) {
            self.0.undo().unwrap();
        }
    }
    let it = Undo(Helper::new(Windows, &dir, rules));
    let (mut open, mut before) = (begin(hub).unwrap(), begin(other).unwrap());
    let ask = Ask::Do {
        id: 1,
        seconds: 60,
        what: What::Isolate,
    };
    let answer = it.0.answer(&ask, 1);
    // All of it is looked at before anything is said, for that may need the
    // network.
    let reached = (answers(&mut open), begin(hub).is_ok());
    let others = (begin(other).is_ok(), answers(&mut before));
    let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let own = begin(here.local_addr().unwrap()).is_ok();
    drop(it);
    let after = begin(other).is_ok();
    assert_eq!(answer.problem, None);
    assert_eq!(
        (reached, others, own, after),
        ((true, true), (false, false), true, true)
    );
    println!("cut off from all but {hub}, and back");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn run(program: &str, args: &[&str]) {
    let done = Command::new(program).args(args).output().unwrap();
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{program} {args:?}: {said}");
}

fn service() -> Service {
    Service::open(AGENT).unwrap().expect("there is no service")
}

/// Starts the service, or says what it says of why not.
fn starts() {
    let Err(e) = service().start(LONG) else {
        return;
    };
    let log = std::fs::read_to_string(home().join("agent.log")).unwrap_or_default();
    let last: Vec<&str> = log.lines().rev().take(20).collect();
    panic!("{e}; the last it said, backwards: {last:#?}");
}

/// The process the service runs as, once it does.
fn process() -> u32 {
    let (began, service) = (Instant::now(), service());
    loop {
        match service.state().unwrap() {
            State::Running(pid) => return pid,
            other => assert!(began.elapsed() < LONG, "{other:?}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The version in the list of programs that Windows shows.
fn listed() -> String {
    let product = registry::text(r"HKLM\SOFTWARE\Wardeon\Agent", "Product").unwrap();
    let list = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    registry::text(&format!(r"{list}\{product}"), "DisplayVersion").unwrap()
}

/// Waits until the agent's folder has what the installer puts there and no
/// more. A program that an update put aside is deleted once it has ended.
fn nothing_else_is_left() {
    let began = Instant::now();
    loop {
        let all = std::fs::read_dir(program().parent().unwrap()).unwrap();
        let names = all.map(|e| e.unwrap().file_name().into_string().unwrap());
        let mut all: Vec<String> = names.collect();
        all.sort();
        if all == ["LICENSE.txt", "wardeon-agent.exe"] {
            return;
        }
        assert!(began.elapsed() < LONG, "{all:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "installs the agent: only for a host that is thrown away"]
fn an_agent_is_installed_updated_and_removed() {
    let made = PathBuf::from(std::env::var("WARDEON_MADE").expect("WARDEON_MADE names no folder"));
    let of = |version: &str, kind: &str| {
        let name = format!("wardeon-agent_{version}_amd64.{kind}");
        made.join(version).join(name)
    };
    let addr = free_address();
    let (to, from) = channel();
    let offers = Offers::default();
    let _hub = Hub::offering(&addr, &to, &offers);
    let key = std::fs::read_to_string(made.join("key")).unwrap();
    let mut host = Host {
        from,
        offers,
        signer: Signer::of(&key),
        attempt: 0,
        reported: 0,
    };

    // With what the console shows, and nothing else.
    let settings = [
        format!("WARDEON_AGENT_HUB=http://{addr}"),
        "WARDEON_AGENT_NAME=web-01".to_owned(),
        format!("WARDEON_AGENT_KEY={KEY}"),
    ];
    assert_eq!(installer("/i", &of(FIRST, "msi"), &settings), 0);
    host.hears(FIRST);
    // It has to know what the files and the registry were like before.
    host.hears_all(vec!["files and folders".into(), "of the registry".into()]);
    host.has_all();
    assert_eq!(listed(), FIRST);
    assert_eq!(service().program().unwrap(), program());
    if !eventlog::is_wine() {
        // Without quotes, a `C:\Program.exe` would run in its place.
        let line = registry::text(
            r"HKLM\SYSTEM\CurrentControlSet\Services\wardeon-agent",
            "ImagePath",
        );
        assert!(line.as_ref().is_ok_and(|l| l.starts_with('"')), "{line:?}");
    }
    let mut rights = Security::default();
    for at in [home(), home().join("agent.env")] {
        file::facts_at(&at, &mut rights).unwrap();
        let text = rights.rights().unwrap().text;
        // Everybody, and everybody who signed in.
        let open = [";;;WD)", ";;;BU)", ";;;AU)"];
        // In Wine a file gets no rights from its folder.
        let closed = eventlog::is_wine() || !open.iter().any(|who| text.contains(who));
        assert!(closed, "{text}");
    }

    host.tells("installed");

    // It falls over.
    let first = process();
    run("taskkill", &["/F", "/PID", &first.to_string()]);
    host.forget();
    if eventlog::is_wine() {
        // Which starts nothing again.
        starts();
    }
    host.hears(FIRST);
    assert_ne!(process(), first);

    // A new version, from the hub.
    host.offer(NEXT, &of(NEXT, "exe"));
    host.hears(NEXT);
    let done = host.report();
    assert_eq!(done.outcome, Outcome::Done, "{done:?}");
    assert_eq!(listed(), NEXT);
    host.tells("updated");
    // Windows knows of the first only, but what is there is later than this.
    // Wine's agent does not say its version where an installer looks.
    if !eventlog::is_wine() {
        assert_eq!(installer("/i", &of(BETWEEN, "msi"), &[]), REFUSED);
        host.forget();
        host.hears(NEXT);
    }

    // Put back by hand.
    host.offers.lock().unwrap().attempt = 0;
    host.forget();
    let undone = Command::new(program()).args(["update", "--undo"]).output();
    let undone = undone.unwrap();
    println!("{}", String::from_utf8_lossy(&undone.stdout));
    assert!(undone.status.success(), "{undone:?}");
    host.hears(FIRST);
    assert_eq!(host.report().outcome, Outcome::Undone);
    assert_eq!(listed(), FIRST);

    // A program that is no service, and one that somebody else signed.
    let system = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
    host.offer(BROKEN, &system.join("hostname.exe"));
    let broken = host.report();
    assert_eq!(broken.outcome, Outcome::Undone, "{broken:?}");
    host.forget();
    host.hears(FIRST);
    assert!(!host.problem().is_empty(), "why it did not work");
    let ours = std::mem::replace(&mut host.signer, Signer::new(1));
    host.offer(NEXT, &of(NEXT, "exe"));
    assert!(host.problem().contains("not signed"));
    host.signer = ours;

    if !eventlog::is_wine() {
        cuts_itself_off();
        host.responds();
    }

    // By somebody with the next installer, who gives it no settings.
    host.forget();
    assert_eq!(installer("/i", &of(NEXT, "msi"), &[]), 0);
    host.hears(NEXT);
    assert_eq!(listed(), NEXT);
    assert_eq!(installer("/i", &of(FIRST, "msi"), &[]), REFUSED);
    host.forget();
    host.hears(NEXT);
    nothing_else_is_left();

    if !eventlog::is_wine() {
        // The next version goes on with what stands.
        assert!(is_locked() && begin(far()).is_err());
    }
    uninstall(&of(NEXT, "msi"));
    if !eventlog::is_wine() {
        assert!(!is_locked() && firewall::count().unwrap() == 0);
    }
    // Whoever installs it again goes on with these.
    assert!(home().join("agent.env").exists());
    host.forget();
    assert_eq!(installer("/i", &of(FIRST, "msi"), &[]), 0);
    host.hears(FIRST);
    // The installer of a version that an update has put there already.
    host.offer(NEXT, &of(NEXT, "exe"));
    host.hears(NEXT);
    assert_eq!(host.report().outcome, Outcome::Done);
    assert_eq!(installer("/i", &of(NEXT, "msi"), &[]), 0);
    host.forget();
    host.hears(NEXT);
    assert_eq!(listed(), NEXT);
    nothing_else_is_left();
    uninstall(&of(NEXT, "msi"));
}

/// Removes what `package` installed, and looks whether it is gone.
fn uninstall(package: &Path) {
    assert_eq!(installer("/x", package, &[]), 0);
    // Windows keeps one for as long as somebody has it open.
    let began = Instant::now();
    while Service::open(AGENT).unwrap().is_some() {
        assert!(began.elapsed() < LONG, "the service is still there");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!program().parent().unwrap().exists());
    if !eventlog::is_wine() {
        assert!(registry::text(r"HKLM\SOFTWARE\Wardeon\Agent", "Product").is_err());
    }
}
