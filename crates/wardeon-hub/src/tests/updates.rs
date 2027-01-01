// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Updates as an administrator and an agent see them. The test stands in for
//! where releases are published and for the service that installs them.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader};
use std::net::TcpListener;
use std::sync::Mutex;

use wardeon_update::testing::{Signer, release};
use wardeon_update::{File, Keys, Outcome, RELEASE, Report, SIGNATURE, Signed, Version, arch};

use super::*;
use crate::update::{AGENT, HUB, Updates};

const UPDATES: &str = "/wardeon.v1.UpdateService/GetUpdates";
const CHECK: &str = "/wardeon.v1.UpdateService/CheckForUpdates";
const INSTALL: &str = "/wardeon.v1.UpdateService/InstallUpdate";
const AGENTS_GO: &str = "/wardeon.v1.UpdateService/UpdateAgents";
const AGENTS_STOP: &str = "/wardeon.v1.UpdateService/StopUpdatingAgents";
const OFFER: &str = "/wardeon.v1.PackageService/GetOffer";
const READ: &str = "/wardeon.v1.PackageService/ReadPackage";

const LONG: Duration = Duration::from_secs(20);

type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// A server of files, which sends on to another path as GitHub does.
pub(super) struct Shop {
    pub(super) addr: String,
    files: Files,
}

impl Shop {
    pub(super) fn open() -> Shop {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = door.local_addr().unwrap().to_string();
        let files = Files::default();
        let shelf = Arc::clone(&files);
        // Ends with the tests.
        std::thread::spawn(move || {
            for c in door.incoming().flatten() {
                let _ = serve(c, &shelf);
            }
        });
        Shop { addr, files }
    }

    pub(super) fn put(&self, name: &str, bytes: &[u8]) {
        let path = format!("/real/{name}");
        self.files.lock().unwrap().insert(path, bytes.to_vec());
    }

    /// Publishes `version` for this host, signed by `signer`.
    fn publish(&self, version: &str, signer: &Signer) {
        let packages = [(HUB, b"the hub".as_slice()), (AGENT, &package())];
        let of = packages.map(|(part, bytes)| (part, arch(), bytes));
        let mut release = release(version, &of);
        for (name, bytes) in windows(version) {
            release.files.push(File::of(&name, bytes));
            self.put(&name, bytes);
        }
        let text = release.to_string();
        self.put(RELEASE, text.as_bytes());
        self.put(SIGNATURE, signer.sign(&text).as_bytes());
        for (part, bytes) in packages {
            self.put(&file(part, version), bytes);
        }
    }
}

fn serve(mut c: TcpStream, files: &Files) -> std::io::Result<()> {
    c.set_read_timeout(Some(LONG))?;
    let mut from = BufReader::new(c.try_clone()?);
    let mut line = String::new();
    from.read_line(&mut line)?;
    let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
    while line.trim() != "" {
        line.clear();
        from.read_line(&mut line)?;
    }
    let found = files.lock().unwrap().get(&path).cloned();
    let (status, body) = match (found, path.strip_prefix("/latest/")) {
        (Some(body), _) => ("200 OK".to_owned(), body),
        (None, Some(name)) => (format!("302 Found\r\nlocation: /real/{name}"), Vec::new()),
        _ => ("404 Not Found".to_owned(), Vec::new()),
    };
    let size = body.len();
    write!(
        c,
        "HTTP/1.1 {status}\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n"
    )?;
    c.write_all(&body)
}

fn file(part: &str, version: &str) -> String {
    format!("{part}_{version}_{}.deb", arch())
}

/// The headers of the agent `name` of `version`.
fn agent(name: &str, version: &str) -> String {
    let client = format!("user-agent: wardeon-agent/{version} (linux amd64 deb)\r\n");
    bearer(name) + &client
}

/// What there is of `version` for Windows: the agent's program, and what
/// installs it.
fn windows(version: &str) -> [(String, &'static [u8]); 2] {
    let name = |ending| format!("{AGENT}_{version}_amd64.{ending}");
    [(name("exe"), b"program"), (name("msi"), b"installer")]
}

/// More than fits one answer.
fn package() -> Vec<u8> {
    (0..600_001_u32)
        .map(|n| u8::try_from(n % 251).unwrap())
        .collect()
}

/// A hub that finds releases in `shop`, and leaves them for a service that
/// is the test.
fn hub(dir: &Dir, shop: &Shop, mode: &'static str) -> Running {
    let data = dir.path().display();
    let (from, to) = (
        format!("http://{}/latest/", shop.addr),
        format!("{data}/update"),
    );
    let report = format!("{data}/report");
    Running::with(dir, |n| match n {
        "WARDEON_HUB_UPDATES" => Some(mode.to_owned()),
        "WARDEON_HUB_UPDATES_FROM" => Some(from.clone()),
        "WARDEON_UPDATE_DIR" => Some(to.clone()),
        "WARDEON_UPDATE_REPORT" => Some(report.clone()),
        _ => None,
    })
}

/// What the service says once it is done.
fn report(dir: &Dir, outcome: Outcome, why: &str) {
    let r = Report {
        outcome,
        from: Version::parse("0.0.1"),
        to: Version::parse("9.0.0"),
        at: state::now(),
        why: why.into(),
    };
    r.write(&dir.path().join("report")).unwrap();
}

impl Running {
    fn updates(&self) -> pb::GetUpdatesResponse {
        self.call(UPDATES, b"").unwrap()
    }

    /// Waits until the hub's updates are as `is` says.
    fn until(&self, is: impl Fn(&pb::GetUpdatesResponse) -> bool) -> pb::GetUpdatesResponse {
        let deadline = Instant::now() + LONG;
        loop {
            let u = self.updates();
            if is(&u) {
                return u;
            }
            assert!(Instant::now() < deadline, "{u:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn until_idle(&self) -> pb::GetUpdatesResponse {
        self.until(|u| u.stage == pb::UpdateStage::Idle)
    }

    fn check(&self) -> pb::GetUpdatesResponse {
        self.call::<pb::CheckForUpdatesResponse>(CHECK, b"")
            .unwrap();
        self.until(|u| u.stage != pb::UpdateStage::Checking)
    }

    fn install(&self, version: &str, agents: bool) -> Result<pb::InstallUpdateResponse, String> {
        let version = version.to_owned();
        let req = pb::InstallUpdateRequest { version, agents };
        self.call(INSTALL, &req.encode_to_vec())
    }

    /// Waits for events with `action` and gives what they say.
    fn told(&self, action: &str, n: usize) -> Vec<String> {
        let deadline = Instant::now() + LONG;
        loop {
            let all: Vec<_> = self.deeds(action).into_iter().map(|(m, _)| m).collect();
            if all.len() >= n || Instant::now() > deadline {
                return all;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn titles(&self) -> Vec<String> {
        self.alerts().into_iter().map(|a| a.title).collect()
    }

    /// The agent `name` calls as `version`. Says whether it is to update.
    fn calls(&self, name: &str, version: &str) -> bool {
        let mut b = Batch::new();
        b.clear(name);
        let res = self.post_as(&agent(name, version), PUSH, "proto", &b.encode_to_vec());
        answer::<pb::PushResponse>(&res).unwrap().update
    }

    fn offer(&self, name: &str, attempt: u64, problem: &str) -> pb::GetOfferResponse {
        let req = pb::GetOfferRequest {
            sender: name.to_owned(),
            attempt,
            problem: problem.to_owned(),
        };
        self.call_as(&agent(name, "0.0.0"), OFFER, &req).unwrap()
    }

    fn part(&self, name: &str, file: &str, offset: usize) -> Result<Vec<u8>, String> {
        self.part_as(name, name, file, offset)
    }

    /// The agent `who` reads in the name of `name`.
    fn part_as(&self, who: &str, name: &str, file: &str, offset: usize) -> Result<Vec<u8>, String> {
        let req = pb::ReadPackageRequest {
            sender: name.to_owned(),
            name: file.to_owned(),
            offset: offset as u64,
        };
        // Over gRPC, as an agent does.
        let key = format!("Bearer {}", key(who));
        kinetio::block_on(async {
            let channel = Channel::lazy(&format!("http://{}", self.addr), None)
                .with_metadata("authorization", &key)
                .unwrap();
            let res = channel.unary::<_, pb::ReadPackageResponse>(READ, &req);
            res.await.map(|r| r.data)
        })
        .map_err(|s| format!("{:?}", s.code()))
    }
}

#[test]
fn a_release_is_told_of_once_and_left_for_the_service_when_asked() {
    let (dir, shop, signer) = (Dir::new(), Shop::open(), Signer::new(1));
    let hub = hub(&dir, &shop, "tell");
    let u = hub.updates();
    assert_eq!((u.version.as_str(), u.cannot.as_str()), ("0.0.1", ""));
    assert_eq!(u.mode, pb::UpdateMode::Tell);
    assert!(u.checked_unix_nanos == 0 && u.latest.is_empty() && u.last.is_none());

    let u = hub.check();
    assert!(u.problem.contains("is there a release yet?"), "{u:?}");
    shop.publish("0.0.1", &signer);
    let u = hub.check();
    assert_eq!((u.latest.as_str(), u.newer), ("0.0.1", false));
    assert!(u.problem.is_empty() && u.checked_unix_nanos > 0);
    assert!(hub.install("0.0.1", false).is_err(), "it has that");

    shop.publish("9.0.0", &signer);
    for _ in 0..2 {
        let u = hub.check();
        assert_eq!((u.latest.as_str(), u.newer), ("9.0.0", true));
        assert_eq!(u.stage, pb::UpdateStage::Idle);
    }
    let told = hub.told("update-available", 1);
    assert_eq!(told, ["Wardeon 9.0.0 is out, and this hub is 0.0.1"]);
    assert_eq!(hub.titles(), ["A new version of Wardeon is out"]);

    let e = hub.install("8.0.0", false).unwrap_err();
    assert!(e.contains("failed_precondition"), "{e}");
    assert!(!dir.path().join("update").exists());
    hub.install("9.0.0", false).unwrap();
    hub.until(|u| u.stage == pb::UpdateStage::Installing);
    let left = dir.path().join("update");
    let signed = Signed::read(&left, &signer.keys()).unwrap();
    assert_eq!(signed.release.version.to_string(), "9.0.0");
    assert_eq!(
        std::fs::read(left.join(file(HUB, "9.0.0"))).unwrap(),
        b"the hub"
    );
    assert!(left.join("ask").exists());
    let asked = hub.deeds("update-asked");
    let who = asked.first().map(|(m, _)| m.as_str()).unwrap();
    assert!(
        who.starts_with("gembit has the hub updated to 9.0.0"),
        "{who}"
    );
    // The hub that comes next reads there whether the agents follow.
    let kept = std::fs::read_to_string(dir.path().join("updates")).unwrap();
    assert!(!kept.contains("agents "), "{kept}");
    assert!(hub.install("9.0.0", false).is_err(), "it is at it");
    assert!(hub.call::<pb::CheckForUpdatesResponse>(CHECK, b"").is_err());
}

#[test]
fn the_hub_that_starts_tells_what_came_of_the_update_even_if_it_is_said_later() {
    let (dir, shop) = (Dir::new(), Shop::open());
    shop.publish("9.0.0", &Signer::new(1));
    let first = hub(&dir, &shop, "tell");
    first.check();
    first.install("9.0.0", false).unwrap();
    first.until(|u| u.stage == pb::UpdateStage::Installing);
    assert!(first.stop(LONG));

    // It has to stay up before the service calls it a success.
    let next = hub(&dir, &shop, "tell");
    assert_eq!(next.updates().stage, pb::UpdateStage::Installing);
    report(&dir, Outcome::Done, "");
    let u = next.until_idle();
    let last = u.last.unwrap();
    assert_eq!(
        (last.outcome, last.to.as_str()),
        (pb::UpdateOutcome::Done, "9.0.0")
    );
    assert_eq!(u.problem, "");
    let told = ["The hub was updated from 0.0.1 to 9.0.0"];
    assert_eq!(next.told("hub-updated", 1), told);
    assert!(next.stop(LONG));

    // Not again.
    let last = hub(&dir, &shop, "tell");
    assert_eq!(last.updates().stage, pb::UpdateStage::Idle);
    last.check();
    assert_eq!(last.told("hub-updated", 1), told);
}

#[test]
fn what_was_not_signed_or_was_changed_is_refused_and_raises_an_alert() {
    let (dir, shop, good) = (Dir::new(), Shop::open(), Signer::new(1));
    let hub = hub(&dir, &shop, "install");
    shop.publish("9.0.0", &Signer::new(2));
    for _ in 0..2 {
        let u = hub.check();
        assert!(u.problem.contains("not signed"), "{u:?}");
        assert!(u.latest.is_empty() && u.stage == pb::UpdateStage::Idle);
    }

    // The right release, with another package.
    shop.publish("9.0.0", &good);
    shop.put(&file(HUB, "9.0.0"), b"the bug");
    hub.check();
    let u = hub.until_idle();
    assert!(u.problem.contains("was changed"), "{u:?}");
    assert!(!dir.path().join("update/ask").exists());
    let told = hub.told("release-refused", 2);
    assert_eq!(told.len(), 2, "{told:?}");
    let title = "Release that is not Wardeon's was refused";
    assert!(hub.titles().iter().any(|t| t == title));
}

#[test]
fn a_hub_that_installs_alone_does_not_try_again_what_did_not_work() {
    let (dir, shop) = (Dir::new(), Shop::open());
    shop.publish("9.0.0", &Signer::new(1));
    let hub = hub(&dir, &shop, "install");
    hub.check();
    hub.until(|u| u.stage == pb::UpdateStage::Installing);
    let kept = std::fs::read_to_string(dir.path().join("updates")).unwrap();
    assert!(kept.contains("agents 9.0.0 "), "{kept}");
    let ask = dir.path().join("update/ask");
    std::fs::remove_file(&ask).unwrap();
    assert_eq!(hub.titles(), [""; 0], "nobody has to do anything");
    report(&dir, Outcome::Undone, "it did not stay up");
    let u = hub.until_idle();
    assert_eq!(u.problem, "it did not stay up");
    assert_eq!(u.last.map(|l| l.outcome), Some(pb::UpdateOutcome::Undone));
    let told = hub.told("update-undone", 1);
    let text = "The update of the hub to 9.0.0 was undone, and it is 0.0.1 again: it did not \
                stay up";
    assert_eq!(told, [text]);
    hub.check();
    hub.until_idle();
    assert!(!ask.exists(), "it tried again");
    // An administrator may.
    hub.install("9.0.0", false).unwrap();
    hub.until(|u| u.stage == pb::UpdateStage::Installing);
    assert!(ask.exists());
    // What the service said of the first is not about this one. The hub looks
    // each second.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(hub.updates().stage, pb::UpdateStage::Installing);
    report(&dir, Outcome::Done, "");
    assert_eq!(hub.until_idle().problem, "");
}

#[test]
fn agents_follow_one_after_another_and_no_further_when_one_fails() {
    let (dir, shop, signer) = (Dir::new(), Shop::open(), Signer::new(1));
    shop.publish("0.0.1", &signer);
    let first = hub(&dir, &shop, "tell");
    assert!(!first.calls("web-01", "0.0.0"), "nobody asked for it");
    let name = file(AGENT, "0.0.1");
    assert_eq!(first.offer("web-01", 0, "").attempt, 0);

    first
        .call::<pb::UpdateAgentsResponse>(AGENTS_GO, b"")
        .unwrap();
    let going = |u: &pb::GetUpdatesResponse| u.agents.as_ref().is_some_and(|a| a.going);
    let u = first.until(going);
    assert_eq!(u.agents.map(|a| (a.older, a.under_way)), Some((1, 0)));
    assert!(first.calls("web-01", "0.0.0"));
    assert!(!first.calls("web-02", "0.0.0"), "one goes first");
    assert!(first.stop(LONG));

    // A hub that starts again goes on, with the packages it has.
    shop.files.lock().unwrap().clear();
    let hub = hub(&dir, &shop, "tell");
    hub.until(going);
    assert!(hub.calls("web-01", "0.0.0"));
    let offer = hub.offer("web-01", 0, "");
    let signed = Signed::new(offer.release, offer.signature, &signer.keys()).unwrap();
    assert_eq!(signed.release.version.to_string(), "0.0.1");
    let mut got = Vec::new();
    loop {
        let part = hub.part("web-01", &name, got.len()).unwrap();
        if part.is_empty() {
            break;
        }
        assert!(part.len() <= 256 * 1024, "{}", part.len());
        got.extend(part);
    }
    assert!(got == package());
    // For those that are asked, and of what is for them.
    assert_eq!(hub.offer("web-02", 0, "").attempt, 0);
    assert!(
        hub.part("web-02", &name, 0)
            .unwrap_err()
            .contains("NotFound")
    );
    // Nor in the name of another: it could say that one failed.
    let e = hub.part_as("web-02", "web-01", &name, 0).unwrap_err();
    assert!(e.contains("PermissionDenied"), "{e}");
    let posing = pb::GetOfferRequest {
        sender: "web-01".to_owned(),
        ..pb::GetOfferRequest::default()
    };
    let e = hub.call_as::<pb::GetOfferResponse>(&agent("web-02", "0.0.0"), OFFER, &posing);
    assert!(e.unwrap_err().contains("permission_denied"));
    for odd in [&file(HUB, "0.0.1"), "../accounts", "wardeon-agent/../x", ""] {
        let e = hub.part("web-01", odd, 0).unwrap_err();
        assert!(e.contains("NotFound"), "{odd}: {e}");
    }

    assert!(!hub.calls("web-01", "0.0.1"));
    let told = hub.told("agent-updated", 1);
    assert_eq!(told, ["The agent web-01 was updated from 0.0.0 to 0.0.1"]);
    assert!(hub.calls("web-02", "0.0.0"));
    let attempt = hub.offer("web-02", 0, "").attempt;
    let long = format!("the disk is full{}", " and".repeat(1000));
    assert_eq!(hub.offer("web-02", attempt, &long).attempt, 0);
    let told = hub.told("agent-update-failed", 1);
    let why = "The agent web-02 was not updated from 0.0.0 to 0.0.1: the disk is full and";
    assert!(told.iter().all(|t| t.starts_with(why) && t.len() < 700));
    assert_eq!(hub.titles(), ["Agent could not be updated"]);
    let a = hub.updates().agents.unwrap();
    assert_eq!((a.current, a.older, a.going), (1, 1, false));
    assert_eq!(a.stopped, "1 of 2 failed");
    let by_hand = bearer("web-01") + "user-agent: wardeon-agent/0.0.0 (linux amd64)\r\n";
    let mut b = Batch::new();
    b.clear("web-01");
    let res = hub.post_as(&by_hand, PUSH, "proto", &b.encode_to_vec());
    assert!(!answer::<pb::PushResponse>(&res).unwrap().update);
    let now = hub.updates().agents.unwrap();
    assert_eq!((now.current, now.older, now.by_hand), (0, 1, 1));
    assert_eq!(a.failed.first().map(|f| f.name.as_str()), Some("web-02"));
    assert!(!hub.calls("web-02", "0.0.0"));

    // Again, and then no more.
    hub.call::<pb::UpdateAgentsResponse>(AGENTS_GO, b"")
        .unwrap();
    hub.until(going);
    assert_ne!(hub.updates().agents.map(|a| a.failed.len()), Some(1));
    hub.call::<pb::StopUpdatingAgentsResponse>(AGENTS_STOP, b"")
        .unwrap();
    hub.until(|u| !going(u));
    assert!(!hub.calls("web-02", "0.0.0"));
}

#[test]
fn agents_get_packages_of_the_hubs_version_that_are_whole() {
    let (dir, shop, signer) = (Dir::new(), Shop::open(), Signer::new(1));
    // Of the hub that this one replaced.
    let kept = dir.path().join("agent-packages");
    let old = file(AGENT, "0.0.0");
    let text = release("0.0.0", &[(AGENT, arch(), b"old")]).to_string();
    wardeon_update::empty(&kept).unwrap();
    std::fs::write(kept.join(SIGNATURE), signer.sign(&text)).unwrap();
    std::fs::write(kept.join(RELEASE), text).unwrap();
    std::fs::write(kept.join(&old), b"old").unwrap();
    shop.publish("0.0.1", &signer);

    let gives = |hub: &Running| {
        hub.until(|u| u.agents.as_ref().is_some_and(|a| a.going));
        assert!(hub.calls("web-01", "0.0.0"));
        let offer = hub.offer("web-01", 0, "");
        let signed = Signed::new(offer.release, offer.signature, &signer.keys()).unwrap();
        assert_eq!(signed.release.version.to_string(), "0.0.1");
        let first = hub.part("web-01", &file(AGENT, "0.0.1"), 0).unwrap();
        assert!(package().starts_with(&first) && !first.is_empty());
        // An agent on Windows gets its program. The installer is for people.
        let [(program, bytes), (installer, _)] = windows("0.0.1");
        assert_eq!(hub.part("web-01", &program, 0).unwrap(), bytes);
        assert!(hub.part("web-01", &installer, 0).is_err());
    };
    let first = hub(&dir, &shop, "tell");
    first
        .call::<pb::UpdateAgentsResponse>(AGENTS_GO, b"")
        .unwrap();
    gives(&first);
    assert!(!kept.join(old).exists());
    assert!(first.stop(LONG));

    // A disk that was full, say.
    std::fs::write(kept.join(file(AGENT, "0.0.1")), b"half").unwrap();
    let next = hub(&dir, &shop, "tell");
    gives(&next);
    assert!(next.stop(LONG));

    // None is ahead of its hub.
    std::fs::write(kept.join(file(AGENT, "0.0.1")), b"half").unwrap();
    shop.publish("9.0.0", &signer);
    let last = hub(&dir, &shop, "tell");
    let stopped = |u: &pb::GetUpdatesResponse| u.agents.clone().unwrap_or_default().stopped;
    let u = last.until(|u| !stopped(u).is_empty());
    assert!(stopped(&u).contains("update the hub first"), "{u:?}");
    assert!(!last.calls("web-01", "0.0.0"));
}

#[test]
fn a_hub_that_cannot_update_itself_says_why() {
    let settings = |dir: Option<&str>| {
        let dir = dir.map(str::to_owned);
        Settings::read(move |n| dir.clone().filter(|_| n == "WARDEON_UPDATE_DIR")).unwrap()
    };
    let keys = Signer::new(1).keys();
    let cannot = |dir, keys: &Keys| {
        let u = Updates::new(&settings(dir), keys.clone()).0;
        u.cannot().map(str::to_owned)
    };
    assert_eq!(cannot(Some("/x"), &keys), None);
    let by_hand = cannot(None, &keys).unwrap();
    assert!(by_hand.contains("not installed from a package"));
    let blind = cannot(Some("/x"), &Keys::default()).unwrap();
    assert!(blind.contains("no key"));
    let u = Updates::new(&settings(Some("/x")), Keys::default()).0;
    for asked in [u.check(), u.install("9.0.0", false), u.update_agents()] {
        assert_eq!(asked, Err(blind.clone()));
    }
}

#[test]
fn a_setting_for_updates_that_makes_no_sense_stops_the_hub() {
    let read = |name: &'static str, v: &'static str| {
        Settings::read(move |n| (n == name).then(|| v.to_owned())).map_err(|e| e.to_string())
    };
    for (name, v) in [
        ("WARDEON_HUB_UPDATES", "yes"),
        ("WARDEON_HUB_UPDATES_FROM", "ftp://mirror.example"),
        ("WARDEON_HUB_UPDATES_FROM", "mirror.example"),
    ] {
        let e = read(name, v).unwrap_err();
        assert!(e.contains(name) && e.contains(v), "{e}");
    }
    let s = read("WARDEON_HUB_UPDATES_FROM", "http://mirror.example/w/").unwrap();
    assert_eq!(s.updates_from, "http://mirror.example/w");
}
