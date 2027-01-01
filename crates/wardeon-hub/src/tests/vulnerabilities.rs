// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Vulnerabilities from what an agent tells to what somebody at the console
//! sees and is alerted to.

#![allow(clippy::indexing_slicing)]

use super::updates::Shop;
use super::*;
use crate::proto::wardeon::v1::{
    Inventory, InventoryPart, Package, System, Vulnerability, VulnerabilityFix, VulnerabilityLevel,
    VulnerableHost, VulnerableHostState,
};
use crate::vulnerabilities::testing::Published;
use wardeon_vuln::INDEX;

const REPORT: &str = "/wardeon.v1.InventoryService/ReportInventory";
const REMOVE: &str = "/wardeon.v1.AgentService/RemoveAgent";
const STATE: &str = "/wardeon.v1.VulnerabilityService/GetVulnerabilityStatus";
const LIST: &str = "/wardeon.v1.VulnerabilityService/ListVulnerabilities";
const ONE: &str = "/wardeon.v1.VulnerabilityService/GetVulnerability";
const HOSTS: &str = "/wardeon.v1.VulnerabilityService/ListVulnerableHosts";
const LOOK: &str = "/wardeon.v1.VulnerabilityService/CheckVulnerabilities";

impl Running {
    fn inventory(&self, host: &str, part: InventoryPart, all: &Inventory) {
        let req = pb::ReportInventoryRequest {
            sender: host.to_owned(),
            part,
            inventory: all.encode_to_vec(),
        };
        let res = self.call_as::<pb::ReportInventoryResponse>(&bearer(host), REPORT, &req);
        res.unwrap();
    }

    /// Has the agent of `host` tell that it is `os` and has these packages.
    fn has(&self, host: &str, os: (&str, &str), packages: &[(&str, &str)]) {
        let system = Inventory {
            system: Some(System {
                os_id: os.0.into(),
                os_version: os.1.into(),
                ..System::default()
            }),
            ..Inventory::default()
        };
        self.inventory(host, InventoryPart::System, &system);
        let of = |(name, version): &(&str, &str)| Package {
            name: (*name).into(),
            version: (*version).into(),
            format: "deb".into(),
            ..Package::default()
        };
        let packages = Inventory {
            packages: packages.iter().map(of).collect(),
            ..Inventory::default()
        };
        self.inventory(host, InventoryPart::Packages, &packages);
    }

    fn looked(&self) -> pb::GetVulnerabilityStatusResponse {
        self.call(STATE, b"").unwrap()
    }

    /// Waits until `is` holds of how far the hub is, but not for ever.
    fn far(
        &self,
        is: impl Fn(&pb::GetVulnerabilityStatusResponse) -> bool,
    ) -> pb::GetVulnerabilityStatusResponse {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let now = self.looked();
            if is(&now) || Instant::now() > deadline {
                assert!(is(&now), "{now:?}");
                return now;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn weak(&self, req: &pb::ListVulnerabilitiesRequest) -> Vec<Vulnerability> {
        let res: pb::ListVulnerabilitiesResponse = self.call(LIST, &req.encode_to_vec()).unwrap();
        assert!(!res.partial);
        assert_eq!(res.total as usize, res.vulnerabilities.len());
        res.vulnerabilities
    }

    fn weak_hosts(&self) -> Vec<VulnerableHost> {
        let all: pb::ListVulnerableHostsResponse = self.call(HOSTS, b"").unwrap();
        assert_eq!(all.total as usize, all.hosts.len());
        all.hosts
    }

    /// Waits until the hosts are as `is` says.
    fn hosts_are(&self, is: impl Fn(&[VulnerableHost]) -> bool) -> Vec<VulnerableHost> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let now = self.weak_hosts();
            if is(&now) || Instant::now() > deadline {
                assert!(is(&now), "{now:?}");
                return now;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn look_now(&self, who: &str) -> Result<(), String> {
        let req = pb::CheckVulnerabilitiesRequest {};
        let res = self.call_as::<pb::CheckVulnerabilitiesResponse>(who, LOOK, &req);
        res.map(|_| ())
    }
}

const DEBIAN: (&str, &str) = ("debian", "13");

fn lists(made: u64) -> Published {
    Published::new(made)
        .about(&[
            ("CVE-2026-1001", 98, false),
            ("CVE-2026-1002", 55, true),
            ("CVE-2026-1003", 20, false),
        ])
        .list(
            "debian-13",
            &[
                ("openssl", "CVE-2026-1001", "3.5-2"),
                ("openssl", "CVE-2026-1003", ""),
                ("xz-utils", "CVE-2026-1002", ""),
            ],
        )
}

#[test]
fn what_is_known_to_be_wrong_with_a_host_is_found_shown_and_told() {
    let (dir, from) = (Dir::new(), Dir::new());
    lists(1_798_000_000).write(from.path());
    let folder = from.path().display().to_string();
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_VULNERABILITIES").then(|| folder.clone())
    });
    hub.has("web-01", DEBIAN, &[("openssl", "3.5-1"), ("bash", "5.2")]);
    hub.has("web-02", ("arch", ""), &[("openssl", "3.5-1")]);
    let now = hub.far(|s| (s.compared, s.waiting, s.not_listed) == (1, 0, 1));
    assert!(now.on && now.problem.is_empty(), "{now:?}");
    assert_eq!(now.from, folder);
    assert_eq!(now.made_unix_nanos, 1_798_000_000 * SEC);
    assert!(now.checked_unix_nanos > state::now() - 60 * SEC);

    let hosts = hub.weak_hosts();
    let (one, two) = (&hosts[0], &hosts[1]);
    assert_eq!((one.name.as_str(), one.total), ("web-01", 2));
    assert_eq!((one.critical, one.fixable, one.exploited), (1, 1, 0));
    assert_eq!(two.state, VulnerableHostState::NotListed);
    let some = |filter: &str, offset: u32| {
        let req = pb::ListVulnerableHostsRequest {
            filter: filter.into(),
            offset,
            ..Default::default()
        };
        let res: pb::ListVulnerableHostsResponse = hub.call(HOSTS, &req.encode_to_vec()).unwrap();
        let names: Vec<String> = res.hosts.into_iter().map(|h| h.name).collect();
        (names, res.total)
    };
    assert_eq!(some("WEB 02", 0), (vec!["web-02".to_owned()], 1));
    assert_eq!(some("", 1), (vec!["web-02".to_owned()], 2));
    let long = pb::ListVulnerabilitiesRequest {
        filter: "a".repeat(5_000),
        ..Default::default()
    };
    let long = hub.call::<pb::ListVulnerabilitiesResponse>(LIST, &long.encode_to_vec());
    assert!(long.unwrap_err().contains("invalid_argument"));
    let any = pb::ListVulnerabilitiesRequest::default();
    let all = hub.weak(&any);
    let worst = &all[0];
    assert_eq!((worst.cve.as_str(), worst.score), ("CVE-2026-1001", 9.8));
    assert_eq!(worst.level, VulnerabilityLevel::Critical);
    assert!((worst.likelihood - 0.098).abs() < 1e-9);
    assert_eq!(worst.published_unix_nanos, 20_000 * 86_400 * SEC);
    assert!(worst.description.contains("a parser") && worst.on.is_empty());
    assert_eq!((worst.hosts, worst.fixable_hosts), (1, 1));
    assert_eq!(worst.packages, ["openssl"]);
    let on = pb::ListVulnerabilitiesRequest {
        host: "web-01".into(),
        min_level: VulnerabilityLevel::High,
        ..any.clone()
    };
    let on = hub.weak(&on);
    assert_eq!(on.len(), 1);
    let p = &on[0].on[0];
    assert_eq!(
        (p.version.as_str(), p.fix),
        ("3.5-1", VulnerabilityFix::Update)
    );
    assert_eq!(p.fixed_version, "3.5-2");
    let cve = "CVE-2026-1003".to_owned();
    let req = pb::GetVulnerabilityRequest { cve };
    let one: pb::GetVulnerabilityResponse = hub.call(ONE, &req.encode_to_vec()).unwrap();
    assert_eq!(one.total, 1);
    assert_eq!(one.packages[0].host, "web-01");
    assert_eq!(one.packages[0].fix, VulnerabilityFix::None);
    assert_eq!(one.vulnerability.unwrap().level, VulnerabilityLevel::Low);

    // A critical one that can be fixed is an alert, and so is one that
    // attackers use, as soon as what has it is installed.
    let alerts = |hub: &Running| {
        let mut all: Vec<String> = hub.alerts().into_iter().map(|a| a.title).collect();
        all.sort();
        all
    };
    let (fixable, used) = (
        "A critical vulnerability of a host can be fixed",
        "A host has a vulnerability that attackers use",
    );
    assert_eq!(alerts(&hub), [fixable]);
    hub.has(
        "web-01",
        DEBIAN,
        &[("openssl", "3.5-2"), ("xz-utils", "5.8")],
    );
    hub.hosts_are(|h| h[0].exploited == 1);
    assert_eq!(alerts(&hub), [fixable, used]);
    let events = hub.search("source=wardeon.vulnerability host.name=web-01", 20);
    let mut texts: Vec<&str> = events.iter().map(|e| e.message.as_str()).collect();
    texts.sort_unstable();
    assert_eq!(texts.len(), 4, "{texts:?}");
    assert!(texts[3].starts_with("web-01 was compared"), "{texts:?}");
    assert!(texts[2].starts_with("web-01 no longer has CVE-2026-1001"));
    assert!(events.iter().all(|e| field(e, "host.name") == "web-01"));

    // Somebody publishes a list with something new.
    let next = Published::new(1_798_086_400)
        .about(&[("CVE-2026-2001", 75, false)])
        .list("debian-13", &[("bash", "CVE-2026-2001", "9")]);
    next.write(from.path());
    hub.has("web-01", DEBIAN, &[("bash", "5.2")]);
    let (eve, ann) = (hub.sign_in("eve", false), hub.sign_in("ann", false));
    assert!(
        hub.look_now(&eve)
            .unwrap_err()
            .contains("permission_denied")
    );
    hub.look_now(&ann).unwrap();
    hub.far(|s| !s.checking && s.made_unix_nanos == 1_798_086_400 * SEC);
    hub.hosts_are(|h| h[0].name == "web-01" && h[0].high == 1);
    assert_eq!(hub.weak(&any)[0].cve, "CVE-2026-2001");

    // After a restart it is known as before, without the folder.
    assert!(hub.stop(Duration::from_secs(5)));
    std::fs::remove_file(from.path().join(INDEX)).unwrap();
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_VULNERABILITIES").then(|| folder.clone())
    });
    let now = hub.far(|s| s.compared == 1 && !s.problem.is_empty());
    assert!(now.problem.contains("there is no such file"), "{now:?}");
    assert_eq!(hub.weak(&any)[0].cve, "CVE-2026-2001");

    // What was found does not stay with a host that is another system now.
    hub.has("web-01", ("arch", ""), &[("bash", "5.2")]);
    hub.far(|s| (s.compared, s.not_listed) == (0, 2));
    assert!(hub.weak(&any).is_empty());
    hub.has("web-01", DEBIAN, &[("bash", "5.2")]);
    hub.far(|s| s.compared == 1);
    assert_eq!(hub.weak(&any).len(), 1);

    let name = "web-01".to_owned();
    let removed = pb::RemoveAgentRequest { name };
    let _: pb::RemoveAgentResponse = hub.call(REMOVE, &removed.encode_to_vec()).unwrap();
    assert!(hub.weak(&any).is_empty());
    let left = std::fs::read_dir(dir.path().join("vulnerabilities/hosts")).unwrap();
    assert_eq!(left.count(), 0);
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn a_list_that_the_disk_changed_is_got_again() {
    let (dir, from) = (Dir::new(), Dir::new());
    let lists = lists(1_798_000_000);
    lists.write(from.path());
    let folder = from.path().display().to_string();
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_VULNERABILITIES").then(|| folder.clone())
    });
    hub.has("web-01", DEBIAN, &[("openssl", "3.5-1")]);
    hub.far(|s| s.compared == 1);
    let name = &lists.index.list("debian-13").unwrap().name;
    let kept = dir.path().join("vulnerabilities/lists").join(name);
    let mut bytes = std::fs::read(&kept).unwrap();
    let good = bytes.clone();
    bytes[12] ^= 0xff;
    std::fs::write(&kept, &bytes).unwrap();
    hub.has("web-01", DEBIAN, &[("xz-utils", "5.8")]);
    hub.hosts_are(|h| h[0].exploited == 1);
    assert_eq!(std::fs::read(&kept).unwrap(), good);
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn a_list_from_the_web_is_believed_for_its_signature() {
    let (dir, shop) = (Dir::new(), Shop::open());
    let publish = |lists: &Published, signer: u8| {
        for (name, bytes) in &lists.files {
            shop.put(name, bytes);
        }
        shop.put(INDEX, lists.signed(&Signer::new(signer)).as_bytes());
    };
    // Signed by whoever signs releases, which is somebody else.
    publish(&lists(1_798_000_000), 1);
    let from = format!("http://{}/latest/", shop.addr);
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_VULNERABILITIES").then(|| from.clone())
    });
    // A host that needs a list has the hub look for one.
    hub.has("web-01", DEBIAN, &[("openssl", "3.5-1")]);
    let now = hub.far(|s| s.checked_unix_nanos != 0 && !s.checking);
    assert!(now.problem.contains("is no list of Wardeon's"), "{now:?}");
    assert_eq!((now.waiting, now.made_unix_nanos), (1, 0));
    let refused = || hub.deeds("list-refused").len();
    let deadline = Instant::now() + Duration::from_secs(20);
    while refused() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    // That it failed a moment ago is enough to know for another host.
    let before = hub.looked().checked_unix_nanos;
    hub.has("web-02", DEBIAN, &[("openssl", "3.5-1")]);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(hub.looked().checked_unix_nanos, before);
    let check = || {
        let before = hub.looked().checked_unix_nanos;
        hub.look_now(&hub.session).unwrap();
        hub.far(|s| s.checked_unix_nanos != before && !s.checking)
    };
    check();
    assert_eq!(refused(), 1, "the same is told once");
    let alert = &hub.alerts()[0];
    assert!(
        alert
            .title
            .starts_with("List of vulnerabilities that is not")
    );

    // A mirror that changes a list is not believed for the index it copied.
    publish(&lists(1_798_000_000), 2);
    let good = lists(1_798_000_000);
    let name = &good.index.list("debian-13").unwrap().name;
    let (_, bytes) = good.files.iter().find(|(n, _)| n == name).unwrap();
    let mut bytes = bytes.clone();
    *bytes.last_mut().unwrap() ^= 1;
    shop.put(name, &bytes);
    let now = check();
    assert!(now.problem.contains("was changed"), "{now:?}");
    assert_eq!((now.compared, now.made_unix_nanos), (0, 0));

    publish(&lists(1_798_000_000), 2);
    let now = check();
    assert_eq!(now.problem, "");
    hub.far(|s| s.compared == 2);
    assert_eq!(
        hub.weak(&pb::ListVulnerabilitiesRequest::default()).len(),
        2
    );

    // Somebody shows one of last year, which was signed then.
    publish(&lists(1_766_000_000), 2);
    let now = check();
    assert!(now.problem.contains("older than those"), "{now:?}");
    assert_eq!(now.made_unix_nanos, 1_798_000_000 * SEC);
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn a_hub_that_does_not_look_says_so_and_calls_nobody() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.has("web-01", DEBIAN, &[("openssl", "3.5-1")]);
    let now = hub.looked();
    assert!(!now.on && now.problem.is_empty() && now.checked_unix_nanos == 0);
    let why = hub.look_now(&hub.session).unwrap_err();
    assert!(why.contains("failed_precondition"), "{why}");
    assert!(
        hub.weak(&pb::ListVulnerabilitiesRequest::default())
            .is_empty()
    );
    for (path, body) in [
        (ONE, r#"{"cve":"CVE-1"}"#),
        (LIST, r#"{"host":"no-such"}"#),
        (HOSTS, r#"{"host":"no-such"}"#),
    ] {
        let res = hub.json(path, body);
        assert!(res.contains("invalid_argument") || res.contains("not_found"));
    }
    assert!(hub.stop(Duration::from_secs(5)));
}
