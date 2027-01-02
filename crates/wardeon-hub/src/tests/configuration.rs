// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How a host is set up, from what its agent tells to what somebody at the
//! console sees, decides and is alerted to.

#![allow(clippy::indexing_slicing)]

use super::*;
use crate::proto::wardeon::v1::{
    AcceptedRisk, CheckState, Inventory, InventoryPart, Setting, System,
};

const REPORT: &str = "/wardeon.v1.InventoryService/ReportInventory";
const REMOVE: &str = "/wardeon.v1.AgentService/RemoveAgent";
const LIST: &str = "/wardeon.v1.ConfigurationService/ListChecks";
const ONE: &str = "/wardeon.v1.ConfigurationService/GetCheck";
const HOSTS: &str = "/wardeon.v1.ConfigurationService/ListCheckedHosts";
const ACCEPT: &str = "/wardeon.v1.ConfigurationService/AcceptRisk";
const TAKE_BACK: &str = "/wardeon.v1.ConfigurationService/RemoveAcceptedRisk";

impl Running {
    /// Has the agent of `host` tell these settings: a name, a value and for
    /// whom.
    pub(super) fn is_set(&self, host: &str, settings: &[(&str, &str, &str)]) {
        let system = Inventory {
            system: Some(System::default()),
            ..Inventory::default()
        };
        let of = |(name, value, only): &(&str, &str, &str)| Setting {
            name: (*name).into(),
            value: (*value).into(),
            only: (*only).into(),
            ..Setting::default()
        };
        let settings = Inventory {
            settings: settings.iter().map(of).collect(),
            ..Inventory::default()
        };
        for (part, all) in [
            (InventoryPart::System, system),
            (InventoryPart::Settings, settings),
        ] {
            let req = pb::ReportInventoryRequest {
                sender: host.to_owned(),
                part,
                inventory: all.encode_to_vec(),
            };
            let done = self.call_as::<pb::ReportInventoryResponse>(&bearer(host), REPORT, &req);
            done.unwrap();
        }
    }

    fn checks(&self, req: &pb::ListChecksRequest) -> pb::ListChecksResponse {
        let res: pb::ListChecksResponse = self.call(LIST, &req.encode_to_vec()).unwrap();
        assert!(!res.partial);
        res
    }

    fn one_check(&self, id: &str) -> pb::GetCheckResponse {
        let id = id.to_owned();
        self.call(ONE, &pb::GetCheckRequest { id }.encode_to_vec())
            .unwrap()
    }

    fn checked(&self, filter: &str) -> Vec<pb::CheckedHost> {
        let req = pb::ListCheckedHostsRequest {
            filter: filter.to_owned(),
            ..Default::default()
        };
        let res: pb::ListCheckedHostsResponse = self.call(HOSTS, &req.encode_to_vec()).unwrap();
        assert!(!res.partial && res.total as usize == res.hosts.len());
        res.hosts
    }

    pub(super) fn accept(&self, check: &str, host: &str, reason: &str) -> Result<u64, String> {
        let risk = AcceptedRisk {
            check_id: check.into(),
            host: host.into(),
            reason: reason.into(),
            by: "somebody else".into(),
            ..AcceptedRisk::default()
        };
        let req = pb::AcceptRiskRequest { risk: Some(risk) };
        let res: Result<pb::AcceptRiskResponse, _> = self.call(ACCEPT, &req.encode_to_vec());
        res.map(|r| r.id)
    }
}

const SUDO: (&str, &str, &str) = ("sudo.no-password", "yes", "deploy");

#[test]
fn how_a_host_is_set_up_is_judged_shown_told_and_lived_with() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let base = [
        ("linux.there", "yes", ""),
        ("sudo.there", "yes", ""),
        ("systemd.there", "yes", ""),
        ("service.firewall", "ufw", ""),
    ];
    hub.is_set("web-01", &base);
    hub.is_set("web-02", &[&base[..], &[SUDO]].concat());
    // One whose agent does not tell this.
    let third = "s".repeat(128);
    let system = pb::ReportInventoryRequest {
        sender: third.clone(),
        part: InventoryPart::System,
        inventory: Inventory {
            system: Some(System::default()),
            ..Inventory::default()
        }
        .encode_to_vec(),
    };
    let told = hub.call_as::<pb::ReportInventoryResponse>(&bearer(&third), REPORT, &system);
    told.unwrap();
    assert!(hub.search("source=wardeon.configuration", 10).is_empty());

    let hosts = hub.checked("");
    let names: Vec<&str> = hosts.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["web-02", "web-01", &third]);
    assert_eq!(hosts[0].failed, hosts[1].failed + 1);
    assert!(hosts[0].told_unix_nanos > state::now() - 60 * SEC);
    assert_eq!((hosts[2].told_unix_nanos, hosts[2].passed), (0, 0));
    assert_eq!(hub.checked("WEB 01").len(), 1);

    let any = pb::ListChecksRequest {
        limit: 500,
        ..Default::default()
    };
    let all = hub.checks(&any);
    assert!(all.total >= 105 && all.checks.len() == all.total as usize);
    let sudo = { all.checks.iter() }
        .find(|c| c.id == "sudo-password")
        .unwrap();
    assert_eq!((sudo.passed, sudo.failed), (1, 1));
    assert_eq!(sudo.severity, pb::Severity::Medium);
    assert!(sudo.fix.contains("NOPASSWD") && sudo.controls.contains(&"AC-6".to_owned()));
    assert!(sudo.result.is_none());
    let failed = hub.checks(&pb::ListChecksRequest {
        host: "web-02".into(),
        filter: "ac-6 password".into(),
        state: CheckState::Failed,
        ..any.clone()
    });
    assert_eq!(failed.total, 1);
    let result = failed.checks[0].result.as_ref().unwrap();
    assert_eq!((result.found[0].only.as_str(), result.more), ("deploy", 0));
    let page = hub.checks(&pb::ListChecksRequest {
        limit: 2,
        offset: all.total - 1,
        ..any.clone()
    });
    assert_eq!((page.checks.len(), page.total), (1, all.total));

    // It gets worse: one that matters, and one that matters little.
    let titles = |hub: &Running| {
        let mut all: Vec<String> = hub.alerts().into_iter().map(|a| a.title).collect();
        all.sort();
        all
    };
    assert!(titles(&hub).is_empty());
    let worse = [
        ("linux.there", "yes", ""),
        ("sudo.there", "yes", ""),
        ("systemd.there", "yes", ""),
        ("account.root-too", "yes", "backup"),
    ];
    hub.is_set("web-01", &worse);
    let (high, medium) = (
        "A host lost a protection that matters",
        "A host is less protected than before",
    );
    assert_eq!(titles(&hub), [medium, high]);
    let told = hub.search("check.id=account-root-too host.name=web-01", 10);
    assert_eq!(told.len(), 1);
    assert_eq!(field(&told[0], "check.only"), "backup");
    assert_eq!(hub.checked("")[0].name, "web-01");

    // Only the hub says so: an agent that does is not believed.
    let mut forged = Batch::new();
    forged.clear("web-02");
    let mut event = Event::new(
        state::now(),
        wardeon_core::source::CONFIGURATION,
        Limits::DEFAULT,
    );
    event.push_field("event.action", "configuration-improved");
    forged.push(&event);
    let who = bearer("web-02");
    let res = hub.post_as(&who, PUSH, "proto", &forged.encode_to_vec());
    assert!(res.starts_with(b"HTTP/1.1 200"));
    assert_eq!(hub.search("source=not-wardeon", 10).len(), 1);

    // Somebody lives with it, and says why.
    let why = hub.accept("sudo-password", "web-02", " ").unwrap_err();
    assert!(why.contains("invalid_argument") && why.contains("say why"));
    assert!(hub.accept("nothing", "", "x").is_err());
    let id = hub.accept("sudo-password", "web-02", "keys only").unwrap();
    let one = hub.one_check("sudo-password");
    assert_eq!((one.total, one.accepted.len()), (2, 1));
    assert_eq!(
        (one.accepted[0].id, one.accepted[0].by.as_str()),
        (id, "gembit")
    );
    let of = |host: &str| one.results.iter().find(|r| r.host == host).unwrap();
    assert_eq!(of("web-02").state, CheckState::Accepted);
    assert_eq!(of("web-02").accepted.as_ref().unwrap().reason, "keys only");
    assert_eq!(of("web-01").state, CheckState::Passed);
    assert_eq!(one.check.unwrap().accepted, 1);
    assert_eq!(hub.one_check("nothing"), pb::GetCheckResponse::default());
    let deeds = hub.deeds("risk-accepted");
    assert!(
        deeds[0]
            .0
            .contains("web-02 fails the check \"Nobody becomes root")
            && deeds[0].0.contains("Reason: keys only"),
        "{deeds:?}"
    );
    assert!(titles(&hub).contains(&"A risk of a host was accepted".to_owned()));
    let take_back = pb::RemoveAcceptedRiskRequest { id }.encode_to_vec();
    let res: Result<pb::RemoveAcceptedRiskResponse, _> = hub.call(TAKE_BACK, &take_back);
    res.unwrap();
    assert_eq!(hub.deeds("accepted-risk-removed").len(), 1);
    assert!(hub.one_check("sudo-password").accepted.is_empty());

    // What somebody decided about a host goes with it.
    hub.accept("sudo-password", "web-02", "keys only").unwrap();
    let name = "web-02".to_owned();
    let removed = pb::RemoveAgentRequest { name };
    let _: pb::RemoveAgentResponse = hub.call(REMOVE, &removed.encode_to_vec()).unwrap();
    assert!(hub.one_check("sudo-password").accepted.is_empty());
    assert_eq!(hub.checked("").len(), 2);
    for (path, body, why) in [
        (LIST, r#"{"host":"no-such"}"#.to_owned(), "not_found"),
        (HOSTS, r#"{"host":"no-such"}"#.to_owned(), "not_found"),
        (
            LIST,
            format!(r#"{{"filter":"{}"}}"#, "a".repeat(5_000)),
            "invalid_argument",
        ),
        (
            HOSTS,
            format!(r#"{{"filter":"{}"}}"#, "a".repeat(5_000)),
            "invalid_argument",
        ),
    ] {
        let res = hub.json(path, &body);
        assert!(res.contains(why), "{res}");
    }
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn a_hub_uses_the_checks_of_its_operator() {
    let (dir, own) = (Dir::new(), Dir::new());
    let check = "id: ours\ntitle: Ours\narea: A\nlevel: low\nwhy: W\nfix: F\napplies: [linux.there]\n\
                 expect: [{setting: sshd.port, is: [2222]}]\n";
    std::fs::write(own.path().join("ours.yml"), check).unwrap();
    let folder = own.path().display().to_string();
    let hub = Running::with(&dir, |n| {
        (n == "WARDEON_HUB_CHECKS").then(|| folder.clone())
    });
    hub.is_set(
        "web-01",
        &[("linux.there", "yes", ""), ("sshd.port", "22", "")],
    );
    let ours = hub.one_check("ours");
    assert_eq!(ours.results[0].state, CheckState::Failed);
    assert_eq!(ours.results[0].found[0].value, "22");
    assert!(hub.stop(Duration::from_secs(5)));
}
