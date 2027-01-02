// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The inventory as an agent tells it and somebody at the console sees it.

#![allow(clippy::indexing_slicing)]

use wardeon_agent::inventory::{Host, Known};

use super::*;
use crate::proto::wardeon::v1::{
    Container, Inventory, InventoryPart, LocalAccount, Package, PasswordState, Port, System,
};

const REPORT: &str = "/wardeon.v1.InventoryService/ReportInventory";
const HOSTS: &str = "/wardeon.v1.InventoryService/ListHosts";
const HOST: &str = "/wardeon.v1.InventoryService/GetHost";
const FIND: &str = "/wardeon.v1.InventoryService/SearchInventory";
const REFRESH: &str = "/wardeon.v1.InventoryService/RefreshHost";
const REMOVE: &str = "/wardeon.v1.AgentService/RemoveAgent";

impl Running {
    pub(super) fn report(
        &self,
        agent: &str,
        part: InventoryPart,
        all: &Inventory,
    ) -> Result<(), String> {
        let req = pb::ReportInventoryRequest {
            sender: agent.to_owned(),
            part,
            inventory: all.encode_to_vec(),
        };
        let told = self.call_as::<pb::ReportInventoryResponse>(&bearer(agent), REPORT, &req);
        told.map(|_| ())
    }

    /// Whether the hub asks `agent` for all of its host.
    fn asks(&self, agent: &str) -> bool {
        let mut b = Batch::new();
        b.clear(agent);
        let res = self.call_as::<pb::PushResponse>(&bearer(agent), PUSH, &b);
        res.unwrap().inventory
    }

    fn hosts(&self, filter: &str) -> Vec<pb::Host> {
        let req = pb::ListHostsRequest {
            filter: filter.to_owned(),
            ..Default::default()
        };
        let res: pb::ListHostsResponse = self.call(HOSTS, &req.encode_to_vec()).unwrap();
        assert_eq!(res.total as usize, res.hosts.len());
        res.hosts
    }

    fn host(&self, name: &str) -> Result<pb::GetHostResponse, String> {
        let name = name.to_owned();
        self.call(HOST, &pb::GetHostRequest { name }.encode_to_vec())
    }

    fn find(&self, part: InventoryPart, filter: &str) -> Vec<pb::InventoryItem> {
        self.find_on("", part, filter)
    }

    fn find_on(&self, host: &str, part: InventoryPart, filter: &str) -> Vec<pb::InventoryItem> {
        let req = pb::SearchInventoryRequest {
            part,
            host: host.to_owned(),
            filter: filter.to_owned(),
            limit: 500,
            ..Default::default()
        };
        let res: pb::SearchInventoryResponse = self.call(FIND, &req.encode_to_vec()).unwrap();
        assert!(!res.partial);
        res.items
    }

    fn refresh(&self, who: &str, name: &str) -> Result<(), String> {
        let req = pb::RefreshHostRequest {
            name: name.to_owned(),
        };
        let done = self.call_as::<pb::RefreshHostResponse>(who, REFRESH, &req);
        done.map(|_| ())
    }
}

fn system(os: &str) -> Inventory {
    Inventory {
        system: Some(System {
            os: os.to_owned(),
            cpus: 2,
            ..System::default()
        }),
        ..Inventory::default()
    }
}

fn ports(all: &[(u32, &str)]) -> Inventory {
    let port = |(port, user): &(u32, &str)| Port {
        transport: "tcp".into(),
        address: "0.0.0.0".into(),
        port: *port,
        user: (*user).to_owned(),
        ..Port::default()
    };
    Inventory {
        ports: all.iter().map(port).collect(),
        ..Inventory::default()
    }
}

#[test]
fn what_an_agent_tells_is_shown_found_and_told_when_it_changes() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    assert!(hub.hosts("").is_empty() && hub.asks("web-01"));
    hub.report("web-01", InventoryPart::Ports, &ports(&[(22, "root")]))
        .unwrap();
    hub.report("web-01", InventoryPart::System, &system("Debian 13"))
        .unwrap();
    hub.report("web-02", InventoryPart::System, &system("Ubuntu 24.04"))
        .unwrap();
    assert!(!hub.asks("web-01"));
    let hosts = hub.hosts("");
    let names: Vec<&str> = hosts.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["web-01", "web-02"]);
    assert_eq!(hosts[0].system.as_ref().unwrap().os, "Debian 13");
    assert_eq!(hub.hosts("UBUNTU web")[0].name, "web-02");
    assert!(hub.hosts("ubuntu web-01").is_empty());
    let h = hub.host("web-01").unwrap();
    assert_eq!(h.host.unwrap().system.unwrap().cpus, 2);
    let lists: Vec<_> = h.lists.iter().map(|l| (l.part, l.count)).collect();
    assert_eq!(
        lists,
        [(InventoryPart::System, 0), (InventoryPart::Ports, 1)]
    );
    assert!(
        h.lists
            .iter()
            .all(|l| l.told_unix_nanos > state::now() - 60 * SEC)
    );
    assert_eq!(hub.host("web-03").unwrap(), pb::GetHostResponse::default());
    // The first time nothing is new.
    assert!(hub.search("source=wardeon.inventory", 10).is_empty());

    let more = ports(&[(22, "root"), (4444, "www-data")]);
    hub.report("web-01", InventoryPart::Ports, &more).unwrap();
    let events = hub.search("source=wardeon.inventory", 10);
    assert_eq!(events.len(), 1);
    assert_eq!(field(&events[0], "host.name"), "web-01");
    assert_eq!(field(&events[0], "server.port"), "4444");
    let alerts = hub.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(alerts[0].title.starts_with("The web server's account"));
    let found = hub.find(InventoryPart::Ports, "4444");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].host, "web-01");
    assert_eq!(found[0].port.as_ref().unwrap().user, "www-data");
    hub.report("web-02", InventoryPart::Ports, &more).unwrap();
    assert_eq!(hub.find(InventoryPart::Ports, "").len(), 4);
    let on = hub.find_on("web-02", InventoryPart::Ports, "");
    assert!(on.len() == 2 && on.iter().all(|i| i.host == "web-02"));
    // Told again, it is no news.
    hub.report("web-01", InventoryPart::Ports, &more).unwrap();
    assert_eq!(hub.search("source=wardeon.inventory", 10).len(), 1);

    let name = "web-01".to_owned();
    let removed = pb::RemoveAgentRequest { name };
    let _: pb::RemoveAgentResponse = hub.call(REMOVE, &removed.encode_to_vec()).unwrap();
    assert!(hub.host("web-01").unwrap().host.is_none() && hub.hosts("").len() == 1);
    assert!(hub.find(InventoryPart::Ports, "web-01").is_empty());
    let left = std::fs::read_dir(dir.path().join("inventory/ports")).unwrap();
    let left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
    assert_eq!(left, ["web-02.pb"]);
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn only_an_agent_tells_of_its_own_host_and_only_an_analyst_asks_for_more() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let all = system("Debian 13");
    let req = pb::ReportInventoryRequest {
        sender: "web-02".into(),
        part: InventoryPart::System,
        inventory: all.encode_to_vec(),
    };
    let other = hub.call_as::<pb::ReportInventoryResponse>(&bearer("web-01"), REPORT, &req);
    assert!(other.unwrap_err().contains("permission_denied"));
    assert!(hub.hosts("").is_empty());
    let bad = pb::ReportInventoryRequest {
        sender: "web-01".into(),
        part: InventoryPart::Packages,
        inventory: [42, 0].repeat(10_001),
    };
    let bad = hub.call_as::<pb::ReportInventoryResponse>(&bearer("web-01"), REPORT, &bad);
    assert!(bad.unwrap_err().contains("more than 10000 packages"));

    let (ann, eve) = (hub.sign_in("ann", false), hub.sign_in("eve", false));
    assert!(
        hub.refresh(&ann, "web-01")
            .unwrap_err()
            .contains("not_found")
    );
    hub.report("web-01", InventoryPart::System, &all).unwrap();
    assert!(
        hub.refresh(&eve, "web-01")
            .unwrap_err()
            .contains("permission_denied")
    );
    assert!(!hub.asks("web-01"));
    hub.refresh(&ann, "web-01").unwrap();
    assert!(hub.asks("web-01") && hub.asks("web-01"));
    hub.report("web-01", InventoryPart::System, &all).unwrap();
    assert!(!hub.asks("web-01"));
    for (part, filter) in [
        (InventoryPart::System, String::new()),
        (InventoryPart::Ports, "x".repeat(129)),
    ] {
        let req = pb::SearchInventoryRequest {
            part,
            filter,
            ..Default::default()
        };
        let res = hub.call_as::<pb::SearchInventoryResponse>(&eve, FIND, &req);
        assert!(res.unwrap_err().contains("invalid_argument"));
    }
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn a_secret_root_account_is_an_alert() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let account = |name: &str, id: &str| LocalAccount {
        name: name.into(),
        id: id.into(),
        shell: "/bin/bash".into(),
        password: PasswordState::Set,
        ..LocalAccount::default()
    };
    let all = |accounts: Vec<LocalAccount>| Inventory {
        accounts,
        ..Inventory::default()
    };
    let part = InventoryPart::Accounts;
    hub.report("web-01", part, &all(vec![account("root", "0")]))
        .unwrap();
    let two = vec![account("root", "0"), account("sys", "0")];
    hub.report("web-01", part, &all(two)).unwrap();
    let alerts = hub.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].severity, pb::Severity::Critical);
    assert!(hub.stop(Duration::from_secs(5)));
}

/// The real agent's part of it against the real hub, on this host.
#[cfg(target_os = "linux")]
#[test]
fn the_agent_tells_the_hub_what_this_host_is() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let containers = dir.path().join("docker/containers");
    let one = containers.join("ab".repeat(32));
    std::fs::create_dir_all(&one).unwrap();
    let own = r#"{"State":{"Running":true,"ExitCode":-1,"StartedAt":"2027-01-02T07:57:52Z"},
        "Created":"2027-01-02T07:57:51Z","Path":"nginx","Args":["-g","daemon off;"],
        "Config":{"Image":"nginx:1.29","User":"web"},"Name":"/shop","HasBeenStartedBefore":true,
        "NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}},
        "MountPoints":{"/x":{"Type":"bind","Source":"/etc","Destination":"/x","RW":true}}}"#;
    let asked_for = r#"{"Privileged":true,"PidMode":"host","CapAdd":["CAP_NET_ADMIN"],
        "Devices":[{"PathOnHost":"/dev/sda"}],"SecurityOpt":["seccomp=unconfined"]}"#;
    std::fs::write(one.join("config.v2.json"), own).unwrap();
    std::fs::write(one.join("hostconfig.json"), asked_for).unwrap();
    let url = format!("http://{}", hub.addr);
    let (ask, asked) = kinetio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        kinetio::block_on(async {
            let channel = Channel::lazy(&url, None);
            let key = format!("Bearer {}", key("web-01"));
            let channel = channel.with_metadata("authorization", &key).unwrap();
            let host = Host::new("/".as_ref());
            let known = Known {
                integrity: true,
                containers,
            };
            let run = wardeon_agent::inventory::run(channel, "web-01".into(), host, known, asked);
            run.await;
        });
    });
    let all = |since: i64| {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let lists = hub.host("web-01").map(|h| h.lists).unwrap_or_default();
            if lists.iter().filter(|l| l.told_unix_nanos > since).count() == 8 {
                return lists;
            }
            assert!(Instant::now() < deadline, "{lists:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let lists = all(0);
    assert!(lists.iter().all(|l| l.left_out == 0));
    let h = hub.host("web-01").unwrap();
    let system = h.host.unwrap().system.unwrap();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    assert_eq!(system.kernel, kernel.trim());
    assert!(system.cpus > 0 && system.memory_bytes > 1 << 20);
    assert!(h.network.unwrap().interfaces.iter().any(|i| i.name == "lo"));
    let root = hub.find(InventoryPart::Accounts, "root");
    let root = root.iter().filter_map(|i| i.account.as_ref());
    assert!(
        root.clone()
            .any(|a| a.name == "root" && a.id == "0" && a.administrator)
    );
    let me = std::process::id();
    let found = hub.find(InventoryPart::Processes, &me.to_string());
    assert!(found.iter().any(|i| i.process.as_ref().unwrap().pid == me));
    // The hub itself is one that listens.
    let port: u32 = hub.addr.rsplit(':').next().unwrap().parse().unwrap();
    let found = hub.find(InventoryPart::Ports, &port.to_string());
    assert!(
        found
            .iter()
            .any(|i| i.port.as_ref().unwrap().address == "127.0.0.1")
    );
    let found = hub.find(InventoryPart::Settings, "linux.there");
    assert_eq!(found[0].setting.as_ref().unwrap().value, "yes");
    let found = hub.find(
        InventoryPart::Containers,
        "privileged RUNNING net_admin 8080",
    );
    let found: Vec<_> = found.into_iter().map(|i| i.container.unwrap()).collect();
    let began = 1_798_876_672_000_000_000;
    let want = Container {
        name: "shop".into(),
        id: "ab".repeat(32),
        image: "nginx:1.29".into(),
        state: pb::ContainerState::Running,
        created_unix_nanos: began - SEC,
        started_unix_nanos: began,
        ended_unix_nanos: 0,
        exit_code: -1,
        command: "nginx -g daemon off;".into(),
        user: "web".into(),
        ports: "0.0.0.0:8080->80/tcp".into(),
        privileged: true,
        mounts: "/etc:/x".into(),
        shares: "pid".into(),
        capabilities: "NET_ADMIN".into(),
        devices: "/dev/sda".into(),
        security: "seccomp=unconfined".into(),
    };
    assert_eq!(found, [want]);
    for none in ["run", "privilege", "ended"] {
        assert!(hub.find(InventoryPart::Containers, none).is_empty());
    }
    if Path::new("/var/lib/dpkg/status").exists() {
        let found = hub.find(InventoryPart::Packages, "dpkg");
        let dpkg = found.iter().filter_map(|i| i.package.as_ref());
        let dpkg: Vec<&Package> = dpkg.filter(|p| p.name == "dpkg").collect();
        assert_eq!(dpkg.len(), 1);
        assert!(!dpkg[0].version.is_empty() && dpkg[0].installed_unix_nanos > 0);
    }
    // Asked for, all of it comes again although nothing changed.
    let before = state::now();
    hub.refresh(&hub.session, "web-01").unwrap();
    assert!(hub.asks("web-01"));
    ask.try_send(()).unwrap();
    all(before);
    assert!(!hub.asks("web-01"));
    assert!(hub.stop(Duration::from_secs(5)));
}
