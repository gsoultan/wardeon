// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A list of what is known to be bad, from where it is published to the alert
//! about a host that had to do with something on it.

#![allow(clippy::indexing_slicing)]

use super::updates::Shop;
use super::*;

const LIST: &str = "/wardeon.v1.ThreatService/ListThreatLists";
const READ: &str = "/wardeon.v1.ThreatService/ReadThreatEntries";
const SET: &str = "/wardeon.v1.ThreatService/SetThreatList";
const AGAIN: &str = "/wardeon.v1.ThreatService/RefreshThreatList";
const DROP: &str = "/wardeon.v1.ThreatService/RemoveThreatList";

const TALKED: &str = "3f0c8b71-52d6-4a1e-9b04-6e7d21c5a801";
const SIGNED_IN: &str = "e17b9a63-04f8-4d2c-8d59-b2c6f0e49a04";
const CHANGED: &str = "0d6a3c58-9e47-4b12-8f70-a5c1d2e7b906";

impl Running {
    fn sets_list(&self, l: &pb::ThreatList) -> Result<u64, String> {
        let list = Some(l.clone());
        let req = pb::SetThreatListRequest { list };
        let res = self.call::<pb::SetThreatListResponse>(SET, &req.encode_to_vec());
        res.map(|r| r.id)
    }

    fn lists(&self) -> Vec<pb::ThreatListStatus> {
        self.call::<pb::ListThreatListsResponse>(LIST, b"")
            .unwrap()
            .lists
    }

    /// Waits until `is` holds of the only list, but not for ever.
    fn list_is(&self, is: impl Fn(&pb::ThreatListStatus) -> bool) -> pb::ThreatListStatus {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let now = self.lists().remove(0);
            if is(&now) || Instant::now() > deadline {
                assert!(is(&now), "{now:?}");
                return now;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub(super) fn raised(&self, rule: &str) -> Vec<pb::Alert> {
        let all = self.alerts().into_iter();
        all.filter(|a| a.rule_id == rule).collect()
    }

    pub(super) fn tells(&self, source: &str, text: &str, fields: &[(&str, &str)]) {
        let mut b = Batch::new();
        b.clear("web-01");
        let mut e = Event::new(state::now(), source, Limits::DEFAULT);
        e.set_message(text);
        for (n, v) in fields {
            e.push_field(n, v);
        }
        b.push(&e);
        self.push(&b).unwrap();
    }
}

#[test]
fn what_is_on_a_list_that_somebody_publishes_raises_alerts_until_it_is_removed() {
    let (dir, shop) = (Dir::new(), Shop::open());
    shop.put(
        "drop.txt",
        b"; The list\n45.9.20.0/24 ; SBL1\n45.9.21.7 ; SBL2\n",
    );
    let hub = Running::start(&dir);
    let talked = |ip| {
        let out = [("source.ip", "10.0.0.5"), ("destination.ip", ip)];
        hub.tells("app", "connected", &out);
    };
    talked("45.9.20.9");
    assert!(hub.raised(TALKED).is_empty());

    let given = pb::ThreatList {
        name: "Gangs".into(),
        enabled: true,
        is_web: true,
        url: format!("http://{}/latest/drop.txt", shop.addr),
        hours: 24,
        ..Default::default()
    };
    let id = hub.sets_list(&given).unwrap();
    let got = hub.list_is(|l| l.got_unix_nanos != 0 && !l.is_getting);
    assert_eq!((got.networks, &*got.problem), (2, ""));
    assert_eq!(got.origin, format!("http://{}", shop.addr));
    assert_eq!(got.list.unwrap().url, "");

    talked("45.9.20.9");
    talked("45.9.22.9");
    let alerts = hub.raised(TALKED);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let about: Vec<_> = alerts[0].about.iter().map(|f| &*f.value).collect();
    assert_eq!(about, ["web-01", "45.9.20.9"]);
    let marked = hub.search("threat.feed.name=Gangs", 10);
    assert_eq!(marked.len(), 1);
    assert_eq!(
        field(&marked[0], "threat.enrichments.matched.field"),
        "destination.ip"
    );
    // On the internet such addresses come by all day. One that signs in is
    // another matter.
    hub.push(&failed_logins(1, "45.9.21.7", state::now()))
        .unwrap();
    assert!(hub.raised(SIGNED_IN).is_empty());
    let text = "Accepted password for root from 45.9.21.7 port 52222 ssh2";
    hub.tells("sshd", text, &[]);
    assert_eq!(hub.raised(SIGNED_IN).len(), 1);
    assert_eq!(hub.list_is(|_| true).hits, 3);

    // Nobody but the hub says what is on a list.
    let lie = [
        ("threat.enrichments.matched.field", "destination.ip"),
        ("threat.feed.name", "Gangs"),
        ("threat.enrichments.matched.atomic", "192.0.2.77"),
    ];
    hub.tells("app", "x", &lie);
    assert_eq!(hub.raised(TALKED).len(), 1);

    // There is a newer one, and then a page that is none.
    let refresh = pb::RefreshThreatListRequest { id };
    let refresh = || hub.call::<pb::RefreshThreatListResponse>(AGAIN, &refresh.encode_to_vec());
    shop.put("drop.txt", b"45.9.22.0/24\n45.9.23.0/24\n45.9.24.0/24\n");
    refresh().unwrap();
    hub.list_is(|l| l.networks == 3);
    shop.put("drop.txt", b"<html>Sorry</html>");
    refresh().unwrap();
    let bad = hub.list_is(|l| !l.problem.is_empty());
    assert!(bad.problem.contains("page for people"), "{bad:?}");
    talked("45.9.22.9");
    assert_eq!(hub.raised(TALKED).len(), 2);

    assert!(hub.raised(CHANGED).is_empty());
    let gone = pb::RemoveThreatListRequest { id };
    let _: pb::RemoveThreatListResponse = hub.call(DROP, &gone.encode_to_vec()).unwrap();
    talked("45.9.23.9");
    assert_eq!(hub.raised(TALKED).len(), 2);
    assert_eq!(hub.raised(CHANGED).len(), 1);
    assert!(hub.stop(Duration::from_secs(5)));
}

#[test]
fn a_viewer_sees_which_lists_there_are_and_not_what_is_written_on_them() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let given = pb::ThreatList {
        name: "Mine".into(),
        enabled: true,
        entries: "bad.example.com\n".into(),
        ..Default::default()
    };
    let id = hub.sets_list(&given).unwrap();
    let wrong = pb::ThreatList {
        name: "Other".into(),
        entries: "what".into(),
        ..given
    };
    let why = hub.sets_list(&wrong).unwrap_err();
    assert!(why.contains("invalid_argument") && why.contains("line 1"));
    let req = pb::ReadThreatEntriesRequest { id };
    let read = |who: &str| hub.call_as::<pb::ReadThreatEntriesResponse>(who, READ, &req);
    assert_eq!(read(&hub.session).unwrap().entries, "bad.example.com\n");
    let ann = hub.sign_in("ann", false);
    assert!(read(&ann).unwrap_err().contains("permission_denied"));
    let all = pb::ListThreatListsRequest::default();
    let all = hub.call_as::<pb::ListThreatListsResponse>(&ann, LIST, &all);
    let all = all.unwrap().lists;
    assert_eq!((all.len(), all[0].names), (1, 1));
    assert_eq!(all[0].list.as_ref().unwrap().entries, "");
    hub.tells("app", "x", &[("dns.question.name", "www.bad.example.com")]);
    assert_eq!(hub.search("threat.feed.name=Mine", 9).len(), 1);
    assert!(hub.stop(Duration::from_secs(5)));
}
