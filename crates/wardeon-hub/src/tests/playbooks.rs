// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A playbook, from the events that an agent sends to what it is told to do
//! about them.

#![allow(clippy::indexing_slicing)]

use pb::{ActionKind as Kind, ActionState as State, PlaybookScope as Scope};

use super::*;

const LIST: &str = "/wardeon.v1.PlaybookService/ListPlaybooks";
const TRIGGERS: &str = "/wardeon.v1.PlaybookService/ListTriggers";
const TRY: &str = "/wardeon.v1.PlaybookService/TryPlaybook";
const SET: &str = "/wardeon.v1.PlaybookService/SetPlaybook";
const DROP: &str = "/wardeon.v1.PlaybookService/RemovePlaybook";
const TAKE: &str = "/wardeon.v1.ResponseService/TakeActions";
const ACTIONS: &str = "/wardeon.v1.ResponseService/ListActions";
const HOSTS: &str = "/wardeon.v1.ResponseService/ListResponders";
const DECIDE: &str = "/wardeon.v1.ResponseService/DecideAction";

/// "SSH passwords being guessed", which counts by address.
const GUESSED: &str = "8551fb23-7ee8-4d3a-91bb-96c589c6a42d";
const BOUND: Duration = Duration::from_secs(5);

fn block() -> pb::Playbook {
    pb::Playbook {
        name: "Keep guessers out".into(),
        enabled: true,
        rule_ids: vec![GUESSED.into()],
        kind: Kind::BlockAddress,
        scope: Scope::Host,
        minutes: 60,
        most_per_hour: 2,
        ..Default::default()
    }
}

impl Running {
    fn sets(&self, p: &pb::Playbook) -> u64 {
        let req = pb::SetPlaybookRequest {
            playbook: Some(p.clone()),
        };
        let res: pb::SetPlaybookResponse = self.call(SET, &req.encode_to_vec()).unwrap();
        res.id
    }

    fn playbook(&self) -> pb::PlaybookStatus {
        let all: pb::ListPlaybooksResponse = self.call(LIST, b"").unwrap();
        all.playbooks[0].clone()
    }

    /// The agent of `host` says what it can do, and is told what to do.
    fn acts_on(&self, host: &str) -> Vec<pb::HostAction> {
        let req = pb::TakeActionsRequest {
            sender: host.into(),
            able: vec![Kind::BlockAddress, Kind::LockAccount],
            ..Default::default()
        };
        let res = self.post_as(&bearer(host), TAKE, "proto", &req.encode_to_vec());
        answer::<pb::TakeActionsResponse>(&res).unwrap().begin
    }

    /// Whether `host` lets the hub act on it.
    fn lets(&self, host: &str) -> bool {
        let all: pb::ListRespondersResponse = self.call(HOSTS, b"").unwrap();
        all.responders.iter().any(|r| r.host == host && r.online)
    }

    fn all_actions(&self) -> Vec<pb::Action> {
        let all: pb::ListActionsResponse = self.call(ACTIONS, b"").unwrap();
        all.actions
    }

    /// Waits until `is` is so.
    fn sees(&self, what: &str, is: impl Fn(&Running) -> bool) {
        let end = Instant::now() + BOUND;
        while !is(self) {
            assert!(Instant::now() < end, "never {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn guesses(&self, ip: &str) {
        self.push(&failed_logins(20, ip, state::now())).unwrap();
    }
}

#[test]
fn an_address_that_guesses_is_blocked_where_it_did_without_anybody() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.sets(&block());
    std::thread::scope(|s| {
        let hub = &hub;
        let waits = s.spawn(move || (hub.acts_on("web-01"), Instant::now()));
        hub.sees("there", |h| h.lets("web-01"));
        let at = Instant::now();
        hub.guesses("203.0.113.9");
        let (begin, done) = waits.join().unwrap();
        assert!(done - at < Duration::from_secs(1), "{:?}", done - at);
        assert_eq!(begin.len(), 1);
        assert_eq!(
            (begin[0].kind, begin[0].target.as_str(), begin[0].seconds),
            (Kind::BlockAddress, "203.0.113.9", 3600)
        );
        // More of the same alert is no reason to ask again.
        hub.guesses("203.0.113.9");
        // Where somebody who is signed in comes from stays open.
        let away = "x-forwarded-for: 198.51.100.7\r\n";
        let admin = format!("{}{away}", hub.session);
        let _: pb::ListPlaybooksResponse = hub
            .call_as(&admin, LIST, &pb::ListPlaybooksRequest::default())
            .unwrap();
        // Their browser may have another address too.
        hub.playbook();
        hub.guesses("198.51.100.7");
        hub.sees("left alone", |h| !h.playbook().problem.is_empty());
        let one = hub.playbook();
        assert!(
            one.problem.contains("signed in to the console"),
            "{}",
            one.problem
        );
        assert_eq!(one.runs, 1);
        // What it is told to leave alone is noted, and is no problem.
        let p = one.playbook.unwrap();
        hub.sets(&pb::Playbook {
            keep: vec!["192.0.2.0/24".into()],
            ..p
        });
        hub.guesses("192.0.2.9");
        hub.sees("left", |h| h.deeds("playbook-not-done").len() == 2);
        assert_eq!(hub.playbook().problem, "");
        // What an agent kept while it was away is over by now.
        let past = state::now() - 2 * 3_600_000_000_000;
        hub.push(&failed_logins(20, "203.0.113.50", past)).unwrap();
        hub.sees("too late", |h| h.playbook().problem.contains("an hour ago"));
        // It asks twice an hour at most, and says so once.
        for n in 1..=4 {
            hub.guesses(&format!("203.0.113.{}", 100 + n));
        }
        hub.sees("at its limit", |h| {
            h.playbook().problem.contains("its limit")
        });
        hub.sees("told", |h| h.deeds("playbook-limit").len() == 1);
    });
    let all = hub.all_actions();
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(
        (all[1].playbook.as_str(), all[1].asked_by.as_str()),
        ("Keep guessers out", "")
    );
    assert_eq!(all[1].reason, "SSH passwords being guessed");
    assert!(hub.alerts().iter().any(|a| a.id == all[1].alert_id));
    hub.sees("an alert", |h| {
        h.alerts()
            .iter()
            .any(|a| a.title == "A playbook reached its limit")
    });
    assert_eq!(hub.deeds("playbook-limit").len(), 1);
    assert_eq!(
        hub.deeds("response-asked")[0].0,
        "the playbook \"Keep guessers out\" asked to block 203.0.113.9 on web-01 for 1 hour: SSH \
         passwords being guessed"
    );
    // After a restart the limit still counts what was asked for before.
    drop(hub);
    let hub = Running::start(&dir);
    std::thread::scope(|s| {
        let hub = &hub;
        s.spawn(move || hub.acts_on("web-01"));
        hub.sees("there", |h| h.lets("web-01"));
        hub.guesses("203.0.113.200");
        hub.sees("at its limit", |h| {
            h.playbook().problem.contains("its limit")
        });
        assert!(hub.stop(BOUND));
    });
}

#[test]
fn one_that_asks_first_does_nothing_until_an_administrator_agrees() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.sets(&pb::Playbook {
        asks: true,
        scope: Scope::EveryHost,
        ..block()
    });
    std::thread::scope(|s| {
        let hub = &hub;
        let one = s.spawn(move || hub.acts_on("web-01"));
        let two = s.spawn(move || hub.acts_on("web-02"));
        hub.sees("there", |h| h.lets("web-01") && h.lets("web-02"));
        hub.guesses("203.0.113.9");
        hub.sees("asked", |h| h.all_actions().len() == 2);
        let all = hub.all_actions();
        assert!(all.iter().all(|a| a.state == State::Waiting), "{all:?}");
        hub.sees("an alert", |h| {
            let waits = "An action on a host waits for an administrator";
            h.alerts().iter().any(|a| a.title == waits)
        });
        assert!(!one.is_finished() && !two.is_finished(), "told too early");
        for (a, agree) in all.iter().zip([true, false]) {
            let req = pb::DecideActionRequest { id: a.id, agree };
            let _: pb::DecideActionResponse = hub.call(DECIDE, &req.encode_to_vec()).unwrap();
        }
        let agreed = if all[0].host == "web-01" { one } else { two };
        assert_eq!(agreed.join().unwrap()[0].id, all[0].id);
        let said = &hub.deeds("response-declined")[0].0;
        assert!(
            said.contains("which the playbook \"Keep guessers out\" asked for"),
            "{said}"
        );
        assert!(hub.stop(BOUND));
    });
}

#[test]
fn an_administrator_tries_changes_and_removes_one() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    hub.guesses("203.0.113.9");
    let req = pb::TryPlaybookRequest {
        playbook: Some(block()),
    };
    let res: pb::TryPlaybookResponse = hub.call(TRY, &req.encode_to_vec()).unwrap();
    assert_eq!((res.alerts, res.runs, res.over), (1, 0, 0));
    assert_eq!(res.trials[0].target, "203.0.113.9");
    assert_eq!(res.trials[0].problem, "web-01 does not let the hub do it");
    let all: pb::ListPlaybooksResponse = hub.call(LIST, b"").unwrap();
    assert!(all.playbooks.is_empty(), "a trial is kept");
    let req = pb::ListTriggersRequest {
        kind: Kind::BlockAddress,
    };
    let res: pb::ListTriggersResponse = hub.call(TRIGGERS, &req.encode_to_vec()).unwrap();
    assert!(res.triggers.iter().any(|t| t.rule_id == GUESSED));

    let id = hub.sets(&block());
    hub.sets(&pb::Playbook {
        id,
        name: "Guessers".into(),
        enabled: false,
        ..block()
    });
    assert_eq!(hub.playbook().rule_titles, ["SSH passwords being guessed"]);
    let req = pb::RemovePlaybookRequest { id };
    let _: pb::RemovePlaybookResponse = hub.call(DROP, &req.encode_to_vec()).unwrap();
    let said = |action| hub.deeds(action)[0].0.clone();
    assert!(said("playbook-added").contains("without asking anybody"));
    assert!(said("playbook-changed").contains("which is called \"Guessers\" now"));
    assert!(said("playbook-removed").contains("\"Guessers\""));
    hub.sees("an alert", |h| {
        let changed = "What Wardeon does by itself was changed";
        h.alerts()
            .iter()
            .any(|a| a.title == changed && a.count == 3)
    });
}
