// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An action on a host, from who asks for it at the console to the agent that
//! waits for it.

#![allow(clippy::indexing_slicing)]

use pb::{ActionKind as Kind, ActionOutcome, ActionState as State, StandingAction};

use super::*;

const TAKE: &str = "/wardeon.v1.ResponseService/TakeActions";
const LIST: &str = "/wardeon.v1.ResponseService/ListActions";
const HOSTS: &str = "/wardeon.v1.ResponseService/ListResponders";
const START: &str = "/wardeon.v1.ResponseService/StartAction";
const DECIDE: &str = "/wardeon.v1.ResponseService/DecideAction";
const END: &str = "/wardeon.v1.ResponseService/EndAction";
const REMOVE: &str = "/wardeon.v1.AgentService/RemoveAgent";

const BOUND: Duration = Duration::from_secs(5);

fn calls(able: &[Kind], standing: &[(u64, u64)], outcomes: &[(u64, &str)]) -> Vec<u8> {
    let of = |&(id, seconds): &(u64, u64)| StandingAction { id, seconds };
    let came = |&(id, problem): &(u64, &str)| ActionOutcome {
        id,
        problem: problem.into(),
    };
    pb::TakeActionsRequest {
        sender: "web-01".into(),
        able: able.into(),
        standing: standing.iter().map(of).collect(),
        outcomes: outcomes.iter().map(came).collect(),
    }
    .encode_to_vec()
}

fn ask(kind: Kind, target: &str) -> pb::StartActionRequest {
    pb::StartActionRequest {
        hosts: vec!["web-01".into()],
        kind,
        target: target.into(),
        minutes: 60,
        reason: "it guesses passwords".into(),
        ..Default::default()
    }
}

impl Running {
    /// The agent of web-01 calls and is answered.
    fn takes(&self, req: &[u8]) -> Result<pb::TakeActionsResponse, String> {
        answer(&self.post_as(&bearer("web-01"), TAKE, "proto", req))
    }

    fn actions(&self) -> Vec<pb::Action> {
        self.call::<pb::ListActionsResponse>(LIST, b"")
            .unwrap()
            .actions
    }

    fn responders(&self) -> Vec<pb::Responder> {
        let all: pb::ListRespondersResponse = self.call(HOSTS, b"").unwrap();
        all.responders
    }

    /// Waits until the agent is there.
    fn waits(&self) {
        let end = Instant::now() + BOUND;
        while !self.responders().iter().any(|r| r.online) {
            assert!(Instant::now() < end, "no agent came");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn starts(&self, who: &str, req: &pb::StartActionRequest) -> Result<pb::Action, String> {
        self.call_as::<pb::StartActionResponse>(who, START, req)
            .map(|r| r.actions[0].clone())
    }
}

#[test]
fn an_agent_that_waits_hears_of_a_block_at_once() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let analyst = hub.sign_in("ann", false);
    // Nobody does anything on a host that did not say that it lets the hub.
    let e = hub.starts(&analyst, &ask(Kind::BlockAddress, "203.0.113.9"));
    assert!(e.unwrap_err().contains("does not let the hub"));
    std::thread::scope(|s| {
        let waits = s.spawn(|| {
            let got = hub.takes(&calls(&[Kind::BlockAddress], &[], &[]));
            (got.unwrap(), Instant::now())
        });
        hub.waits();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!waits.is_finished(), "it did not wait");
        let asked = Instant::now();
        let a = hub
            .starts(&analyst, &ask(Kind::BlockAddress, "203.0.113.9"))
            .unwrap();
        assert_eq!((a.state, a.asked_by.as_str()), (State::Asked, "ann"));
        let (got, at) = waits.join().unwrap();
        assert!(at - asked < Duration::from_secs(1), "{:?}", at - asked);
        let begin = &got.begin[0];
        assert_eq!(
            (begin.id, &*begin.target, begin.seconds),
            (a.id, "203.0.113.9", 3600)
        );

        // The agent says that it did it, and waits again.
        let (hub, id) = (&hub, a.id);
        let waits =
            s.spawn(move || hub.takes(&calls(&[Kind::BlockAddress], &[(id, 3600)], &[(id, "")])));
        let end = Instant::now() + BOUND;
        while hub.actions()[0].state != State::InForce {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
        let id = pb::EndActionRequest { id: a.id };
        let gone: pb::EndActionResponse = hub.call_as(&analyst, END, &id).unwrap();
        assert_eq!(gone.action.unwrap().state, State::Ending);
        assert_eq!(waits.join().unwrap().unwrap().end, [a.id]);
    });
    let said = |action| {
        hub.deeds(action)
            .into_iter()
            .map(|d| d.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        said("response-asked"),
        [
            "ann asked to block 203.0.113.9 on web-01 for 1 hour: it guesses passwords from 127.0.0.1"
        ]
    );
    assert_eq!(
        said("response-done"),
        ["the host did it: block 203.0.113.9 on web-01"]
    );
    assert_eq!(said("response-undone").len(), 1);
}

#[test]
fn an_administrator_decides_what_an_analyst_may_not() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let analyst = hub.sign_in("ann", false);
    let viewer = hub.sign_in("eve", false);
    std::thread::scope(|s| {
        let able = [Kind::BlockAddress, Kind::LockAccount];
        let hub = &hub;
        let waits = s.spawn(move || hub.takes(&calls(&able, &[], &[])).unwrap());
        hub.waits();
        assert!(
            hub.starts(&viewer, &ask(Kind::BlockAddress, "203.0.113.9"))
                .is_err()
        );
        let a = hub
            .starts(&analyst, &ask(Kind::LockAccount, "bob"))
            .unwrap();
        assert_eq!(a.state, State::Waiting);
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waits.is_finished(), "it was told before anybody agreed");
        let yes = pb::DecideActionRequest {
            id: a.id,
            agree: true,
        };
        let no = hub.call_as::<pb::DecideActionResponse>(&analyst, DECIDE, &yes);
        assert!(no.is_err(), "an analyst agreed");
        let _: pb::DecideActionResponse = hub.call(DECIDE, &yes.encode_to_vec()).unwrap();
        assert_eq!(waits.join().unwrap().begin[0].id, a.id);
        // The host cannot, which raises an alert.
        let waits = s.spawn(move || hub.takes(&calls(&able, &[], &[(a.id, "no account bob")])));
        let end = Instant::now() + BOUND;
        let about = |a: &pb::Alert| a.title.contains("could not act");
        while !hub.alerts().iter().any(about) {
            assert!(Instant::now() < end, "{:?}", hub.alerts());
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(hub.actions()[0].problem, "no account bob");
        // Removed, it is not left waiting.
        let gone = pb::RemoveAgentRequest {
            name: "web-01".into(),
        };
        let _: pb::RemoveAgentResponse = hub.call(REMOVE, &gone.encode_to_vec()).unwrap();
        let e = waits.join().unwrap().unwrap_err();
        assert!(e.contains("this agent was removed"), "{e}");
    });
    assert!(hub.responders().is_empty());
}

#[test]
fn nobody_blocks_where_they_are_themselves() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    std::thread::scope(|s| {
        s.spawn(|| hub.takes(&calls(&[Kind::BlockAddress], &[], &[])));
        hub.waits();
        let e = hub.starts(&hub.session, &ask(Kind::BlockAddress, "::ffff:127.0.0.1"));
        assert!(e.unwrap_err().contains("come from yourself"));
        assert!(hub.stop(BOUND));
    });
}

#[test]
fn a_second_agent_of_the_same_name_does_not_make_both_spin() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let req = calls(&[Kind::BlockAddress], &[], &[]);
    std::thread::scope(|s| {
        let first = s.spawn(|| hub.takes(&req));
        hub.waits();
        let second = s.spawn(|| hub.takes(&req));
        let e = first.join().unwrap().unwrap_err();
        assert!(e.contains("another agent calls with this name"), "{e}");
        assert!(!second.is_finished());
        assert!(hub.responders()[0].online);
        // A hub with agents that wait stops as fast as one without.
        let at = Instant::now();
        assert!(hub.stop(BOUND));
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
        assert!(second.join().unwrap().unwrap().begin.is_empty());
    });
}

#[test]
fn an_agent_acts_for_itself_alone() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let req = pb::TakeActionsRequest {
        sender: "db-01".into(),
        ..Default::default()
    };
    for who in [bearer("web-01"), hub.session.clone(), String::new()] {
        let res = hub.post_as(&who, TAKE, "proto", &req.encode_to_vec());
        assert!(answer::<pb::TakeActionsResponse>(&res).is_err());
    }
}
