// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What laws and standards ask for, held against what the hub knows, as
//! somebody at the console sees it.

#![allow(clippy::indexing_slicing)]

use pb::{Holding, ProofKind};

use super::*;

const LIST: &str = "/wardeon.v1.ComplianceService/ListFrameworks";
const ONE: &str = "/wardeon.v1.ComplianceService/GetFramework";

/// One of each kind.
const OWN: &str = r#"
id: own
name: Our rules
about: Us.
source: https://example.org
requirements:
  - {id: a, title: Sudo asks, area: A, checks: [sudo-password], yours: Who may.}
  - {id: b, title: Root is one, area: A, checks: [AC-6], watches: [T1110]}
  - {id: c, title: Nothing has it, area: A, checks: [windows-firewall]}
  - {id: d, title: Guesses are seen, area: B, watches: [T1110.001]}
  - {id: e, title: Nobody looks, area: B, watches: [T9999]}
  - {id: f, title: The hub works, area: B, proofs: [heard, inventory, compared, patched, told, handled]}
  - {id: g, title: Kept, area: B, keeps-days: 30}
  - {id: h, title: Kept long, area: B, keeps-days: 365}
"#;

impl Running {
    fn framework(&self, filter: &str) -> pb::GetFrameworkResponse {
        let req = pb::GetFrameworkRequest {
            id: "own".into(),
            filter: filter.into(),
            after_unix_nanos: 1,
        };
        let res: pb::GetFrameworkResponse = self.call(ONE, &req.encode_to_vec()).unwrap();
        assert!(!res.partial);
        res
    }

    fn requirement(&self, id: &str) -> pb::Requirement {
        let all = self.framework("").requirements;
        all.into_iter().find(|r| r.id == id).unwrap()
    }
}

fn proof(r: &pb::Requirement, kind: ProofKind) -> (Holding, &str) {
    let p = r.proofs.iter().find(|p| p.kind == kind).unwrap();
    (p.state, &p.found)
}

#[test]
fn what_is_asked_for_is_held_against_what_the_hub_knows() {
    let dir = Dir::new();
    let own = Dir::new();
    std::fs::write(own.path().join("own.yml"), OWN).unwrap();
    let folder = own.path().display().to_string();
    let hub = Running::with(&dir, |name| {
        (name == "WARDEON_HUB_COMPLIANCE").then(|| folder.clone())
    });
    let list = |filter: &str| {
        let filter = filter.to_owned();
        let req = pb::ListFrameworksRequest { filter }.encode_to_vec();
        let res: pb::ListFrameworksResponse = hub.call(LIST, &req).unwrap();
        res
    };
    let states = |filter: &str| -> Vec<Holding> {
        let all = hub.framework(filter).requirements;
        all.iter().map(|r| r.state).collect()
    };
    use Holding::{Fails, Holds, Unknown};

    // Nobody told anything yet: nothing holds because nobody knows better.
    let all = list("");
    assert_eq!(
        (all.frameworks.len(), all.hosts, all.partial),
        (9, 0, false)
    );
    for f in &all.frameworks {
        let of = f.fails + f.unknown + f.holds;
        assert!(of > 0 && f.source.starts_with("https://"), "{f:?}");
    }
    assert_eq!(states("")[..3], [Unknown; 3]);

    let base = [("linux.there", "yes", ""), ("sudo.there", "yes", "")];
    let bad = ("sudo.no-password", "yes", "deploy");
    hub.is_set("web-01", &base);
    // Of the others nobody knows.
    let all = list("");
    assert_eq!((all.hosts, all.untold), (1, 2));
    assert!(all.untold_hosts[1] == "web-02" && states("")[0] == Unknown);
    assert!(states("web-01")[0] == Holds && list("web-01").untold == 0);
    hub.is_set("web-02", &[&base[..], &[bad]].concat());
    hub.is_set(&"s".repeat(128), &base);
    let sudo = hub.requirement("a");
    assert_eq!((sudo.state, sudo.yours.as_str()), (Fails, "Who may."));
    assert_eq!((sudo.checks[0].passed, sudo.checks[0].failed), (2, 1));
    assert!(sudo.rules.is_none() && sudo.proofs.is_empty());
    // A control stands for all that is part of it, and what fails is first.
    let root = hub.requirement("b");
    assert!(root.state == Fails && root.checks.len() > 1);
    assert!(root.checks[0].failed > 0);
    // No host has what it is about.
    assert_eq!(hub.requirement("c").state, Unknown);
    // Only the hosts that were asked for.
    assert_eq!(
        (hub.framework("WEB 01").hosts, states("web-01")[0]),
        (1, Holds)
    );
    assert_eq!(states("web-02")[0], Fails);
    // What somebody lives with holds, and is counted apart.
    hub.accept("sudo-password", "web-02", "keys only").unwrap();
    let sudo = hub.requirement("a");
    let c = &sudo.checks[0];
    assert_eq!(
        (sudo.state, c.passed, c.failed, c.accepted),
        (Holds, 2, 0, 1)
    );
    // Also where nobody does better.
    assert_eq!(states("web-02")[0], Holds);

    // Rules that run, with the alerts they raised.
    let guesses = |hub: &Running| hub.requirement("d").rules.unwrap();
    let rules = guesses(&hub);
    assert!(rules.state == Holds && rules.running > 0);
    assert_eq!((rules.alerts, rules.last_unix_nanos), (0, 0));
    hub.push(&failed_logins(10, "203.0.113.9", state::now()))
        .unwrap();
    let raised = hub.alerts();
    assert!(!raised.is_empty());
    let rules = guesses(&hub);
    assert!(rules.alerts > 0 && rules.last_unix_nanos > 0, "{raised:?}");
    let nobody = hub.requirement("e");
    assert_eq!((nobody.state, nobody.rules.unwrap().running), (Fails, 0));

    let works = hub.requirement("f");
    assert_eq!(works.proofs.len(), 6);
    assert_eq!(
        proof(&works, ProofKind::Told),
        (Fails, "No channel is told of alerts.")
    );
    let (state, found) = proof(&works, ProofKind::Inventory);
    assert!(state == Holds && found.starts_with("3 hosts"), "{found}");
    assert_eq!(proof(&works, ProofKind::Handled).0, Holds);
    assert_eq!(works.state, Fails);

    let (kept, long) = (hub.requirement("g"), hub.requirement("h"));
    assert_eq!(
        (kept.state, long.state),
        (Holds, Fails),
        "{kept:?} {long:?}"
    );
    assert!(long.proofs[0].found.contains("it takes 365"));

    // What is counted is what is listed.
    let one = hub.framework("").framework.unwrap();
    assert_eq!(list("").frameworks.last(), Some(&one));
    let counted = (one.fails + one.unknown + one.holds) as usize;
    assert_eq!(counted, states("").len());

    let none = pb::GetFrameworkRequest {
        id: "none".into(),
        ..Default::default()
    };
    let none: pb::GetFrameworkResponse = hub.call(ONE, &none.encode_to_vec()).unwrap();
    assert_eq!(none, pb::GetFrameworkResponse::default());
    let long = pb::ListFrameworksRequest {
        filter: "x".repeat(200),
    };
    let long: Result<pb::ListFrameworksResponse, _> = hub.call(LIST, &long.encode_to_vec());
    assert!(long.unwrap_err().contains("invalid_argument"));
}
