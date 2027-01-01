// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a playbook may say, whom it leaves alone and what it would have
//! done.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt as _;

use talus::{Talus, WriteBatch};
use wardeon_detect::ruleset::Source;

use super::*;
use crate::alerts;
use crate::proto::wardeon::v1::{Alert, Field, TryPlaybookResponse};
use crate::testing::Dir;
use kinetio_http::protobuf::Message as _;

const NOW: i64 = 1_800_000_000 * 1_000_000_000;
const MINUTE: i64 = 60_000_000_000;
const GUESSED: &str = "guessed";

const RULES: &str = "\
title: Passwords guessed
id: guessed
level: high
logsource:
  product: linux
detection:
  sel:
    message|contains: odd
  condition: sel
wardeon:
  group-by: [source.ip]
---
title: Account used
id: used
level: low
logsource:
  product: linux
detection:
  sel:
    message|contains: used
  condition: sel
wardeon:
  group-by: [host.name, user.name]
---
title: Only for others
id: quiet
level: low
logsource:
  product: linux
detection:
  sel:
    message|contains: quiet
  condition: sel
wardeon:
  group-by: [source.ip]
---
title: Many quiet ones
id: many
level: low
correlation:
  type: event_count
  rules: [quiet]
  group-by: [host.name]
  timespan: 1m
  condition:
    gte: 3
";

fn rules() -> Ruleset {
    let source = Source {
        origin: "test",
        text: RULES,
    };
    Ruleset::load(&[source])
}

fn block() -> Playbook {
    Playbook {
        name: "Keep guessers out".into(),
        enabled: true,
        rule_ids: vec![GUESSED.into()],
        kind: Kind::BlockAddress,
        scope: Scope::Host,
        minutes: 60,
        most_per_hour: 20,
        ..Playbook::default()
    }
}

fn open(dir: &Dir) -> (Arc<Playbooks>, mpsc::Receiver<Seen>) {
    Playbooks::open(dir.path(), &rules()).unwrap()
}

fn set(all: &Playbooks, p: &Playbook) -> Result<Change, String> {
    match all.set(&rules(), p, "gembit", NOW) {
        Ok(c) => Ok(c),
        Err(Failed::Asked(why)) => Err(why),
        Err(Failed::File(e)) => Err(format!("file: {e}")),
    }
}

/// An alert of the rule `rule` about `field`, from `hosts`, `ago` minutes
/// before now.
fn alert(rule: &str, field: &str, value: &str, hosts: &[&str], ago: i64) -> Alert {
    let at = NOW - ago * MINUTE;
    Alert {
        id: alerts::next_id(0, at, 1),
        rule_id: rule.into(),
        title: "Passwords guessed".into(),
        about: vec![Field {
            name: field.into(),
            value: value.into(),
        }],
        senders: hosts.iter().map(|h| (*h).to_owned()).collect(),
        last_unix_nanos: at,
        updated_unix_nanos: at,
        ..Alert::default()
    }
}

fn target(p: &Playbook, a: &Alert) -> Result<String, String> {
    let here = |ip: std::net::IpAddr| ip.to_string() == "198.51.100.7";
    Seen::new(a, 0, "web-01").target(p, here).map_err(|l| l.why)
}

#[test]
fn a_playbook_is_kept_and_follows_its_rules_while_it_is_on() {
    let dir = Dir::new();
    let (all, _seen) = open(&dir);
    let rule = rules().find(GUESSED).unwrap();
    assert!(!all.wants(rule));
    let given = Playbook {
        name: " Keep\u{e9} guessers \\out ".into(),
        keep: vec![
            "10.0.0.0/8".into(),
            " 192.0.2.1".into(),
            "10.0.0.0/8".into(),
        ],
        asks: true,
        ..block()
    };
    let made = set(&all, &given).unwrap();
    assert!(made.before.is_none() && made.now.id > 0);
    assert!(all.wants(rule));
    assert!(!all.wants(rules().find("used").unwrap()));
    let mode = std::fs::metadata(dir.path().join(FILE)).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);

    // The hub is started again.
    let (all, _seen) = open(&dir);
    let (told, unread) = all.all(&rules());
    assert_eq!((told.len(), unread), (1, 0));
    let p = told[0].playbook.clone().unwrap();
    assert_eq!(p, made.now);
    assert_eq!(p.name, "Keep\u{e9} guessers \\out");
    assert_eq!(p.keep, ["10.0.0.0/8", "192.0.2.1"]);
    assert_eq!(told[0].rule_titles, ["Passwords guessed"]);
    assert_eq!(
        (told[0].by.as_str(), told[0].changed_unix_nanos),
        ("gembit", NOW)
    );
    assert!(all.wants(rule));

    let off = Playbook {
        enabled: false,
        ..p.clone()
    };
    assert_eq!(set(&all, &off).unwrap().before.unwrap(), p);
    assert!(!all.wants(rule));
    assert_eq!(all.remove(&rules(), p.id).unwrap(), off);
    assert!(matches!(all.remove(&rules(), p.id), Err(Failed::Asked(_))));
    assert_eq!(set(&all, &off).err().unwrap(), "this playbook is gone");
}

#[test]
fn what_makes_no_sense_is_refused_in_words() {
    let dir = Dir::new();
    let (all, _seen) = open(&dir);
    type Edit = fn(&mut Playbook);
    let cases: [(Edit, &str); 15] = [
        (|p| p.name = " ".into(), "a name has"),
        (|p| p.name = "x".repeat(61), "a name has"),
        (|p| p.name = "a\nby mallory".into(), "a name has"),
        (|p| p.kind = Kind::StopProcess, "blocks an address, locks"),
        (|p| p.scope = Scope::Unspecified, "on which hosts"),
        (
            |p| (p.kind, p.scope) = (Kind::IsolateHost, Scope::EveryHost),
            "not all of them",
        ),
        (|p| p.minutes = 14, "from 15 minutes"),
        (|p| p.minutes = MAX_MINUTES + 1, "31 days"),
        (|p| p.most_per_hour = 0, "from 1 to 200"),
        (|p| p.rule_ids.clear(), "choose 1 to 50 rules"),
        (
            |p| p.rule_ids = vec!["nothing".into()],
            "no rule \"nothing\"",
        ),
        (|p| p.rule_ids = vec!["quiet".into()], "no rule \"quiet\""),
        (
            |p| p.rule_ids = vec!["used".into()],
            "\"Account used\" are not about one source.ip",
        ),
        (|p| p.kind = Kind::LockAccount, "not about one user.name"),
        (
            |p| p.keep = vec!["our office".into()],
            "no address and no network",
        ),
    ];
    for (edit, why) in cases {
        let mut p = block();
        edit(&mut p);
        let got = set(&all, &p).err().unwrap();
        assert!(got.contains(why), "{got}");
    }
    set(&all, &block()).unwrap();
    let again = Playbook {
        name: "KEEP guessers out".into(),
        ..block()
    };
    assert!(set(&all, &again).err().unwrap().contains("already"));
    for i in 1..MAX_PLAYBOOKS {
        let p = Playbook {
            name: i.to_string(),
            ..block()
        };
        set(&all, &p).unwrap();
    }
    let more = Playbook {
        name: "one more".into(),
        ..block()
    };
    assert!(set(&all, &more).err().unwrap().contains("50 playbooks"));
}

#[test]
fn one_that_cannot_be_read_is_not_followed_and_not_lost() {
    let dir = Dir::new();
    let (all, _seen) = open(&dir);
    set(&all, &block()).unwrap();
    let path = dir.path().join(FILE);
    let text = std::fs::read_to_string(&path).unwrap();
    // What a later version added may be a limit.
    std::fs::write(&path, text.replace("most 20", "most 20\nonly-at night")).unwrap();
    let (all, _seen) = open(&dir);
    assert!(!all.wants(rules().find(GUESSED).unwrap()));
    assert_eq!(all.all(&rules()).1, 1);
    set(&all, &block()).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("only-at night"), "{text}");
}

#[test]
fn a_rule_can_be_chosen_if_its_alerts_are_about_the_right_thing() {
    let titles = |kind| -> Vec<String> {
        let all = triggers(kind, &rules());
        all.into_iter().map(|t| t.title).collect()
    };
    assert_eq!(titles(Kind::BlockAddress), ["Passwords guessed"]);
    assert_eq!(titles(Kind::LockAccount), ["Account used"]);
    assert_eq!(
        titles(Kind::IsolateHost),
        ["Account used", "Many quiet ones", "Passwords guessed"]
    );
}

#[test]
fn some_are_left_alone_whatever_the_alert_says() {
    let p = Playbook {
        keep: vec![
            "10.0.0.0/8".into(),
            "192.0.2.1".into(),
            "2001:db8::/32".into(),
        ],
        ..block()
    };
    let of = |ip: &str| target(&p, &alert(GUESSED, "source.ip", ip, &["web-01"], 1));
    assert_eq!(of("203.0.113.9").unwrap(), "203.0.113.9");
    assert_eq!(of("::ffff:203.0.113.9").unwrap(), "203.0.113.9");
    assert_eq!(of("2001:DB9::1").unwrap(), "2001:db9::1");
    for (ip, why) in [
        ("10.1.2.3", "leaves 10.1.2.3 alone"),
        ("::ffff:10.1.2.3", "leaves 10.1.2.3 alone"),
        ("192.0.2.1", "leaves"),
        ("2001:db8:1::5", "leaves"),
        ("198.51.100.7", "signed in to the console"),
        ("::ffff:198.51.100.7", "signed in to the console"),
        ("127.0.0.1", "nobody"),
        ("0.0.0.0", "anybody"),
        ("224.0.0.1", "anybody"),
        ("169.254.1.1", "anybody"),
        ("fe80::1", "anybody"),
        ("::1", "anybody"),
        ("not an address", "is no address"),
        ("10.0.0.0/8", "is no address"),
        ("", "too many things"),
    ] {
        let why = if why == "nobody" { "anybody" } else { why };
        let got = of(ip).unwrap_err();
        assert!(got.contains(why), "{ip}: {got}");
    }
    let lock = Playbook {
        kind: Kind::LockAccount,
        keep: vec!["Deploy".into()],
        ..block()
    };
    let of = |name: &str| target(&lock, &alert("used", "user.name", name, &["web-01"], 1));
    assert_eq!(of("bob").unwrap(), "bob");
    assert!(of("deploy").unwrap_err().contains("alone"));
    let cut = Playbook {
        kind: Kind::IsolateHost,
        keep: vec!["db-01".into()],
        ..block()
    };
    // The host that an alert is about, not whoever told of it.
    let of = |host: &str| target(&cut, &alert("used", "host.name", host, &["web-01"], 1));
    assert_eq!(of("web-02").unwrap(), "");
    assert!(of("DB-01").unwrap_err().contains("alone"));
}

fn stored(dir: &Dir, all: &[Alert]) -> Talus {
    let db = alerts::open(&dir.path().join("alerts")).unwrap();
    let mut rows = WriteBatch::default();
    for a in all {
        let mut body = Vec::new();
        a.encode(&mut body);
        let at = u64::try_from(a.updated_unix_nanos).unwrap();
        rows.push(at, a.rule_id.as_bytes(), 4, &body).unwrap();
    }
    db.write(&rows).unwrap();
    db
}

fn tried(p: &Playbook, all: &[Alert]) -> TryPlaybookResponse {
    let dir = Dir::new();
    let db = stored(&dir, all);
    past(&db, p, NOW, |_| false, |h| h != "db-01").unwrap()
}

#[test]
fn a_trial_says_what_would_have_been_done() {
    let p = Playbook {
        keep: vec!["192.0.2.0/24".into()],
        most_per_hour: 2,
        ..block()
    };
    let ip = "source.ip";
    let first = alert(GUESSED, ip, "203.0.113.1", &["web-01"], 300);
    let mut later = first.clone();
    later.count = 9;
    later.updated_unix_nanos += MINUTE;
    let res = tried(
        &p,
        &[
            // Two versions of one alert.
            first,
            later,
            // While that address is blocked already, and on another host.
            alert(GUESSED, ip, "203.0.113.1", &["web-01", "web-02"], 280),
            alert(GUESSED, ip, "192.0.2.5", &["web-01"], 200),
            alert(GUESSED, ip, "203.0.113.2", &["db-01"], 190),
            // Over the limit: three within an hour.
            alert(GUESSED, ip, "203.0.113.3", &["web-01"], 100),
            alert(GUESSED, ip, "203.0.113.4", &["web-01"], 90),
            alert(GUESSED, ip, "203.0.113.5", &["web-01"], 80),
            // Of another rule, and too long ago.
            alert("used", ip, "203.0.113.6", &["web-01"], 70),
            alert(GUESSED, ip, "203.0.113.7", &["web-01"], 8 * 24 * 60),
        ],
    );
    assert_eq!((res.alerts, res.runs, res.over), (7, 4, 1));
    let told: Vec<(&str, &str, &str)> = { res.trials.iter() }
        .map(|t| (t.target.as_str(), t.host.as_str(), t.problem.as_str()))
        .collect();
    assert_eq!(
        told,
        [
            ("203.0.113.5", "web-01", "it is over its limit for an hour"),
            ("203.0.113.4", "web-01", ""),
            ("203.0.113.3", "web-01", ""),
            ("203.0.113.2", "db-01", "db-01 does not let the hub do it"),
            ("", "web-01", "it leaves 192.0.2.5 alone"),
            ("203.0.113.1", "web-02", ""),
            ("203.0.113.1", "web-01", ""),
        ]
    );
    // On every host it is once for all.
    let all = Playbook {
        scope: Scope::EveryHost,
        ..block()
    };
    let res = tried(
        &all,
        &[alert(GUESSED, ip, "203.0.113.1", &["web-01", "web-02"], 5)],
    );
    assert_eq!((res.runs, res.trials.len()), (1, 1));
    assert_eq!(res.trials[0].host, "");
}
