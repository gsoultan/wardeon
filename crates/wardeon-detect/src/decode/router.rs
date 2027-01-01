// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Routers that write sentences: RouterOS of MikroTik, and the traffic log
//! of Junos.

use wardeon_core::ecs;

use super::words::{Pairs, end, has};
use super::{Found, Source, line::Line};

/// The source given to the lines of RouterOS.
pub const MIKROTIK: &str = "mikrotik.routeros";
/// The source given to the traffic log of Junos.
pub const JUNOS: &str = "juniper.junos";

/// What RouterOS puts before a message unless told to write syslog as
/// others do: `firewall,info `, one of these first.
const TOPICS: [&str; 19] = [
    "system",
    "firewall",
    "info",
    "error",
    "warning",
    "critical",
    "account",
    "dhcp",
    "interface",
    "wireless",
    "wifi",
    "caps",
    "ppp",
    "pptp",
    "l2tp",
    "sstp",
    "ovpn",
    "ipsec",
    "script",
];

/// Reads `text`, which is a line without its time and host. Says whether it
/// was one of RouterOS.
pub(super) fn mikrotik(all: &str, text: &str, found: &mut Found) -> bool {
    let (topics, says) = match text.split_once(' ') {
        Some((t, rest)) if are_topics(t) => (t, rest),
        // RFC 3164, which has no place for them: only what nobody else
        // writes is taken for its own.
        _ => ("", text),
    };
    let known = login(all, says, found)
        || packet(all, says, found)
        || (!topics.is_empty() && change(all, says, found));
    if !known && topics.is_empty() {
        return false;
    }
    found.source = Source::Word(MIKROTIK);
    true
}

fn are_topics(s: &str) -> bool {
    s.contains(',')
        && s.split(',').next().is_some_and(|t| TOPICS.contains(&t))
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b',' | b'-'))
}

/// `login failure for user root from 203.0.113.7 via ssh`, and `user admin
/// logged in from 10.0.0.5 via winbox`. Whoever logs in chose the name, so
/// the address is read from the end.
fn login(all: &str, says: &str, found: &mut Found) -> bool {
    let (action, ok, rest) = if let Some(r) = says.strip_prefix("login failure for user ") {
        ("login", Some(false), r)
    } else if let Some(r) = says.strip_prefix("user ") {
        if r.contains(" logged in from ") {
            ("login", Some(true), r)
        } else if r.contains(" logged out from ") {
            ("logout", None, r)
        } else {
            return false;
        }
    } else {
        return false;
    };
    let Some((user, rest)) = rest.rsplit_once(" from ") else {
        return false;
    };
    let (address, how) = rest.split_once(" via ").unwrap_or((rest, ""));
    let user = match ok {
        Some(false) => user,
        _ => user.rsplit_once(" logged ").map_or(user, |(u, _)| u),
    };
    match ok {
        Some(ok) => found.login(action, ok),
        None => found.word(ecs::EVENT_ACTION, action),
    }
    found.put(ecs::USER_NAME, all, user);
    found.end(all, address, true);
    found.put(ecs::NETWORK_PROTOCOL, all, how.trim());
    true
}

/// `DROP input: in:ether1 out:(unknown 0), connection-state:new src-mac
/// 00:00:5e:00:53:01, proto TCP (SYN), 203.0.113.7:51234->192.0.2.1:22, len
/// 60`. What comes before the chain was chosen with the rule, and is all
/// that says what the rule does.
fn packet(all: &str, says: &str, found: &mut Found) -> bool {
    let Some((before, rest)) = says.split_once(": in:") else {
        return false;
    };
    let Some((incoming, rest)) = rest.split_once(" out:") else {
        return false;
    };
    let Some((between, rest)) = rest.split_once(", ") else {
        return false;
    };
    found.put(ecs::INGRESS, all, plain(incoming));
    found.put(ecs::EGRESS, all, plain(between));
    if let Some((_, r)) = rest.split_once("proto ") {
        found.transport(r.split([' ', ',']).next().unwrap_or(""));
    }
    if let Some((left, right)) = rest.split_once("->") {
        found.end(all, left.rsplit(' ').next().unwrap_or(""), true);
        found.end(all, right.split([',', ' ']).next().unwrap_or(""), false);
    }
    found.put(ecs::EVENT_ACTION, all, before);
    let is = |words: &[&str]| words.iter().any(|w| has(before, w));
    let no = is(&["drop", "deny", "block", "reject"]);
    let yes = is(&["accept", "allow", "permit"]);
    found.traffic(if no { Some(false) } else { yes.then_some(true) });
    true
}

/// `(unknown 0)` is no interface.
fn plain(s: &str) -> &str {
    if s.starts_with('(') { "" } else { s.trim() }
}

/// `filter rule changed by admin`, and from RouterOS 7 `filter rule changed
/// by winbox-3.41/tcp-msg(winbox):admin@10.0.0.5 (/ip firewall filter ...)`.
fn change(all: &str, says: &str, found: &mut Found) -> bool {
    for (words, action) in [
        (" added by ", "added"),
        (" changed by ", "changed"),
        (" removed by ", "removed"),
    ] {
        let Some((_, by)) = says.split_once(words) else {
            continue;
        };
        found.word(ecs::EVENT_CATEGORY, "configuration");
        found.word(ecs::EVENT_ACTION, action);
        let (by, command) = by.split_once(" (").unwrap_or((by, ""));
        let (user, address) = by.split_once('@').unwrap_or((by, ""));
        let user = user.rsplit(':').next().unwrap_or("");
        found.put(ecs::USER_NAME, all, user.trim());
        found.end(all, address, true);
        let command = command.trim_end().trim_end_matches(')');
        found.put(ecs::PROCESS_COMMAND_LINE, all, command);
        return true;
    }
    false
}

/// `RT_FLOW_SESSION_DENY`, with its values named in the structured data or
/// in a sentence: `session denied 203.0.113.7/51234->192.0.2.1/22 0x0
/// junos-ssh 6(0) deny-all untrust trust ...`
pub(super) fn junos(all: &str, line: &Line<'_>, found: &mut Found) -> bool {
    let (kind, says) = match line.kind {
        k if k.starts_with("RT_") => (k, line.data),
        _ => match line.body.split_once(": ") {
            Some((k, rest)) if k.starts_with("RT_FLOW_") => (k, rest),
            _ => return false,
        },
    };
    found.source = Source::Word(JUNOS);
    found.put(ecs::EVENT_CODE, all, kind);
    let allowed = if kind.ends_with("_DENY") {
        found.word(ecs::EVENT_ACTION, "deny");
        Some(false)
    } else {
        found.word(ecs::EVENT_ACTION, "connection");
        kind.ends_with("_CREATE").then_some(true)
    };
    found.traffic(allowed);
    if says.starts_with('[') {
        for (key, value) in Pairs(says) {
            match key {
                "source-address" => found.end(all, value, true),
                "destination-address" => found.end(all, value, false),
                "source-port" => found.number(ecs::SOURCE_PORT, all, value),
                "destination-port" => found.number(ecs::DESTINATION_PORT, all, value),
                "protocol-id" => found.transport(value),
                "policy-name" => found.put(ecs::RULE_NAME, all, value),
                "service-name" => found.put(ecs::NETWORK_PROTOCOL, all, value),
                "packet-incoming-interface" => found.put(ecs::INGRESS, all, value),
                "username" if value != "N/A" => found.put(ecs::USER_NAME, all, value),
                _ => {}
            }
        }
    } else if let Some(word) = says.split(' ').find(|w| w.contains("->")) {
        let (left, right) = word.split_once("->").unwrap_or((word, ""));
        if let Some(at) = end(left) {
            found.put_end(all, at, true);
        }
        found.end(all, right, false);
        // "6(0)" is the protocol, and the policy's name follows it.
        let numbered = |w: &&str| w.ends_with(')') && w.starts_with(|c: char| c.is_ascii_digit());
        let mut words = says.split(' ').skip_while(|w| !numbered(w));
        found.transport(words.next().unwrap_or("").split('(').next().unwrap_or(""));
        found.put(ecs::RULE_NAME, all, words.next().unwrap_or(""));
    }
    true
}
