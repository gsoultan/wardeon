// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Cisco: `%ASA-4-106023: Deny tcp src ...` of its firewalls, and
//! `%SEC_LOGIN-4-LOGIN_FAILED: ...` of its switches and routers, which Arista
//! and others write too.
//!
//! The name after the `%` says what the message is, so only those that are
//! about somebody or some connection are read further.

use wardeon_core::ecs;

use super::words::{allowed, end, has, transport};
use super::{Found, Source, line, line::Line};

/// The source given to the lines of Cisco's firewalls.
pub const ASA: &str = "cisco.asa";
/// The source given to those of its switches and routers.
pub const IOS: &str = "cisco.ios";

/// How far into a line the `%` may be: a sequence number, a host and a time
/// come before it.
const MAX_BEFORE: usize = 160;

/// Reads `line` if it has a name that begins with `%` where one of Cisco's
/// has it. Says whether it did.
pub(super) fn read(all: &str, line: &Line<'_>, found: &mut Found) -> bool {
    // After a program's name it comes first, or somebody else wrote it. But
    // `%ASA-6-302013: ` looks as if it were the name of a program, and so
    // does the number before the time.
    let ours = line.program.is_empty()
        || line.program.starts_with('%')
        || line.program.bytes().all(|b| b.is_ascii_digit());
    let text = if ours { line.text } else { line.body };
    if !ours && !text.starts_with('%') {
        return false;
    }
    let Some(m) = mnemonic(text) else {
        return false;
    };
    found.put(ecs::EVENT_CODE, all, m.code);
    if found.severity.is_none() {
        found.severity = Some(line::urgency(m.severity));
    }
    if matches!(m.facility, "ASA" | "FTD" | "PIX") {
        found.source = Source::Word(ASA);
        firewall(all, m.code, m.rest, found);
    } else {
        found.source = Source::Word(IOS);
        switch(all, m.code, m.rest, found);
    }
    true
}

struct Mnemonic<'a> {
    facility: &'a str,
    severity: u8,
    code: &'a str,
    rest: &'a str,
}

/// `%FACILITY-SEVERITY-CODE: `, and what follows it.
fn mnemonic(text: &str) -> Option<Mnemonic<'_>> {
    let mut from = 0;
    loop {
        let rest = text.get(from..)?;
        let at = from + rest.find('%')?;
        if at > MAX_BEFORE {
            return None;
        }
        let before = text.as_bytes().get(at.wrapping_sub(1));
        let starts = at == 0 || before.is_some_and(|b| matches!(b, b' ' | b':'));
        if starts && let Some(m) = text.get(at + 1..).and_then(named) {
            return Some(m);
        }
        from = at + 1;
    }
}

fn named(s: &str) -> Option<Mnemonic<'_>> {
    let end = s.find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || "_-".contains(c)));
    let (name, rest) = s.split_at_checked(end?)?;
    let rest = rest.strip_prefix(':')?.trim_start();
    let (name, code) = name.rsplit_once('-')?;
    let (facility, severity) = name.rsplit_once('-')?;
    let severity = severity.parse().ok().filter(|n| *n < 8)?;
    (!code.is_empty() && !facility.is_empty()).then_some(Mnemonic {
        facility: facility.split('-').next().unwrap_or(""),
        severity,
        code,
        rest,
    })
}

/// A message of a firewall, by its number.
fn firewall(all: &str, code: &str, rest: &str, found: &mut Found) {
    match code {
        "106001" | "106002" | "106006" | "106007" | "106010" | "106014" | "106015" | "106016"
        | "106017" | "106021" | "106023" | "710003" => {
            found.traffic(Some(false));
            found.word(ecs::EVENT_ACTION, "deny");
            denied(all, rest, found);
        }
        // "access-list NAME permitted tcp inside/10.0.0.2(5123) -> ..."
        "106100" | "106102" => {
            let mut words = rest.split(' ').skip(1);
            found.put(ecs::RULE_NAME, all, words.next().unwrap_or(""));
            let action = words.next().unwrap_or("");
            found.put(ecs::EVENT_ACTION, all, action);
            found.traffic(allowed(action));
            denied(all, rest, found);
        }
        "302013" | "302015" | "302020" | "302014" | "302016" | "302021" => {
            connection(all, code, rest, found);
        }
        // "Login denied from 203.0.113.7/51234 to outside:192.0.2.1/ssh for
        // user "admin"". The name is the end of the line.
        "605004" | "605005" => {
            found.login("login", code == "605005");
            if let Some((_, r)) = rest.split_once(" from ") {
                found.end(all, r.split(' ').next().unwrap_or(""), true);
            }
            if let Some((_, user)) = rest.split_once(" for user ") {
                found.put(ecs::USER_NAME, all, unquoted(user));
            }
        }
        // "AAA user authentication Rejected : reason = ... : user = bob :
        // user IP = 203.0.113.7", and 113004 and 113012 when it went well.
        "113004" | "113005" | "113012" | "113015" => {
            found.login("login", matches!(code, "113004" | "113012"));
            let (head, address) = rest.rsplit_once(" user IP = ").unwrap_or((rest, ""));
            found.end(all, address.trim(), true);
            if let Some((_, user)) = head.split_once(" user = ") {
                let user = user.trim_end_matches([' ', ':']);
                found.put(ecs::USER_NAME, all, user);
            }
        }
        // "Group <g> User <bob> IP <203.0.113.7> ...": a VPN.
        "113039" | "716001" | "716038" | "716039" | "722022" | "722051" => {
            found.login("vpn-login", code != "716039");
            vpn(all, rest, found);
        }
        "113019" | "716002" | "722023" => {
            found.word(ecs::EVENT_ACTION, "vpn-logout");
            vpn(all, rest, found);
        }
        // "User authentication succeeded: IP address: 10.0.0.5, Uname: bob"
        "611101" | "611102" => {
            found.login("login", code == "611101");
            if let Some((_, r)) = rest.split_once("IP address: ") {
                let (address, user) = r.split_once(',').unwrap_or((r, ""));
                found.end(all, address, true);
                if let Some((_, user)) = user.split_once("Uname: ") {
                    found.put(ecs::USER_NAME, all, unquoted(user));
                }
            }
        }
        // "User 'bob' executed the 'no logging enable' command." and "User
        // 'bob', running 'CLI' from IP 10.0.0.5, executed '...'"
        "111008" | "111010" => {
            found.word(ecs::EVENT_CATEGORY, "configuration");
            found.word(ecs::EVENT_ACTION, "command");
            let mut parts = rest.split('\'').skip(1).step_by(2);
            found.put(ecs::USER_NAME, all, parts.next().unwrap_or(""));
            if let Some(command) = parts.last() {
                found.put(ecs::PROCESS_COMMAND_LINE, all, command);
            }
            if let Some((_, r)) = rest.split_once(" from IP ") {
                found.end(all, r.split([' ', ',']).next().unwrap_or(""), true);
            }
        }
        _ if code.starts_with("400") || code == "733100" || code == "733101" => {
            found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
            denied(all, rest, found);
        }
        _ if code.starts_with("4300") => threat_defense(all, rest, found),
        _ => {}
    }
}

/// The first two addresses, the protocol and the list that said so.
fn denied(all: &str, rest: &str, found: &mut Found) {
    let mut first = true;
    for (i, word) in rest.split(' ').enumerate() {
        // A number is that of a list here.
        let name = i < 6 && word.starts_with(|c: char| c.is_ascii_alphabetic());
        if let Some(p) = transport(word).filter(|_| name) {
            found.word(ecs::NETWORK_TRANSPORT, p);
        } else if let Some(at) = end(word) {
            found.put_end(all, at, first);
            if !first {
                break;
            }
            first = false;
        }
    }
    if let Some((_, name)) = rest.split_once("access-group ") {
        found.put(ecs::RULE_NAME, all, unquoted(name));
    }
}

/// "Built inbound TCP connection 1 for outside:203.0.113.7/51234 (...) to
/// inside:10.0.0.1/22 (...)". The one that is outside comes first, whoever
/// began it.
fn connection(all: &str, code: &str, rest: &str, found: &mut Found) {
    found.traffic(matches!(code, "302013" | "302015" | "302020").then_some(true));
    let built = rest.starts_with("Built");
    found.word(
        ecs::EVENT_ACTION,
        if built {
            "connection"
        } else {
            "connection-end"
        },
    );
    for word in rest.split(' ').take(4) {
        if let Some(p) = transport(word) {
            found.word(ecs::NETWORK_TRANSPORT, p);
        }
    }
    let outbound = rest.starts_with("Built outbound");
    for (before, source) in [
        (" for ", !outbound),
        (" to ", outbound),
        // ICMP: "faddr 203.0.113.7/0 gaddr ... laddr 10.0.0.1/0"
        ("faddr ", !outbound),
        ("laddr ", outbound),
    ] {
        if let Some((_, r)) = rest.split_once(before) {
            found.end(all, r.split(' ').next().unwrap_or(""), source);
        }
    }
    if let Some((_, r)) = rest.split_once(" bytes ") {
        found.number(ecs::NETWORK_BYTES, all, r);
    }
}

/// Whoever logs in chooses the name, and the address follows it.
fn vpn(all: &str, rest: &str, found: &mut Found) {
    if let Some((head, r)) = rest.rsplit_once(" IP <") {
        found.end(all, r.split('>').next().unwrap_or(""), true);
        if let Some((_, user)) = head.split_once(" User <") {
            found.put(ecs::USER_NAME, all, user.trim_end_matches('>'));
        }
    } else if let Some((head, r)) = rest.rsplit_once(" IP = ") {
        // "Group = g, Username = bob, IP = 203.0.113.7, Session disconnected"
        found.end(all, r.split(',').next().unwrap_or(""), true);
        if let Some((_, user)) = head.split_once("Username = ") {
            found.put(ecs::USER_NAME, all, user.trim_end_matches(','));
        }
    }
}

/// Firepower: "SrcIP: 203.0.113.7, DstIP: 10.0.0.1, SrcPort: 51234, ...".
fn threat_defense(all: &str, rest: &str, found: &mut Found) {
    let mut intrusion = false;
    let mut action = "";
    for pair in rest.split(", ") {
        let Some((key, value)) = pair.split_once(": ") else {
            continue;
        };
        match key {
            "SrcIP" => found.end(all, value, true),
            "DstIP" => found.end(all, value, false),
            "SrcPort" => found.number(ecs::SOURCE_PORT, all, value),
            "DstPort" => found.number(ecs::DESTINATION_PORT, all, value),
            "Protocol" => found.transport(value),
            "AccessControlRuleAction" | "InlineResult" => action = value,
            "AccessControlRuleName" => found.put(ecs::RULE_NAME, all, value),
            "ApplicationProtocol" => found.put(ecs::NETWORK_APPLICATION, all, value),
            "User" => found.put(ecs::USER_NAME, all, value),
            "URL" => found.put(ecs::URL_ORIGINAL, all, value),
            "Message" if !intrusion => {
                intrusion = true;
                found.put(ecs::THREAT_NAME, all, unquoted(value));
            }
            _ => {}
        }
    }
    found.put(ecs::EVENT_ACTION, all, action);
    found.traffic(allowed(action));
    if intrusion {
        found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
    }
}

/// A message of a switch or a router, by its name.
fn switch(all: &str, code: &str, rest: &str, found: &mut Found) {
    match code {
        // "Login failed [user: bob] [Source: 203.0.113.7] [localport: 22]
        // [Reason: ...] at ...". Whoever logs in chose the name, so the
        // address is the last of its kind.
        "LOGIN_FAILED" | "LOGIN_SUCCESS" => {
            found.login("login", code == "LOGIN_SUCCESS");
            if let Some((head, r)) = rest.rsplit_once("] [Source: ") {
                found.end(all, r.split(']').next().unwrap_or(""), true);
                if let Some((_, user)) = head.split_once("[user: ") {
                    found.put(ecs::USER_NAME, all, user);
                }
            }
        }
        // "list 101 denied tcp 203.0.113.7(51234) -> 192.0.2.1(22), 1 packet"
        _ if code.starts_with("IPACCESSLOG") || code.starts_with("ACCESSLOG") => {
            let mut words = rest.trim_start_matches("list ").split(' ');
            found.put(ecs::RULE_NAME, all, words.next().unwrap_or(""));
            let action = words.next().unwrap_or("");
            found.put(ecs::EVENT_ACTION, all, action);
            found.traffic(allowed(action));
            denied(all, rest, found);
        }
        // "Configured from console by bob on vty0 (10.0.0.5)"
        "CONFIG_I" => {
            found.word(ecs::EVENT_CATEGORY, "configuration");
            found.word(ecs::EVENT_ACTION, "configured");
            if let Some((_, r)) = rest.split_once(" by ") {
                found.put(ecs::USER_NAME, all, r.split(' ').next().unwrap_or(""));
            }
            if let Some((_, r)) = rest.rsplit_once('(') {
                found.end(all, r.trim_end_matches(')'), true);
            }
        }
        // "User:bob  logged command:no logging host 10.0.0.9"
        "CFGLOG_LOGGEDCMD" => {
            found.word(ecs::EVENT_CATEGORY, "configuration");
            found.word(ecs::EVENT_ACTION, "command");
            if let Some((user, command)) = rest.split_once("logged command:") {
                let user = user.trim_start_matches("User:").trim();
                found.put(ecs::USER_NAME, all, user);
                found.put(ecs::PROCESS_COMMAND_LINE, all, command);
            }
        }
        // Nexus: "pam_aaa:Authentication failed for user bob from
        // 203.0.113.7 - sshd[1234]"
        "SYSTEM_MSG" => {
            if let Some((_, r)) = rest.split_once("Authentication failed for user ") {
                found.login("login", false);
                if let Some((user, r)) = r.rsplit_once(" from ") {
                    found.put(ecs::USER_NAME, all, user);
                    found.end(all, r.split(' ').next().unwrap_or(""), true);
                }
            }
        }
        // "User 'bob' authentication for SSH2 Session from 10.0.0.5 (tty =
        // 0) using crypto cipher '...' Succeeded"
        "SSH2_USERAUTH" | "SSH_USERAUTH" => {
            found.login("login", has(rest, "succeeded"));
            if let Some((user, r)) = rest.rsplit_once(" from ") {
                let user = user.split("' authentication").next().unwrap_or("");
                found.put(ecs::USER_NAME, all, user.trim_start_matches("User '"));
                found.end(all, r.split(' ').next().unwrap_or(""), true);
            }
        }
        // Somebody where they should not be, on a port of a switch.
        _ if code.starts_with("PSECURE_VIOLATION")
            || code == "DHCP_SNOOPING_DENY"
            || code == "DHCP_SNOOPING_UNTRUSTED_PORT"
            || code == "DHCP_SNOOPING_MATCH_MAC_FAIL"
            || code == "ROGUE_AP" =>
        {
            found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
            found.word(ecs::EVENT_ACTION, "port-security");
        }
        _ => {}
    }
}

/// What is in the quotes at the start of `s`, or all up to a space.
fn unquoted(s: &str) -> &str {
    let s = s.trim();
    for q in ['"', '\''] {
        if let Some(r) = s.strip_prefix(q) {
            return r.rsplit_once(q).map_or(r, |(v, _)| v);
        }
    }
    s.split(' ').next().unwrap_or("")
}
