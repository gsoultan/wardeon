// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Devices that write values with commas between them, which mean what
//! their place says: pfSense and OPNsense, and Palo Alto.

use wardeon_core::ecs;

use super::words::allowed;
use super::{Found, Source};

/// The source given to the lines of a firewall of Palo Alto.
pub const PALO_ALTO: &str = "paloalto.panos";

/// More than any of them has.
const MAX_PLACES: usize = 64;

/// The values of a line, by their place.
struct Places<'a> {
    at: [&'a str; MAX_PLACES],
}

impl<'a> Places<'a> {
    fn of(mut s: &'a str) -> Places<'a> {
        let mut at = [""; MAX_PLACES];
        for slot in &mut at {
            // A value with a comma in it is in quotes, and a quote in it is
            // written twice.
            let mut from = 0;
            if s.starts_with('"') {
                from = 1;
                while let Some(i) = s.get(from..).and_then(|r| r.find('"')) {
                    from += i + 1;
                    if s.as_bytes().get(from) == Some(&b'"') {
                        from += 1;
                    } else {
                        break;
                    }
                }
            }
            let end = s.get(from..).and_then(|r| r.find(',')).map(|i| from + i);
            let (value, rest) = match end {
                Some(e) => (s.get(..e).unwrap_or(""), s.get(e + 1..).unwrap_or("")),
                None => (s, ""),
            };
            *slot = value.trim_matches('"');
            if end.is_none() {
                break;
            }
            s = rest;
        }
        Places { at }
    }

    fn get(&self, place: usize) -> &'a str {
        self.at.get(place).copied().unwrap_or("")
    }
}

/// The firewall of pfSense and OPNsense:
/// `5,,,1000103847,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,203.0.113.7,192.0.2.1,51234,22,0,S,...`
pub(super) fn filterlog(all: &str, body: &str, found: &mut Found) -> bool {
    let p = Places::of(body);
    // Where the addresses are differs with the version of IP.
    let (protocol, source) = match p.get(8) {
        "4" => (16, 18),
        "6" => (12, 15),
        _ => return false,
    };
    found.put(ecs::RULE_ID, all, p.get(3));
    let incoming = p.get(7) == "in";
    let side = if incoming { ecs::INGRESS } else { ecs::EGRESS };
    found.put(side, all, p.get(4));
    found.put(ecs::EVENT_ACTION, all, p.get(6));
    found.traffic(allowed(p.get(6)));
    found.transport(p.get(protocol));
    found.end(all, p.get(source), true);
    found.end(all, p.get(source + 1), false);
    if matches!(p.get(protocol), "tcp" | "udp" | "TCP" | "UDP") {
        found.number(ecs::SOURCE_PORT, all, p.get(source + 2));
        found.number(ecs::DESTINATION_PORT, all, p.get(source + 3));
    }
    true
}

/// `1,2026/12/29 12:00:01,001801000000,TRAFFIC,drop,...`
pub(super) fn palo_alto(all: &str, text: &str, found: &mut Found) -> bool {
    // Cheap to refuse: this is asked of every line no other reader knew.
    let date = text.split(',').nth(1).unwrap_or("").as_bytes();
    if date.get(4) != Some(&b'/') || date.get(7) != Some(&b'/') {
        return false;
    }
    let p = Places::of(text);
    match p.get(3) {
        kind @ ("TRAFFIC" | "THREAT") => passed(all, &p, kind == "THREAT", found),
        "SYSTEM" => system(all, &p, found),
        // "...,CONFIG,0,...,10.0.0.5,,set,admin,Web,Succeeded, config ..."
        "CONFIG" => {
            found.word(ecs::EVENT_CATEGORY, "configuration");
            found.end(all, p.get(7), true);
            found.put(ecs::EVENT_ACTION, all, p.get(9));
            found.put(ecs::USER_NAME, all, p.get(10));
            found.put(ecs::PROCESS_COMMAND_LINE, all, p.get(13).trim());
        }
        "GLOBALPROTECT" => {
            let event = p.get(8);
            found.put(ecs::USER_NAME, all, p.get(12));
            let address = p.get(15);
            let six = address.is_empty() || address == "0.0.0.0";
            found.end(all, if six { p.get(16) } else { address }, true);
            if event.ends_with("-auth") || event.ends_with("-login") {
                found.login("vpn-login", p.get(28) == "success");
            } else {
                found.put(ecs::EVENT_ACTION, all, event);
            }
        }
        "HIP-MATCH" | "HIPMATCH" | "USERID" | "DECRYPTION" | "AUTHENTICATION" | "CORRELATION"
        | "SCTP" | "GTP" | "TUNNEL" | "IPTAG" => {}
        _ => return false,
    }
    found.source = Source::Word(PALO_ALTO);
    true
}

/// What went through or was stopped, and what was found in it.
fn passed(all: &str, p: &Places<'_>, threat: bool, found: &mut Found) {
    found.end(all, p.get(7), true);
    found.end(all, p.get(8), false);
    found.put(ecs::RULE_NAME, all, p.get(11));
    found.put(ecs::USER_NAME, all, p.get(12));
    found.put(ecs::NETWORK_APPLICATION, all, p.get(14));
    found.put(ecs::INGRESS, all, p.get(18));
    found.put(ecs::EGRESS, all, p.get(19));
    found.number(ecs::SOURCE_PORT, all, p.get(24));
    found.number(ecs::DESTINATION_PORT, all, p.get(25));
    found.transport(p.get(29));
    let action = p.get(30);
    found.put(ecs::EVENT_ACTION, all, action);
    found.traffic(allowed(action));
    if !threat {
        found.number(ecs::SOURCE_BYTES, all, p.get(32));
        found.number(ecs::DESTINATION_BYTES, all, p.get(33));
        return;
    }
    let (about, name) = (p.get(31), p.get(32));
    match p.get(4) {
        "url" => {
            found.word(ecs::EVENT_CATEGORY, "web");
            // It came in the request.
            found.put(ecs::URL_ORIGINAL, all, about);
            return;
        }
        "virus" | "wildfire" | "wildfire-virus" | "ml-virus" => {
            found.word(ecs::EVENT_CATEGORY, "malware");
        }
        _ => found.word(ecs::EVENT_CATEGORY, "intrusion_detection"),
    }
    found.put(ecs::FILE_NAME, all, about);
    found.put(ecs::THREAT_NAME, all, name);
}

/// `...,auth,0,...,auth-fail,...,medium,"failed authentication for user
/// 'bob'. Reason: Invalid username/password. From: 203.0.113.7."`
fn system(all: &str, p: &Places<'_>, found: &mut Found) {
    let (event, says) = (p.get(8), p.get(14));
    found.put(ecs::EVENT_CODE, all, event);
    if !matches!(event, "auth-fail" | "auth-success") {
        return;
    }
    found.login("login", event == "auth-success");
    // Whoever logs in chose the name, so the address is read from the end.
    let (head, address) = says.rsplit_once("From: ").unwrap_or((says, ""));
    found.end(all, address.split(' ').next().unwrap_or(""), true);
    if let Some((_, r)) = head.split_once("user '") {
        let user = r.split_once("'. ").or_else(|| r.split_once('\''));
        found.put(ecs::USER_NAME, all, user.map_or("", |(u, _)| u));
    }
}
