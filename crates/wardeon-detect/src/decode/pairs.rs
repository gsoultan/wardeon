// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Devices that write `name=value`: FortiGate, Sophos, SonicWall, and the
//! firewall of Linux, which is also that of UniFi and of OpenWrt.
//!
//! They name the same things in a dozen ways, so there is one table for the
//! names. What a message is about is then told from the few words by which
//! each maker sorts its own.

use wardeon_core::ecs;

use super::words::{Pairs, allowed, end, has};
use super::{Found, Source};

/// The source given to the lines of a FortiGate.
pub const FORTIGATE: &str = "fortinet.fortigate";
/// The source given to those of a firewall of Sophos.
pub const SOPHOS: &str = "sophos.firewall";
/// The source given to those of one of SonicWall.
pub const SONICWALL: &str = "sonicwall.firewall";

/// The words a maker sorts its messages by.
#[derive(Default)]
struct Words<'a> {
    kind: &'a str,
    subtype: &'a str,
    component: &'a str,
    action: &'a str,
    status: &'a str,
    about: &'a str,
    message: &'a str,
    path: &'a str,
    ui: &'a str,
    vendor: Option<&'static str>,
}

/// Reads `body` if it is made of pairs. Says whether it was one of a device
/// this knows, or said between which addresses something passed.
pub(super) fn read(all: &str, body: &str, found: &mut Found) -> bool {
    // Nobody else's lines begin with a pair, and to read them all would cost
    // more than all else here.
    let first = body.trim_start().split(' ').next().unwrap_or("");
    if !first.contains('=') {
        return false;
    }
    let mut w = Words::default();
    let (mut from, mut to) = (false, false);
    for (key, value) in Pairs(body) {
        if value.is_empty() {
            continue;
        }
        if let Some(name) = plain(key) {
            found.put(name, all, value);
        }
        match key {
            "srcip" | "src_ip" | "src" | "SRC" | "srcaddr" | "source_ip" | "source-address"
            | "remip" | "source_address" => {
                from |= end(value).is_some();
                found.end(all, value, true);
            }
            "dstip"
            | "dst_ip"
            | "dst"
            | "DST"
            | "dstaddr"
            | "destination_ip"
            | "destination-address"
            | "dest_ip"
            | "destination_address" => {
                to |= end(value).is_some();
                found.end(all, value, false);
            }
            "srcport" | "src_port" | "SPT" | "spt" | "sport" | "source-port" | "source_port" => {
                found.number(ecs::SOURCE_PORT, all, value);
            }
            "dstport" | "dst_port" | "DPT" | "dpt" | "dport" | "destination-port" | "dest_port"
            | "destination_port" => found.number(ecs::DESTINATION_PORT, all, value),
            "proto" | "protocol" | "PROTO" | "protocol-id" => found.transport(value),
            "sentbyte" | "sent" | "bytes_sent" | "sent_bytes" => {
                found.number(ecs::SOURCE_BYTES, all, value);
            }
            "rcvdbyte" | "rcvd" | "bytes_received" | "recv_bytes" => {
                found.number(ecs::DESTINATION_BYTES, all, value);
            }
            // Nanoseconds since 1970, or seconds before FortiOS 6.2.
            "eventtime" => {
                let scale = if value.len() > 12 { 1 } else { 1_000_000_000 };
                let time = value.parse::<i64>().ok();
                found.time_unix_nanos = time.and_then(|t| t.checked_mul(scale));
            }
            "type" | "log_type" => w.kind = value,
            "subtype" | "log_subtype" => w.subtype = value,
            "log_component" => w.component = value,
            "action" | "fw_action" => w.action = value,
            "status" => w.status = value,
            "logdesc" => w.about = value,
            "msg" | "message" => w.message = value,
            "cfgpath" => w.path = value,
            "ui" => w.ui = value,
            "devid" | "logid" => w.vendor = w.vendor.or(Some(FORTIGATE)),
            "device_id" | "device_serial_id" => w.vendor = w.vendor.or(Some(SOPHOS)),
            "sn" if body.trim_start().starts_with("id=") => w.vendor = Some(SONICWALL),
            "m" if w.vendor == Some(SONICWALL) => found.put(ecs::EVENT_CODE, all, value),
            _ => {}
        }
    }
    match w.vendor {
        Some(FORTIGATE) => fortigate(all, &w, found),
        Some(SOPHOS) if !w.component.is_empty() => sophos(all, &w, found),
        Some(SONICWALL) => sonicwall(all, &w, found),
        _ if from && to => {
            found.put(ecs::EVENT_ACTION, all, w.action);
            found.traffic(allowed(w.action));
            return true;
        }
        _ => return false,
    }
    if let Some(v) = w.vendor {
        found.source = Source::Word(v);
    }
    true
}

/// The names whose value is kept as it is.
fn plain(key: &str) -> Option<&'static str> {
    Some(match key {
        "user" | "user_name" | "usr" | "username" => ecs::USER_NAME,
        "srcintf" | "in_interface" | "IN" | "source-interface-name" => ecs::INGRESS,
        "dstintf" | "out_interface" | "OUT" => ecs::EGRESS,
        "policyname" | "fw_rule_name" | "rule" | "policy-name" => ecs::RULE_NAME,
        "policyid" | "fw_rule_id" => ecs::RULE_ID,
        "app" | "application" | "app_name" => ecs::NETWORK_APPLICATION,
        "service" | "service-name" => ecs::NETWORK_PROTOCOL,
        "hostname" | "domain" | "domainname" => ecs::URL_DOMAIN,
        "url" => ecs::URL_ORIGINAL,
        "attack" | "virus" | "signature_msg" => ecs::THREAT_NAME,
        "filename" | "file_name" => ecs::FILE_NAME,
        "devname" | "device_name" => ecs::HOST_NAME,
        "logid" | "log_id" => ecs::EVENT_CODE,
        "cfgobj" => "fortinet.firewall.cfgobj",
        _ => return None,
    })
}

fn fortigate(all: &str, w: &Words<'_>, found: &mut Found) {
    found.put(ecs::EVENT_ACTION, all, w.action);
    match (w.kind, w.subtype) {
        ("traffic", _) => return found.traffic(allowed(w.action)),
        ("utm" | "ips" | "virus" | "webfilter", sub) => {
            // What its sensors do is another word than what its policies do.
            let passed = allowed(w.action);
            found.traffic(passed);
            return match sub {
                "ips" | "anomaly" | "signature" => {
                    found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
                }
                "virus" | "infected" => found.word(ecs::EVENT_CATEGORY, "malware"),
                "webfilter" => found.word(ecs::EVENT_CATEGORY, "web"),
                _ => {}
            };
        }
        _ => {}
    }
    if !w.path.is_empty() {
        found.word(ecs::EVENT_CATEGORY, "configuration");
        found.put("fortinet.firewall.cfgpath", all, w.path);
    }
    // "https(203.0.113.7)", where the address is given no other way.
    if let Some((_, address)) = w.ui.split_once('(') {
        found.end(all, address.trim_end_matches(')'), true);
    }
    let failed = w.status == "failed" || w.status == "failure" || w.action.ends_with("-fail");
    match w.action {
        "login" | "authentication" | "auth-logon" | "ssl-login-fail" | "ssl-web-deny" => {
            found.verdict(!failed);
        }
        "tunnel-up" if w.kind == "event" && w.subtype == "vpn" => {
            // Between two offices nobody logs in.
            if found.has(ecs::USER_NAME) {
                found.verdict(true);
            }
        }
        _ => {}
    }
}

fn sophos(all: &str, w: &Words<'_>, found: &mut Found) {
    if w.kind == "Event" {
        let login = w.component.ends_with("Authentication")
            || (w.subtype == "Admin" && has(w.message, "log"));
        if login && (w.status == "Failed" || w.status == "Successful") {
            found.login("login", w.status == "Successful");
        } else if w.subtype == "Admin" {
            found.word(ecs::EVENT_CATEGORY, "configuration");
        }
        return;
    }
    found.put(ecs::EVENT_ACTION, all, w.subtype);
    found.traffic(allowed(w.subtype));
    match w.kind {
        "IDP" | "IPS" => found.word(ecs::EVENT_CATEGORY, "intrusion_detection"),
        "Anti-Virus" | "ATP" | "Sandbox" => found.word(ecs::EVENT_CATEGORY, "malware"),
        "Content Filtering" => found.word(ecs::EVENT_CATEGORY, "web"),
        _ => {}
    }
}

/// SonicWall says what happened in a sentence of its own, never one with
/// text of somebody else's.
fn sonicwall(all: &str, w: &Words<'_>, found: &mut Found) {
    let says = |word| has(w.message, word);
    if says("login") || says("logged in") {
        found.login("login", !(says("denied") || says("fail") || says("bad")));
        return;
    }
    found.put(ecs::EVENT_ACTION, all, w.message);
    if says("attack") || says("intrusion") || says("port scan") || says("spoof") {
        found.traffic(says("dropped").then_some(false));
        found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
    } else {
        found.traffic(allowed(w.action).or_else(|| {
            let no = says("drop") || says("denied") || says("block");
            let yes = says("opened") || says("closed") || says("allowed");
            if no { Some(false) } else { yes.then_some(true) }
        }));
    }
}

/// The kernel of Linux: `[UFW BLOCK] IN=eth0 OUT= MAC=... SRC=203.0.113.7
/// DST=192.0.2.1 LEN=60 ... PROTO=TCP SPT=51234 DPT=22 ...`. What comes
/// before `IN=` was chosen with the rule, and is all that says what the rule
/// does.
pub(super) fn netfilter(all: &str, body: &str, found: &mut Found) -> bool {
    let Some(at) = body.find("IN=").filter(|_| body.contains(" SRC=")) else {
        return false;
    };
    let (before, pairs) = body.split_at_checked(at).unwrap_or(("", body));
    // The packet that an error is about comes in brackets.
    let pairs = pairs.split(" [").next().unwrap_or("");
    for (key, value) in Pairs(pairs) {
        match key {
            "SRC" => found.end(all, value, true),
            "DST" => found.end(all, value, false),
            "SPT" => found.number(ecs::SOURCE_PORT, all, value),
            "DPT" => found.number(ecs::DESTINATION_PORT, all, value),
            "PROTO" => found.transport(value),
            "IN" => found.put(ecs::INGRESS, all, value),
            "OUT" => found.put(ecs::EGRESS, all, value),
            _ => {}
        }
    }
    // "[ 1234.567890] " is how long the host has been up.
    let name = match before.trim_start().strip_prefix('[') {
        Some(r) if r.trim_start().starts_with(|c: char| c.is_ascii_digit()) => {
            r.split_once(']').map_or("", |(_, n)| n)
        }
        _ => before,
    };
    // "[WAN_LOCAL-D-10] DESCR="Block all" " of UniFi.
    let (name, says) = name.split_once(" DESCR=").unwrap_or((name, ""));
    let name = name.trim_matches([' ', '[', ']', ':']);
    found.put(ecs::EVENT_ACTION, all, name);
    found.put(ecs::RULE_NAME, all, says.trim_matches([' ', '"']));
    let is = |words: &[&str]| words.iter().any(|w| has(name, w));
    let no = is(&["block", "drop", "deny", "denied", "reject", "-d-", "-r-"])
        || name.ends_with("-D")
        || name.ends_with("-R");
    let yes = is(&["allow", "accept", "permit", "-a-"]) || name.ends_with("-A");
    found.traffic(if no { Some(false) } else { yes.then_some(true) });
    true
}
