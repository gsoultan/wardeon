// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! CEF and LEEF, the formats made for programs like this one. UniFi, Check
//! Point, Trend Micro, MikroTik and many others write the first, and devices
//! made to work with QRadar the second.
//!
//! `CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|src=10.0.0.5 msg=...`
//! `LEEF:1.0|Maker|Product|1.0|deny|src=203.0.113.7<tab>dst=192.0.2.1<tab>...`

use wardeon_core::{Severity, ecs};

use super::words::{allowed, end, has};
use super::{Found, Source, lists, pairs, router};

/// The source given to lines in CEF or LEEF of a maker this does not know.
pub const CEF: &str = "cef";

/// Makers whose devices also write a format of their own, and the source
/// its lines get.
const KNOWN: [(&str, &str); 6] = [
    ("Palo Alto", lists::PALO_ALTO),
    ("Fortinet", pairs::FORTIGATE),
    ("SonicWall", pairs::SONICWALL),
    ("Sophos", pairs::SOPHOS),
    ("MikroTik", router::MIKROTIK),
    ("Ubiquiti", UNIFI),
];

/// The source given to the lines of UniFi.
pub const UNIFI: &str = "ubiquiti.unifi";

/// What follows `CEF:`, the version first.
pub(super) fn cef(all: &str, s: &str, found: &mut Found) -> bool {
    let mut rest = s;
    let mut part = || {
        let (p, r) = bar(rest)?;
        rest = r;
        Some(p)
    };
    let (Some(version), Some(maker), Some(product), Some(_release), Some(code), Some(name)) =
        (part(), part(), part(), part(), part(), part())
    else {
        return false;
    };
    if !version.trim().bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // The last one of the head has no bar after it when nothing follows.
    let (urgency, rest) = bar(rest).unwrap_or((rest, ""));
    from(all, maker, product, code, found);
    found.severity = severity(urgency).or(found.severity);
    let mut w = Words {
        name,
        ..Words::default()
    };
    for (key, value) in (Extension { rest }) {
        take(all, key, value, &mut w, found);
    }
    finish(all, &w, found);
    true
}

/// What follows `LEEF:`, the version first.
pub(super) fn leef(all: &str, s: &str, found: &mut Found) -> bool {
    let mut parts = s.splitn(6, '|');
    let (Some(version), Some(maker), Some(product), Some(_release), Some(code), Some(mut rest)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let mut between = '\t';
    if version.starts_with('2')
        && let Some((d, r)) = rest.split_once('|')
        && d.len() <= 4
    {
        // The character itself, or its number as `x5E` or `0x5E`.
        let hex = d.trim_start_matches('0').strip_prefix('x');
        let code = hex.and_then(|h| u8::from_str_radix(h, 16).ok());
        between = code.map_or_else(|| d.chars().next().unwrap_or('\t'), char::from);
        rest = r;
    }
    from(all, maker, product, code, found);
    let mut w = Words {
        name: code,
        ..Words::default()
    };
    for pair in rest.split(between) {
        if let Some((key, value)) = pair.split_once('=') {
            if key.trim() == "sev" {
                found.severity = severity(value).or(found.severity);
            }
            take(all, key.trim(), value, &mut w, found);
        }
    }
    finish(all, &w, found);
    true
}

fn from(all: &str, maker: &str, product: &str, code: &str, found: &mut Found) {
    let known = KNOWN.iter().find(|(m, _)| maker.starts_with(m));
    found.source = Source::Word(known.map_or(CEF, |(_, s)| s));
    found.put(ecs::OBSERVER_VENDOR, all, maker);
    found.put(ecs::OBSERVER_PRODUCT, all, product);
    found.put(ecs::EVENT_CODE, all, code);
}

/// Splits at the first bar with no backslash before it.
fn bar(s: &str) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'\\' if !escaped => escaped = true,
            b'|' if !escaped => return Some((s.get(..i)?, s.get(i + 1..)?)),
            _ => escaped = false,
        }
    }
    None
}

/// From 0 to 10, or a word.
fn severity(s: &str) -> Option<Severity> {
    let s = s.trim();
    match s.parse::<u8>() {
        Ok(0..=1) => Some(Severity::Info),
        Ok(2..=3) => Some(Severity::Low),
        Ok(4..=6) => Some(Severity::Medium),
        Ok(7..=8) => Some(Severity::High),
        Ok(9..=10) => Some(Severity::Critical),
        Ok(_) => None,
        Err(_) if s.eq_ignore_ascii_case("very-high") => Some(Severity::Critical),
        Err(_) => Severity::parse(s),
    }
}

/// What is needed once all the pairs are read.
#[derive(Default)]
struct Words<'a> {
    name: &'a str,
    action: &'a str,
    outcome: &'a str,
    message: &'a str,
    /// An account something was done to, or as.
    other: &'a str,
    from: bool,
    to: bool,
}

fn take<'a>(all: &str, key: &str, value: &'a str, w: &mut Words<'a>, found: &mut Found) {
    let value = value.trim();
    match key {
        "src" | "c6a2" => {
            w.from |= end(value).is_some();
            found.end(all, value, true);
        }
        "dst" | "c6a3" => {
            w.to |= end(value).is_some();
            found.end(all, value, false);
        }
        "spt" | "srcPort" => found.number(ecs::SOURCE_PORT, all, value),
        "dpt" | "dstPort" => found.number(ecs::DESTINATION_PORT, all, value),
        "proto" => found.transport(value),
        "act" | "action" => w.action = value,
        "outcome" => w.outcome = value,
        "msg" => w.message = value,
        "duser" => w.other = value,
        "in" => found.number(ecs::SOURCE_BYTES, all, value),
        "out" => found.number(ecs::DESTINATION_BYTES, all, value),
        _ => {
            if let Some(name) = plain(key) {
                found.put(name, all, value);
            }
        }
    }
}

/// The names whose value is kept as it is.
fn plain(key: &str) -> Option<&'static str> {
    Some(match key {
        "suser" | "usrName" | "UNIFIadmin" => ecs::USER_NAME,
        "app" => ecs::NETWORK_APPLICATION,
        "request" | "url" => ecs::URL_ORIGINAL,
        "requestMethod" => ecs::HTTP_METHOD,
        "requestClientApplication" => ecs::USER_AGENT,
        "filePath" => ecs::FILE_PATH,
        "fname" => ecs::FILE_NAME,
        "dhost" => ecs::DESTINATION_DOMAIN,
        "dvchost" | "devname" | "UNIFIhost" => ecs::HOST_NAME,
        "deviceInboundInterface" => ecs::INGRESS,
        "deviceOutboundInterface" => ecs::EGRESS,
        "sproc" => ecs::PROCESS_EXECUTABLE,
        "policy" | "rule_name" => ecs::RULE_NAME,
        _ => return None,
    })
}

fn finish(all: &str, w: &Words<'_>, found: &mut Found) {
    let action = if w.action.is_empty() {
        w.name
    } else {
        w.action
    };
    found.put(ecs::EVENT_ACTION, all, action);
    let whom = if found.has(ecs::USER_NAME) {
        ecs::USER_EFFECTIVE_NAME
    } else {
        ecs::USER_NAME
    };
    found.put(whom, all, w.other);
    if w.from && w.to && allowed(w.action).is_some() {
        found.traffic(allowed(w.action));
    }
    let says = |words: &[&str]| words.iter().any(|x| has(w.name, x) || has(w.message, x));
    if says(&["intrusion", "ips alert", "threat detected"]) {
        found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
    } else if says(&["malware", "virus"]) {
        found.word(ecs::EVENT_CATEGORY, "malware");
    } else if says(&["login", "logon", "log in", "logged in", "authentication"]) {
        let is = |word| w.outcome.eq_ignore_ascii_case(word);
        let failed = is("failure") || is("failed") || says(&["fail", "denied", "invalid"]);
        if failed || is("success") || is("successful") || says(&["success", "logged in"]) {
            found.verdict(!failed);
        }
    }
}

/// The pairs of CEF, `name=value` with a space between them, in which a
/// value may have spaces: it ends where the next name begins. An `=` in a
/// value has a backslash before it.
struct Extension<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Extension<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        let (start, equals) = name(self.rest, 0)?;
        let key = self.rest.get(start..equals)?;
        let value = self.rest.get(equals + 1..)?;
        match name(value, 1) {
            Some((next, _)) => {
                self.rest = value.get(next..)?;
                Some((key, value.get(..next)?))
            }
            None => {
                self.rest = "";
                Some((key, value))
            }
        }
    }
}

/// Where the first name in `s` begins, and the `=` after it. There is a
/// space before a name, unless it is the first thing there is.
fn name(s: &str, from: usize) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    // Where the word began that is being read, if it can be a name.
    let mut start = (from == 0).then_some(0);
    for (i, c) in b.iter().enumerate() {
        match c {
            b' ' => start = Some(i + 1),
            b'=' => match start {
                Some(a) if a < i => return Some((a, i)),
                _ => start = None,
            },
            c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'[' | b']') => {}
            _ => start = None,
        }
    }
    None
}
