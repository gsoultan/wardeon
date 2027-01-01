// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Suricata and Snort say of an attack they saw on the network, in one
//! line: what both call the fast format, and what they write to syslog.
//!
//! `12/29/2026-12:00:01.000000  [Drop] [**] [1:2019401:3] NAME [**]
//! [Classification: CLASS] [Priority: 1] {TCP} 203.0.113.7:51234 -> 192.0.2.1:80`
//!
//! Over syslog the time and the stars are not there, and Snort leaves out the
//! class and the priority of a signature that has none. What both write as
//! JSON is read where all of it is.

use std::net::IpAddr;

use wardeon_core::{Severity, ecs};

use super::line::Line;
use super::{Found, Source, words};

/// The source of what Suricata writes.
pub const SURICATA: &str = "suricata";
/// The source of what Snort writes.
pub const SNORT: &str = "snort";

/// How urgent what a signature finds is, by the priority it has: 1 is the
/// worst, and past 3 is what only happened.
pub fn urgency(priority: &str) -> Severity {
    match priority {
        "1" => Severity::High,
        "2" => Severity::Medium,
        "3" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Whether the sensor let through what it says it did `action` to. Snort
/// writes `would_drop` where it was told to only look, and `cant_drop`.
pub fn allowed(action: &str) -> bool {
    let done = action.strip_prefix("force_").unwrap_or(action);
    words::allowed(done) != Some(false)
}

/// The number of a signature in `1:2019401:3`, where who made it is before it
/// and how often it was changed is after it.
pub fn signature(s: &str) -> Option<&str> {
    let (from, rest) = s.split_once(':')?;
    let (id, version) = rest.split_once(':')?;
    let number = |s: &str| (1..=10).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    [from, id, version].into_iter().all(number).then_some(id)
}

/// Reads such a line, and says whether it is one.
pub fn read(all: &str, line: &Line<'_>, found: &mut Found) -> bool {
    let mut s = line.body.trim_start();
    // Only Suricata writes the year whole. Over syslog the program says it.
    let mut by = SNORT;
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        let Some((time, rest)) = s.split_once(' ') else {
            return false;
        };
        let Some((date, _)) = time.split_once('-') else {
            return false;
        };
        if date.len() == "12/29/2026".len() {
            by = SURICATA;
        }
        s = rest.trim_start();
    }
    let mut passed = true;
    let id = loop {
        let word = s.strip_prefix('[').and_then(|r| r.split_once(']'));
        let Some((word, rest)) = word else {
            return false;
        };
        s = rest.trim_start();
        match word {
            // What would have been stopped, but was not.
            "**" | "wDrop" => {}
            "Drop" => passed = false,
            _ => match signature(word) {
                Some(id) => break id,
                None => return false,
            },
        }
    };
    let Some((says, (protocol, (from, to)))) = s.rsplit_once(" {").and_then(|(says, rest)| {
        let (protocol, ends) = rest.split_once("} ")?;
        Some((says, (protocol, ends.split_once(" -> ")?)))
    }) else {
        return false;
    };
    // A name may have brackets of its own.
    let end = [" [**]", " [Classification: ", " [Priority: ", " [Impact: "]
        .iter()
        .filter_map(|next| says.find(next))
        .min();
    let (name, more) = says
        .split_at_checked(end.unwrap_or(says.len()))
        .unwrap_or((says, ""));
    found.put(ecs::RULE_ID, all, id);
    // Version 3 of Snort writes it in quotes.
    found.put(ecs::RULE_NAME, all, name.trim_matches('"'));
    let part = |name| Some(more.split_once(name)?.1.split_once(']')?.0);
    if let Some(class) = part("[Classification: ").filter(|c| *c != "(null)") {
        found.put(ecs::RULE_CATEGORY, all, class);
    }
    found.severity = Some(urgency(part("[Priority: ").unwrap_or("")));
    found.transport(protocol);
    let to = to.split(' ').next().unwrap_or("");
    for (end, source) in [(from, true), (to, false)] {
        if let Some(at) = address(end, protocol) {
            found.put_end(all, at, source);
        }
    }
    found.word(ecs::EVENT_CATEGORY, "intrusion_detection");
    found.word(ecs::EVENT_TYPE, if passed { "allowed" } else { "denied" });
    if !matches!(line.program, SNORT | SURICATA) {
        found.source = Source::Word(by);
    }
    true
}

/// The address and the port in `s`. Snort writes one of IPv6 short and its
/// port right after it, so that both together read as an address as well.
fn address<'a>(s: &'a str, protocol: &str) -> Option<(&'a str, &'a str)> {
    let has_port = ["TCP", "UDP", "SCTP"]
        .iter()
        .any(|p| p.eq_ignore_ascii_case(protocol));
    let parts = s.rsplit_once(':').filter(|(a, _)| is_address(a));
    match parts {
        Some((a, port)) if has_port => Some((a, port)),
        // Of ICMP it is what kind of message it was.
        Some((a, _)) if !is_address(s) => Some((a, "")),
        _ => words::end(s),
    }
}

fn is_address(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use wardeon_core::{Event, Limits, source};

    use super::super::{FILE, Spare, decode, device};
    use super::*;

    fn read_as(from: &str, text: &str) -> Event {
        let mut e = Event::new(0, from, Limits::DEFAULT);
        e.set_message(text);
        decode(&mut e, &mut Spare::default());
        e
    }

    /// The source, how urgent it is, and every field but the category, which
    /// is always the same.
    fn check(from: &str, text: &str, by: &str, severity: Severity, want: &[(&str, &str)]) {
        let e = read_as(from, text);
        assert_eq!((e.source(), e.severity()), (by, severity), "{text}");
        assert_eq!(e.message(), text);
        let mut got: Vec<_> = e.fields().collect();
        let mut want = want.to_vec();
        want.push((ecs::EVENT_CATEGORY, "intrusion_detection"));
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "{text}");
    }

    const LOG4J: &str = "ET EXPLOIT [Example] Log4j jndi, in the URI";
    const ADMIN: &str = "Attempted Administrator Privilege Gain";

    /// As version 7.0.3 wrote them of packets made for it.
    #[test]
    fn what_suricata_writes_in_a_line() {
        check(
            FILE,
            "01/01/2027-10:59:59.069999  [**] [1:2034567:2] ET EXPLOIT [Example] Log4j jndi, in the URI [**] [Classification: Attempted Administrator Privilege Gain] [Priority: 1] {TCP} 203.0.113.7:51234 -> 192.0.2.1:80",
            SURICATA,
            Severity::High,
            &[
                (ecs::RULE_ID, "2034567"),
                (ecs::RULE_NAME, LOG4J),
                (ecs::RULE_CATEGORY, ADMIN),
                (ecs::EVENT_TYPE, "allowed"),
                (ecs::NETWORK_TRANSPORT, "tcp"),
                (ecs::SOURCE_IP, "203.0.113.7"),
                (ecs::SOURCE_PORT, "51234"),
                (ecs::DESTINATION_IP, "192.0.2.1"),
                (ecs::DESTINATION_PORT, "80"),
            ],
        );
        check(
            FILE,
            "01/01/2027-10:59:59.139999  [Drop] [**] [1:2034567:2] ET EXPLOIT [Example] Log4j jndi, in the URI [**] [Classification: Attempted Administrator Privilege Gain] [Priority: 1] {TCP} 2001:0db8:0000:0000:0000:0000:0000:0007:51235 -> 2001:0db8:0000:0000:0000:0000:0000:0001:80",
            SURICATA,
            Severity::High,
            &[
                (ecs::RULE_ID, "2034567"),
                (ecs::RULE_NAME, LOG4J),
                (ecs::RULE_CATEGORY, ADMIN),
                (ecs::EVENT_TYPE, "denied"),
                (ecs::NETWORK_TRANSPORT, "tcp"),
                (ecs::SOURCE_IP, "2001:db8::7"),
                (ecs::SOURCE_PORT, "51235"),
                (ecs::DESTINATION_IP, "2001:db8::1"),
                (ecs::DESTINATION_PORT, "80"),
            ],
        );
        check(
            FILE,
            "01/01/2027-10:59:59.219999  [wDrop] [**] [1:2100384:8] GPL ICMP PING [**] [Classification: (null)] [Priority: 3] {ICMP} 203.0.113.7:8 -> 192.0.2.1:0",
            SURICATA,
            Severity::Low,
            &[
                (ecs::RULE_ID, "2100384"),
                (ecs::RULE_NAME, "GPL ICMP PING"),
                (ecs::EVENT_TYPE, "allowed"),
                (ecs::NETWORK_TRANSPORT, "icmp"),
                (ecs::SOURCE_IP, "203.0.113.7"),
                (ecs::DESTINATION_IP, "192.0.2.1"),
            ],
        );
    }

    /// As version 2.9.20 wrote them of the same, in its file and to syslog,
    /// and version 3 writes them.
    #[test]
    fn what_snort_writes_in_a_line() {
        let fields = [
            (ecs::RULE_ID, "58722"),
            (ecs::RULE_NAME, "SERVER-OTHER Apache Log4j attempt"),
            (ecs::RULE_CATEGORY, "Attempted User Privilege Gain"),
            (ecs::EVENT_TYPE, "allowed"),
            (ecs::NETWORK_TRANSPORT, "tcp"),
            (ecs::SOURCE_IP, "2001:db8::7"),
            (ecs::SOURCE_PORT, "51235"),
            (ecs::DESTINATION_IP, "2001:db8::1"),
            (ecs::DESTINATION_PORT, "80"),
        ];
        for (from, text) in [
            (
                FILE,
                "01/01-10:59:59.139999  [**] [1:58722:6] SERVER-OTHER Apache Log4j attempt [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} 2001:db8::7:51235 -> 2001:db8::1:80",
            ),
            (
                FILE,
                r#"27/01/01-10:59:59.139999 [**] [1:58722:6] "SERVER-OTHER Apache Log4j attempt" [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} [2001:db8::7]:51235 -> [2001:db8::1]:80"#,
            ),
            (
                source::SYSLOG,
                "<38>Jan  1 15:25:15 snort: [1:58722:6] SERVER-OTHER Apache Log4j attempt [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} 2001:db8::7:51235 -> 2001:db8::1:80",
            ),
        ] {
            check(from, text, SNORT, Severity::High, &fields);
        }
        // One that has no class and no priority.
        check(
            source::SYSLOG,
            "<38>Jan  1 15:25:15 snort: [1:1000001:1] No class at all {TCP} 203.0.113.7:51234 -> 192.0.2.1:80",
            SNORT,
            Severity::Info,
            &[
                (ecs::RULE_ID, "1000001"),
                (ecs::RULE_NAME, "No class at all"),
                (ecs::EVENT_TYPE, "allowed"),
                (ecs::NETWORK_TRANSPORT, "tcp"),
                (ecs::SOURCE_IP, "203.0.113.7"),
                (ecs::SOURCE_PORT, "51234"),
                (ecs::DESTINATION_IP, "192.0.2.1"),
                (ecs::DESTINATION_PORT, "80"),
            ],
        );
        // What comes after both ends is none of them, and version 6 of IP
        // reads with its port as without.
        check(
            source::SYSLOG,
            "<38>Jan  1 15:25:15 snort: [1:9:1] a [Priority: 2] {SCTP} 2001:db8::7:512 -> 2001:db8::1:80 [more: 1]",
            SNORT,
            Severity::Medium,
            &[
                (ecs::RULE_ID, "9"),
                (ecs::RULE_NAME, "a"),
                (ecs::EVENT_TYPE, "allowed"),
                (ecs::NETWORK_TRANSPORT, "sctp"),
                (ecs::SOURCE_IP, "2001:db8::7"),
                (ecs::SOURCE_PORT, "512"),
                (ecs::DESTINATION_IP, "2001:db8::1"),
                (ecs::DESTINATION_PORT, "80"),
            ],
        );
        // pfSense leaves out its name and says the number of the process.
        check(
            source::SYSLOG,
            "<33>Jan  1 15:25:15 suricata[91]: [Drop] [1:2100384:8] GPL ICMP PING [Classification: Misc activity] [Priority: 3] {IPV6-ICMP} fe80::1 -> fe80::2",
            SURICATA,
            Severity::Low,
            &[
                (ecs::PROCESS_PID, "91"),
                (ecs::RULE_ID, "2100384"),
                (ecs::RULE_NAME, "GPL ICMP PING"),
                (ecs::RULE_CATEGORY, "Misc activity"),
                (ecs::EVENT_TYPE, "denied"),
                (ecs::NETWORK_TRANSPORT, "ipv6-icmp"),
                (ecs::SOURCE_IP, "fe80::1"),
                (ecs::DESTINATION_IP, "fe80::2"),
            ],
        );
    }

    #[test]
    fn what_only_looks_like_it_is_left_alone() {
        for text in [
            "",
            "[",
            "[**]",
            "[**] [1:2:3]",
            "[1:2:3] x {TCP}",
            "[1:2:3] x {TCP} a",
            "[1:2] x {TCP} 203.0.113.7:1 -> 192.0.2.1:2",
            "[1:2:x] x {TCP} 203.0.113.7:1 -> 192.0.2.1:2",
            "[1:2:12345678901] x {TCP} 203.0.113.7:1 -> 192.0.2.1:2",
            "[info] [1:2:3] x {TCP} 203.0.113.7:1 -> 192.0.2.1:2",
            "10:59:59 [1:2:3] x {TCP} 203.0.113.7:1 -> 192.0.2.1:2",
            "user said [1:2:3] x {TCP} 203.0.113.7:1 -> 192.0.2.1:2",
        ] {
            let e = read_as(FILE, text);
            assert_eq!((e.source(), e.field(ecs::RULE_ID)), (FILE, None), "{text}");
        }
        assert_eq!([SURICATA, SNORT].map(device), ["Suricata", "Snort"]);
    }

    #[test]
    fn what_snort_3_did_or_would_have() {
        for (action, want) in [
            ("allow", true),
            ("would_drop", true),
            ("cant_block", true),
            ("drop", false),
            ("block", false),
            ("reset", false),
            ("force_reset", false),
        ] {
            assert_eq!(allowed(action), want, "{action}");
        }
    }
}
