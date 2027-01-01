// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the lines of devices have in common, whoever made the device:
//! `name=value` pairs, addresses with a port, protocols, and words that say
//! whether something was let through.

use std::net::IpAddr;

/// An address as devices write it, with its port if that is a number.
///
/// They write `192.0.2.1`, `192.0.2.1:22`, `[2001:db8::1]:22`,
/// `192.0.2.1/22`, `192.0.2.1(22)`, and the last three with the interface
/// before it, as in `outside:192.0.2.1/22` and `outside/192.0.2.1(22)`.
pub fn end(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | '"' | '\''));
    if is_address(s) {
        return Some((s, ""));
    }
    if let Some((a, rest)) = s.strip_prefix('[').and_then(|r| r.split_once(']')) {
        let port = rest.strip_prefix(':').unwrap_or("");
        return is_address(a).then_some((a, digits(port)));
    }
    if let Some((a, port)) = s.split_once('(') {
        return Some((address(a)?, digits(port)));
    }
    if let Some((a, port)) = s.rsplit_once('/') {
        return match address(a) {
            Some(a) => Some((a, digits(port))),
            // The interface came before it.
            None => address(port).map(|a| (a, "")),
        };
    }
    // The port follows one of IPv6 that is written whole.
    if let Some((a, port)) = s.rsplit_once(':').filter(|(a, _)| is_address(a)) {
        return Some((a, digits(port)));
    }
    // `192.0.2.1:22:X1` of SonicWall.
    match s.split_once(':') {
        Some((a, port)) if is_address(a) => Some((a, digits(port))),
        _ => address(s).map(|a| (a, "")),
    }
}

/// The address in `s`, which may have an interface before it.
fn address(s: &str) -> Option<&str> {
    let after = |c| s.split_once(c).map(|(_, a)| a);
    [Some(s), after(':'), after('/')]
        .into_iter()
        .flatten()
        .find(|a| is_address(a))
}

fn is_address(s: &str) -> bool {
    // Every part of a line is tried, and most is no address.
    s.starts_with(|c: char| c.is_ascii_hexdigit() || c == ':') && s.parse::<IpAddr>().is_ok()
}

/// The digits `s` begins with, if they can be a port.
fn digits(s: &str) -> &str {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    s.get(..n).filter(|d| d.len() <= 5).unwrap_or("")
}

/// A protocol by the name the Elastic Common Schema has for it, from that
/// name or from its number.
pub fn transport(s: &str) -> Option<&'static str> {
    const ALL: [(&str, &str); 22] = [
        ("tcp", "tcp"),
        ("6", "tcp"),
        ("udp", "udp"),
        ("17", "udp"),
        ("icmp", "icmp"),
        ("1", "icmp"),
        ("icmpv6", "ipv6-icmp"),
        ("icmp6", "ipv6-icmp"),
        ("ipv6-icmp", "ipv6-icmp"),
        ("58", "ipv6-icmp"),
        ("igmp", "igmp"),
        ("2", "igmp"),
        ("gre", "gre"),
        ("47", "gre"),
        ("esp", "esp"),
        ("50", "esp"),
        ("ah", "ah"),
        ("51", "ah"),
        ("sctp", "sctp"),
        ("132", "sctp"),
        ("ospf", "ospf"),
        ("89", "ospf"),
    ];
    // `tcp/https` of SonicWall.
    let s = s.split('/').next().unwrap_or("");
    let found = ALL.iter().find(|(n, _)| n.eq_ignore_ascii_case(s));
    found.map(|(_, name)| *name)
}

/// Whether a device that says it did `action` let something through.
pub fn allowed(action: &str) -> Option<bool> {
    const YES: [&str; 22] = [
        "accept",
        "accepted",
        "allow",
        "allowed",
        "pass",
        "passed",
        "passthrough",
        "permit",
        "permitted",
        "forward",
        // FortiGate says how a connection it let through ended.
        "close",
        "timeout",
        "start",
        "client-rst",
        "server-rst",
        "detected",
        "detect",
        "alert",
        "monitor",
        "trust",
        "continue",
        "override",
    ];
    const NO: [&str; 21] = [
        "deny",
        "denied",
        "drop",
        "dropped",
        "reject",
        "rejected",
        "discard",
        "discarded",
        "reset",
        "reset-both",
        "reset-client",
        "reset-server",
        "reset both",
        "reset client",
        "reset server",
        "drop-icmp",
        "drop icmp",
        "drop-packet",
        "reset_client",
        "reset_server",
        "drop_session",
    ];
    let is = |all: &[&str]| all.iter().any(|w| w.eq_ignore_ascii_case(action));
    // `block-url`, `Block with reset` and so on.
    let blocked = action
        .get(..5)
        .is_some_and(|a| a.eq_ignore_ascii_case("block"));
    if blocked || is(&NO) {
        Some(false)
    } else {
        is(&YES).then_some(true)
    }
}

/// Whether `s` has `word` in it, whatever the capitals. `word` is in small
/// letters.
pub fn has(s: &str, word: &str) -> bool {
    s.as_bytes()
        .windows(word.len().max(1))
        .any(|w| w.eq_ignore_ascii_case(word.as_bytes()))
}

/// The pairs in `a=1 b="two words" c='3'`, with spaces, commas or
/// semicolons between them. What is no pair is passed over.
pub struct Pairs<'a>(pub &'a str);

impl<'a> Iterator for Pairs<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        let s = self.0;
        let b = s.as_bytes();
        // Where the word began that is being read, if it can be a name.
        let mut start = Some(0);
        for (i, c) in b.iter().enumerate() {
            match c {
                b'=' => {
                    let Some(from) = start.filter(|f| *f < i) else {
                        start = None;
                        continue;
                    };
                    let (value, rest) = value(s.get(i + 1..)?);
                    self.0 = rest;
                    return Some((s.get(from..i)?, value));
                }
                b' ' | b',' | b';' | b'\t' => start = Some(i + 1),
                c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.') => {}
                _ => start = None,
            }
        }
        self.0 = "";
        None
    }
}

/// The value at the start of `s`, and what follows it: up to a space, or up
/// to the quote that ends it, which has no backslash before it. One that
/// never comes leaves nothing after the value.
fn value(s: &str) -> (&str, &str) {
    let b = s.as_bytes();
    let Some(q @ (b'"' | b'\'')) = b.first() else {
        let end = b.iter().position(|c| matches!(c, b' ' | b'\t'));
        return s
            .split_at_checked(end.unwrap_or(s.len()))
            .unwrap_or((s, ""));
    };
    let mut escaped = false;
    for (i, c) in b.iter().enumerate().skip(1) {
        match c {
            b'\\' if !escaped => escaped = true,
            c if c == q && !escaped => {
                return (s.get(1..i).unwrap_or(""), s.get(i + 1..).unwrap_or(""));
            }
            _ => escaped = false,
        }
    }
    (s.get(1..).unwrap_or(""), "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_as_each_device_writes_them() {
        for (s, want) in [
            ("203.0.113.7", Some(("203.0.113.7", ""))),
            ("203.0.113.7.", Some(("203.0.113.7", ""))),
            ("203.0.113.7:51234", Some(("203.0.113.7", "51234"))),
            ("203.0.113.7:51234:X1", Some(("203.0.113.7", "51234"))),
            ("203.0.113.7/51234", Some(("203.0.113.7", "51234"))),
            ("203.0.113.7/ssh", Some(("203.0.113.7", ""))),
            ("203.0.113.7(51234),", Some(("203.0.113.7", "51234"))),
            ("outside:203.0.113.7/22", Some(("203.0.113.7", "22"))),
            ("outside/203.0.113.7(22)", Some(("203.0.113.7", "22"))),
            ("outside:203.0.113.7", Some(("203.0.113.7", ""))),
            ("outside/203.0.113.7", Some(("203.0.113.7", ""))),
            ("2001:db8::1", Some(("2001:db8::1", ""))),
            ("[2001:db8::1]:22", Some(("2001:db8::1", "22"))),
            (
                "2001:0db8:0000:0000:0000:0000:0000:0001:22",
                Some(("2001:0db8:0000:0000:0000:0000:0000:0001", "22")),
            ),
            ("outside:2001:db8::1/22", Some(("2001:db8::1", "22"))),
            ("203.0.113.7:999999", Some(("203.0.113.7", ""))),
            ("203.0.113.777", None),
            ("from", None),
            ("", None),
            ("[", None),
            ("(", None),
            ("/", None),
            (":", None),
        ] {
            assert_eq!(end(s), want, "{s}");
        }
    }

    #[test]
    fn pairs_with_and_without_quotes() {
        let all = |s| Pairs(s).collect::<Vec<_>>();
        assert_eq!(
            all(r#"a=1 b="two \" words" c='x y',d=;  junk é=2 e= f="end"#),
            [
                ("a", "1"),
                ("b", r#"two \" words"#),
                ("c", "x y"),
                ("d", ";"),
                ("e", ""),
                ("f", "end"),
            ]
        );
        assert_eq!(all("no pairs here"), []);
        assert_eq!(all("=x ==y"), []);
    }

    #[test]
    fn what_was_let_through() {
        assert_eq!(allowed("Deny"), Some(false));
        assert_eq!(allowed("Block with reset"), Some(false));
        assert_eq!(allowed("server-rst"), Some(true));
        assert_eq!(allowed("perhaps"), None);
        assert_eq!(transport("TCP/https"), Some("tcp"));
        assert_eq!(transport("17"), Some("udp"));
        assert_eq!(transport(""), None);
        assert!(has("[UFW Block]", "block") && !has("blo", "block"));
    }
}
