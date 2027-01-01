// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What comes before the message of a syslog line: how urgent it is, when it
//! was written, by which program on which host.
//!
//! There are two standards, RFC 3164 and RFC 5424, and the first only wrote
//! down what programs did already. So each part is taken if it is there, and
//! nothing of the line is an error.

use wardeon_core::{Severity, time};

/// A line, in its parts. What it does not say is empty.
#[derive(Default)]
pub struct Line<'a> {
    pub severity: Option<Severity>,
    pub time_unix_nanos: Option<i64>,
    pub host: &'a str,
    pub program: &'a str,
    pub pid: &'a str,
    /// What kind of message it is, by the name its program has for it.
    pub kind: &'a str,
    /// The structured data of RFC 5424, brackets included.
    pub data: &'a str,
    /// All that follows the host's name.
    pub text: &'a str,
    /// All that follows the program's name.
    pub body: &'a str,
}

/// A line as it came over the network.
pub fn read(all: &str) -> Line<'_> {
    let (severity, rest) = priority(all);
    let mut line = rest
        .strip_prefix("1 ")
        .and_then(modern)
        .unwrap_or_else(|| traditional(rest));
    line.severity = severity;
    line
}

/// A line of a file, in which only one that begins with a time was written
/// by a syslog server.
pub fn in_file(all: &str) -> Line<'_> {
    stamp(all).map_or_else(
        || Line {
            text: all,
            body: all,
            ..Line::default()
        },
        |(time, rest)| dated(time, rest),
    )
}

/// `<134>`, which is a facility times 8 and a severity.
fn priority(s: &str) -> (Option<Severity>, &str) {
    let parts = s.strip_prefix('<').and_then(|r| r.split_once('>'));
    let Some((n, rest)) = parts.filter(|(n, _)| (1..=3).contains(&n.len())) else {
        return (None, s);
    };
    match n.parse::<u8>() {
        Ok(n) if n < 192 => (Some(urgency(n % 8)), rest),
        _ => (None, s),
    }
}

/// A severity of syslog, in which 0 is the worst and 7 is for whoever looks
/// for a mistake in the program.
pub fn urgency(n: u8) -> Severity {
    match n {
        0..=2 => Severity::Critical,
        3 => Severity::High,
        4 => Severity::Medium,
        5 => Severity::Low,
        _ => Severity::Info,
    }
}

/// RFC 5424, after its version: `TIME HOST PROGRAM PID KIND DATA MESSAGE`,
/// in which `-` stands for nothing.
fn modern(s: &str) -> Option<Line<'_>> {
    let (stamp, rest) = s.split_once(' ')?;
    if stamp != "-" && !is_iso(stamp) {
        return None;
    }
    let (host, text) = rest.split_once(' ')?;
    let (program, rest) = text.split_once(' ')?;
    let (pid, rest) = rest.split_once(' ')?;
    let (kind, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let (data, rest) = match rest.strip_prefix('-') {
        Some(r) => ("", r),
        None => data(rest),
    };
    let given = |s: &'_ str| s != "-";
    Some(Line {
        severity: None,
        time_unix_nanos: time::parse(stamp),
        host: Some(host).filter(|s| given(s)).unwrap_or(""),
        program: Some(program).filter(|s| given(s)).unwrap_or(""),
        pid: Some(pid).filter(|s| number(s)).unwrap_or(""),
        kind: Some(kind).filter(|s| given(s)).unwrap_or(""),
        data,
        text,
        // The mark some programs put before UTF-8.
        body: rest.trim_start().trim_start_matches('\u{feff}'),
    })
}

/// Splits the structured data off: `[id name="value" ...]`, any number of
/// them. A `]` in a value has a backslash before it.
fn data(s: &str) -> (&str, &str) {
    let (mut inside, mut quoted, mut escaped) = (false, false, false);
    for (i, b) in s.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' if inside => quoted = !quoted,
            b'[' if !quoted => inside = true,
            b']' if !quoted => inside = false,
            _ if inside => {}
            _ => return s.split_at_checked(i).unwrap_or(("", s)),
        }
    }
    // It never ended, or there was no message after it.
    if inside { ("", s) } else { (s, "") }
}

/// RFC 3164: `Dec 29 12:00:01 HOST PROGRAM[PID]: MESSAGE`. Some leave out
/// the host, some the program, and some both and the time.
fn traditional(s: &str) -> Line<'_> {
    if let Some((time, rest)) = stamp(s) {
        return dated(time, rest);
    }
    let (program, pid, body) = tag(s).unwrap_or(("", "", s));
    Line {
        program,
        pid,
        body,
        text: s,
        ..Line::default()
    }
}

/// What follows the time of such a line.
fn dated(time_unix_nanos: Option<i64>, rest: &str) -> Line<'_> {
    let (host, text) = match rest.split_once(' ') {
        Some((h, t)) if tag(rest).is_none() && is_host(h) => (h, t.trim_start()),
        _ => ("", rest),
    };
    let (program, pid, body) = tag(text).unwrap_or(("", "", text));
    Line {
        time_unix_nanos,
        host,
        program,
        pid,
        text,
        body,
        ..Line::default()
    }
}

/// The time at the start of a line, if it names its zone, and what follows.
/// One with no zone is skipped: when the line arrived is nearer.
fn stamp(s: &str) -> Option<(Option<i64>, &str)> {
    let (word, rest) = s.split_once(' ')?;
    if is_iso(word) {
        return Some((time::parse(word), rest));
    }
    // `Mmm dd hh:mm:ss`, where a day under 10 has another space before it,
    // or `Mmm dd yyyy hh:mm:ss`.
    if !MONTHS.contains(&word) {
        return None;
    }
    let (day, mut rest) = rest.trim_start_matches(' ').split_once(' ')?;
    if !number(day) || day.len() > 2 {
        return None;
    }
    if let Some((year, r)) = rest.split_once(' ')
        && year.len() == 4
        && number(year)
    {
        rest = r;
    }
    let (clock, rest) = rest.split_once(' ')?;
    let b = clock.as_bytes();
    let ok = b.len() >= 8
        && b.get(2) == Some(&b':')
        && b.get(5) == Some(&b':')
        && b.first().is_some_and(u8::is_ascii_digit);
    ok.then_some((None, rest))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn is_iso(s: &str) -> bool {
    let b = s.as_bytes();
    b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.first().is_some_and(u8::is_ascii_digit)
}

/// `PROGRAM[PID]: `, and what follows it.
fn tag(s: &str) -> Option<(&str, &str, &str)> {
    let end = s.find(|c: char| c == ':' || c == '[' || c.is_whitespace())?;
    let (program, rest) = s.split_at_checked(end)?;
    let (pid, rest) = match rest.strip_prefix('[') {
        Some(r) => r.split_once(']')?,
        None => ("", rest),
    };
    let body = rest.strip_prefix(':')?;
    // `fe80::1` and `10:20` are no programs.
    let ends = body.is_empty() || body.starts_with(' ') || !pid.is_empty();
    (!program.is_empty() && ends && pid.bytes().all(|b| b.is_ascii_digit())).then(|| {
        let body = body.trim_start_matches(' ');
        (program, pid, body)
    })
}

/// Whether `s` is what a host may be called, or an address.
fn is_host(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything of a line but its time: host, program, process, kind,
    /// data, body.
    fn parts(s: &str) -> [&str; 6] {
        let l = read(s);
        [l.host, l.program, l.pid, l.kind, l.data, l.body]
    }

    #[test]
    fn both_standards_and_what_devices_make_of_them() {
        for (line, want) in [
            (
                "<38>Dec  9 04:05:06 web-1 sshd[812]: Accepted",
                ["web-1", "sshd", "812", "", "", "Accepted"],
            ),
            // pfSense leaves out the host, MikroTik the program.
            (
                "<134>Dec 29 12:00:01 filterlog[91]: 4,,,",
                ["", "filterlog", "91", "", "", "4,,,"],
            ),
            (
                "<27>Nov 18 10:43:49 MikroTik login failure for user a",
                ["MikroTik", "", "", "", "", "login failure for user a"],
            ),
            (
                "<166>Dec 29 2026 12:00:01 fw1 : %ASA-6-302013: Built",
                ["fw1", "", "", "", "", ": %ASA-6-302013: Built"],
            ),
            (
                "<166>%ASA-6-302013: Built",
                ["", "%ASA-6-302013", "", "", "", "Built"],
            ),
            (
                "2026-12-29T12:00:01+07:00 fe80::1 kernel: x",
                ["fe80::1", "kernel", "", "", "", "x"],
            ),
            (
                "<14>date=2026-12-29 time=12:00:01",
                ["", "", "", "", "", "date=2026-12-29 time=12:00:01"],
            ),
            (
                "<165>1 2026-12-29T05:00:01.5Z fw - 77 DENY [a@1 x=\"\\]\" y=\"] [\"][b] \u{feff}no",
                ["fw", "", "77", "DENY", "[a@1 x=\"\\]\" y=\"] [\"][b]", "no"],
            ),
            (
                "<165>1 - - app - - - hello",
                ["", "app", "", "", "", "hello"],
            ),
            ("<165>1 - h app - K [a]", ["h", "app", "", "K", "[a]", ""]),
            ("", [""; 6]),
            // Not a priority, not a version and not a time.
            ("<999>x", ["", "", "", "", "", "<999>x"]),
            ("<13>1 apple", ["", "", "", "", "", "1 apple"]),
            ("<13>Mayor 1", ["", "", "", "", "", "Mayor 1"]),
        ] {
            assert_eq!(parts(line), want, "{line}");
        }
    }

    #[test]
    fn a_time_counts_only_with_its_zone() {
        let t = |s| read(s).time_unix_nanos;
        assert_eq!(
            t("<1>1 2026-12-29T19:10:57.25+07:00 h a - - - x"),
            Some(1_798_546_257_250_000_000)
        );
        assert_eq!(
            t("2026-12-29T12:10:57Z h a: x"),
            Some(1_798_546_257_000_000_000)
        );
        assert_eq!(t("2026-12-29T12:10:57 h a: x"), None);
        assert_eq!(read("2026-12-29T12:10:57 h a: x").program, "a");
        assert_eq!(t("Dec 29 12:10:57 h a: x"), None);
    }

    #[test]
    fn the_priority_says_how_urgent_it_is() {
        for (line, want) in [
            ("<8>x", Some(Severity::Critical)),
            ("<187>x", Some(Severity::High)),
            ("<188>x", Some(Severity::Medium)),
            ("<189>x", Some(Severity::Low)),
            ("<190>x", Some(Severity::Info)),
            ("<192>x", None),
            ("<>x", None),
            ("x", None),
        ] {
            assert_eq!(read(line).severity, want, "{line}");
        }
    }
}
