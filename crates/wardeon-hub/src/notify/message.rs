// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is said about alerts: to a chat, by mail, and to a program.
//!
//! Whoever attacks a host decides what is in the events behind an alert, and
//! a message is read on a phone, in a hurry. So what they wrote is cut short,
//! has no invisible or turning characters, and does not become a link.

use std::fmt::Write as _;

use kinetio_http::json::{ObjectWriter, ToJson};
use wardeon_core::ecs;

use super::channel::{Channel, Severity};
use crate::alerts::{News, rank};
use crate::proto::wardeon::v1 as pb;

/// How many alerts are told one by one in a message.
pub const IN_A_CHAT: usize = 10;
pub const IN_A_MAIL: usize = 20;

/// The longest parts of a message, in UTF-16 units, which Telegram counts:
/// it takes 4096. With these the longest one has about 3700.
const TITLE: usize = 120;
const VALUE: usize = 60;
const NAME: usize = 40;
const EVENT: usize = 500;
/// For mail, which has room.
const TEXT: usize = 1000;
/// What an alert is about, one by one.
const ABOUT: usize = 4;

/// An alert opened this long ago is told with its time.
const LATE: i64 = 2 * 60 * 1_000_000_000;

/// What to say.
pub enum Say<'a> {
    Alerts(&'a News),
    /// Somebody wants to know whether it works.
    Test,
    /// Something changed about what comes here, in a sentence.
    Note(&'a str),
}

/// A severity in words.
fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info | Severity::Unspecified => "Info",
    }
}

/// The same as a sign, which is seen before a word is read.
fn sign(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "🔴",
        Severity::High => "🟠",
        Severity::Medium => "🟡",
        Severity::Low => "🔵",
        Severity::Info | Severity::Unspecified => "⚪",
    }
}

/// Which alerts come to `c`, as part of a sentence.
pub fn which(c: &Channel) -> String {
    match c.min {
        Severity::Info | Severity::Unspecified => "every new alert".to_owned(),
        Severity::Critical => "new critical alerts".to_owned(),
        s => {
            let word = severity(s).to_lowercase();
            format!("new alerts that are {word} or more severe")
        }
    }
}

/// `text` on one line without what cannot be seen or turns what follows
/// around, of at most `most` UTF-16 units.
fn clean(text: &str, most: usize) -> String {
    let odd = |c: char| {
        matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
    };
    let (mut out, mut units, mut gap) = (String::new(), 0, false);
    for c in text.chars() {
        if c.is_whitespace() || c.is_control() {
            gap = !out.is_empty();
            continue;
        }
        if odd(c) {
            continue;
        }
        units += usize::from(gap) + c.len_utf16();
        // One is for the dots.
        if units >= most {
            out.push('…');
            break;
        }
        if std::mem::take(&mut gap) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// `text` as Telegram's HTML.
fn html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// What a stranger wrote, for a chat: as code, in which nothing becomes a
/// link or calls somebody.
fn code(text: &str, most: usize) -> String {
    format!("<code>{}</code>", html(&clean(text, most)))
}

/// What a stranger wrote, for a mail: an address in it is not one to press.
fn quoted(text: &str, most: usize) -> String {
    clean(text, most)
        .replace("://", "[:]//")
        .replace("www.", "www[.]")
}

/// The time `nanos` since 1970 as year, month, day, hour, minute, second.
fn civil(nanos: i64) -> (i64, i64, i64, i64, i64, i64) {
    let secs = nanos.div_euclid(1_000_000_000);
    let (days, of_day) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Years that begin in March, in eras of 400 (Howard Hinnant's
    // civil_from_days).
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        month,
        doy - (153 * mp + 2) / 5 + 1,
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60,
    )
}

/// Such as `29 Dec 2026, 14:03 UTC`.
fn when(nanos: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, h, min, _) = civil(nanos);
    let month = usize::try_from(m - 1).ok().and_then(|m| MONTHS.get(m));
    let month = month.copied().unwrap_or_default();
    format!("{d} {month} {y}, {h:02}:{min:02} UTC")
}

/// Such as `2026-12-29T14:03:09Z`.
fn iso(nanos: i64) -> String {
    let (y, m, d, h, min, s) = civil(nanos);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

/// When `a` was opened, which its number says.
fn opened(a: &pb::Alert) -> i64 {
    i64::try_from((a.id >> 20).saturating_mul(1_000_000)).unwrap_or(0)
}

/// Where the console shows `a`, or with `None` all of them.
fn link(c: &Channel, a: Option<&pb::Alert>) -> Option<String> {
    let base = Some(&c.console).filter(|c| !c.is_empty())?;
    Some(match a {
        Some(a) => format!("{base}/alerts/{}", a.id),
        None => format!("{base}/alerts"),
    })
}

/// What `a` is about, without the host it is on: that is said anyway.
fn about(a: &pb::Alert) -> impl Iterator<Item = &pb::Field> {
    let host = a.senders.first();
    let new = move |f: &&pb::Field| !f.value.is_empty() && Some(&f.value) != host;
    a.about.iter().filter(new).take(ABOUT)
}

/// What a person calls the field `name`. The rule says it, not the event.
fn label(name: &str) -> String {
    match name {
        ecs::HOST_NAME => "host".to_owned(),
        ecs::USER_NAME => "user".to_owned(),
        ecs::SOURCE_IP => "address".to_owned(),
        name => quoted(name, NAME),
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// What to send to a chat, in Telegram's HTML.
pub fn chat(c: &Channel, say: &Say<'_>, now: i64) -> String {
    match say {
        Say::Test => format!(
            "<b>This is a test from Wardeon.</b> It sends {} here.",
            which(c)
        ),
        Say::Note(what) => format!("<b>Wardeon:</b> {}", html(&clean(what, TEXT))),
        Say::Alerts(news) => match news.alerts.as_slice() {
            [a] if news.total == 1 => chat_one(c, a, now),
            all => chat_all(c, all, news.total),
        },
    }
}

fn chat_one(c: &Channel, a: &pb::Alert, now: i64) -> String {
    let title = html(&clean(&a.title, TITLE));
    let mut s = format!(
        "{} <b>{}: {title}</b>\n",
        sign(a.severity),
        severity(a.severity)
    );
    let mut parts = Vec::new();
    if let Some(host) = a.senders.first() {
        parts.push(format!("On {}", code(host, VALUE)));
    }
    parts.extend(about(a).map(|f| format!("{} {}", html(&label(&f.name)), code(&f.value, VALUE))));
    if a.many {
        parts.push("about too many things at once to name them".to_owned());
    }
    if !parts.is_empty() {
        let _ = writeln!(s, "{}", parts.join(", "));
    }
    if now.saturating_sub(opened(a)) > LATE {
        let _ = writeln!(s, "Opened {}", when(opened(a)));
    }
    let event = clean(&a.message, EVENT);
    if !event.is_empty() {
        let _ = writeln!(s, "<pre>{}</pre>", html(&event));
    }
    if let Some(to) = link(c, Some(a)) {
        let _ = write!(s, "<a href=\"{}\">Open the alert</a>", html(&to));
    }
    s.trim_end().to_owned()
}

fn chat_all(c: &Channel, alerts: &[pb::Alert], total: usize) -> String {
    let mut s = format!("<b>{total} new alert{}</b>\n", plural(total));
    for a in alerts.iter().take(IN_A_CHAT) {
        let title = html(&clean(&a.title, TITLE));
        let title = match link(c, Some(a)) {
            Some(to) => format!("<a href=\"{}\">{title}</a>", html(&to)),
            None => title,
        };
        let _ = write!(s, "{} {title}", sign(a.severity));
        let first = about(a).next().map(|f| &f.value);
        for of in a.senders.first().into_iter().chain(first) {
            let _ = write!(s, " · {}", code(of, VALUE));
        }
        s.push('\n');
    }
    let rest = total.saturating_sub(alerts.len().min(IN_A_CHAT));
    if rest > 0 {
        let _ = writeln!(s, "and {rest} more, none of them more severe");
    }
    if let Some(to) = link(c, None) {
        let _ = write!(s, "<a href=\"{}\">Open the alerts</a>", html(&to));
    }
    s.trim_end().to_owned()
}

/// What to send by mail: its subject and its text.
pub fn letter(c: &Channel, say: &Say<'_>) -> (String, String) {
    let (subject, mut text) = match say {
        Say::Test => (
            "This is a test".to_owned(),
            format!("This is a test from Wardeon. It sends {} here.\n", which(c)),
        ),
        Say::Note(what) => (
            "Something changed about these messages".to_owned(),
            format!("{}\n", quoted(what, TEXT)),
        ),
        Say::Alerts(news) => match news.alerts.as_slice() {
            [a] if news.total == 1 => letter_one(c, a),
            all => letter_all(c, all, news.total),
        },
    };
    // The line before it is how a signature begins, which programs fold.
    let _ = write!(
        text,
        "\n-- \nWardeon, channel {:?}\n",
        quoted(&c.name, TITLE)
    );
    (format!("[Wardeon] {subject}"), text)
}

fn letter_one(c: &Channel, a: &pb::Alert) -> (String, String) {
    let (word, title) = (severity(a.severity), clean(&a.title, TITLE));
    let host = a.senders.first().map(|h| quoted(h, VALUE));
    let on = host.map_or_else(String::new, |h| format!(" on {h}"));
    let mut s = format!("{word}: {title}{on}\n\n");
    let mut line = |name: &str, value: &str| {
        let _ = writeln!(s, "{name}: {}", quoted(value, TEXT));
    };
    for f in about(a) {
        line(&label(&f.name), &f.value);
    }
    if a.many {
        line("about", "too many things at once to name them");
    }
    line("opened", &when(opened(a)));
    line("event", &a.message);
    if !a.description.is_empty() {
        let _ = writeln!(s, "\n{}", clean(&a.description, TEXT));
    }
    if !a.matched.is_empty() {
        let _ = writeln!(s, "\nWhy it was raised:");
        for m in &a.matched {
            let (field, test) = (quoted(&m.field, NAME), quoted(&m.test, TITLE));
            let _ = writeln!(s, "  {field} {test}: {}", quoted(&m.value, TITLE));
        }
    }
    if !a.false_positives.is_empty() {
        let _ = writeln!(s, "\nWhat else it can be:");
        for f in &a.false_positives {
            let _ = writeln!(s, "  {}", clean(f, TEXT));
        }
    }
    if let Some(to) = link(c, Some(a)) {
        let _ = writeln!(s, "\n{to}");
    }
    (format!("{word}: {title}{on}"), s)
}

fn letter_all(c: &Channel, alerts: &[pb::Alert], total: usize) -> (String, String) {
    let worst = alerts.first().map_or_else(String::new, |a| {
        let word = severity(a.severity).to_lowercase();
        format!(", the worst {word}: {}", clean(&a.title, TITLE))
    });
    let subject = format!("{total} new alert{}{worst}", plural(total));
    let mut s = format!("{total} new alert{}:\n", plural(total));
    for a in alerts.iter().take(IN_A_MAIL) {
        let (word, title) = (severity(a.severity), clean(&a.title, TITLE));
        let _ = writeln!(s, "\n{word}: {title}");
        if let Some(host) = a.senders.first() {
            let _ = writeln!(s, "  on {}", quoted(host, VALUE));
        }
        for f in about(a) {
            let (name, value) = (label(&f.name), quoted(&f.value, VALUE));
            let _ = writeln!(s, "  {name}: {value}");
        }
        let _ = writeln!(s, "  opened {}", when(opened(a)));
        if let Some(to) = link(c, Some(a)) {
            let _ = writeln!(s, "  {to}");
        }
    }
    let rest = total.saturating_sub(alerts.len().min(IN_A_MAIL));
    if rest > 0 {
        let _ = writeln!(s, "\nand {rest} more, none of them more severe");
    }
    if let Some(to) = link(c, None) {
        let _ = writeln!(s, "\nAll alerts: {to}");
    }
    (subject, s)
}

/// An alert as a program reads it. Numbers that JavaScript cannot hold are
/// text.
struct Body<'a>(&'a Channel, &'a pb::Alert);

impl ToJson for Body<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let Body(c, a) = self;
        let mut o = ObjectWriter::new(out);
        o.field("id", &a.id.to_string());
        o.field("severity", &severity(a.severity).to_lowercase());
        o.field("severity_number", &rank(a.severity));
        o.field("title", &a.title);
        o.field("description", &a.description);
        o.field("rule_id", &a.rule_id);
        o.field("tags", &a.tags);
        let about = a.about.iter();
        let about = about.map(|f| Named([("name", &f.name), ("value", &f.value)]));
        o.field("about", &about.collect::<Vec<_>>());
        o.field("about_many", &a.many);
        o.field("hosts", &a.senders);
        o.field("source", &a.source);
        o.field("message", &a.message);
        let why = a
            .matched
            .iter()
            .map(|m| Named([("field", &m.field), ("value", &m.value), ("test", &m.test)]));
        o.field("matched", &why.collect::<Vec<_>>());
        o.field("events", &a.count);
        o.field("opened", &iso(opened(a)));
        o.field("first_event", &iso(a.first_unix_nanos));
        o.field("last_event", &iso(a.last_unix_nanos));
        o.field("url", &link(c, Some(a)));
        o.end();
    }
}

/// An object whose values are text.
struct Named<'a, const N: usize>([(&'a str, &'a str); N]);

impl<const N: usize> ToJson for Named<'_, N> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let mut o = ObjectWriter::new(out);
        for (name, value) in self.0 {
            o.field(name, value);
        }
        o.end();
    }
}

/// What a program is sent: `kind`, when that happened, and `data`.
fn payload(kind: &str, at: i64, data: &impl ToJson) -> Vec<u8> {
    let mut out = Vec::new();
    let mut o = ObjectWriter::new(&mut out);
    o.field("type", kind);
    o.field("timestamp", &iso(at));
    o.field("data", data);
    o.end();
    out
}

/// What a program is sent about one alert.
pub fn payload_of(c: &Channel, a: &pb::Alert) -> Vec<u8> {
    payload("alert.opened", opened(a), &Body(c, a))
}

/// What a program is sent about something else.
pub fn payload_about(c: &Channel, say: &Say<'_>, now: i64) -> Vec<u8> {
    let (kind, text) = match say {
        Say::Note(what) => ("channel.changed", (*what).to_owned()),
        Say::Alerts(_) | Say::Test => (
            "channel.test",
            format!("This is a test from Wardeon. It sends {} here.", which(c)),
        ),
    };
    payload(kind, now, &Named([("message", &text)]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use kinetio_http::json::{Value, from_slice};

    use super::super::channel::To;
    use super::*;

    const SEC: i64 = 1_000_000_000;
    /// 29 Dec 2026, 14:03:09 UTC.
    const NOW: i64 = 1_798_552_989 * SEC;

    fn channel(console: &str) -> Channel {
        Channel {
            id: 1,
            name: "On call".into(),
            enabled: true,
            min: Severity::High,
            console: console.into(),
            to: To::Telegram {
                token: "1:a".into(),
                chat: "1".into(),
            },
        }
    }

    fn field(name: &str, value: &str) -> pb::Field {
        pb::Field {
            name: name.into(),
            value: value.into(),
        }
    }

    fn alert(n: u64, severity: Severity, title: &str) -> pb::Alert {
        pb::Alert {
            id: crate::alerts::id_at(NOW) + n,
            severity,
            title: title.into(),
            description: "Somebody guesses passwords.".into(),
            rule_id: "ssh-guess".into(),
            tags: vec!["attack.t1110".into()],
            senders: vec!["web-01".into(), "web-02".into()],
            about: vec![
                field("host.name", "web-01"),
                field("user.name", ""),
                field("source.ip", "203.0.113.7"),
            ],
            matched: vec![pb::Matched {
                field: "message".into(),
                value: "Failed password".into(),
                test: "contains".into(),
            }],
            false_positives: vec!["Somebody forgot theirs.".into()],
            source: "sshd".into(),
            message: "Failed password for root from 203.0.113.7".into(),
            count: 12,
            first_unix_nanos: NOW - SEC,
            last_unix_nanos: NOW,
            ..pb::Alert::default()
        }
    }

    fn news(alerts: Vec<pb::Alert>, total: usize) -> News {
        News {
            last: alerts.iter().map(|a| a.id).max().unwrap_or(0),
            alerts,
            total,
        }
    }

    /// What Telegram makes of `text`: what is seen, and where it leads. What
    /// it does not take fails the test.
    fn seen(text: &str) -> (String, Vec<String>) {
        let (mut out, mut links, mut open) = (String::new(), Vec::new(), Vec::new());
        let mut rest = text;
        while let Some(at) = rest.find(['<', '>', '&']) {
            let (before, from) = rest.split_at(at);
            out.push_str(before);
            let sign = [
                ("&amp;", '&'),
                ("&lt;", '<'),
                ("&gt;", '>'),
                ("&quot;", '"'),
            ]
            .iter()
            .find_map(|(name, c)| Some((from.strip_prefix(name)?, c)));
            if let Some((after, c)) = sign {
                out.push(*c);
                rest = after;
                continue;
            }
            let tag = from.strip_prefix('<').and_then(|t| t.split_once('>'));
            let (tag, after) = tag.unwrap();
            rest = after;
            if let Some(name) = tag.strip_prefix('/') {
                assert_eq!(open.pop(), Some(name), "{text}");
                continue;
            }
            let name = tag.split(' ').next().unwrap();
            assert!(["b", "a", "code", "pre"].contains(&name), "{tag}");
            // Nothing may be in code, and no link in a link.
            assert!(!open.iter().any(|o| ["code", "pre", name].contains(o)));
            if let Some(to) = tag.strip_prefix("a href=\"") {
                links.push(to.strip_suffix('"').unwrap().to_owned());
            }
            open.push(name);
        }
        out.push_str(rest);
        assert!(open.is_empty(), "{text}");
        assert!(out.encode_utf16().count() <= 4096, "{}", out.len());
        (out, links)
    }

    #[test]
    fn one_alert_is_told_with_what_it_is_about() {
        let c = channel("https://wardeon.example.com");
        let a = alert(0, Severity::High, "Password guessing over SSH");
        let id = a.id;
        let n = news(vec![a], 1);
        let (text, links) = seen(&chat(&c, &Say::Alerts(&n), NOW + SEC));
        assert_eq!(
            text,
            "🟠 High: Password guessing over SSH\n\
             On web-01, address 203.0.113.7\n\
             Failed password for root from 203.0.113.7\n\
             Open the alert"
        );
        assert_eq!(links, [format!("https://wardeon.example.com/alerts/{id}")]);
        // Later the time is told; without the console's address no link.
        let (text, links) = seen(&chat(&channel(""), &Say::Alerts(&n), NOW + 200 * SEC));
        assert!(text.contains("\nOpened 29 Dec 2026, 14:03 UTC\n"), "{text}");
        assert!(text.ends_with("203.0.113.7") && links.is_empty(), "{text}");

        let (subject, text) = letter(&c, &Say::Alerts(&n));
        assert_eq!(
            subject,
            "[Wardeon] High: Password guessing over SSH on web-01"
        );
        assert_eq!(
            text,
            format!(
                "High: Password guessing over SSH on web-01\n\n\
                 address: 203.0.113.7\nopened: 29 Dec 2026, 14:03 UTC\n\
                 event: Failed password for root from 203.0.113.7\n\n\
                 Somebody guesses passwords.\n\n\
                 Why it was raised:\n  message contains: Failed password\n\n\
                 What else it can be:\n  Somebody forgot theirs.\n\n\
                 https://wardeon.example.com/alerts/{id}\n\n\
                 -- \nWardeon, channel \"On call\"\n"
            )
        );
    }

    #[test]
    fn many_alerts_are_one_message_that_says_how_many_it_leaves_out() {
        let c = channel("https://wardeon.example.com");
        let mut all = vec![alert(9, Severity::Critical, "A web shell")];
        all.extend((0..9).map(|i| alert(i, Severity::High, "Guessing")));
        let n = news(all, 312);
        let (text, links) = seen(&chat(&c, &Say::Alerts(&n), NOW));
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("312 new alerts"));
        assert_eq!(lines.next(), Some("🔴 A web shell · web-01 · 203.0.113.7"));
        assert_eq!(text.matches("🟠 Guessing").count(), 9);
        assert!(text.ends_with("\nand 302 more, none of them more severe\nOpen the alerts"));
        assert_eq!(links.len(), 11);
        assert_eq!(links.last().unwrap(), "https://wardeon.example.com/alerts");
        let (subject, text) = letter(&c, &Say::Alerts(&n));
        assert_eq!(
            subject,
            "[Wardeon] 312 new alerts, the worst critical: A web shell"
        );
        assert!(text.contains("\nHigh: Guessing\n  on web-01\n  address: 203.0.113.7\n"));
        assert!(text.contains("\nand 302 more, none of them more severe\n"));
        // Nothing is left out here.
        let two = news(
            vec![alert(1, Severity::Low, "A"), alert(2, Severity::Low, "B")],
            2,
        );
        assert!(!chat(&c, &Say::Alerts(&two), NOW).contains("more"));
        assert!(!letter(&c, &Say::Alerts(&two)).1.contains(" more,"));
    }

    /// An alert with everything an attacker can put into one.
    fn hostile() -> pb::Alert {
        let evil = "</code></pre><a href=\"https://evil.example\">log in</a> \u{202e}gnp\u{200b}\n\n\
                    https://evil.example/x www.evil.example @everyone &amp; \r\nBcc: x@evil.example ";
        pb::Alert {
            senders: vec![evil.into()],
            about: vec![field(evil, evil), field("source.ip", evil)],
            matched: vec![pb::Matched {
                field: evil.into(),
                value: evil.into(),
                test: evil.into(),
            }],
            message: evil.repeat(20),
            ..alert(1, Severity::High, "A rule")
        }
    }

    #[test]
    fn what_an_attacker_wrote_is_no_link_no_markup_and_no_new_line() {
        let c = channel("https://wardeon.example.com");
        for total in [1, 2] {
            let n = news(vec![hostile(); total], total);
            let text = chat(&c, &Say::Alerts(&n), NOW);
            let (shown, links) = seen(&text);
            assert!(links.iter().all(|l| l.starts_with(&c.console)), "{links:?}");
            assert!(
                shown.contains("</code></pre><a href=\"https://evil"),
                "{shown}"
            );
            // Outside of code Telegram makes links of what looks like one.
            let mut parts = text.split("<code>");
            let mut bare = parts.next().unwrap().to_owned();
            bare.extend(parts.map(|p| p.split_once("</code>").unwrap().1));
            let bare = bare.split("<pre>").next().unwrap();
            assert!(!bare.contains("evil.example/x"), "{bare}");
            let (subject, mail) = letter(&c, &Say::Alerts(&n));
            for text in [&shown, &subject, &mail] {
                assert!(!text.contains(['\u{202e}', '\u{200b}', '\r']), "{text:?}");
            }
            assert!(!subject.contains('\n'));
            assert!(!mail.contains("\nBcc:"), "{mail}");
            assert_eq!(mail.contains("Bcc:"), total == 1);
            assert!(!mail.contains("https://evil") && !mail.contains("www.evil"));
        }
    }

    #[test]
    fn the_longest_message_is_one_telegram_takes() {
        let long = |c: &str| c.repeat(5000);
        // Two units each, and five bytes in HTML for one.
        for of in ["😀", "&", "é"] {
            let mut a = alert(1, Severity::High, &long(of));
            a.message = long(of);
            a.senders = vec![long(of)];
            a.about = (0..9)
                .map(|i| field(&long(of), &format!("{i}{}", long(of))))
                .collect();
            a.many = true;
            let c = channel(&format!("https://{}", "h".repeat(2000)));
            let one = chat(&c, &Say::Alerts(&news(vec![a.clone()], 1)), NOW + 999 * SEC);
            let all = chat(&c, &Say::Alerts(&news(vec![a; 20], 20_000)), NOW);
            let note = chat(&c, &Say::Note(&long(of)), NOW);
            for text in [one, all, note] {
                let (text, _) = seen(&text);
                assert!(text.contains('…'), "{text}");
            }
        }
    }

    #[test]
    fn text_is_cut_between_characters_and_says_so() {
        assert_eq!(clean("  a \t\n b\0c  ", 10), "a b c");
        assert_eq!(clean("abcdef", 6), "abcde…");
        assert_eq!(clean("abcde", 6), "abcde");
        assert_eq!(clean("a😀😀", 5), "a😀…");
        assert_eq!(clean("\u{202e}\u{feff}", 5), "");
    }

    #[test]
    fn times_are_right_in_every_kind_of_year() {
        for (secs, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_798_552_989, "2026-12-29T14:03:09Z"),
            (1_830_297_599, "2027-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
        ] {
            assert_eq!(iso(secs * SEC), text);
        }
        assert_eq!(when(1_830_297_599 * SEC), "31 Dec 2027, 23:59 UTC");
    }

    #[test]
    fn a_program_is_sent_everything_as_json() {
        let c = channel("https://wardeon.example.com");
        for a in [alert(3, Severity::High, "Guessing \"x\""), hostile()] {
            let v: Value = from_slice(&payload_of(&c, &a)).unwrap();
            let get = |path: &[&str]| {
                let v = path.iter().try_fold(&v, |v, name| v.get(name));
                v.and_then(Value::as_str).map(str::to_owned)
            };
            assert_eq!(get(&["type"]).unwrap(), "alert.opened");
            assert_eq!(get(&["timestamp"]).unwrap(), "2026-12-29T14:03:09Z");
            assert_eq!(get(&["data", "id"]).unwrap(), a.id.to_string());
            assert_eq!(get(&["data", "severity"]).unwrap(), "high");
            assert_eq!(get(&["data", "title"]).unwrap(), a.title);
            assert_eq!(get(&["data", "message"]).unwrap(), a.message);
            let url = format!("https://wardeon.example.com/alerts/{}", a.id);
            assert_eq!(get(&["data", "url"]).unwrap(), url);
            let data = v.get("data").unwrap();
            let about = data.get("about").and_then(Value::as_array).unwrap();
            let got: Vec<_> = about
                .iter()
                .map(|f| f.get("value").and_then(Value::as_str))
                .collect();
            let want: Vec<_> = a.about.iter().map(|f| Some(f.value.as_str())).collect();
            assert_eq!(got, want);
            assert!(matches!(data.get("events"), Some(Value::Number(n)) if n.as_i64() == Some(12)));
        }
        let none: Value = from_slice(&payload_of(&channel(""), &hostile())).unwrap();
        assert_eq!(none.get("data").unwrap().get("url"), Some(&Value::Null));
    }

    #[test]
    fn a_test_says_what_will_come() {
        let mut c = channel("");
        for (min, what) in [
            (Severity::Info, "every new alert"),
            (
                Severity::Medium,
                "new alerts that are medium or more severe",
            ),
            (Severity::Critical, "new critical alerts"),
        ] {
            c.min = min;
            let want = format!("This is a test from Wardeon. It sends {what} here.");
            assert_eq!(seen(&chat(&c, &Say::Test, NOW)).0, want);
            assert!(letter(&c, &Say::Test).1.starts_with(&want));
            let v: Value = from_slice(&payload_about(&c, &Say::Test, NOW)).unwrap();
            assert_eq!(v.get("type").and_then(Value::as_str), Some("channel.test"));
            let data = v.get("data").and_then(|d| d.get("message"));
            assert_eq!(data.and_then(Value::as_str), Some(want.as_str()));
        }
    }
}
