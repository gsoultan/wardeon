// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use kinetio_http::json::{from_slice, to_vec};

use super::*;
use crate::notify::message::tests::seen;
use crate::proto::wardeon::v1::Field;

const SEC: i64 = 1_000_000_000;
/// 29 Dec 2026, 01:00 UTC: eight in Jakarta.
const UNTIL: i64 = 1_798_506_000 * SEC;
const CONSOLE: &str = "https://wardeon.example.com";

fn tally(value: &str, number: f64) -> Tally {
    Tally {
        value: value.into(),
        number,
        count: number,
        ..Tally::default()
    }
}

fn part(title: &str, by: &str, answer: Answer) -> Part {
    Part {
        title: title.into(),
        question: Question {
            subject: Subject::Events,
            by: by.into(),
            ..Question::default()
        },
        answer,
        only_since: None,
        damaged: false,
    }
}

fn top(groups: Vec<Tally>, count: u32) -> CountResponse {
    CountResponse {
        groups,
        group_count: count,
        ..CountResponse::default()
    }
}

fn event(message: &str) -> Event {
    Event {
        time_unix_nanos: UNTIL - 60 * SEC,
        source: "sshd".into(),
        message: message.into(),
        severity: Severity::Low,
        fields: vec![Field {
            name: "host.name".into(),
            value: "web-01".into(),
        }],
        ..Event::default()
    }
}

fn edition(parts: Vec<Part>) -> Edition {
    Edition {
        id: 7,
        name: "Every morning".into(),
        every: Every::Day,
        dashboard_id: "security".into(),
        dashboard: "Security".into(),
        since: UNTIL - 86_400 * SEC,
        until: UNTIL,
        zone: 420,
        parts,
    }
}

fn all() -> Edition {
    let over_time = CountResponse {
        total: Some(Tally {
            steps: vec![0.0, 1.0, 50.0, 1200.0],
            ..tally("", 1251.0)
        }),
        first_step_unix_nanos: UNTIL - 86_400 * SEC,
        step_nanos: 6 * 3600 * SEC,
        ..CountResponse::default()
    };
    let mut addresses = top(vec![tally("203.0.113.7", 1200.0), tally("", 5.0)], 9);
    addresses.ungrouped = 46.0;
    addresses.approximate = true;
    edition(vec![
        part("Alerts", "", Answer::Number(12.0, Some(1234.0))),
        part("Hosts", "", Answer::Number(3.0, None)),
        part("Events over time", "", Answer::Time(over_time)),
        part("Addresses", "source.ip", Answer::Top(addresses)),
        part(
            "The latest",
            "",
            Answer::Events(vec![event("Failed password for root")]),
        ),
        part("Broken", "", Answer::Failed("it took too long".into())),
    ])
}

#[test]
fn a_mail_without_markup_reads_as_a_page_of_text() {
    let mut e = all();
    assert_eq!(
        subject(&e),
        "Every morning, 28 Dec 2026, 08:00 to 29 Dec 2026, 08:00 (UTC+7)"
    );
    let want = "Every morning
Security, 28 Dec 2026, 08:00 to 29 Dec 2026, 08:00 (UTC+7)

Alerts: 12 (the day before: 1,234)

Hosts: 3

Events over time
  ▁▂▂█
  all together: 1,251

Addresses
  1,200  203.0.113.7
      5  (empty)
  and at least 7 more
  There are too many groups to count each, so the numbers may be a little low.
  46 have no source.ip.

The latest
  29 Dec 2026, 07:59, web-01, sshd
    Failed password for root

Broken
  This could not be counted: it took too long

https://wardeon.example.com/dashboards/security
";
    assert_eq!(text(CONSOLE, &e), want);
    // Without the console's address there is nowhere to lead.
    assert!(text("", &e).ends_with("it took too long\n"));
    assert!(!page("", "Mail", &e).contains("<a "));
    // What is already said is not said twice.
    e.name = "The SECURITY of today".into();
    let t = text("", &e);
    assert!(t.starts_with("The SECURITY of today\n28 Dec 2026, "), "{t}");
}

#[test]
fn a_part_that_is_not_of_everything_says_so_everywhere() {
    let mut e = all();
    e.parts.truncate(1);
    let p = e.parts.first_mut().unwrap();
    (p.only_since, p.damaged) = (Some(UNTIL - 3600 * SEC), true);
    for t in [text("", &e), page("", "Mail", &e)] {
        assert!(t.contains("Only what came since 29 Dec 2026, 07:00 is counted"));
        assert!(t.contains("disk is damaged"), "{t}");
    }
    assert!(chat("", &e).ends_with("Not all of it is counted."));
}

#[test]
fn a_chat_is_told_the_most_of_each_panel_and_never_too_much() {
    let (t, links) = seen(&chat(CONSOLE, &all()));
    let want = "Every morning
Security, 28 Dec 2026, 08:00 to 29 Dec 2026, 08:00 (UTC+7)
Alerts: 12 (1,234 the day before)

Hosts: 3

Events over time: 1,251
▁▂▂█

Addresses
1,200 203.0.113.7
5 (empty)
and at least 7 more

The latest
Failed password for root

Broken
This could not be counted: it took too long

Open the dashboard";
    assert_eq!(t, want);
    assert_eq!(links, ["https://wardeon.example.com/dashboards/security"]);

    // As much as it can be, in letters of two units each.
    let long = "🦀".repeat(300);
    let groups = |n| (0..n).map(|_| tally(&long, 1e15)).collect::<Vec<_>>();
    let mut e = edition(
        (0..24)
            .map(|_| part(&long, "x", Answer::Top(top(groups(50), 50))))
            .collect(),
    );
    (e.name, e.dashboard) = (long.clone(), "🐚".repeat(300));
    let console = format!("https://{}", "x".repeat(500));
    let (t, links) = seen(&chat(&console, &e));
    let told = t.matches("999,999").count() + t.matches("1,000,000,000,000,000").count();
    assert!(told >= 10, "{t}");
    assert!(t.contains(" more panels\n"), "{t}");
    assert_eq!(links.len(), 1);
}

#[test]
fn what_a_stranger_wrote_becomes_neither_markup_nor_a_link() {
    let bad = "</code></td><script>alert(1)</script><a href=\"https://evil.example\">x</a> \
               www.evil.example @everyone\r\nSubject: hi\u{202e}";
    let mut e = edition(vec![
        part(bad, "", Answer::Number(1.0, None)),
        part(bad, "x", Answer::Top(top(vec![tally(bad, 2.0)], 1))),
        part(bad, "", Answer::Events(vec![event(bad)])),
        part("t", "", Answer::Failed(bad.into())),
    ]);
    for p in &mut e.parts {
        p.question.by = bad.into();
    }
    let (_, links) = seen(&chat("", &e));
    assert!(links.is_empty());
    let html = page("", bad, &e);
    for no in ["<script", "<a ", "</code>", "\r", "\u{202e}"] {
        assert!(!html.contains(no), "{no}");
    }
    // Every `<` is of a tag this module writes.
    let known = [
        "!doctype", "html", "head", "meta", "title", "body", "table", "tr", "td", "h1", "h2", "p",
        "div",
    ];
    for tag in html.split('<').skip(1) {
        let name = tag.trim_start_matches('/');
        let end = name.find([' ', '>']).unwrap();
        assert!(known.contains(&name.get(..end).unwrap()), "{tag}");
    }
    let t = text("", &e);
    assert!(t.contains("https[:]//evil.example") && t.contains("www[.]evil.example"));
    // No line begins with what was behind a line's end.
    assert!(t.lines().all(|l| !l.starts_with("Subject")), "{t}");
    e.name = bad.into();
    assert!(!subject(&e).contains(['\r', '\n']));
}

#[test]
fn a_program_reads_numbers_and_none_for_what_there_is_not() {
    let mut e = all();
    e.parts.push(part(
        "Average",
        "",
        Answer::Number(f64::NAN, Some(f64::NAN)),
    ));
    let v = to_vec(&Body(CONSOLE, &e));
    let v: kinetio_http::json::Value = from_slice(&v).unwrap();
    let panels = v.get("panels").unwrap().as_array().unwrap();
    let get = |i: usize, name: &str| {
        let p = panels.get(i).unwrap();
        String::from_utf8(to_vec(p.get(name).unwrap())).unwrap()
    };
    assert_eq!(get(0, "number"), "12");
    assert_eq!(get(0, "number_before"), "1234");
    assert_eq!(get(1, "number_before"), "null");
    assert_eq!(get(2, "steps"), "[0,1,50,1200]");
    assert_eq!(get(2, "step_seconds"), "21600");
    assert_eq!(get(3, "by"), "\"source.ip\"");
    assert_eq!(get(3, "group_count"), "9");
    assert_eq!(get(5, "problem"), "\"it took too long\"");
    assert_eq!(get(6, "number"), "null");
    assert_eq!(get(6, "number_before"), "null");
}

#[test]
fn a_number_is_written_as_a_person_reads_it() {
    let q = Question::default();
    for (n, want) in [
        (0.0, "0"),
        (0.5, "0.5"),
        (12.345, "12.35"),
        (100.4, "100"),
        (999.6, "1,000"),
        (1_234_567.0, "1,234,567"),
        (-1_234.0, "-1,234"),
        (f64::NAN, "none"),
    ] {
        assert_eq!(figure(n, &q), want, "{n}");
    }
    let q = Question {
        measure: Measure::Sum,
        field: "http.response.bytes".into(),
        ..q
    };
    for (n, want) in [
        (0.0, "0 B"),
        (1023.0, "1023 B"),
        (1536.0, "1.5 KiB"),
        (20.0 * 1024.0 * 1024.0, "20 MiB"),
        (5e18, "4547474 TiB"),
    ] {
        assert_eq!(figure(n, &q), want, "{n}");
    }
    // How many there are is no number of bytes.
    let q = Question {
        measure: Measure::Count,
        ..q
    };
    assert_eq!(figure(1536.0, &q), "1,536");
    for (zone_minutes, want) in [(0, "UTC"), (420, "UTC+7"), (-210, "UTC-3:30")] {
        assert_eq!(zone(zone_minutes), want);
    }
}
