// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A report as a mail, as a message in a chat and as a program reads it.
//!
//! What is in it was written by whoever sends events to a host, as in an
//! [alert](crate::notify): it is cut short and becomes neither markup nor a
//! link.

use std::fmt::Write as _;

use kinetio_http::json::{ObjectWriter, ToJson};
use wardeon_core::ecs;
use wardeon_core::time::Time;

use super::edition::{Answer, Edition, Part};
use crate::notify::message::{clean, code, date, html, plural, quoted};
use crate::proto::wardeon::v1::{
    CountResponse, Event, Every, Measure, Question, Severity, Subject, Tally,
};

/// The longest parts, in UTF-16 units.
const TITLE: usize = 120;
const VALUE: usize = 60;
const LINE: usize = 160;
/// The most groups or events of a panel in a mail, and in a chat.
const IN_A_MAIL: usize = 20;
const IN_A_CHAT: usize = 5;
/// Telegram takes 4096 units, and counts them after it has read the markup.
/// What comes after the panels needs the rest.
const CHAT: usize = 3600;

/// A number as it is read.
fn figure(n: f64, q: &Question) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n.is_nan() {
        return "none".to_owned();
    }
    let measured = !matches!(q.measure, Measure::Count | Measure::Unspecified);
    if measured && (q.field.ends_with(".bytes") || q.field.ends_with("_bytes")) && n >= 0.0 {
        let (mut size, mut unit) = (n, 0);
        while size >= 1024.0 && unit + 1 < UNITS.len() {
            size /= 1024.0;
            unit += 1;
        }
        let digits = usize::from(size < 10.0 && unit > 0);
        let name = UNITS.get(unit).copied().unwrap_or_default();
        return format!("{size:.digits$} {name}");
    }
    let text = if n.abs() < 100.0 {
        let text = format!("{n:.2}");
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    } else {
        format!("{n:.0}")
    };
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text.as_str()),
    };
    let (whole, rest) = digits.split_at(digits.find('.').unwrap_or(digits.len()));
    let mut out = sign.to_owned();
    for (i, d) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out + rest
}

fn whole(n: f64) -> String {
    figure(n, &Question::default())
}

/// What is measured, above a column of numbers.
fn measured(q: &Question) -> String {
    let field = quoted(&q.field, VALUE);
    match q.measure {
        Measure::Sum => format!("sum of {field}"),
        Measure::Average => format!("average of {field}"),
        Measure::Largest => format!("largest {field}"),
        Measure::Count | Measure::Unspecified => match q.subject {
            Subject::Alerts => "alerts".to_owned(),
            _ => "events".to_owned(),
        },
    }
}

/// What a group is called.
fn name(t: &Tally) -> &str {
    match (t.name.as_str(), t.value.as_str()) {
        ("", "") => "(empty)",
        ("", value) => value,
        (name, _) => name,
    }
}

fn zone(minutes: i32) -> String {
    if minutes == 0 {
        return "UTC".to_owned();
    }
    let sign = if minutes < 0 { '-' } else { '+' };
    let (hours, rest) = (minutes.abs() / 60, minutes.abs() % 60);
    if rest == 0 {
        format!("UTC{sign}{hours}")
    } else {
        format!("UTC{sign}{hours}:{rest:02}")
    }
}

impl Edition {
    fn clock(&self, nanos: i64) -> String {
        date(nanos.saturating_add(i64::from(self.zone) * 60 * 1_000_000_000))
    }

    /// Of when it is.
    fn range(&self) -> String {
        let (from, to) = (self.clock(self.since), self.clock(self.until));
        format!("{from} to {to} ({})", zone(self.zone))
    }

    /// What it shows and of when, under its name.
    fn about(&self) -> String {
        let (name, dashboard) = (self.name.to_lowercase(), &self.dashboard);
        if name.contains(&dashboard.to_lowercase()) {
            return self.range();
        }
        format!("{}, {}", clean(dashboard, TITLE), self.range())
    }

    /// The time as long that came before.
    fn earlier(&self) -> &'static str {
        match self.every {
            Every::Week => "the week before",
            Every::Month => "the month before",
            Every::Day | Every::Unspecified => "the day before",
        }
    }

    fn link(&self, console: &str) -> Option<String> {
        (!console.is_empty()).then(|| format!("{console}/dashboards/{}", self.dashboard_id))
    }

    /// What there is to know about numbers that are not of everything.
    fn remarks(&self, p: &Part) -> Vec<String> {
        let mut all = Vec::new();
        if let Some(t) = p.only_since {
            all.push(format!(
                "Only what came since {} is counted: what is older was too much to count at \
                 once, or is not stored any more.",
                self.clock(t)
            ));
        }
        if let Answer::Time(r) | Answer::Top(r) = &p.answer {
            if r.approximate {
                all.push(
                    "There are too many groups to count each, so the numbers may be a little low."
                        .to_owned(),
                );
            }
            if r.ungrouped > 0.0 && !p.question.by.is_empty() {
                let by = quoted(&p.question.by, VALUE);
                all.push(format!("{} have no {by}.", whole(r.ungrouped)));
            }
        }
        if p.damaged {
            all.push("Part of the hub's disk is damaged, so some may be missing here.".to_owned());
        }
        all
    }
}

/// How many groups there are beyond the first `shown`.
fn rest(r: &CountResponse, shown: usize) -> Option<String> {
    let all = usize::try_from(r.group_count).unwrap_or(usize::MAX);
    let left = all.saturating_sub(shown.min(r.groups.len()));
    let least = if r.approximate { "at least " } else { "" };
    (left > 0).then(|| format!("and {least}{} more", group(left)))
}

fn group(n: usize) -> String {
    whole(f64::from(u32::try_from(n).unwrap_or(u32::MAX)))
}

/// The steps of all together.
fn steps(r: &CountResponse) -> &[f64] {
    r.total.as_ref().map_or(&[], |t| t.steps.as_slice())
}

fn largest(all: impl Iterator<Item = f64>) -> f64 {
    all.filter(|n| !n.is_nan()).fold(0.0, f64::max)
}

/// `n` of `most` as a number from 0 to `of`. What is there is never nothing.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn share(n: f64, most: f64, of: u32) -> u32 {
    if n.is_nan() || n <= 0.0 || most <= 0.0 {
        return 0;
    }
    ((n / most * f64::from(of)).round() as u32).clamp(1, of)
}

/// How it was over time, in one line of letters.
fn spark(steps: &[f64]) -> String {
    const SIGNS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let most = largest(steps.iter().copied());
    let sign = |n: &f64| {
        let at = usize::try_from(share(*n, most, 7)).unwrap_or(0);
        SIGNS.get(at).copied().unwrap_or(' ')
    };
    steps.iter().map(sign).collect()
}

/// What an event is told by, apart from its message.
fn origin(e: &Event) -> String {
    let host = e.fields.iter().find(|f| f.name == ecs::HOST_NAME);
    let host = host.map(|f| quoted(&f.value, VALUE));
    match host.filter(|h| !h.is_empty()) {
        Some(h) => format!("{h}, {}", quoted(&e.source, VALUE)),
        None => quoted(&e.source, VALUE),
    }
}

/// The subject of a mail.
pub fn subject(e: &Edition) -> String {
    format!("{}, {}", clean(&e.name, TITLE), e.range())
}

/// A mail without markup.
pub fn text(console: &str, e: &Edition) -> String {
    let mut s = format!("{}\n{}\n", clean(&e.name, TITLE), e.about());
    for p in &e.parts {
        let _ = write!(s, "\n{}", clean(&p.title, TITLE));
        let q = &p.question;
        match &p.answer {
            Answer::Number(n, before) => {
                let _ = write!(s, ": {}", figure(*n, q));
                if let Some(b) = before {
                    let _ = write!(s, " ({}: {})", e.earlier(), figure(*b, q));
                }
                s.push('\n');
            }
            Answer::Time(r) => {
                let total = r.total.clone().unwrap_or_default();
                let _ = writeln!(s, "\n  {}", spark(steps(r)));
                let _ = writeln!(s, "  all together: {}", figure(total.number, q));
                table(&mut s, q, r);
            }
            Answer::Top(r) => {
                s.push('\n');
                table(&mut s, q, r);
            }
            Answer::Events(all) => {
                s.push('\n');
                if all.is_empty() {
                    s.push_str("  none\n");
                }
                for x in all.iter().take(IN_A_MAIL) {
                    let _ = writeln!(s, "  {}, {}", e.clock(x.time_unix_nanos), origin(x));
                    let _ = writeln!(s, "    {}", quoted(&x.message, LINE));
                }
            }
            Answer::Failed(why) => {
                let _ = writeln!(s, "\n  This could not be counted: {}", clean(why, LINE));
            }
        }
        for r in e.remarks(p) {
            let _ = writeln!(s, "  {r}");
        }
    }
    if let Some(to) = e.link(console) {
        let _ = writeln!(s, "\n{to}");
    }
    s
}

fn table(s: &mut String, q: &Question, r: &CountResponse) {
    if q.by.is_empty() {
        return;
    }
    if r.groups.is_empty() {
        s.push_str("  none\n");
    }
    let rows: Vec<_> = r
        .groups
        .iter()
        .take(IN_A_MAIL)
        .map(|g| (figure(g.number, q), quoted(name(g), VALUE)))
        .collect();
    let wide = rows.iter().map(|(n, _)| n.chars().count()).max();
    let wide = wide.unwrap_or(0);
    for (n, name) in &rows {
        let _ = writeln!(s, "  {n:>wide$}  {name}");
    }
    if let Some(rest) = rest(r, IN_A_MAIL) {
        let _ = writeln!(s, "  {rest}");
    }
}

/// A mail with markup. Everything that decides how it looks is in the tags:
/// programs for mail leave the rest out.
pub fn page(console: &str, channel: &str, e: &Edition) -> String {
    let mut s = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width\"><title>{name}</title></head>\
         <body style=\"margin:0;padding:0;background:#f1f3f5\">\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
         style=\"background:#f1f3f5\"><tr><td align=\"center\" style=\"padding:16px 8px\">\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
         style=\"max-width:640px;background:#ffffff;border:1px solid #dee2e6;\
         border-radius:8px;font-family:system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif;\
         font-size:14px;line-height:1.45;color:#212529\">\
         <tr><td style=\"padding:20px 24px 4px\">\
         <h1 style=\"margin:0;font-size:20px;line-height:1.3\">{name}</h1>\
         <p style=\"margin:4px 0 0;color:#5c636a\">{range}</p></td></tr>\n",
        name = html(&clean(&e.name, TITLE)),
        range = html(&e.about()),
    );
    let mut parts = e.parts.iter().peekable();
    while let Some(p) = parts.next() {
        s.push_str("<tr><td style=\"padding:16px 24px 0\">");
        if matches!(p.answer, Answer::Number(..)) {
            s.push_str(
                "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" \
                 cellspacing=\"0\"><tr>",
            );
            number(&mut s, e, p);
            // Two beside each other are wide enough on a phone too.
            match parts.next_if(|p| matches!(p.answer, Answer::Number(..))) {
                Some(p) => number(&mut s, e, p),
                None => s.push_str("<td width=\"50%\"></td>"),
            }
            s.push_str("</tr></table>");
        } else {
            let _ = write!(
                s,
                "<h2 style=\"margin:0 0 6px;font-size:15px\">{}</h2>",
                html(&clean(&p.title, TITLE))
            );
            body(&mut s, e, p);
            remarks(&mut s, e, p);
        }
        s.push_str("</td></tr>\n");
    }
    s.push_str("<tr><td style=\"padding:20px 24px\">");
    if let Some(to) = e.link(console) {
        let _ = write!(
            s,
            "<a href=\"{}\" style=\"color:#1864ab\">Open the dashboard</a>",
            html(&to)
        );
    }
    let _ = writeln!(
        s,
        "<p style=\"margin:12px 0 0;font-size:12px;color:#5c636a\">Sent by Wardeon through the \
         channel {}. An administrator can change or stop it under Reports.</p>\
         </td></tr></table></td></tr></table></body></html>",
        html(&quoted(channel, TITLE))
    );
    s
}

fn remarks(s: &mut String, e: &Edition, p: &Part) {
    for r in e.remarks(p) {
        let _ = write!(
            s,
            "<p style=\"margin:4px 0 0;font-size:12px;color:#5c636a\">{}</p>",
            html(&r)
        );
    }
}

fn number(s: &mut String, e: &Edition, p: &Part) {
    let Answer::Number(n, before) = p.answer else {
        return;
    };
    let _ = write!(
        s,
        "<td width=\"50%\" valign=\"top\" style=\"padding-right:12px\">\
         <div style=\"color:#5c636a\">{}</div>\
         <div style=\"font-size:26px;line-height:1.3;font-weight:600\">{}</div>",
        html(&clean(&p.title, TITLE)),
        figure(n, &p.question)
    );
    if let Some(b) = before {
        let _ = write!(
            s,
            "<div style=\"font-size:12px;color:#5c636a\">{} {}</div>",
            figure(b, &p.question),
            e.earlier()
        );
    }
    remarks(s, e, p);
    s.push_str("</td>");
}

fn body(s: &mut String, e: &Edition, p: &Part) {
    match &p.answer {
        Answer::Number(..) => {}
        Answer::Time(r) => {
            columns(s, e, &p.question, r);
            if !p.question.by.is_empty() {
                bars(s, &p.question, r);
            }
        }
        Answer::Top(r) => bars(s, &p.question, r),
        Answer::Events(all) => {
            if all.is_empty() {
                s.push_str(NONE);
                return;
            }
            s.push_str(TABLE);
            for x in all.iter().take(IN_A_MAIL) {
                let _ = writeln!(
                    s,
                    "<tr><td style=\"padding:4px 0;border-top:1px solid #e9ecef\">\
                     <div style=\"font-size:12px;color:#5c636a\">{}, {}</div>\
                     <div style=\"font-family:ui-monospace,Consolas,monospace;font-size:12px;\
                     word-break:break-word\">{}</div></td></tr>",
                    e.clock(x.time_unix_nanos),
                    html(&origin(x)),
                    html(&quoted(&x.message, LINE))
                );
            }
            s.push_str("</table>");
        }
        Answer::Failed(why) => {
            let _ = write!(
                s,
                "<p style=\"margin:0;color:#c92a2a\">This could not be counted: {}</p>",
                html(&clean(why, LINE))
            );
        }
    }
}

const TABLE: &str = "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" \
                     cellspacing=\"0\" style=\"border-collapse:collapse\">";
const NONE: &str = "<p style=\"margin:0;color:#5c636a\">None.</p>";

/// A column for each step of time, of all together.
fn columns(s: &mut String, e: &Edition, q: &Question, r: &CountResponse) {
    const HIGH: u32 = 72;
    let steps = steps(r);
    let most = largest(steps.iter().copied());
    if steps.is_empty() {
        return;
    }
    let total = r.total.as_ref().map_or(0.0, |t| t.number);
    let _ = write!(
        s,
        "<div style=\"font-size:12px;color:#5c636a\">{} {}, at most {} at once</div>{TABLE}<tr>",
        figure(total, q),
        html(&measured(q)),
        figure(most, q)
    );
    for n in steps {
        let high = share(*n, most, HIGH);
        let _ = writeln!(
            s,
            "<td valign=\"bottom\" height=\"{HIGH}\" style=\"height:{HIGH}px;padding:0 1px 0 0;\
             border-bottom:1px solid #adb5bd\"><div style=\"height:{high}px;line-height:0;\
             font-size:0;background:#1c7ed6\"></div></td>"
        );
    }
    let _ = write!(
        s,
        "</tr></table>{TABLE}<tr style=\"font-size:12px;color:#5c636a\"><td>{}</td>\
         <td align=\"right\">{}</td></tr></table>",
        e.clock(e.since),
        e.clock(e.until)
    );
}

/// A bar for each group.
fn bars(s: &mut String, q: &Question, r: &CountResponse) {
    if r.groups.is_empty() {
        s.push_str(NONE);
        return;
    }
    let most = largest(r.groups.iter().map(|g| g.number));
    s.push_str(TABLE);
    for g in r.groups.iter().take(IN_A_MAIL) {
        let _ = writeln!(
            s,
            "<tr><td width=\"50%\" style=\"padding:3px 8px 3px 0;word-break:break-word\">{}</td>\
             <td style=\"padding:3px 8px 3px 0\"><div style=\"width:{}%;height:10px;\
             line-height:0;font-size:0;background:#1c7ed6;border-radius:2px\"></div></td>\
             <td align=\"right\" width=\"1\" style=\"padding:3px 0;white-space:nowrap\">{}</td>\
             </tr>",
            html(&quoted(name(g), VALUE)),
            share(g.number, most, 100),
            figure(g.number, q)
        );
    }
    s.push_str("</table>");
    if let Some(rest) = rest(r, IN_A_MAIL) {
        let _ = writeln!(
            s,
            "<div style=\"font-size:12px;color:#5c636a\">{rest}</div>"
        );
    }
}

/// A message in a chat, in Telegram's HTML: as many panels as one holds.
pub fn chat(console: &str, e: &Edition) -> String {
    let mut s = format!(
        "<b>{}</b>\n{}",
        html(&clean(&e.name, TITLE)),
        html(&e.about())
    );
    let mut left = 0;
    for p in &e.parts {
        let part = chat_part(e, p);
        if left == 0 && s.encode_utf16().count() + part.encode_utf16().count() <= CHAT {
            s.push_str(&part);
        } else {
            left += 1;
        }
    }
    if left > 0 {
        let _ = writeln!(s, "\nand {left} more panel{}", plural(left));
    }
    // It may be long, and the message is cut nowhere.
    if let Some(to) = e.link(console) {
        let _ = write!(s, "\n<a href=\"{}\">Open the dashboard</a>", html(&to));
    }
    s.trim_end().to_owned()
}

fn chat_part(e: &Edition, p: &Part) -> String {
    let (q, title) = (&p.question, html(&clean(&p.title, TITLE)));
    let mut s = String::new();
    match &p.answer {
        Answer::Number(n, before) => {
            let _ = write!(s, "\n{title}: <b>{}</b>", figure(*n, q));
            if let Some(b) = before {
                let _ = write!(s, " ({} {})", figure(*b, q), e.earlier());
            }
            s.push('\n');
        }
        Answer::Time(r) => {
            let total = r.total.as_ref().map_or(0.0, |t| t.number);
            let _ = writeln!(s, "\n<b>{title}</b>: {}", figure(total, q));
            let _ = writeln!(s, "<code>{}</code>", spark(steps(r)));
        }
        Answer::Top(r) => {
            let _ = writeln!(s, "\n<b>{title}</b>");
            if r.groups.is_empty() {
                s.push_str("none\n");
            }
            for g in r.groups.iter().take(IN_A_CHAT) {
                let _ = writeln!(s, "{} {}", figure(g.number, q), code(name(g), VALUE));
            }
            if let Some(rest) = rest(r, IN_A_CHAT) {
                let _ = writeln!(s, "{rest}");
            }
        }
        Answer::Events(all) => {
            let _ = writeln!(s, "\n<b>{title}</b>");
            if all.is_empty() {
                s.push_str("none\n");
            }
            for x in all.iter().take(IN_A_CHAT) {
                let _ = writeln!(s, "{}", code(&x.message, LINE / 2));
            }
        }
        Answer::Failed(why) => {
            let why = html(&clean(why, LINE));
            let _ = writeln!(s, "\n<b>{title}</b>\nThis could not be counted: {why}");
        }
    }
    if p.only_since.is_some() || p.damaged {
        s.push_str("Not all of it is counted.\n");
    }
    s
}

/// What a program is sent.
pub struct Body<'a>(pub &'a str, pub &'a Edition);

impl ToJson for Body<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let Body(console, e) = self;
        let mut o = ObjectWriter::new(out);
        o.field("id", &e.id.to_string());
        o.field("name", &e.name);
        o.field("dashboard_id", &e.dashboard_id);
        o.field("dashboard", &e.dashboard);
        o.field("from", &Time(e.since).to_string());
        o.field("to", &Time(e.until).to_string());
        o.field("zone_minutes", &e.zone);
        o.field("url", &e.link(console));
        o.field("panels", &e.parts.iter().map(Panel).collect::<Vec<_>>());
        o.end();
    }
}

/// A number that is none, such as an average of nothing, is null.
struct Panel<'a>(&'a Part);

impl ToJson for Panel<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let (p, q) = (self.0, &self.0.question);
        let mut o = ObjectWriter::new(out);
        o.field("title", &p.title);
        let by = Some(&q.by).filter(|b| !b.is_empty());
        match &p.answer {
            Answer::Number(n, before) => {
                o.field("number", n);
                o.field("number_before", before);
            }
            Answer::Time(r) => {
                let first = Time(r.first_step_unix_nanos).to_string();
                o.field("by", &by);
                o.field("number", &r.total.as_ref().map(|t| t.number));
                o.field("first_step", &first);
                o.field("step_seconds", &(r.step_nanos / 1_000_000_000));
                o.field("steps", steps(r));
                o.field("groups", &r.groups.iter().map(Group).collect::<Vec<_>>());
                o.field("group_count", &r.group_count);
            }
            Answer::Top(r) => {
                o.field("by", &by);
                o.field("groups", &r.groups.iter().map(Group).collect::<Vec<_>>());
                o.field("group_count", &r.group_count);
            }
            Answer::Events(all) => {
                o.field("events", &all.iter().map(Line).collect::<Vec<_>>());
            }
            Answer::Failed(why) => o.field("problem", why),
        }
        o.field("counted_from", &p.only_since.map(|t| Time(t).to_string()));
        o.field("damaged", &p.damaged);
        o.end();
    }
}

struct Group<'a>(&'a Tally);

impl ToJson for Group<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let t = self.0;
        let mut o = ObjectWriter::new(out);
        o.field("value", &t.value);
        o.field("name", name(t));
        o.field("number", &t.number);
        if !t.steps.is_empty() {
            o.field("steps", &t.steps);
        }
        o.end();
    }
}

struct Line<'a>(&'a Event);

impl ToJson for Line<'_> {
    fn write_json(&self, out: &mut Vec<u8>) {
        let e = self.0;
        let level = match e.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info | Severity::Unspecified => "info",
        };
        let host = e.fields.iter().find(|f| f.name == ecs::HOST_NAME);
        let mut o = ObjectWriter::new(out);
        o.field("time", &Time(e.time_unix_nanos).to_string());
        o.field("source", &e.source);
        o.field("severity", level);
        o.field("host", &host.map(|f| &f.value));
        o.field("message", &e.message);
        o.end();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
