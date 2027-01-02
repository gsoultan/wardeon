// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reports as those who are sent them get them.

use kinetio_http::json::Value;
use pb::Every;

use super::notify::{Desk, LONG, channel, chat, hub, mail, post_office, webhook};
use super::*;

const LIST: &str = "/wardeon.v1.ReportService/ListReports";
const SAVE: &str = "/wardeon.v1.ReportService/SaveReport";
const REMOVE: &str = "/wardeon.v1.ReportService/RemoveReport";
const SEND: &str = "/wardeon.v1.ReportService/SendReport";
const DASHBOARD: &str = "/wardeon.v1.DashboardService/SaveDashboard";

const DAY: i64 = 86_400 * SEC;

impl Running {
    fn save(&self, report: pb::Report) -> Result<pb::Report, String> {
        let report = Some(report);
        let r: pb::SaveReportResponse =
            self.call(SAVE, &pb::SaveReportRequest { report }.encode_to_vec())?;
        Ok(r.report.unwrap())
    }

    fn reports(&self) -> Vec<pb::ReportStatus> {
        let all: pb::ListReportsResponse = self.call(LIST, b"").unwrap();
        all.reports
    }

    /// How the only report is, once it `is`.
    fn report_until(&self, is: impl Fn(&pb::ReportStatus) -> bool) -> pb::ReportStatus {
        let deadline = Instant::now() + LONG;
        loop {
            let r = self.reports().pop().unwrap();
            if is(&r) || Instant::now() > deadline {
                return r;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn send_now(&self, id: u64) -> Result<pb::SendReportResponse, String> {
        self.call(SEND, &pb::SendReportRequest { id }.encode_to_vec())
    }
}

/// One that is sent every day, and not within an hour.
fn daily(channel_id: u64) -> pb::Report {
    let hour = state::now() / SEC / 3600 % 24;
    pb::Report {
        name: "Every day".into(),
        enabled: true,
        dashboard_id: "sign-ins".into(),
        channel_id,
        every: Every::Day,
        minute: u32::try_from((hour + 12) % 24 * 60).unwrap(),
        ..pb::Report::default()
    }
}

/// A channel for reports alone.
fn only(name: &str, to: pb::channel::To) -> pb::Channel {
    pb::Channel {
        only_reports: true,
        ..channel(name, to)
    }
}

/// As [`failed_logins`], with what an agent reads from the lines.
fn refused(n: i64, ip: &str, last: i64) -> Batch {
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(0, "", Limits::DEFAULT);
    for i in (0..n).rev() {
        e.reset(last - i * SEC, "sshd");
        e.set_message(&format!(
            "Failed password for root from {ip} port 52222 ssh2"
        ));
        e.push_field("event.category", "authentication");
        e.push_field("event.outcome", "failure");
        e.push_field("user.name", "root");
        e.push_field("source.ip", ip);
        b.push(&e);
    }
    b
}

fn panel<'a>(v: &'a Value, title: &str) -> &'a Value {
    let all = v.get("data").unwrap().get("panels").unwrap();
    let all = all.as_array().unwrap();
    let is = |p: &&Value| p.get("title").and_then(Value::as_str) == Some(title);
    all.iter().find(is).unwrap()
}

fn number(v: &Value, name: &str) -> Option<f64> {
    match v.get(name) {
        Some(Value::Number(n)) => Some(n.as_f64()),
        _ => None,
    }
}

#[test]
fn a_report_tells_of_the_day_up_to_now() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    let hook = webhook(&format!("{}/hook", desk.url()));
    let id = hub.set(only("Reports", hook)).unwrap().id;
    let now = state::now();
    hub.push(&refused(12, "203.0.113.7", now - 60 * SEC))
        .unwrap();
    hub.push(&refused(5, "198.51.100.9", now - DAY - 3600 * SEC))
        .unwrap();
    // From before the day before, so all of that day is known.
    hub.push(&refused(3, "198.51.100.9", now - 3 * DAY))
        .unwrap();
    // A clock in Kathmandu.
    let r = pb::Report {
        zone_minutes: 345,
        ..daily(id)
    };
    let r = hub.save(r).unwrap();
    hub.send_now(r.id).unwrap();
    let got = desk.until(1);
    let got = got.first().unwrap();
    assert_eq!(got.path, "/hook");
    assert_eq!(got.text("type"), "report.sent");
    assert_eq!(got.text("data.dashboard"), "Sign-ins");
    assert!(
        got.header("webhook-id")
            .starts_with(&format!("report_{}_", r.id))
    );
    let v = got.json();
    let failed = panel(&v, "Failed");
    assert_eq!(number(failed, "number"), Some(12.0));
    assert_eq!(number(failed, "number_before"), Some(5.0));
    let top = panel(&v, "Addresses that failed most").get("groups");
    let first = top.unwrap().as_array().unwrap().first().unwrap();
    assert_eq!(
        first.get("value").and_then(Value::as_str),
        Some("203.0.113.7")
    );
    assert_eq!(number(first, "number"), Some(12.0));
    let over_time = panel(&v, "Sign-ins over time");
    // Half an hour there begins at a quarter past or to an hour of UTC.
    let first = over_time.get("first_step").and_then(Value::as_str).unwrap();
    assert!(
        first.ends_with(":15:00Z") || first.ends_with(":45:00Z"),
        "{first}"
    );
    let steps = over_time.get("steps").unwrap();
    let steps = steps.as_array().unwrap().iter();
    let sum: f64 = steps
        .map(|n| match n {
            Value::Number(n) => n.as_f64(),
            _ => 0.0,
        })
        .sum();
    assert!((sum - 12.0).abs() < 0.1, "{sum}");
    let events = panel(&v, "The latest failures").get("events").unwrap();
    assert_eq!(events.as_array().unwrap().len(), 10);

    // The alerts those events raised went nowhere.
    assert!(!hub.alerts().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(desk.all().len(), 1);
    let s = hub.reports().pop().unwrap();
    assert!(s.sent_unix_nanos >= now && s.problem.is_empty());
    assert!(s.next_unix_nanos > now && s.next_unix_nanos < now + DAY);
    assert_eq!((&*s.dashboard, &*s.channel), ("Sign-ins", "Reports"));
}

/// Writes a report to the hub's folder that was due last some time ago, and
/// not sent.
fn overdue(dir: &Dir, channel: u64) {
    let now = state::now();
    let hour = now / SEC / 3600 % 24;
    let text = format!(
        "wardeon-reports 1\nreport 7\nname Every day\nenabled yes\ndashboard sign-ins\n\
         channel {channel}\nevery day 0 {}\nzone 0\nby gembit\nchanged 5\ndone {}\nsent 0\n",
        hour * 60,
        now - 5 * DAY
    );
    std::fs::write(dir.path().join("reports"), text).unwrap();
}

#[test]
fn what_was_due_while_the_hub_was_away_is_sent_once() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hook = || webhook(&desk.url());
    let first = hub(&dir, &desk);
    let id = first.set(only("Reports", hook())).unwrap().id;
    drop(first);
    overdue(&dir, id);
    let second = hub(&dir, &desk);
    let s = second.report_until(|r| r.sent_unix_nanos > 0);
    assert!(s.sent_unix_nanos > 0, "{}", s.problem);
    let got = desk.all();
    assert_eq!(got.len(), 1);
    // It is of the day that ended when it was due, not of the one until now.
    let hour = state::now() / SEC / 3600 * 3600 * SEC;
    let id = got.first().unwrap().header("webhook-id").to_owned();
    let due: i64 = id.strip_prefix("report_7_").unwrap().parse().unwrap();
    assert!([hour, hour - 3600 * SEC].contains(&due), "{due}");
    drop(second);
    // That it was sent is remembered.
    let third = hub(&dir, &desk);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(desk.all().len(), 1);
    assert_eq!(
        third.reports().pop().unwrap().sent_unix_nanos,
        s.sent_unix_nanos
    );
}

#[test]
fn one_that_cannot_be_sent_says_why_and_goes_once_it_can() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let first = hub(&dir, &desk);
    let mut c = only("Reports", chat("1"));
    c.id = first.set(c.clone()).unwrap().id;
    c.enabled = false;
    first.set(c.clone()).unwrap();
    drop(first);
    overdue(&dir, c.id);
    let hub = hub(&dir, &desk);
    let s = hub.report_until(|r| r.retry_unix_nanos > 0);
    assert_eq!(s.problem, "its channel is off");
    assert!(s.retry_unix_nanos > state::now() + 30 * SEC);
    // All the chat was told is that it was turned off.
    assert_eq!(desk.all().len(), 1);
    c.enabled = true;
    hub.set(c).unwrap();
    // Nobody waits for the next try: one that is sent now shows it works.
    hub.send_now(7).unwrap();
    let got = desk.until(3);
    let got: Vec<_> = got
        .iter()
        .filter(|g| !g.text("text").contains("changed the channel"))
        .collect();
    assert_eq!(got.len(), 2);
    for g in got {
        let text = g.text("text");
        assert!(text.starts_with("<b>Every day</b>\nSign-ins, "), "{text}");
    }
    // While it is tried the time for that is gone and the problem is not.
    let s = hub.report_until(|r| r.retry_unix_nanos == 0 && r.problem.is_empty());
    assert_eq!((&*s.problem, s.retry_unix_nanos), ("", 0));
}

#[test]
fn a_mail_has_the_report_twice_with_markup_and_without() {
    let (port, said) = post_office();
    let dir = Dir::new();
    let hub = hub(&dir, &Desk::good());
    let to = mail(port, pb::MailSecurity::None, &["ann@example.com"]);
    let id = hub.set(only("Mail", to)).unwrap().id;
    hub.push(&refused(12, "203.0.113.7", state::now() - 60 * SEC))
        .unwrap();
    let r = hub.save(daily(id)).unwrap();
    hub.send_now(r.id).unwrap();
    let said = said.lock().unwrap().clone();
    for part in [
        "Subject: [Wardeon] Every day, ",
        "multipart/alternative",
        "text/plain",
        "text/html",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let parts: Vec<String> = said
        .split("Content-Transfer-Encoding: base64\r\n\r\n")
        .skip(1)
        .map(|p| p.lines().take_while(|l| !l.starts_with("--")).collect())
        .map(|p: String| String::from_utf8(crate::secret::unbase64(&p).unwrap()).unwrap())
        .collect();
    assert_eq!(parts.len(), 2);
    let (text, html) = (parts.first().unwrap(), parts.last().unwrap());
    assert!(text.contains("\r\n  12  203.0.113.7\r\n"), "{text}");
    // Nobody knows how it was before the hub was there.
    assert!(text.contains("\r\nFailed: 12\r\n"), "{text}");
    assert!(html.contains(">203.0.113.7</td>") && html.starts_with("<!doctype html>"));
    // A server may refuse a line longer than this.
    assert!(said.lines().all(|l| l.len() <= 998));
}

#[test]
fn a_report_is_changed_by_administrators_and_each_change_is_an_alert() {
    let (dir, desk) = (Dir::new(), Desk::good());
    let hub = hub(&dir, &desk);
    let id = hub.set(only("Reports", webhook(&desk.url()))).unwrap().id;
    let wrong = |change: &dyn Fn(&mut pb::Report)| {
        let mut r = daily(id);
        change(&mut r);
        hub.save(r).unwrap_err()
    };
    assert!(wrong(&|r| r.dashboard_id = "gone".into()).contains("its dashboard is gone"));
    assert!(wrong(&|r| r.channel_id = 9).contains("its channel is gone"));
    assert!(wrong(&|r| r.every = Every::Month).contains("from 1 to 28"));
    assert!(wrong(&|r| r.minute = 1440).contains("1440 minutes"));
    let r = hub.save(daily(id)).unwrap();
    assert!(wrong(&|_| ()).contains("already"));
    let mut two = r.clone();
    (two.every, two.day) = (Every::Week, 1);
    let two = hub.save(two).unwrap();
    // Whoever still has the one before changes nothing.
    let old = hub.save(r.clone()).unwrap_err();
    assert!(old.contains("gembit changed it while you did"), "{old}");
    let mut off = two;
    off.enabled = false;
    hub.save(off).unwrap();
    assert_eq!(hub.reports().pop().unwrap().next_unix_nanos, 0);
    let gone = pb::RemoveReportRequest { id: r.id }.encode_to_vec();
    let _: pb::RemoveReportResponse = hub.call(REMOVE, &gone).unwrap();
    assert!(hub.send_now(r.id).unwrap_err().contains("gone"));
    let said = |what: &str| -> Vec<String> { hub.deeds(what).into_iter().map(|d| d.0).collect() };
    assert_eq!(
        said("report-added"),
        [
            "gembit added the report \"Every day\", which sends the dashboard \"Sign-ins\" every \
          day through the channel \"Reports\" from 127.0.0.1"
        ]
    );
    assert_eq!(
        said("report-changed"),
        [
            "gembit changed the report \"Every day\": it is sent at another time from 127.0.0.1",
            "gembit changed the report \"Every day\": it is off from 127.0.0.1"
        ]
    );
    assert_eq!(said("report-removed").len(), 1);
    let titles: Vec<_> = hub.alerts().into_iter().map(|a| a.title).collect();
    assert!(
        titles.contains(&"Where reports are sent was changed".to_owned()),
        "{titles:?}"
    );
}

#[test]
fn a_hub_whose_report_nobody_takes_stops_at_once() {
    let (dir, desk) = (Dir::new(), Desk::open(|_| None));
    let hub = hub(&dir, &desk);
    let id = hub.set(only("Slow", webhook(&desk.url()))).unwrap().id;
    let q = pb::Question {
        subject: pb::Subject::Events,
        ..Default::default()
    };
    let panel = |n: usize| pb::Panel {
        title: n.to_string(),
        look: pb::Look::Number,
        question: Some(q.clone()),
        ..Default::default()
    };
    let dashboard = Some(pb::Dashboard {
        name: "Long".into(),
        panels: (0..20).map(panel).collect(),
        ..Default::default()
    });
    let req = pb::SaveDashboardRequest { dashboard }.encode_to_vec();
    let d: pb::SaveDashboardResponse = hub.call(DASHBOARD, &req).unwrap();
    let mut r = daily(id);
    r.dashboard_id = d.dashboard.unwrap().id;
    hub.save(r).unwrap();
    drop(hub);
    overdue(&dir, id);
    let hub = self::hub(&dir, &desk);
    // The receiver says nothing, and nobody waits for it.
    desk.until(1);
    assert!(hub.stop(Duration::from_secs(8)));
}
