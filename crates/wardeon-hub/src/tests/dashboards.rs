// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Counts of events and alerts, and the dashboards that ask for them.

#![allow(clippy::float_cmp, clippy::cast_precision_loss)]

use pb::{Measure, Question, Subject};

use super::*;

const COUNT: &str = "/wardeon.v1.DashboardService/Count";
const LIST: &str = "/wardeon.v1.DashboardService/ListDashboards";
const GET: &str = "/wardeon.v1.DashboardService/GetDashboard";
const SAVE: &str = "/wardeon.v1.DashboardService/SaveDashboard";

impl Running {
    fn count(&self, who: &str, q: Question) -> Result<pb::CountResponse, String> {
        let req = pb::CountRequest {
            question: Some(q),
            over_time: true,
            ..Default::default()
        };
        self.call_as(who, COUNT, &req)
    }
}

fn of(subject: Subject, search: &str, by: &str) -> Question {
    Question {
        subject,
        search: search.into(),
        by: by.into(),
        ..Default::default()
    }
}

fn groups(r: &pb::CountResponse) -> Vec<(&str, f64)> {
    r.groups.iter().map(|g| (&*g.value, g.number)).collect()
}

#[test]
fn events_and_alerts_are_counted_for_whoever_may_see_them() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let now = state::now();
    for (ip, n) in [("203.0.113.7", 12), ("198.51.100.9", 11)] {
        hub.push(&failed_logins(n, ip, now - 60 * SEC)).unwrap();
    }
    let eve = hub.sign_in("eve", false);
    let r = hub
        .count(
            &eve,
            of(Subject::Events, "event.outcome = failure", "source.ip"),
        )
        .unwrap();
    assert_eq!(groups(&r), [("203.0.113.7", 12.0), ("198.51.100.9", 11.0)]);
    let total = r.total.as_ref().unwrap();
    assert_eq!(total.number, 23.0);
    assert_eq!(total.steps.iter().sum::<f64>(), 23.0);
    // What is not stored any more is not looked for.
    let keep = i64::from(hub.status().keep_days) * 86_400 * SEC;
    assert!(r.counted_after_unix_nanos >= now - keep);

    // The alerts are those the list has.
    let all = hub.alerts();
    for by in ["source.ip", "rule", "level", "technique", "status", "owner"] {
        let r = hub.count(&eve, of(Subject::Alerts, "", by)).unwrap();
        assert_eq!(r.total.as_ref().unwrap().number, all.len() as f64, "{by}");
        let n = |v: &str| {
            r.groups
                .iter()
                .find(|g| g.value == v)
                .map_or(0.0, |g| g.number)
        };
        match by {
            "source.ip" => {
                let about = |a: &&pb::Alert| a.about.iter().any(|f| f.value == "203.0.113.7");
                assert_eq!(n("203.0.113.7"), all.iter().filter(about).count() as f64);
            }
            "rule" => {
                let first = all.first().unwrap();
                let same = all.iter().filter(|a| a.rule_id == first.rule_id).count();
                assert_eq!(n(&first.rule_id), same as f64);
                let named = r.groups.iter().find(|g| g.value == first.rule_id);
                assert_eq!(named.unwrap().name, first.title);
            }
            "technique" => assert!(n("T1110") > 0.0),
            "status" => assert_eq!(n("new"), all.len() as f64),
            "owner" => assert_eq!(r.ungrouped, all.len() as f64),
            _ => {
                let is = |a: &&pb::Alert| a.severity == pb::Severity::Medium;
                assert_eq!(n("medium"), all.iter().filter(is).count() as f64);
            }
        }
    }
    let severe = Question {
        min_severity: pb::Severity::Critical,
        ..of(Subject::Alerts, "", "")
    };
    let critical = all.iter().filter(|a| a.severity == pb::Severity::Critical);
    let r = hub.count(&eve, severe).unwrap();
    assert_eq!(r.total.unwrap().number, critical.count() as f64);

    // What was done about one changes where it is counted.
    let first = all.first().unwrap().id;
    let work = pb::WorkOnAlertsRequest {
        ids: vec![first],
        status: pb::AlertStatus::Closed,
        verdict: pb::Verdict::Expected,
        ..Default::default()
    };
    hub.call::<pb::WorkOnAlertsResponse>(WORK, &work.encode_to_vec())
        .unwrap();
    for (by, value) in [
        ("status", "closed"),
        ("verdict", "expected"),
        ("owner", "gembit"),
    ] {
        let r = hub.count(&eve, of(Subject::Alerts, "", by)).unwrap();
        assert!(groups(&r).contains(&(value, 1.0)), "{by}: {r:?}");
    }
}

#[test]
fn a_question_without_sense_is_answered_with_why() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let who = hub.session.clone();
    let wrong = Question {
        measure: Measure::Sum,
        ..of(Subject::Events, "", "")
    };
    let e = hub.count(&who, wrong).unwrap_err();
    assert!(
        e.contains("invalid_argument") && e.contains("name the field"),
        "{e}"
    );
    let ended = pb::CountRequest {
        question: Some(of(Subject::Events, "", "")),
        after_unix_nanos: 20,
        before_unix_nanos: 10,
        ..Default::default()
    };
    let e = hub
        .call_as::<pb::CountResponse>(&who, COUNT, &ended)
        .unwrap_err();
    assert!(e.contains("before it begins"), "{e}");
}

#[test]
fn a_dashboard_is_copied_by_an_analyst_and_seen_by_everyone() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    let (ann, eve) = (hub.sign_in("ann", false), hub.sign_in("eve", false));
    let all: pb::ListDashboardsResponse = hub
        .call_as(&eve, LIST, &pb::ListDashboardsRequest {})
        .unwrap();
    let first = all.dashboards.first().unwrap();
    assert!(first.built_in);
    let get = |who: &str, id: &str| {
        let req = pb::GetDashboardRequest { id: id.to_owned() };
        hub.call_as::<pb::GetDashboardResponse>(who, GET, &req)
    };
    let d = get(&eve, &first.id).unwrap().dashboard.unwrap();
    assert!(!d.panels.is_empty());
    let copy = pb::SaveDashboardRequest {
        dashboard: Some(pb::Dashboard {
            id: String::new(),
            name: "Ours".into(),
            ..d.clone()
        }),
    };
    let new: pb::SaveDashboardResponse = hub.call_as(&ann, SAVE, &copy).unwrap();
    let new = new.dashboard.unwrap();
    assert_eq!((&*new.changed_by, new.built_in), ("ann", false));
    assert_eq!(
        get(&eve, &new.id).unwrap().dashboard.unwrap().panels,
        d.panels
    );
    let said = hub.deeds("dashboard-saved");
    assert_eq!(said.len(), 1, "{said:?}");
    let said = &said.first().unwrap().0;
    assert!(said.contains("added the dashboard \"Ours\""), "{said}");
    assert!(get(&eve, "nothing").unwrap_err().contains("not_found"));
}
