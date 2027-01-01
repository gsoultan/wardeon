// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! An exception from the alert it is made from to the day it is removed.

use pb::Comparison;

use super::*;

const LIST: &str = "/wardeon.v1.ExceptionService/ListExceptions";
const ADD: &str = "/wardeon.v1.ExceptionService/AddException";
const REMOVE: &str = "/wardeon.v1.ExceptionService/RemoveException";

/// "SSH passwords being guessed", which counts by address.
const GUESSED: &str = "8551fb23-7ee8-4d3a-91bb-96c589c6a42d";
const CHANGED: &str = "51e3689e-a8cd-49c8-aa2a-7d1926627b37";
const SCANNER: &str = "203.0.113.7";

impl Running {
    /// How many events the alerts about `ip` count, by rule.
    fn counted(&self, ip: &str) -> Vec<(String, u64)> {
        let about = |a: &pb::Alert| a.about.iter().any(|f| f.value == ip);
        let all = self.alerts().into_iter().filter(about);
        let mut all: Vec<_> = all.map(|a| (a.rule_id, a.count)).collect();
        all.sort();
        all
    }

    fn exceptions(&self, who: &str) -> Vec<pb::Exception> {
        self.call_as::<pb::ListExceptionsResponse>(who, LIST, &pb::ListExceptionsRequest::default())
            .unwrap()
            .exceptions
    }
}

fn one(rule: &str, field: &str, value: &str) -> pb::AddExceptionRequest {
    let condition = pb::Condition {
        field: field.into(),
        comparison: Comparison::Is,
        value: value.into(),
    };
    let exception = pb::Exception {
        rule_id: rule.into(),
        conditions: vec![condition],
        reason: "our own scanner".into(),
        // What the hub tells and does not read.
        by: "nobody".into(),
        held: 99,
        ..Default::default()
    };
    pb::AddExceptionRequest {
        exception: Some(exception),
    }
}

#[test]
fn what_is_excepted_is_stored_and_raises_nothing_until_it_is_removed() {
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    hub.push(&failed_logins(12, SCANNER, now)).unwrap();
    let alerts = hub.alerts();
    let alert = alerts.iter().find(|a| a.rule_id == GUESSED).unwrap();
    let asked = pb::GetAlertRequest { id: alert.id };
    let told: pb::GetAlertResponse = hub.call(ALERT, &asked.encode_to_vec()).unwrap();
    // Nothing but what the rule counts by.
    let about: Vec<_> = told.exception_fields.iter().collect();
    let about: Vec<_> = about.iter().map(|f| (&*f.name, &*f.value)).collect();
    assert_eq!(about, [("source.ip", SCANNER)]);

    let before = hub.counted(SCANNER);
    assert!(!before.is_empty());
    let new = one(GUESSED, "source.ip", SCANNER);
    let new: pb::AddExceptionResponse = hub.call(ADD, &new.encode_to_vec()).unwrap();
    for ip in [SCANNER, "198.51.100.9"] {
        hub.push(&failed_logins(12, ip, now + SEC)).unwrap();
    }
    assert_eq!(hub.counted(SCANNER), before);
    assert!(hub.counted("198.51.100.9").iter().any(|a| a.0 == GUESSED));
    assert_eq!(hub.search(&format!("source.ip={SCANNER}"), 100).len(), 24);
    let eve = hub.sign_in("eve", false);
    let all = hub.exceptions(&eve);
    let first = all.first().unwrap();
    assert_eq!(
        (first.id, &*first.by, &*first.rule_title, all.len()),
        (new.id, "gembit", "SSH passwords being guessed", 1)
    );
    assert!((1..99).contains(&first.held) && first.last_held_unix_nanos >= now);

    // It is there after a start, and as it was.
    assert!(hub.stop(Duration::from_secs(8)));
    let hub = Running::start(&dir);
    hub.push(&failed_logins(12, SCANNER, now + 2 * SEC))
        .unwrap();
    assert_eq!(hub.counted(SCANNER), before);

    let gone = pb::RemoveExceptionRequest { id: new.id };
    hub.call::<pb::RemoveExceptionResponse>(REMOVE, &gone.encode_to_vec())
        .unwrap();
    hub.push(&failed_logins(12, SCANNER, now + 3 * SEC))
        .unwrap();
    assert_ne!(hub.counted(SCANNER), before);
    let again = hub.call::<pb::RemoveExceptionResponse>(REMOVE, &gone.encode_to_vec());
    assert!(again.unwrap_err().contains("gone already"));
}

/// One is made of an alert of a rule that looks at each event by itself:
/// of whatever that event has.
#[test]
fn an_exception_can_be_about_anything_in_the_event_and_ends_when_it_says() {
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    let odd = "Accepted password for root from 203.0.113.7 port 52222 ssh2";
    let push = |time: i64| {
        let mut b = Batch::new();
        b.clear("web-01");
        let mut e = Event::new(time, "sshd", Limits::DEFAULT);
        e.set_message(odd);
        b.push(&e);
        hub.push(&b).unwrap();
    };
    push(now);
    let alerts = hub.alerts();
    let alert = alerts.first().unwrap();
    let asked = pb::GetAlertRequest { id: alert.id };
    let told: pb::GetAlertResponse = hub.call(ALERT, &asked.encode_to_vec()).unwrap();
    let has = |name: &str| {
        let mut all = told.exception_fields.iter();
        all.find(|f| f.name == name).map(|f| f.value.clone())
    };
    assert_eq!(has("source").as_deref(), Some("sshd"));
    assert_eq!(has("message").as_deref(), Some(odd));
    assert_eq!(has("user.name").as_deref(), Some("root"));
    let first = alert.about.first().unwrap();
    assert_eq!(told.exception_fields.first(), Some(first));

    let mut new = one(&alert.rule_id, "user.name", "root");
    let soon = now + 2 * SEC;
    if let Some(e) = &mut new.exception {
        e.until_unix_nanos = soon;
    }
    hub.call::<pb::AddExceptionResponse>(ADD, &new.encode_to_vec())
        .unwrap();
    let said = hub.deeds("exception-added");
    let said = &said.first().unwrap().0;
    let until = format!("until {}", crate::notify::when(soon));
    assert!(said.contains(&until) && until.ends_with(" UTC"), "{said}");
    let counted = || {
        let all = hub.alerts();
        all.iter().find(|a| a.id == alert.id).map(|a| a.count)
    };
    push(now + 1);
    assert_eq!(counted(), Some(1));
    while state::now() < soon {
        std::thread::sleep(Duration::from_millis(20));
    }
    push(now + 2);
    assert_eq!(counted(), Some(2));
}

/// A rule that counts events would otherwise raise its alert all the same:
/// it counts by the address alone.
#[test]
fn what_is_excepted_from_every_rule_is_not_counted_by_one_either() {
    let dir = Dir::new();
    let now = state::now();
    let hub = Running::start(&dir);
    let mut new = one("", "user.name", "root");
    if let Some(e) = &mut new.exception {
        let more = one("", "source.ip", SCANNER).exception.unwrap().conditions;
        e.conditions.extend(more);
    }
    hub.call::<pb::AddExceptionResponse>(ADD, &new.encode_to_vec())
        .unwrap();
    hub.push(&failed_logins(12, SCANNER, now)).unwrap();
    assert!(hub.counted(SCANNER).is_empty());
    // As many for another name are counted, and only those.
    let mut b = Batch::new();
    b.clear("web-01");
    let mut e = Event::new(0, "", Limits::DEFAULT);
    for i in (0..11).rev() {
        e.reset(now - i * SEC, "sshd");
        e.set_message(&format!(
            "Failed password for bob from {SCANNER} port 52222 ssh2"
        ));
        b.push(&e);
    }
    hub.push(&b).unwrap();
    assert_eq!(hub.counted(SCANNER), [(GUESSED.to_owned(), 11)]);
    let all = hub.exceptions(&hub.session);
    assert_eq!(all.first().unwrap().held, 12);
}

#[test]
fn who_makes_an_exception_is_told_of_whatever_it_covers() {
    let dir = Dir::new();
    let hub = Running::start(&dir);
    // For every rule, about whoever makes it.
    let new = one("", "user.name", "gembit");
    let id = hub
        .call::<pb::AddExceptionResponse>(ADD, &new.encode_to_vec())
        .unwrap()
        .id;
    let gone = pb::RemoveExceptionRequest { id };
    hub.call::<pb::RemoveExceptionResponse>(REMOVE, &gone.encode_to_vec())
        .unwrap();
    let what = "no rule raises an alert where user.name is \"gembit\". Reason: our own scanner";
    let said = |t: String| vec![(t, "success".to_owned())];
    assert_eq!(
        hub.deeds("exception-added"),
        said(format!(
            "gembit added an exception for good: {what} from 127.0.0.1"
        ))
    );
    assert_eq!(
        hub.deeds("exception-removed"),
        said(format!(
            "gembit removed an exception: {what} from 127.0.0.1"
        ))
    );
    let alerts = hub.alerts();
    let told = alerts.iter().find(|a| a.rule_id == CHANGED).unwrap();
    assert_eq!(told.count, 2);
    // Nothing can be made of that alert, and asking for it all the same is
    // refused.
    let asked = pb::GetAlertRequest { id: told.id };
    let about: pb::GetAlertResponse = hub.call(ALERT, &asked.encode_to_vec()).unwrap();
    assert!(!about.events.is_empty() && about.exception_fields.is_empty());
    let new = one(CHANGED, "user.name", "gembit").encode_to_vec();
    let no = hub.call::<pb::AddExceptionResponse>(ADD, &new);
    assert!(no.unwrap_err().contains("always raises an alert"));
    assert!(hub.exceptions(&hub.session).is_empty());
}
