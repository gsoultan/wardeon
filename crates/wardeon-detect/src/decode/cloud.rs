// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What clouds write of what is done in them, and of what they think of it.
//!
//! Each entry is an object, and what gets it from the cloud knows which log
//! it is from, so nothing is guessed. What rules follow gets the name it has
//! everywhere: who did what, from where and whether that worked. The rest
//! keeps the name the cloud has for it, which is the one its documentation
//! and other people's rules use.
//!
//! Much of an entry is what somebody asked for, and may be as long as they
//! like. The names rules follow have room of their own, so that it does not
//! push them out.

use std::net::IpAddr;

use wardeon_core::{Event, Limits, Severity, ecs};

use super::json::{Spare, when};
use super::written;
use crate::json::{self, Broken, Value};

/// The source of what Amazon's CloudTrail writes: every call to AWS.
pub const CLOUDTRAIL: &str = "aws.cloudtrail";
/// The source of what Amazon's GuardDuty found.
pub const GUARDDUTY: &str = "aws.guardduty";

/// Fields kept free for what rules need.
const RESERVED: usize = 20;
/// The longest piece of an entry that goes into the message made of it.
const MAX_PIECE: usize = 200;

/// Whether what has this `source` is an entry of a cloud's log.
pub fn is(source: &str) -> bool {
    matches!(source, CLOUDTRAIL | GUARDDUTY)
}

/// The name others have for what the cloud calls `name` in `log`, if that is
/// one rules follow. An address is no address in every entry.
pub fn known(log: &str, name: &str) -> Option<&'static str> {
    Some(match (log, name) {
        (CLOUDTRAIL, "eventName") => ecs::EVENT_ACTION,
        (CLOUDTRAIL, "eventSource") => ecs::EVENT_PROVIDER,
        (CLOUDTRAIL, "eventID") | (GUARDDUTY, "id") => ecs::EVENT_ID,
        (CLOUDTRAIL, "awsRegion") | (GUARDDUTY, "region") => ecs::CLOUD_REGION,
        (CLOUDTRAIL, "recipientAccountId") | (GUARDDUTY, "accountId") => ecs::CLOUD_ACCOUNT,
        (CLOUDTRAIL, "userAgent") => ecs::USER_AGENT,
        (CLOUDTRAIL, "errorCode") => ecs::ERROR_CODE,
        (CLOUDTRAIL, "errorMessage") => ecs::ERROR_MESSAGE,
        (CLOUDTRAIL, "userIdentity.userName")
        | (GUARDDUTY, "resource.accessKeyDetails.userName") => ecs::USER_NAME,
        (GUARDDUTY, "type") => ecs::RULE_NAME,
        (GUARDDUTY, "description") => ecs::RULE_DESCRIPTION,
        (GUARDDUTY, "severity") => ecs::EVENT_SEVERITY,
        (GUARDDUTY, "resource.instanceDetails.instanceId") => ecs::CLOUD_INSTANCE,
        (GUARDDUTY, "service.action.dnsRequestAction.domain") => ecs::DNS_QUESTION,
        _ => return None,
    })
}

/// What was found in an entry so far that says something only with the rest.
#[derive(Default)]
struct Seen {
    ip: Option<IpAddr>,
    /// Whether that is where something went, and not where it came from.
    out: bool,
    failed: bool,
    /// The role somebody took on, and as whom.
    role: bool,
    root: bool,
}

struct Reading<'e> {
    event: &'e mut Event,
    seen: Seen,
}

impl Reading<'_> {
    fn put(&mut self, name: &str, value: &str) {
        if !value.is_empty() && self.event.field(name).is_none() {
            self.event.push_field(name, value);
        }
    }

    /// Adds a field no rule follows, if that leaves room for those one does.
    fn keep(&mut self, name: &str, value: &str) {
        if self.event.field_count() + RESERVED < Limits::DEFAULT.max_fields {
            self.put(name, value);
        } else if !value.is_empty() {
            self.event.add_lost(1);
        }
    }

    fn time(&mut self, value: &str) {
        if let Some(t) = when(value) {
            self.event.set_time_unix_nanos(t);
        }
    }

    fn address(&mut self, name: &str, value: &str) {
        match value.parse::<IpAddr>() {
            Ok(ip) => self.seen.ip = Some(ip),
            // A service of the cloud itself has a name there.
            Err(_) => self.keep(name, value),
        }
    }

    fn cloudtrail(&mut self, name: &str, value: &str) {
        const ISSUER: &str = "userIdentity.sessionContext.sessionIssuer.userName";
        match name {
            "eventTime" => self.time(value),
            "sourceIPAddress" => self.address(name, value),
            "responseElements.ConsoleLogin" => {
                self.seen.failed |= value == "Failure";
                self.put(name, value);
            }
            "userIdentity.type" => {
                self.seen.role = value == "AssumedRole";
                self.seen.root = value == "Root";
                self.put(name, value);
            }
            "userIdentity.arn" | ISSUER | "additionalEventData.MFAUsed" => self.put(name, value),
            // It is in every entry, and says nothing of this one.
            "eventVersion" | "managementEvent" | "eventCategory" | "sharedEventID" => {}
            _ if name.starts_with("tlsDetails.") => {}
            _ => match known(CLOUDTRAIL, name) {
                Some(to) => {
                    self.seen.failed |= matches!(to, ecs::ERROR_CODE | ecs::ERROR_MESSAGE);
                    self.put(to, value);
                }
                None => self.keep(name, value),
            },
        }
    }

    /// Who it was, if the entry has it in pieces only.
    fn who(&mut self, text: &mut String) {
        text.clear();
        if self.seen.root {
            text.push_str("root");
        } else if self.seen.role {
            // `arn:aws:sts::111122223333:assumed-role/ROLE/SESSION`. People
            // who sign in through a company's directory are in the session,
            // and programs make one up for each time.
            let arn = self.event.field("userIdentity.arn").unwrap_or("");
            let mut parts = arn.split('/').skip(1);
            let (role, session) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let person = session.contains('@') || role.starts_with("AWSReservedSSO_");
            text.push_str(if person && !session.is_empty() {
                session
            } else {
                role
            });
        }
        self.put(ecs::USER_NAME, text);
    }

    fn cloudtrail_done(&mut self, text: &mut String) {
        self.who(text);
        self.end();
        let outcome = if self.seen.failed {
            "failure"
        } else {
            "success"
        };
        self.put(ecs::EVENT_OUTCOME, outcome);
        let get = |name| self.event.field(name).unwrap_or("");
        let category = match get(ecs::EVENT_ACTION) {
            "ConsoleLogin" => "authentication",
            _ if get(ecs::EVENT_PROVIDER) == "iam.amazonaws.com" => "iam",
            _ => "api",
        };
        text.clear();
        piece(text, "", get(ecs::EVENT_ACTION));
        piece(text, " by ", get(ecs::USER_NAME));
        piece(text, " from ", get(ecs::SOURCE_IP));
        let why = [ecs::ERROR_CODE, ecs::ERROR_MESSAGE].map(get);
        let why = why.iter().find(|w| !w.is_empty()).copied();
        if let Some(w) = why.or(self.seen.failed.then_some("it failed")) {
            piece(text, ": ", w);
        }
        self.put(ecs::EVENT_CATEGORY, category);
        self.event.set_message(text);
    }

    fn guardduty(&mut self, name: &str, value: &str) {
        match name {
            "updatedAt" => self.time(value),
            "title" => {
                self.event.set_message(value);
            }
            "severity" => {
                let s = match value.split('.').next().and_then(|n| n.parse::<u8>().ok()) {
                    Some(9..) => Severity::Critical,
                    Some(7..) => Severity::High,
                    Some(4..) => Severity::Medium,
                    _ => Severity::Low,
                };
                self.event.set_severity(s);
                self.put(ecs::EVENT_SEVERITY, value);
            }
            "service.action.networkConnectionAction.connectionDirection" => {
                self.seen.out = value == "OUTBOUND";
                self.keep(name, value);
            }
            "service.action.portProbeAction.portProbeDetails" => {
                // One for each port, and all from the same few.
                let found = value.split_once(r#""ipAddressV4":"#);
                let ip = found.and_then(|(_, rest)| rest.trim_start().split('"').nth(1));
                self.seen.ip = ip.and_then(|ip| ip.parse().ok()).or(self.seen.ip);
                self.keep(name, value);
            }
            _ if name.ends_with(".remoteIpDetails.ipAddressV4") => self.address(name, value),
            "schemaVersion" | "partition" | "arn" => {}
            _ => match known(GUARDDUTY, name) {
                Some(to) => self.put(to, value),
                None => self.keep(name, value),
            },
        }
    }

    fn end(&mut self) {
        let mut text = [0u8; 48];
        if let Some(ip) = self.seen.ip.and_then(|ip| written(ip, &mut text)) {
            let name = if self.seen.out {
                ecs::DESTINATION_IP
            } else {
                ecs::SOURCE_IP
            };
            self.put(name, ip);
        }
    }
}

fn piece(text: &mut String, before: &str, what: &str) {
    if what.is_empty() {
        return;
    }
    let mut end = what.len().min(MAX_PIECE);
    while !what.is_char_boundary(end) {
        end -= 1;
    }
    text.push_str(before);
    text.push_str(what.get(..end).unwrap_or(""));
}

/// Adds to `event` what is in the entry `text` begins with, which is of the
/// log its source names, and returns what follows it. `text` must be no part
/// of the event.
///
/// # Errors
/// If it is no object, or not a whole one. What came before that is added.
pub fn read<'t>(text: &'t str, event: &mut Event, spare: &mut Spare) -> Result<&'t str, Broken> {
    let trail = event.source() == CLOUDTRAIL;
    let (read, buffer) = spare.parts();
    let mut r = Reading {
        event,
        seen: Seen::default(),
    };
    let rest = json::object(text, false, read, |name, value| {
        let value = match value {
            Value::Text(s) | Value::Number(s) | Value::Raw(s) => s,
            Value::Bool(true) => "true",
            Value::Bool(false) => "false",
            Value::Nothing => return,
        };
        if trail {
            r.cloudtrail(name, value);
        } else {
            r.guardduty(name, value);
        }
    });
    if trail {
        r.cloudtrail_done(buffer);
    } else {
        r.end();
        r.put(ecs::EVENT_CATEGORY, "intrusion_detection");
    }
    rest
}

/// The same for an event whose message is such an entry. What was read before
/// has another one.
pub fn in_message(event: &mut Event, spare: &mut Spare) {
    if !event.message().starts_with('{') {
        return;
    }
    let mut entry = spare.take_line();
    entry.push_str(event.message());
    // As much of it as there is counts.
    let _ = read(&entry, event, spare);
    spare.give_line(entry);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wardeon_core::time;

    /// What an entry becomes: its message, who, from where, and the rest.
    fn of(source: &str, text: &str) -> Event {
        let mut e = Event::new(0, source, Limits::DEFAULT);
        assert_eq!(read(text, &mut e, &mut Spare::default()), Ok(""), "{text}");
        e
    }

    const FAILED: &str = r#"{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","principalId":"AIDA1","accountId":"111122223333","accessKeyId":"","userName":"ann"},"eventTime":"2027-01-02T08:15:30Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.7","userAgent":"Mozilla/5.0","errorMessage":"Failed authentication","requestParameters":null,"responseElements":{"ConsoleLogin":"Failure"},"additionalEventData":{"MobileVersion":"No","MFAUsed":"No"},"eventID":"e-1","readOnly":false,"eventType":"AwsConsoleSignIn","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management","tlsDetails":{"tlsVersion":"TLSv1.3"}}"#;

    #[test]
    fn a_call_to_aws_says_who_did_what_and_whether_it_worked() {
        let e = of(CLOUDTRAIL, FAILED);
        assert_eq!(
            e.message(),
            "ConsoleLogin by ann from 203.0.113.7: Failed authentication"
        );
        assert_eq!(
            Some(e.time_unix_nanos()),
            time::parse("2027-01-02T08:15:30Z")
        );
        for (name, want) in [
            (ecs::EVENT_ACTION, "ConsoleLogin"),
            (ecs::EVENT_OUTCOME, "failure"),
            (ecs::EVENT_CATEGORY, "authentication"),
            (ecs::USER_NAME, "ann"),
            (ecs::SOURCE_IP, "203.0.113.7"),
            (ecs::EVENT_PROVIDER, "signin.amazonaws.com"),
            (ecs::CLOUD_ACCOUNT, "111122223333"),
            (ecs::CLOUD_REGION, "us-east-1"),
            (ecs::ERROR_MESSAGE, "Failed authentication"),
            ("responseElements.ConsoleLogin", "Failure"),
            ("additionalEventData.MFAUsed", "No"),
            ("readOnly", "false"),
        ] {
            assert_eq!(e.field(name), Some(want), "{name}");
        }
        for name in ["eventVersion", "tlsDetails.tlsVersion", "requestParameters"] {
            assert_eq!(e.field(name), None, "{name}");
        }
    }

    #[test]
    fn who_it_was_is_found_however_they_signed_in() {
        let sts = "arn:aws:sts::1:assumed-role";
        for (identity, want) in [
            (
                r#""type":"Root","arn":"arn:aws:iam::1:root""#.to_owned(),
                "root",
            ),
            (
                format!(r#""type":"AssumedRole","arn":"{sts}/deploy/i-0abc""#),
                "deploy",
            ),
            (
                format!(r#""type":"AssumedRole","arn":"{sts}/Admin/ann@example.com""#),
                "ann@example.com",
            ),
            (
                format!(r#""arn":"{sts}/AWSReservedSSO_Admin_1/ann","type":"AssumedRole""#),
                "ann",
            ),
            (
                r#""type":"AWSService","invokedBy":"ec2.amazonaws.com""#.to_owned(),
                "",
            ),
        ] {
            let text = format!(
                r#"{{"userIdentity":{{{identity}}},"eventName":"ListUsers","sourceIPAddress":"ec2.amazonaws.com"}}"#
            );
            let e = of(CLOUDTRAIL, &text);
            assert_eq!(e.field(ecs::USER_NAME).unwrap_or(""), want, "{identity}");
            assert_eq!(e.field(ecs::EVENT_OUTCOME), Some("success"));
            assert_eq!(e.field(ecs::SOURCE_IP), None);
            assert_eq!(e.field("sourceIPAddress"), Some("ec2.amazonaws.com"));
        }
    }

    /// Whoever calls AWS chooses what is in `requestParameters`, and that
    /// comes before much of what rules follow.
    #[test]
    fn a_long_request_hides_nothing_rules_follow() {
        let many: Vec<_> = (0..200).map(|n| format!(r#""p{n}":"x""#)).collect();
        let text = format!(
            r#"{{"requestParameters":{{{}}},"eventName":"PutObject","errorCode":"AccessDenied","sourceIPAddress":"203.0.113.7","recipientAccountId":"1","userIdentity":{{"userName":"ann","type":"IAMUser","arn":"a"}}}}"#,
            many.join(",")
        );
        let e = of(CLOUDTRAIL, &text);
        assert_eq!(
            e.message(),
            "PutObject by ann from 203.0.113.7: AccessDenied"
        );
        for name in [
            ecs::CLOUD_ACCOUNT,
            ecs::ERROR_CODE,
            ecs::EVENT_CATEGORY,
            "userIdentity.arn",
        ] {
            assert!(e.field(name).is_some(), "{name}");
        }
        assert!(e.lost() > 100);
    }

    #[test]
    fn what_guardduty_found_says_how_bad_it_is_and_whose_address_it_was() {
        let of = |rest: &str| {
            of(
                GUARDDUTY,
                &format!(
                    r#"{{"schemaVersion":"2.0","accountId":"1","region":"us-east-1","id":"f-1","type":"Recon:EC2/PortProbeUnprotectedPort","severity":2,"title":"Port 22 of i-1 is being probed.","updatedAt":"2027-01-02T08:15:30.123Z",{rest}}}"#
                ),
            )
        };
        let ip = r#""remoteIpDetails":{"ipAddressV4":"203.0.113.7","country":{"countryName":"Z"}}"#;
        let e = of(&format!(
            r#""service":{{"action":{{"actionType":"PORT_PROBE","portProbeAction":{{"blocked":false,"portProbeDetails":[{{"localPortDetails":{{"port":22}},{ip}}}]}}}},"count":3}},"resource":{{"resourceType":"Instance","instanceDetails":{{"instanceId":"i-1"}}}}"#
        ));
        assert_eq!(e.message(), "Port 22 of i-1 is being probed.");
        assert_eq!(e.severity(), Severity::Low);
        assert_eq!(e.field(ecs::SOURCE_IP), Some("203.0.113.7"));
        assert_eq!(e.field(ecs::CLOUD_INSTANCE), Some("i-1"));
        assert_eq!(
            e.field(ecs::RULE_NAME),
            Some("Recon:EC2/PortProbeUnprotectedPort")
        );
        for (way, name) in [
            ("INBOUND", ecs::SOURCE_IP),
            ("OUTBOUND", ecs::DESTINATION_IP),
        ] {
            let e = of(&format!(
                r#""service":{{"action":{{"networkConnectionAction":{{{ip},"connectionDirection":"{way}"}}}}}}"#
            ));
            assert_eq!(e.field(name), Some("203.0.113.7"), "{way}");
        }
        let bad = |s: &str| {
            let mut e = Event::new(0, GUARDDUTY, Limits::DEFAULT);
            let text = format!(r#"{{"severity":{s}}}"#);
            read(&text, &mut e, &mut Spare::default()).unwrap();
            e.severity()
        };
        assert_eq!(
            ["1", "4.9", "5", "7", "8.9", "9", "10.0"].map(bad),
            [
                Severity::Low,
                Severity::Medium,
                Severity::Medium,
                Severity::High,
                Severity::High,
                Severity::Critical,
                Severity::Critical
            ]
        );
    }

    #[test]
    fn what_is_cut_off_is_told_and_what_came_before_it_kept() {
        let mut e = Event::new(0, CLOUDTRAIL, Limits::DEFAULT);
        let half = &FAILED[..400];
        assert!(read(half, &mut e, &mut Spare::default()).is_err());
        assert_eq!(e.field(ecs::USER_NAME), Some("ann"));
    }
}
