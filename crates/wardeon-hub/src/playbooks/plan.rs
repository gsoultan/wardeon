// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a playbook does about an alert, and what it would have done about
//! those that are stored.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use kinetio_http::protobuf::Message as _;
use talus::{Query, Talus, severity_at_least};
use wardeon_detect::network::{Network, cidr};

use super::field_of;
use crate::alerts::work::LEAST;
use crate::proto::wardeon::v1::{
    ActionKind as Kind, Alert, Playbook, PlaybookScope as Scope, Trial, TryPlaybookResponse,
};

const MINUTE: i64 = 60_000_000_000;
const HOUR: i64 = 60 * MINUTE;
/// What happened longer ago is not acted on: an agent that was away sends
/// what it kept, and by then the address may be somebody else's.
const LATE: i64 = HOUR;
/// How far back a trial looks, the most alerts it goes through and how many
/// of them it shows.
const PAST: i64 = 7 * 24 * HOUR;
const MAX_PAST: usize = 20_000;
const MAX_TRIALS: usize = 10;

/// An alert that opened, or that another host told of.
#[derive(Clone, Debug)]
pub struct Seen {
    pub alert: u64,
    /// Its rule, by its place among the rules.
    pub rule: u32,
    pub title: String,
    /// What it is about. Nothing if it is about many things.
    about: Vec<(String, String)>,
    pub host: String,
    /// When the latest event behind it happened.
    last: i64,
}

/// Why an alert is left alone.
#[derive(Clone, Debug, PartialEq)]
pub struct Left {
    pub why: String,
    /// Whether that is what its `keep` says, and nothing to look into.
    pub is_kept: bool,
}

impl Left {
    fn kept(what: impl std::fmt::Display) -> Left {
        Left {
            why: format!("it leaves {what} alone"),
            is_kept: true,
        }
    }
}

impl From<String> for Left {
    fn from(why: String) -> Left {
        Left {
            why,
            is_kept: false,
        }
    }
}

impl Seen {
    /// `a`, which is of rule `rule` and which `sender` told of.
    pub fn new(a: &Alert, rule: u32, sender: &str) -> Seen {
        let about = { a.about.iter() }.map(|f| (f.name.clone(), f.value.clone()));
        let mut seen = Seen {
            alert: a.id,
            rule,
            title: a.title.clone(),
            about: about.collect(),
            host: String::new(),
            last: a.last_unix_nanos,
        };
        seen.host = seen.of("host.name").unwrap_or(sender).to_owned();
        seen
    }

    fn of(&self, field: &str) -> Option<&str> {
        let found = self.about.iter().find(|(n, v)| n == field && !v.is_empty());
        found.map(|(_, v)| v.as_str())
    }

    pub fn is_late(&self, now: i64) -> bool {
        now.saturating_sub(self.last) > LATE
    }

    /// What `p` is done to: the address, the account, or nothing for the
    /// host itself. `is_here` says whether somebody who is signed in to the
    /// console comes from an address.
    ///
    /// # Errors
    /// If it is not to be done, with why not.
    pub fn target(&self, p: &Playbook, is_here: impl Fn(IpAddr) -> bool) -> Result<String, Left> {
        let Some(field) = field_of(p.kind) else {
            let kept = p.keep.iter().any(|k| k.eq_ignore_ascii_case(&self.host));
            return if kept {
                Err(Left::kept(&self.host))
            } else {
                Ok(String::new())
            };
        };
        let value = self.of(field).ok_or_else(|| {
            format!("the alert is about too many things to tell one {field} apart")
        })?;
        if p.kind != Kind::BlockAddress {
            return if p.keep.iter().any(|k| k.eq_ignore_ascii_case(value)) {
                Err(Left::kept(value))
            } else {
                Ok(value.to_owned())
            };
        }
        let address = value.parse::<IpAddr>();
        let address = address.map_err(|_| format!("{value:?} is no address"))?;
        let address = address.to_canonical();
        if is_special(address) {
            return Err(format!("{address} is no address that anybody comes from").into());
        }
        let kept = { p.keep.iter() }
            .filter_map(|k| cidr(k))
            .any(|(a, bits)| Network::new(a, bits).contains(address));
        if kept {
            return Err(Left::kept(address));
        }
        if is_here(address) {
            let why = format!("somebody who is signed in to the console comes from {address}");
            return Err(why.into());
        }
        Ok(address.to_string())
    }
}

/// Whether no other host has `a`, or too many do.
fn is_special(a: IpAddr) -> bool {
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || match a {
            IpAddr::V4(a) => a.is_broadcast() || a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        }
}

/// What `p` would have asked for about the alerts in `db` of the seven days
/// before `now`, if it had been on. `can` says whether a host, or any of them
/// if it is empty, lets the hub do it now.
///
/// # Errors
/// If the store cannot be read.
pub fn past(
    db: &Talus,
    p: &Playbook,
    now: i64,
    is_here: impl Fn(IpAddr) -> bool,
    can: impl Fn(&str) -> bool,
) -> talus::Result<TryPlaybookResponse> {
    let from = u64::try_from(now.saturating_sub(PAST)).unwrap_or(0);
    let alerts = severity_at_least(LEAST);
    let query = Query::range(from, u64::MAX).filter(&alerts).newest_first();
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    db.scan(&query, &mut db.scanner(), |row| {
        // The first version met is the newest.
        if p.rule_ids.iter().any(|r| r.as_bytes() == row.source)
            && let Ok(a) = Alert::decode(row.body)
            && seen.insert(a.id)
        {
            found.push(a);
        }
        found.len() < MAX_PAST
    })?;
    found.sort_by_key(|a| a.id);
    let mut res = TryPlaybookResponse {
        alerts: u32::try_from(found.len()).unwrap_or(u32::MAX),
        ..TryPlaybookResponse::default()
    };
    let mut latest: VecDeque<Trial> = VecDeque::new();
    // Until when something is in force, and when each of the last hour was.
    let mut stands: HashMap<(String, String), i64> = HashMap::new();
    let mut hour: VecDeque<i64> = VecDeque::new();
    for a in &found {
        let at = i64::try_from((a.id >> 20).saturating_mul(1_000_000)).unwrap_or(i64::MAX);
        while hour.front().is_some_and(|t| at.saturating_sub(*t) >= HOUR) {
            hour.pop_front();
        }
        let (mut ran, mut over) = (false, false);
        let mut hosts: Vec<String> = { a.senders.iter() }
            .map(|s| Seen::new(a, 0, s).host)
            .collect();
        hosts.dedup();
        if p.scope == Scope::EveryHost {
            hosts.truncate(1);
        }
        for h in hosts {
            let target = Seen::new(a, 0, &h).target(p, &is_here);
            let host = if p.scope == Scope::EveryHost {
                String::new()
            } else {
                h
            };
            let key = (host.clone(), target.clone().unwrap_or_default());
            if target.is_ok() && stands.get(&key).is_some_and(|until| at < *until) {
                continue;
            }
            let full = hour.len() >= usize::try_from(p.most_per_hour).unwrap_or(0) && !ran;
            let problem = match &target {
                Err(left) => left.why.clone(),
                Ok(_) if !can(&host) && host.is_empty() => "no host lets the hub do it".into(),
                Ok(_) if !can(&host) => format!("{host} does not let the hub do it"),
                Ok(_) if full => "it is over its limit for an hour".into(),
                Ok(_) => String::new(),
            };
            over |= full && target.is_ok() && can(&host);
            if problem.is_empty() {
                let until = at.saturating_add(i64::from(p.minutes) * MINUTE);
                stands.insert(key, until);
                ran = true;
            }
            if latest.len() >= MAX_TRIALS {
                latest.pop_front();
            }
            latest.push_back(Trial {
                alert_id: a.id,
                time_unix_nanos: at,
                target: target.unwrap_or_default(),
                host,
                problem,
            });
        }
        if ran {
            hour.push_back(at);
        }
        res.runs += u32::from(ran);
        res.over += u32::from(over);
    }
    res.trials = latest.into_iter().rev().collect();
    Ok(res)
}
