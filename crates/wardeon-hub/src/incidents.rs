// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Incidents: which alerts belong together.
//!
//! An attack raises several alerts, from several rules. Once one opens, the
//! hub looks for an incident it goes on with: one with the same address
//! within a day, or on the same host within an hour. One that goes on with
//! none waits here by itself, and is an incident once an alert of another
//! rule joins it. Only alerts about attacks take part, as their tags say.
//!
//! Whoever attacks decides what is in an alert, so a wrong guess must be
//! cheap: an incident hides no alert, and somebody can move alerts between
//! incidents. All incidents are in memory, in a table with a fixed ceiling.
//! In the store of alerts each row is a whole version of one.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock};

use kinetio_http::protobuf::Message;
use talus::{Query, Talus, WriteBatch, field, severity_at_least};
use wardeon_core::{audit, ecs};

use crate::alerts::work::{self, LEAST, Worked, number};
use crate::alerts::{self, Alerts, List, next_id, rank};
use crate::proto::wardeon::v1 as pb;
use pb::{AlertStatus, Verdict};

const HOUR: i64 = 3600 * 1_000_000_000;
/// How long after its latest alert an incident goes on with one from the
/// same address, and with one about the same host or account.
const SAME_ADDRESS: i64 = 24 * HOUR;
const SAME_HOST: i64 = HOUR;

/// The most in memory, alerts that wait by themselves included: at most about
/// 20 MiB, and 2 MiB with a handful of alerts in each.
const MAX_INCIDENTS: usize = 4096;
/// How many leave at once when there are more.
const MAKE_ROOM: usize = 64;
/// The most alerts in one, as many as can be worked on at once.
const MAX_ALERTS: usize = work::MAX_AT_ONCE;
const MAX_RULES: usize = 20;
const MAX_TAGS: usize = 40;
const MAX_INVOLVED: usize = 32;
/// The most alerts looked at again after a start.
const MAX_AGAIN: usize = 2048;

const ID: &str = "incident.id";

/// Accounts that every host has, so that one on two hosts says nothing.
const EVERYWHERE: &[&str] = &[
    "root",
    "admin",
    "administrator",
    "system",
    "local service",
    "network service",
    "anonymous logon",
    "www-data",
    "nginx",
    "apache",
    "nobody",
    "postgres",
    "mysql",
    "ubuntu",
    "debian",
    "ec2-user",
    "-",
];

struct Group {
    row: pb::Incident,
    /// What its alerts are about.
    about: About,
    /// Nothing goes on with it: all its alerts are closed, or somebody wants
    /// them in none.
    over: bool,
    /// There is a version of it in the store.
    stored: bool,
    /// It is not stored as it is now.
    unsaved: bool,
}

impl Group {
    /// Whether it is one to show, and not an alert by itself.
    fn shown(&self) -> bool {
        !self.row.apart && (self.row.by_hand || self.row.rules.len() > 1)
    }
}

/// Every incident, and the alerts that may become one.
#[derive(Default)]
pub struct Incidents {
    all: Vec<Group>,
    last_id: u64,
    /// The latest time of a change, so that no two are equal.
    last_updated: i64,
    /// Of this process only, so that nobody can name two values that are the
    /// same to it.
    hash: RandomState,
    rows: WriteBatch,
}

/// Why alerts were not moved.
#[derive(Debug)]
pub enum Unmoved {
    /// There is no such alert.
    Alert(u64),
    /// There is no such incident.
    Incident,
    /// It would be more than [`MAX_ALERTS`].
    Full,
    Store(talus::Error),
}

impl From<talus::Error> for Unmoved {
    fn from(e: talus::Error) -> Unmoved {
        Unmoved::Store(e)
    }
}

/// Where alerts are to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum To {
    Incident(u64),
    New,
    None,
}

/// Locks the incidents. A panic aborts the hub, so the lock is never left
/// poisoned outside a test.
pub fn lock(m: &Mutex<Incidents>) -> MutexGuard<'_, Incidents> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What alerts are about, as far as others can be about the same. Each is a
/// hash: a new alert is compared with every incident, and an attacker may
/// open many.
#[derive(Default)]
struct About {
    hosts: Vec<u64>,
    accounts: Vec<u64>,
    addresses: Vec<u64>,
    /// A bit for each of them: two without one in common share nothing, and
    /// that is told without looking further.
    bits: u64,
}

impl About {
    fn of(involves: &[pb::Field], hash: &RandomState) -> About {
        let mut p = About::default();
        for f in involves {
            let v = f.value.as_str();
            let to = match f.name.as_str() {
                ecs::HOST_NAME => &mut p.hosts,
                ecs::USER_NAME | audit::LOGIN_NAME
                    if !v.ends_with('$')
                        && !EVERYWHERE.iter().any(|e| e.eq_ignore_ascii_case(v)) =>
                {
                    &mut p.accounts
                }
                ecs::SOURCE_IP if says_who(v) => &mut p.addresses,
                // In the own network that is a server many others talk to.
                ecs::DESTINATION_IP if says_who(v) && !is_ours(v) => &mut p.addresses,
                _ => continue,
            };
            let v = hash.hash_one(v);
            to.push(v);
            p.bits |= 1 << (v % 64);
        }
        p
    }
}

fn says_who(address: &str) -> bool {
    let ip: Result<IpAddr, _> = address.parse();
    ip.is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

/// Whether an address is one of a network that is not on the internet.
fn is_ours(address: &str) -> bool {
    match address.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_link_local() || ip.is_multicast(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_multicast()
        }
        Err(_) => true,
    }
}

/// What `a` involves: the event that raised it, or what alerts said of
/// themselves before they told that.
fn involved(a: &pb::Alert) -> Vec<pb::Field> {
    let mut all = a.involves.clone();
    let known = [
        ecs::HOST_NAME,
        ecs::USER_NAME,
        ecs::SOURCE_IP,
        ecs::DESTINATION_IP,
    ];
    let about = a.about.iter().filter(|f| known.contains(&f.name.as_str()));
    for f in about.filter(|f| !f.value.is_empty()) {
        if !all.contains(f) {
            all.push(f.clone());
        }
    }
    if !all.iter().any(|f| f.name == ecs::HOST_NAME)
        && let Some(sender) = a.senders.first()
    {
        all.push(pb::Field {
            name: ecs::HOST_NAME.to_owned(),
            value: sender.clone(),
        });
    }
    all
}

/// Whether `a` is about an attack, and not about something to be mended.
fn is_attack(a: &pb::Alert) -> bool {
    a.tags.iter().any(|t| t.starts_with("attack."))
}

/// How well an alert about `new` goes on with `g` at `now`: the higher the
/// better, and `None` if it does not.
fn goes_on(g: &Group, new: &About, now: i64) -> Option<u8> {
    if g.about.bits & new.bits == 0 {
        return None;
    }
    let quiet = now.saturating_sub(g.row.updated_unix_nanos);
    let was = &g.about;
    let shares = |a: &[u64], b: &[u64]| a.iter().any(|v| b.contains(v));
    if quiet <= SAME_ADDRESS && shares(&new.addresses, &was.addresses) {
        return Some(3);
    }
    // Two addresses on one host may well be two attacks. A gateway sees
    // those of everybody.
    let apart = !new.addresses.is_empty() && !was.addresses.is_empty();
    if quiet > SAME_HOST || apart {
        return None;
    }
    if shares(&new.hosts, &was.hosts) {
        return Some(2);
    }
    shares(&new.accounts, &was.accounts).then_some(1)
}

/// Adds `a` to `row`.
fn add(row: &mut pb::Incident, a: &pb::Alert) {
    if row.alerts.is_empty() {
        row.first_unix_nanos = a.first_unix_nanos;
        row.last_unix_nanos = a.last_unix_nanos;
    }
    row.first_unix_nanos = row.first_unix_nanos.min(a.first_unix_nanos);
    row.last_unix_nanos = row.last_unix_nanos.max(a.last_unix_nanos);
    if row.alerts.is_empty() || rank(a.severity) > rank(row.severity) {
        row.severity = a.severity;
        row.title.clone_from(&a.title);
    }
    row.alerts.push(a.id);
    more(&mut row.rules, std::iter::once(&a.title), MAX_RULES);
    more(&mut row.tags, &a.tags, MAX_TAGS);
    more(&mut row.involves, &involved(a), MAX_INVOLVED);
}

/// Adds those of `new` that are not in `to`, up to `most`.
fn more<'a, T: Clone + PartialEq + 'a>(
    to: &mut Vec<T>,
    new: impl IntoIterator<Item = &'a T>,
    most: usize,
) {
    for n in new {
        if to.len() < most && !to.contains(n) {
            to.push(n.clone());
        }
    }
}

impl Incidents {
    /// Reads the incidents in `db`, and looks again at the alerts of the last
    /// day that are in none.
    ///
    /// # Errors
    /// If the store cannot be read.
    pub fn load(db: &Talus, worked: &Worked, now: i64) -> talus::Result<Incidents> {
        let mut all = Incidents::default();
        let mut seen = HashSet::new();
        let is = field(ID).exists();
        let query = Query::range(0, u64::MAX).filter(&is).newest_first();
        db.scan(&query, &mut db.scanner(), |row| {
            // The first version met is the newest.
            if let Some(id) = number(row.fields.get(ID))
                && seen.insert(id)
                && let Ok(row) = pb::Incident::decode(row.body)
            {
                all.last_id = all.last_id.max(id);
                all.last_updated = all.last_updated.max(row.updated_unix_nanos);
                if !row.alerts.is_empty() {
                    all.all.push(Group {
                        about: About::of(&row.involves, &all.hash),
                        row,
                        over: false,
                        stored: true,
                        unsaved: false,
                    });
                }
            }
            all.all.len() < MAX_INCIDENTS
        })?;
        let mut known: HashSet<u64> = all.all.iter().flat_map(|g| g.row.alerts.clone()).collect();
        let since = u64::try_from(now.saturating_sub(SAME_ADDRESS)).unwrap_or(0);
        let alerts = severity_at_least(LEAST);
        let query = Query::range(since, u64::MAX).filter(&alerts).newest_first();
        let mut again = Vec::new();
        db.scan(&query, &mut db.scanner(), |row| {
            if let Ok(a) = pb::Alert::decode(row.body)
                && known.insert(a.id)
            {
                again.push(a);
            }
            again.len() < MAX_AGAIN
        })?;
        again.sort_by_key(|a| a.id);
        all.settle(worked);
        for a in again.iter().filter(|a| !worked.is_closed(a.id)) {
            all.see(a);
        }
        Ok(all)
    }

    /// Takes note of an alert that opened, or that another host told of.
    pub fn see(&mut self, a: &pb::Alert) {
        if !is_attack(a) || self.place(a.id).is_some() {
            return;
        }
        let now = a.updated_unix_nanos;
        let involves = involved(a);
        let new = About::of(&involves, &self.hash);
        let best = self.all.iter().enumerate();
        let best = best
            .filter_map(|(i, g)| {
                let how = goes_on(g, &new, now)?;
                let open = !g.over && g.row.alerts.len() < MAX_ALERTS;
                open.then_some((how, rank(g.row.severity), g.row.updated_unix_nanos, i))
            })
            .max();
        let at = best.map_or_else(|| self.begin(now), |(.., i)| i);
        let time = self.time(now);
        if let Some(g) = self.all.get_mut(at) {
            add(&mut g.row, a);
            g.about = About::of(&g.row.involves, &self.hash);
            g.row.updated_unix_nanos = time;
            g.unsaved = g.stored || g.shown();
        }
    }

    /// The place of the incident that the alert `id` is in.
    fn place(&self, id: u64) -> Option<usize> {
        self.all.iter().position(|g| g.row.alerts.contains(&id))
    }

    /// A time for a change, after all others.
    fn time(&mut self, now: i64) -> i64 {
        self.last_updated = now.max(self.last_updated.saturating_add(1));
        self.last_updated
    }

    /// Adds an empty incident, in the place of old ones if there are too
    /// many: of an alert by itself before one that is shown.
    fn begin(&mut self, now: i64) -> usize {
        if self.all.len() >= MAX_INCIDENTS {
            // Several at once, so that a flood does not look for the oldest
            // for each of its alerts.
            let age = |g: &Group| (g.shown(), g.row.updated_unix_nanos);
            self.all.select_nth_unstable_by_key(MAKE_ROOM, age);
            self.all.drain(..MAKE_ROOM);
        }
        self.last_id = next_id(self.last_id, now, 1);
        self.all.push(Group {
            row: pb::Incident {
                id: self.last_id,
                ..pb::Incident::default()
            },
            about: About::default(),
            over: false,
            stored: false,
            unsaved: false,
        });
        self.all.len() - 1
    }

    /// Takes note of which alerts are closed.
    pub fn settle(&mut self, worked: &Worked) {
        for g in &mut self.all {
            g.over = g.row.apart || g.row.alerts.iter().all(|id| worked.is_closed(*id));
        }
    }

    /// Stores what is not stored as it is now.
    ///
    /// # Errors
    /// If that fails; the next call tries again.
    pub fn write(&mut self, db: &Talus) -> talus::Result<()> {
        if !self.all.iter().any(|g| g.unsaved) {
            return Ok(());
        }
        self.rows.clear();
        let mut body = Vec::new();
        for g in self.all.iter().filter(|g| g.unsaved) {
            body.clear();
            g.row.encode(&mut body);
            let time = u64::try_from(g.row.updated_unix_nanos).unwrap_or(0);
            // No severity, which an alert always has: that is how the two
            // are told apart.
            self.rows.push(time, b"incident", 0, &body)?;
            let id = i64::try_from(g.row.id).unwrap_or(i64::MAX);
            self.rows.field(ID, id)?;
        }
        db.write(&self.rows)?;
        for g in self.all.iter_mut().filter(|g| g.unsaved) {
            (g.stored, g.unsaved) = (true, false);
        }
        // One that lost its last alert was told to the store, and is gone.
        self.all.retain(|g| !g.row.alerts.is_empty());
        Ok(())
    }

    /// The incident called `id`, if it is one to show.
    pub fn get(&self, id: u64, worked: &Worked) -> Option<pb::Incident> {
        let mut shown = self.all.iter().filter(|g| g.shown());
        let g = shown.find(|g| g.row.id == id)?;
        Some(told(&g.row, worked))
    }

    /// The incident that the alert `id` is in, if that is one to show.
    pub fn of(&self, id: u64, worked: &Worked) -> Option<pb::Incident> {
        let g = self.all.get(self.place(id)?)?;
        g.shown().then(|| told(&g.row, worked))
    }

    /// Lists incidents, those that changed last first.
    pub fn list(&self, q: &List, worked: &Worked) -> pb::ListIncidentsResponse {
        let mut all: Vec<&pb::Incident> = self
            .all
            .iter()
            .filter(|g| g.shown())
            .map(|g| &g.row)
            .filter(|i| {
                rank(i.severity) >= rank(q.min_severity)
                    && (q.before == 0 || i.updated_unix_nanos < q.before)
                    && i.updated_unix_nanos >= q.after
            })
            .collect();
        all.sort_unstable_by_key(|i| std::cmp::Reverse(i.updated_unix_nanos));
        let has = |i: &pb::Incident| {
            let owned = |id: &u64| worked.of(*id).owner == q.show.owner;
            q.show.owner.is_empty() || i.alerts.iter().any(owned)
        };
        let fits = |i: &pb::Incident| {
            let status = i.work.as_ref().map(|w| w.status).unwrap_or_default();
            q.show.statuses.is_empty() || q.show.statuses.contains(&status)
        };
        let found = all.into_iter().filter(|i| has(i));
        let found = found.map(|i| told(i, worked)).filter(fits);
        let mut incidents: Vec<pb::Incident> = found.take(q.limit + 1).collect();
        let more = incidents.len() > q.limit;
        incidents.truncate(q.limit);
        let last = incidents.last().filter(|_| more);
        pb::ListIncidentsResponse {
            next_before_unix_nanos: last.map_or(0, |i| i.updated_unix_nanos),
            incidents,
        }
    }
}

/// `row` with where its alerts stand.
fn told(row: &pb::Incident, worked: &Worked) -> pb::Incident {
    let all: Vec<pb::Work> = row.alerts.iter().map(|id| worked.of(*id)).collect();
    let left = all.iter().filter(|w| w.status != AlertStatus::Closed);
    let left = u32::try_from(left.count()).unwrap_or(u32::MAX);
    let first = all.first().cloned().unwrap_or_default();
    let latest = all.iter().max_by_key(|w| w.changed_unix_nanos);
    let latest = latest.cloned().unwrap_or_default();
    let status = if left == 0 {
        AlertStatus::Closed
    } else if all.iter().all(|w| w.status == AlertStatus::New) {
        AlertStatus::New
    } else {
        AlertStatus::InProgress
    };
    // Of those that are not closed, or of all once they are.
    let open = |w: &&pb::Work| left == 0 || w.status != AlertStatus::Closed;
    let mut owners = all.iter().filter(open).map(|w| w.owner.as_str());
    let owner = owners.next().unwrap_or("");
    let owner = if owners.all(|o| o == owner) {
        owner
    } else {
        ""
    };
    let one = all.iter().all(|w| w.verdict == first.verdict);
    pb::Incident {
        work: Some(pb::Work {
            status,
            verdict: if one {
                first.verdict
            } else {
                Verdict::Unspecified
            },
            owner: owner.to_owned(),
            notes: all.iter().map(|w| w.notes).sum(),
            changed_by: latest.changed_by,
            changed_unix_nanos: latest.changed_unix_nanos,
        }),
        left,
        ..row.clone()
    }
}

/// Moves the alerts `ids`. Gives the incident they are in now, if that is
/// one.
///
/// # Errors
/// If something is not there or it would be too many, and then all is as it
/// was. If the store fails, it is stored with the next change.
pub fn change(
    incidents: &Mutex<Incidents>,
    worked: &RwLock<Worked>,
    open: &Mutex<Alerts>,
    db: &Talus,
    ids: &[u64],
    to: To,
    now: i64,
) -> Result<Option<pb::Incident>, Unmoved> {
    let moved: HashSet<u64> = ids.iter().copied().collect();
    // What is left behind is put together again from its alerts.
    let needed: Vec<u64> = {
        let all = lock(incidents);
        let from = all.all.iter().map(|g| &g.row.alerts);
        let from = from.filter(|a| a.iter().any(|id| moved.contains(id)));
        from.flatten().chain(ids).copied().collect()
    };
    let alerts: HashMap<u64, pb::Alert> = alerts::many(worked, open, db, &needed)?
        .into_iter()
        .map(|a| (a.id, a))
        .collect();
    if let Some(id) = ids.iter().find(|id| !alerts.contains_key(id)) {
        return Err(Unmoved::Alert(*id));
    }
    let worked = work::read(worked);
    let mut all = lock(incidents);
    let hash = all.hash.clone();
    let at = match to {
        To::Incident(id) => {
            let mut shown = all.all.iter();
            let at = shown.position(|g| g.shown() && g.row.id == id);
            let at = at.ok_or(Unmoved::Incident)?;
            let was = all.all.get(at).map(|g| &g.row.alerts);
            let new = moved
                .iter()
                .filter(|id| !was.is_some_and(|w| w.contains(id)));
            if was.map_or(0, Vec::len) + new.count() > MAX_ALERTS {
                return Err(Unmoved::Full);
            }
            at
        }
        To::New | To::None => all.begin(now),
    };
    // One after another, or a page of the list could end between two.
    let mut time = all.time(now);
    for (i, g) in all.all.iter_mut().enumerate() {
        if i == at || !g.row.alerts.iter().any(|id| moved.contains(id)) {
            continue;
        }
        let mut row = pb::Incident {
            id: g.row.id,
            by_hand: g.row.by_hand,
            apart: g.row.apart,
            updated_unix_nanos: time,
            ..pb::Incident::default()
        };
        for id in g.row.alerts.iter().filter(|id| !moved.contains(id)) {
            match alerts.get(id) {
                Some(a) => add(&mut row, a),
                // It opened since, or is stored no more.
                None => row.alerts.push(*id),
            }
        }
        g.about = About::of(&row.involves, &hash);
        g.row = row;
        g.unsaved = g.stored;
        time += 1;
    }
    if let Some(g) = all.all.get_mut(at) {
        for id in ids {
            if let Some(a) = alerts.get(id)
                && !g.row.alerts.contains(id)
            {
                add(&mut g.row, a);
            }
        }
        g.about = About::of(&g.row.involves, &hash);
        g.row.by_hand = true;
        g.row.apart = to == To::None;
        g.row.updated_unix_nanos = time;
        g.unsaved = true;
    }
    all.last_updated = time;
    all.settle(&worked);
    let result = all.all.get(at).filter(|g| g.shown());
    let result = result.map(|g| told(&g.row, &worked));
    all.write(db)?;
    drop(all);
    drop(worked);
    // Somebody was told that it is done.
    if let Err(e) = db.sync() {
        eprintln!("wardeon-hub: where alerts were moved to may not survive a power cut: {e}");
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
