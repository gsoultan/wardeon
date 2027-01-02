// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What people did about alerts: who has one, where they are with it, and
//! what they wrote down.
//!
//! Each thing somebody does is a row of its own in the store of alerts, next
//! to the versions of the alert and as long as they are kept. Where every
//! alert stands is in memory as well, in a table with a fixed ceiling, so
//! the list of alerts can be narrowed by it without a look at the store.
//!
//! Whoever locks both takes the table before the open alerts. The thread
//! that takes events only ever needs the second, and never waits for a
//! person's list.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard};

use kinetio_http::protobuf::Message;
use talus::{Query, Talus, Value, field};

use super::{Alerts, ID, Versions, lock, opened_at, rank};
use crate::proto::wardeon::v1 as pb;
use pb::{AlertStatus, Verdict};

/// The longest note.
pub const MAX_NOTE_BYTES: usize = 4096;
/// The most alerts changed at once.
pub const MAX_AT_ONCE: usize = 200;
/// The latest entries of an alert that are shown.
const MAX_HISTORY: u64 = 200;
/// The most alerts whose state is kept in memory, about 10 MiB of them.
const MAX_WORKED: usize = 128 * 1024;
/// The most different names in it, those of accounts since removed included.
const MAX_NAMES: usize = 1024;

const WORK: &str = "work.alert";

/// Where an alert stands.
#[derive(Clone, Copy)]
struct Stands {
    changed: i64,
    notes: u16,
    /// Places in the names.
    owner: u16,
    by: u16,
    status: AlertStatus,
    verdict: Verdict,
}

/// Where every alert stands that somebody did something about.
pub struct Worked {
    alerts: BTreeMap<u64, Stands>,
    /// The first is the empty one.
    names: Vec<String>,
    /// The latest time of a change, so that no two are equal.
    last: i64,
    /// The highest alert that was dropped for want of room. It and those
    /// before it count as closed.
    dropped: u64,
}

impl Default for Worked {
    fn default() -> Worked {
        Worked {
            alerts: BTreeMap::new(),
            names: vec![String::new()],
            last: 0,
            dropped: 0,
        }
    }
}

/// Which alerts somebody wants to see.
#[derive(Clone, Debug, Default)]
pub struct Show {
    /// Those with one of these; all when there is none.
    pub statuses: Vec<AlertStatus>,
    /// Those this account has; all when empty.
    pub owner: String,
}

/// What somebody wants done about alerts.
pub struct Ask<'a> {
    pub ids: &'a [u64],
    /// [`AlertStatus::Unspecified`] to leave it.
    pub status: AlertStatus,
    pub verdict: Verdict,
    /// `None` to leave it.
    pub owner: Option<&'a str>,
    pub note: &'a str,
    /// Who asks.
    pub by: &'a str,
    pub now: i64,
}

/// Why nothing was done.
#[derive(Debug)]
pub enum Undone {
    /// There is no such alert.
    Missing(u64),
    /// There are names of too many people.
    Names,
    Store(talus::Error),
}

impl From<talus::Error> for Undone {
    fn from(e: talus::Error) -> Undone {
        Undone::Store(e)
    }
}

impl Worked {
    /// Reads where the alerts in `db` stand.
    ///
    /// # Errors
    /// If the store cannot be read.
    pub fn load(db: &Talus) -> talus::Result<Worked> {
        let mut all = Worked::default();
        let is = field(WORK).exists();
        let query = Query::range(0, u64::MAX).filter(&is);
        db.scan(&query, &mut db.scanner(), |row| {
            if let Some(id) = number(row.fields.get(WORK))
                && let Ok(e) = pb::WorkEntry::decode(row.body)
            {
                all.took(id, &e);
            }
            true
        })?;
        Ok(all)
    }

    /// The place of `name` among the names.
    fn place(&mut self, name: &str) -> Option<u16> {
        let at = self.names.iter().position(|n| n == name);
        let at = at.or_else(|| {
            (self.names.len() < MAX_NAMES).then(|| {
                self.names.push(name.to_owned());
                self.names.len() - 1
            })
        })?;
        u16::try_from(at).ok()
    }

    /// Takes note of an entry about the alert `id`.
    fn took(&mut self, id: u64, e: &pb::WorkEntry) {
        let owner = self.place(&e.owner).unwrap_or(0);
        let by = self.place(&e.by).unwrap_or(0);
        self.last = self.last.max(e.time_unix_nanos);
        let notes = self.alerts.get(&id).map_or(0, |s| s.notes);
        let stands = Stands {
            changed: e.time_unix_nanos,
            notes: notes.saturating_add(u16::from(!e.note.is_empty())),
            owner,
            by,
            status: e.status,
            verdict: e.verdict,
        };
        self.alerts.insert(id, stands);
        if self.alerts.len() > MAX_WORKED
            && let Some((oldest, _)) = self.alerts.pop_first()
        {
            self.dropped = self.dropped.max(oldest);
        }
    }

    fn name(&self, place: u16) -> &str {
        self.names.get(usize::from(place)).map_or("", |n| n)
    }

    fn status(&self, id: u64) -> AlertStatus {
        match self.alerts.get(&id) {
            Some(s) => s.status,
            None if id <= self.dropped => AlertStatus::Closed,
            None => AlertStatus::New,
        }
    }

    /// Whether the alert `id` is closed.
    pub fn is_closed(&self, id: u64) -> bool {
        self.status(id) == AlertStatus::Closed
    }

    /// Whether `show` is about the alert `id`.
    pub fn fits(&self, show: &Show, id: u64) -> bool {
        let owner = || self.alerts.get(&id).map_or("", |s| self.name(s.owner));
        (show.statuses.is_empty() || show.statuses.contains(&self.status(id)))
            && (show.owner.is_empty() || show.owner == owner())
    }

    /// Where the alert `id` stands.
    pub fn of(&self, id: u64) -> pb::Work {
        let Some(s) = self.alerts.get(&id) else {
            return pb::Work {
                status: self.status(id),
                ..pb::Work::default()
            };
        };
        pb::Work {
            status: s.status,
            verdict: s.verdict,
            owner: self.name(s.owner).to_owned(),
            notes: u32::from(s.notes),
            changed_by: self.name(s.by).to_owned(),
            changed_unix_nanos: s.changed,
        }
    }

    /// What comes of `ask` for the alert `id`. `None` if it stands like that
    /// already and there is nothing to write down.
    fn entry(&self, id: u64, ask: &Ask<'_>, time: i64) -> Option<pb::WorkEntry> {
        let was = self.of(id);
        let owner = ask.owner.unwrap_or(&was.owner);
        // Whoever gets an alert nobody had is on it.
        let taken = was.status == AlertStatus::New && ask.owner.is_some_and(|o| !o.is_empty());
        let status = match ask.status {
            AlertStatus::Unspecified if taken => AlertStatus::InProgress,
            AlertStatus::Unspecified => was.status,
            asked => asked,
        };
        let owner = match status {
            // That is what it means.
            AlertStatus::New => "",
            // Whoever begins is on it, unless they say that nobody is, and
            // whoever closes one that nobody had looked after it.
            AlertStatus::InProgress | AlertStatus::Closed
                if owner.is_empty() && ask.owner.is_none() && ask.status == status =>
            {
                ask.by
            }
            _ => owner,
        };
        let verdict = match status {
            AlertStatus::Closed if ask.status == status => ask.verdict,
            AlertStatus::Closed => was.verdict,
            _ => Verdict::Unspecified,
        };
        let same = (was.status, was.verdict, was.owner.as_str()) == (status, verdict, owner);
        (!same || !ask.note.is_empty()).then(|| pb::WorkEntry {
            time_unix_nanos: time,
            by: ask.by.to_owned(),
            status,
            verdict,
            owner: owner.to_owned(),
            note: ask.note.to_owned(),
        })
    }
}

/// Locks the table to read it. A panic aborts the hub, so the lock is never
/// left poisoned outside a test.
pub fn read(m: &RwLock<Worked>) -> RwLockReadGuard<'_, Worked> {
    m.read().unwrap_or_else(PoisonError::into_inner)
}

/// An alert's number in a row.
pub fn number(v: Option<Value<'_>>) -> Option<u64> {
    match v {
        Some(Value::Int(n)) => u64::try_from(n).ok(),
        _ => None,
    }
}

/// Does what is asked, for all the alerts or for none. An open alert that is
/// closed is open no more. Gives where they stand now.
///
/// # Errors
/// If one of them is not there, or the store fails.
pub fn change(
    worked: &RwLock<Worked>,
    open: &Mutex<Alerts>,
    db: &Talus,
    ask: &Ask<'_>,
) -> Result<Vec<pb::Work>, Undone> {
    there(worked, open, db, ask.ids)?;
    let mut worked = worked.write().unwrap_or_else(PoisonError::into_inner);
    for name in [ask.by, ask.owner.unwrap_or("")] {
        worked.place(name).ok_or(Undone::Names)?;
    }
    let time = ask.now.max(worked.last.saturating_add(1));
    let mut seen = HashSet::new();
    let ids = ask.ids.iter().filter(|id| seen.insert(**id));
    let entries: Vec<(u64, pb::WorkEntry)> = ids
        .filter_map(|id| Some((*id, worked.entry(*id, ask, time)?)))
        .collect();
    let mut rows = Versions::default();
    for (id, e) in &entries {
        rows.entry(*id, e)?;
    }
    let closed = |(id, e): &(u64, pb::WorkEntry)| (e.status == AlertStatus::Closed).then_some(*id);
    let closed: HashSet<u64> = entries.iter().filter_map(closed).collect();
    if closed.is_empty() {
        rows.write(db)?;
    } else {
        // What was counted last has to be stored before it is forgotten, and
        // nothing may be counted in between.
        let mut open = lock(open);
        open.as_they_are(&closed, &mut rows)?;
        rows.write(db)?;
        open.forget(&closed);
    }
    for (id, e) in &entries {
        worked.took(*id, e);
    }
    let all = ask.ids.iter().map(|id| worked.of(*id)).collect();
    drop(worked);
    // Somebody was told that it is done.
    if let Err(e) = db.sync() {
        eprintln!("wardeon-hub: what was done about alerts may not survive a power cut: {e}");
    }
    Ok(all)
}

/// Whether each of `ids` is an alert.
fn there(
    worked: &RwLock<Worked>,
    open: &Mutex<Alerts>,
    db: &Talus,
    ids: &[u64],
) -> Result<(), Undone> {
    let mut left: HashSet<u64> = ids.iter().copied().collect();
    {
        let worked = read(worked);
        left.retain(|id| !worked.alerts.contains_key(id));
    }
    {
        let open = lock(open);
        left.retain(|id| open.get(*id).is_none());
    }
    let Some(first) = left.iter().min() else {
        return Ok(());
    };
    let of = |id: &u64| i64::try_from(*id).unwrap_or(i64::MAX);
    let is = field(ID).is_in(left.iter().map(of));
    let query = Query::range(opened_at(*first), u64::MAX)
        .filter(&is)
        .newest_first();
    db.scan(&query, &mut db.scanner(), |row| {
        if let Some(id) = number(row.fields.get(ID)) {
            left.remove(&id);
        }
        !left.is_empty()
    })?;
    left.iter()
        .min()
        .map_or(Ok(()), |id| Err(Undone::Missing(*id)))
}

/// What was done about the alert `id`, oldest first.
///
/// # Errors
/// If the store cannot be read.
pub fn history(db: &Talus, id: u64) -> talus::Result<Vec<pb::WorkEntry>> {
    let is = field(WORK).eq(i64::try_from(id).unwrap_or(i64::MAX));
    let query = Query::range(opened_at(id), u64::MAX)
        .filter(&is)
        .newest_first()
        .limit(MAX_HISTORY);
    let mut all = Vec::new();
    db.scan(&query, &mut db.scanner(), |row| {
        all.extend(pb::WorkEntry::decode(row.body));
        true
    })?;
    all.reverse();
    Ok(all)
}

/// The most entries of [`history_of`].
const MAX_TOGETHER: usize = 500;

/// What was done about the alerts `ids`, oldest first. What somebody did
/// about several at once is one thing.
///
/// # Errors
/// If the store cannot be read.
pub fn history_of(db: &Talus, ids: &[u64]) -> talus::Result<Vec<pb::IncidentEntry>> {
    let Some(first) = ids.iter().min() else {
        return Ok(Vec::new());
    };
    let of = |id: &u64| i64::try_from(*id).unwrap_or(i64::MAX);
    let is = field(WORK).is_in(ids.iter().map(of));
    let query = Query::range(opened_at(*first), u64::MAX);
    let query = query.filter(&is).newest_first();
    let mut all: Vec<pb::IncidentEntry> = Vec::new();
    db.scan(&query, &mut db.scanner(), |row| {
        if let Some(id) = number(row.fields.get(WORK))
            && let Ok(e) = pb::WorkEntry::decode(row.body)
        {
            // No two changes have the same time, and all of one have.
            let same = |l: &pb::IncidentEntry| {
                let was = l.entry.as_ref();
                was.is_some_and(|w| w.time_unix_nanos == e.time_unix_nanos)
            };
            if let Some(l) = all.last_mut().filter(|l| same(l)) {
                l.alerts.push(id);
            } else if all.len() == MAX_TOGETHER {
                return false;
            } else {
                all.push(pb::IncidentEntry {
                    entry: Some(e),
                    alerts: vec![id],
                });
            }
        }
        true
    })?;
    all.reverse();
    Ok(all)
}

impl Versions {
    /// Adds what was done about the alert `id`. It has no severity, which an
    /// alert always has: that is how the two are told apart.
    fn entry(&mut self, id: u64, e: &pb::WorkEntry) -> talus::Result<()> {
        self.encoded.clear();
        e.encode(&mut self.encoded);
        self.rows.push(
            u64::try_from(e.time_unix_nanos).unwrap_or(0),
            b"work",
            0,
            &self.encoded,
        )?;
        self.rows.field(WORK, i64::try_from(id).unwrap_or(i64::MAX))
    }
}

impl Alerts {
    /// Appends to `versions` those of `ids` that are open.
    fn as_they_are(&self, ids: &HashSet<u64>, versions: &mut Versions) -> talus::Result<()> {
        let open = self.open.values().filter(|o| ids.contains(&o.alert.id));
        for o in open {
            if o.saved != o.alert.count {
                versions.push(&o.alert)?;
            }
        }
        Ok(())
    }

    /// Takes those of `ids` that are open out of the table.
    fn forget(&mut self, ids: &HashSet<u64>) {
        let per_rule = &mut self.per_rule;
        self.open.retain(|_, o| {
            let stays = !ids.contains(&o.alert.id);
            if !stays && let Some(n) = per_rule.get_mut(o.rule as usize) {
                *n = n.saturating_sub(1);
            }
            stays
        });
    }
}

/// The least an alert can have as its severity in a row.
pub const LEAST: u8 = 1;

/// The severity below which nothing is asked for, as it is in a row.
pub fn least(min: pb::Severity) -> u8 {
    u8::try_from(rank(min)).unwrap_or(0).max(LEAST)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::tests::{MIN, NOW, World};
    use super::super::{List, Pick, Raise, since};
    use super::*;
    use AlertStatus::{Closed, InProgress, New};
    use Verdict::{Expected, FalseAlarm, Handled};
    use wardeon_core::{Event, Limits};
    use wardeon_detect::correlate::EventRef;
    use wardeon_detect::engine::Scratch;
    use wardeon_detect::ruleset::Match;

    /// Something asked of `ids` by gembit, to be changed by the test.
    fn ask(ids: &[u64]) -> Ask<'_> {
        Ask {
            ids,
            status: AlertStatus::Unspecified,
            verdict: Verdict::Unspecified,
            owner: None,
            note: "",
            by: "gembit",
            now: NOW + MIN,
        }
    }

    impl World {
        fn work(&self, ask: &Ask<'_>) -> Result<Vec<pb::Work>, Undone> {
            change(&self.worked, &self.open, &self.db, ask)
        }

        /// The ids of the alerts that `statuses` and `owner` narrow the list
        /// to.
        fn shown(&self, statuses: &[AlertStatus], owner: &str) -> Vec<u64> {
            let q = List {
                limit: 100_000,
                min_severity: pb::Severity::Unspecified,
                before: 0,
                after: 0,
                show: Show {
                    statuses: statuses.to_vec(),
                    owner: owner.to_owned(),
                },
                technique: String::new(),
            };
            let all = self.list_of(&q).alerts;
            all.iter().map(|a| a.id).collect()
        }
    }

    fn stands(w: &pb::Work) -> (AlertStatus, Verdict, &str) {
        (w.status, w.verdict, &w.owner)
    }

    #[test]
    fn an_alert_is_taken_up_handed_over_closed_and_put_back() {
        const NONE: Verdict = Verdict::Unspecified;
        let mut w = World::new();
        w.event("failed", "a", NOW);
        let id = [w.list(1, 0).alerts[0].id];
        assert_eq!(
            stands(&w.get(id[0]).unwrap().work.unwrap()),
            (New, NONE, "")
        );
        let mut want = Vec::new();
        for (status, verdict, owner, note, stood) in [
            // A note alone changes nothing.
            (AlertStatus::Unspecified, NONE, None, "hm", (New, NONE, "")),
            // Whoever begins is on it.
            (InProgress, NONE, None, "", (InProgress, NONE, "gembit")),
            (
                AlertStatus::Unspecified,
                NONE,
                Some("eve"),
                "",
                (InProgress, NONE, "eve"),
            ),
            (Closed, Expected, None, "a test", (Closed, Expected, "eve")),
            (
                AlertStatus::Unspecified,
                NONE,
                None,
                "more",
                (Closed, Expected, "eve"),
            ),
            (Closed, FalseAlarm, None, "", (Closed, FalseAlarm, "eve")),
            (InProgress, NONE, None, "", (InProgress, NONE, "eve")),
            (
                AlertStatus::Unspecified,
                NONE,
                Some(""),
                "",
                (InProgress, NONE, ""),
            ),
            // Whoever closes one nobody has looked after it.
            (Closed, Expected, None, "", (Closed, Expected, "gembit")),
            // New means that nobody has it, whatever else is asked.
            (New, NONE, Some("eve"), "", (New, NONE, "")),
            (
                AlertStatus::Unspecified,
                NONE,
                Some("eve"),
                "",
                (InProgress, NONE, "eve"),
            ),
        ] {
            let asked = Ask {
                status,
                verdict,
                owner,
                note,
                ..ask(&id)
            };
            let now = w.work(&asked).unwrap();
            assert_eq!(stands(&now[0]), stood, "after {status:?} {owner:?}");
            assert_eq!(now[0].changed_by, "gembit");
            want.push((stood.0, stood.1, stood.2.to_owned(), note.to_owned()));
        }
        // The same again is no news.
        let again = Ask {
            owner: Some("eve"),
            ..ask(&id)
        };
        let rows = w.rows();
        w.work(&again).unwrap();
        assert_eq!(w.rows(), rows);

        // To a hub before this one, which an update may go back to, none of
        // them is an alert.
        for e in history(&w.db, id[0]).unwrap() {
            let mut row = Vec::new();
            e.encode(&mut row);
            assert!(pb::Alert::decode(&row).is_err(), "{e:?}");
        }

        // After a restart all of it is there.
        for _ in 0..2 {
            let all = history(&w.db, id[0]).unwrap();
            let told = all
                .iter()
                .map(|e| (e.status, e.verdict, e.owner.clone(), e.note.clone()));
            assert_eq!(told.collect::<Vec<_>>(), want);
            assert!(all.iter().all(|e| e.by == "gembit"));
            assert!(all.is_sorted_by(|a, b| a.time_unix_nanos < b.time_unix_nanos));
            let work = w.get(id[0]).unwrap().work.unwrap();
            assert_eq!(stands(&work), (InProgress, NONE, "eve"));
            assert_eq!(work.notes, 3);
            let last = all.last().unwrap().time_unix_nanos;
            assert_eq!(work.changed_unix_nanos, last);
            assert_eq!(w.list(5, 0).alerts[0].work, Some(work));
            w.restart(NOW + 2 * MIN);
        }
    }

    #[test]
    fn what_follows_after_an_alert_was_closed_raises_another() {
        let mut w = World::new();
        for i in 0..3 {
            w.event("failed", "a", NOW + i);
        }
        w.event("failed", "b", NOW + 5);
        let found = w.shown(&[], "");
        assert_eq!(found.len(), 2);
        let (b, a) = (found[0], found[1]);
        let close = Ask {
            status: Closed,
            verdict: Handled,
            ..ask(&[])
        };
        w.work(&Ask { ids: &[a], ..close }).unwrap();
        assert_eq!(lock(&w.open).len(), 1, "b is open still");
        w.event("failed", "a", NOW + MIN);
        let all = w.list(9, 0).alerts;
        let counts: Vec<_> = all.iter().map(|a| a.count).collect();
        // 3 was not stored before: the last version was that of 2.
        assert_eq!(counts, [1, 1, 3]);
        assert_eq!((all[1].id, all[2].id), (b, a));
        assert_eq!(all[0].work.as_ref().unwrap().status, New);

        // Nor does a restart open it again.
        let new = all[0].id;
        let close = Ask {
            status: Closed,
            verdict: Handled,
            ..ask(&[])
        };
        w.work(&Ask {
            ids: &[new],
            ..close
        })
        .unwrap();
        w.restart(NOW + 2 * MIN);
        assert_eq!(lock(&w.open).len(), 1);
        w.event("failed", "a", NOW + 2 * MIN);
        assert_eq!(w.list(9, 0).alerts[0].count, 1);
        assert_eq!(w.shown(&[New], "").len(), 2);

        // What people did is no alert, and nobody is told of it as one.
        let any = pb::Severity::Info;
        let news = since(&w.db, 0, any, NOW + 3 * MIN, Pick::First(9)).unwrap();
        assert_eq!((news.total, news.alerts.len()), (4, 4));
    }

    #[test]
    fn the_list_is_narrowed_by_status_and_owner_across_pages() {
        let mut w = World::new();
        for i in 0..40 {
            w.event("failed", &format!("{i}"), NOW + i);
            if i == 19 {
                // So that half of them are in the store alone.
                w.close(NOW + 11 * MIN);
            }
        }
        let all: Vec<u64> = w.list(100, 0).alerts.iter().map(|a| a.id).collect();
        let of = |n: usize| all.iter().skip(n).step_by(4).copied().collect::<Vec<_>>();
        let (closed, mine, eves) = (of(0), of(1), of(2));
        let close = Ask {
            status: Closed,
            verdict: FalseAlarm,
            ..ask(&closed)
        };
        w.work(&close).unwrap();
        let take = Ask {
            status: InProgress,
            ..ask(&mine)
        };
        w.work(&take).unwrap();
        let hand = Ask {
            owner: Some("eve"),
            ..ask(&eves)
        };
        w.work(&hand).unwrap();
        assert_eq!(w.shown(&[Closed], ""), closed);
        assert_eq!(w.shown(&[InProgress], "gembit"), mine);
        // Nobody had those that were closed, so they are of whoever did it.
        let gembits = all
            .iter()
            .filter(|a| closed.contains(a) || mine.contains(a));
        assert_eq!(w.shown(&[], "gembit"), gembits.copied().collect::<Vec<_>>());
        assert_eq!(w.shown(&[InProgress], "eve"), eves);
        assert_eq!(w.shown(&[Closed], "eve"), []);
        assert_eq!(w.shown(&[New], ""), of(3));
        assert_eq!(w.shown(&[New, InProgress], "").len(), 30);
        let (mut ids, mut before) = (Vec::new(), 0);
        loop {
            let q = List {
                limit: 7,
                min_severity: pb::Severity::Medium,
                before,
                after: 0,
                show: Show {
                    statuses: vec![New, InProgress],
                    owner: String::new(),
                },
                technique: String::new(),
            };
            let page = w.list_of(&q);
            ids.extend(page.alerts.iter().map(|a| a.id));
            before = page.next_before_unix_nanos;
            if before == 0 {
                break;
            }
        }
        assert_eq!(ids, w.shown(&[New, InProgress], ""));
    }

    #[test]
    fn all_is_done_or_nothing() {
        let mut w = World::new();
        w.event("failed", "a", NOW);
        w.close(NOW + 11 * MIN);
        w.event("failed", "b", NOW + 12 * MIN);
        let mut ids = w.shown(&[], "");
        ids.push(77);
        let close = |ids: &[u64]| {
            let close = Ask {
                status: Closed,
                verdict: Handled,
                ..ask(ids)
            };
            w.work(&close)
        };
        assert!(matches!(close(&ids), Err(Undone::Missing(77))));
        assert_eq!(w.shown(&[New], "").len(), 2);
        assert_eq!(lock(&w.open).len(), 1);
        // Twice the same is once.
        ids[2] = ids[0];
        assert_eq!(close(&ids).unwrap().len(), 3);
        assert_eq!(history(&w.db, ids[0]).unwrap().len(), 1);
    }

    #[test]
    fn no_event_is_lost_or_counted_twice_while_alerts_are_closed() {
        const EVENTS: u64 = 20_000;
        let w = World::new();
        let done = std::sync::atomic::AtomicBool::new(false);
        let relaxed = std::sync::atomic::Ordering::Relaxed;
        let closed = std::thread::scope(|s| {
            // As the thread that takes events does it.
            s.spawn(|| {
                let (mut scratch, mut versions) = (Scratch::new(), Versions::default());
                let mut e = Event::new(NOW, "sshd", Limits::DEFAULT);
                e.set_message("failed");
                let rule = w.rules.matches(&e, &mut scratch)[0];
                for id in 1..=EVENTS {
                    let now = NOW + i64::try_from(id).unwrap();
                    let behind = [EventRef { time: now, id }];
                    let (rules, event) = (&w.rules, &e);
                    let m = Match {
                        rule,
                        count: 1,
                        behind: &behind,
                    };
                    let at = Raise {
                        rules,
                        event,
                        sender: "web-1",
                        now,
                    };
                    let mut open = lock(&w.open);
                    open.raise(&at, &m, &mut scratch, &mut versions).unwrap();
                    drop(open);
                    versions.write(&w.db).unwrap();
                }
                done.store(true, relaxed);
            });
            let mut closed = 0;
            while !done.load(relaxed) {
                let ids = w.shown(&[New], "");
                if !ids.is_empty() {
                    let close = Ask {
                        status: Closed,
                        verdict: Handled,
                        ..ask(&ids)
                    };
                    w.work(&close).unwrap();
                    closed += ids.len();
                }
            }
            closed
        });
        assert!(closed > 3, "{closed} closed while events came");
        let mut w = w;
        w.restart(NOW + MIN);
        let mut ids = w.shown(&[], "");
        ids.sort_unstable();
        let counts = ids.iter().map(|id| w.get(*id).unwrap().count);
        assert_eq!(counts.sum::<u64>(), EVENTS, "in {} alerts", ids.len());
    }

    #[test]
    fn the_table_has_a_ceiling_and_what_is_past_it_is_closed() {
        let mut w = Worked::default();
        let e = pb::WorkEntry {
            status: InProgress,
            owner: "eve".into(),
            ..pb::WorkEntry::default()
        };
        let first = 1_000;
        for id in 0..MAX_WORKED as u64 + 2 {
            w.took(first + id, &e);
        }
        assert_eq!(w.alerts.len(), MAX_WORKED);
        assert_eq!(w.of(first + 2).owner, "eve");
        for old in [first - 1, first + 1] {
            assert!(w.is_closed(old), "{old}");
        }
        assert_eq!(w.of(u64::MAX).status, New);
        for n in 0..2 * MAX_NAMES {
            let e = pb::WorkEntry {
                owner: format!("{n}"),
                ..e.clone()
            };
            w.took(u64::MAX, &e);
        }
        assert_eq!(w.names.len(), MAX_NAMES);
        assert_eq!(w.of(u64::MAX).owner, "");
    }
}
