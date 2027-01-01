// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that gets the lists and compares the hosts, one thing after
//! another, and on a thread that may wait.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use super::found::Found;
use super::lists::{Problem, Source};
use super::look::{Look, Looking};
use super::{Seen, Vulnerabilities};
use crate::ingest::Ingest;
use crate::{secret, state};

/// How often newer lists are looked for, and how soon if there were none.
const EVERY: Duration = Duration::from_secs(24 * 3600);
const AGAIN: Duration = Duration::from_secs(3600);
/// How soon after the start: some minutes, not the same for every hub.
const SOON: Duration = Duration::from_secs(120);
const SPREAD_SECS: u64 = 600;
/// How long after it could not get them it tries again because a host needs
/// one that is not here.
const LEAST: Duration = Duration::from_secs(600);
/// How long to wait after what was found could not be stored.
const LATER: Duration = Duration::from_secs(60);

/// The task.
pub struct Keeper {
    all: Arc<Vulnerabilities>,
    woken: mpsc::Receiver<()>,
    ingest: Ingest,
    /// When it looks for newer lists by itself.
    next: Option<Instant>,
    /// When it could not get them last, if not since.
    failed: Option<Instant>,
    /// Whether a host needs a list that is not here.
    away: bool,
    /// What was told last of a list that is none.
    alarmed: Option<String>,
}

impl Keeper {
    pub fn new(all: Arc<Vulnerabilities>, woken: mpsc::Receiver<()>, ingest: Ingest) -> Keeper {
        Keeper {
            all,
            woken,
            ingest,
            next: None,
            failed: None,
            away: false,
            alarmed: None,
        }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        if !self.all.is_on() {
            return;
        }
        self.take_stock().await;
        if self.all.blind().is_none() {
            let wait = match self.all.from {
                Source::Folder(_) => Duration::ZERO,
                Source::Web(_) | Source::Off => first(),
            };
            self.next = Some(Instant::now() + wait);
        }
        loop {
            let late = self.compare().await;
            let later = late.then(|| Instant::now() + LATER);
            let until = match (later, self.next) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if !self.wait(until).await {
                return;
            }
            let asked = {
                let mut live = self.all.live();
                std::mem::take(&mut live.asked)
            };
            if asked || self.next.is_some_and(|n| n <= Instant::now()) {
                self.check().await;
            }
        }
    }

    /// Waits until `until` or until somebody wakes it. Says whether the hub
    /// goes on.
    async fn wait(&mut self, until: Option<Instant>) -> bool {
        let Some(until) = until else {
            return self.woken.recv().await.is_some();
        };
        let left = until.saturating_duration_since(Instant::now());
        kinetio::time::timeout(left, self.woken.recv())
            .await
            .map_or(true, |woken| woken.is_some())
    }

    async fn take_stock(&self) {
        let all = Arc::clone(&self.all);
        if let Err(e) = kinetio::spawn_blocking(move || all.take_stock()).await {
            self.trouble(&e);
        }
    }

    fn trouble(&self, e: &io::Error) {
        let why = format!("cannot read what is known of the hosts: {e}");
        eprintln!("wardeon-hub: {why}");
        self.all.live().problem = why;
    }

    /// Gets newer lists, if there are any.
    async fn check(&mut self) {
        self.all.live().checking = true;
        let all = Arc::clone(&self.all);
        let got = kinetio::spawn_blocking(move || {
            let needed = all.needed().map_err(|e| Problem::Away(e.to_string()))?;
            all.folder.refresh(&all.from, &all.keys, &needed)
        });
        let got = got.await;
        let now = Instant::now();
        let wait = if got.is_ok() { EVERY } else { AGAIN };
        self.next = Some(now + wait);
        self.failed = got.is_err().then_some(now);
        let new = {
            let mut live = self.all.live();
            live.checking = false;
            live.checked = state::now();
            live.problem = got.as_ref().err().map(Problem::words).unwrap_or_default();
            got.as_ref().is_ok_and(|new| {
                let changed = *live.index != *new;
                live.index = Arc::new(new.clone());
                changed
            })
        };
        let got_any = got.is_ok();
        match got {
            Err(Problem::False(why)) => self.alarm(&why).await,
            Err(Problem::Away(why)) => {
                eprintln!("wardeon-hub: no newer list of vulnerabilities: {why}");
            }
            Ok(_) => self.alarmed = None,
        }
        if new || (got_any && self.away) {
            self.away = false;
            self.take_stock().await;
        }
    }

    /// Compares the hosts that are due. Says whether some have to wait.
    async fn compare(&mut self) -> bool {
        let mut away = false;
        loop {
            let Some(host) = self.all.live().due.pop_first() else {
                break;
            };
            match self.look(&host).await {
                // It is due again once there are other lists.
                Ok(here) => away |= !here,
                Err(why) => {
                    eprintln!("wardeon-hub: {host} was not compared with the lists: {why}");
                    self.all.live().due.insert(host);
                    return true;
                }
            }
        }
        self.away |= away;
        if away && self.all.blind().is_none() {
            let soon = self.failed.map_or_else(Instant::now, |f| f + LEAST);
            self.next = Some(self.next.map_or(soon, |n| n.min(soon)));
        }
        false
    }

    /// Compares `host` and tells what is new. Says whether the lists for that
    /// are here.
    async fn look(&self, host: &str) -> Result<bool, String> {
        if self.all.live().index.lists.is_empty() {
            return Ok(false);
        }
        let (all, name) = (Arc::clone(&self.all), host.to_owned());
        let looked = kinetio::spawn_blocking(move || {
            let index = Arc::clone(&all.live().index);
            let looking = Looking {
                inventory: &all.inventory,
                folder: &all.folder,
                index: &index,
                old: Found::read(&all.path(&name))?,
                host: &name,
                now: state::now(),
            };
            match looking.look() {
                // It was whole when it came.
                Err(e) if e.kind() == io::ErrorKind::InvalidData && all.folder.mend(&index)? => {
                    eprintln!("wardeon-hub: a list of vulnerabilities is got again: {e}");
                    Ok(Look::Away)
                }
                looked => looked,
            }
        });
        match looked.await.map_err(|e| e.to_string())? {
            Look::Untold => Ok(true),
            Look::NotListed => {
                let _ = self.all.remove(host);
                let mut live = self.all.live();
                live.hosts.insert(host.to_owned(), Seen::NotListed);
                Ok(true)
            }
            Look::Away => Ok(false),
            Look::Done(done) => {
                let (found, events) = *done;
                // First, so that none is lost: what is not kept is found
                // again.
                if !events.is_empty() {
                    let stored = self.ingest.push(events).await;
                    stored.map_err(|e| e.message().to_owned())?;
                }
                let (all, name) = (Arc::clone(&self.all), host.to_owned());
                let head = found.head.clone();
                let kept = kinetio::spawn_blocking(move || all.keep(&name, &found));
                kept.await.map_err(|e| e.to_string())?;
                let seen = Seen::Compared(head);
                self.all.live().hosts.insert(host.to_owned(), seen);
                // It may have been removed since.
                if !self.all.inventory.knows(host) {
                    let _ = self.all.remove(host);
                }
                Ok(true)
            }
        }
    }

    /// Somebody publishes, or passes on, what is no list. Said once for as
    /// long as it is the same.
    async fn alarm(&mut self, why: &str) {
        if self.alarmed.as_deref() == Some(why) {
            return;
        }
        let from = self.all.from.name();
        let text = format!("What {from} has for a list of vulnerabilities was refused: {why}");
        let mut e = Event::new(state::now(), source::HUB, Limits::DEFAULT);
        e.set_severity(Severity::High);
        e.set_message(&text);
        e.push_field(ecs::EVENT_CATEGORY, "configuration");
        e.push_field(ecs::EVENT_ACTION, "list-refused");
        if self.ingest.note(&e).await {
            self.alarmed = Some(why.to_owned());
        }
    }
}

fn first() -> Duration {
    // Without a random number, it is just the same for all.
    let n = secret::random::<8>().map_or(0, u64::from_le_bytes);
    SOON + Duration::from_secs(n % SPREAD_SECS)
}
