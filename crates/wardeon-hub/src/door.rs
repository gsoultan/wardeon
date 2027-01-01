// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many may be connected to the hub, and telling of those it refused.
//!
//! A connection takes a file and memory from the moment it is made, before
//! anything is known about who made it. Without a limit one client opens
//! thousands, and then no agent and nobody at the console gets in. The hub
//! is what an intruder would silence first, so whom it refused is an event
//! like any other: the first at once, and then at most one a minute, however
//! many there are.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;
use kinetio_http::ConnectionLimit;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use crate::access::subnet;
use crate::config::Settings;
use crate::ingest::Ingest;
use crate::state;

/// The least time between two events.
const APART: Duration = Duration::from_secs(60);
/// Addresses told apart between two events. Those of more are only counted
/// together.
const MAX_ADDRESSES: usize = 64;
/// Files the hub needs for its stores and itself.
const FILES: usize = 256;

/// Those refused since the last event.
#[derive(Default)]
struct Refused {
    all: u64,
    /// Some were refused because nobody could get in.
    full: bool,
    /// How many of each subnet, and the address the last of them had.
    from: HashMap<IpAddr, (u64, IpAddr)>,
}

impl Refused {
    fn add(&mut self, from: IpAddr, full: bool) {
        self.all += 1;
        self.full |= full;
        let ip = from.to_canonical();
        let room = self.from.len() < MAX_ADDRESSES;
        match self.from.get_mut(&subnet(ip)) {
            Some((n, last)) => (*n, *last) = (*n + 1, ip),
            None if room => {
                self.from.insert(subnet(ip), (1, ip));
            }
            None => {}
        }
    }

    /// The address most of them came from, and how many did.
    fn most(&self) -> Option<(u64, IpAddr)> {
        self.from.values().max().copied()
    }
}

/// The limit on connections, and the task that tells whom it refused.
pub struct Door {
    limit: ConnectionLimit,
    refused: Arc<Mutex<Refused>>,
    wake: mpsc::Receiver<()>,
    /// The most in all and from one address.
    most: usize,
    each: usize,
    /// When it last told of some.
    told: Option<Instant>,
}

impl Door {
    /// The limit that `settings` ask for, or that the files this process may
    /// have open leave room for.
    pub fn new(settings: &Settings) -> Door {
        let most = room(settings.connections, files());
        if most < settings.connections {
            eprintln!(
                "wardeon-hub: WARDEON_HUB_CONNECTIONS is {}, but this process may not have as \
                 many files open; it takes {most}",
                settings.connections
            );
        }
        let each = settings.connections_each;
        let refused: Arc<Mutex<Refused>> = Arc::default();
        // One is enough: whoever is woken takes everything there is.
        let (tell, wake) = mpsc::channel(1);
        let note = Arc::clone(&refused);
        // Whoever comes from this host is Gateon, for everybody behind it.
        let limit = ConnectionLimit::new(most)
            .per_address(each)
            .except_loopback()
            .on_refused(move |c| {
                // The hub listens on TCP only, where all have an address.
                if let Some(peer) = c.peer {
                    let mut note = note.lock().unwrap_or_else(PoisonError::into_inner);
                    note.add(peer.ip(), c.full);
                }
                let _ = tell.try_send(());
            });
        Door {
            limit,
            refused,
            wake,
            most,
            each,
            told: None,
        }
    }

    pub fn limit(&self) -> &ConnectionLimit {
        &self.limit
    }

    /// Tells until the hub stops.
    pub async fn run(mut self, ingest: Ingest) {
        while let Some(event) = self.next().await {
            // One that cannot be stored is in the log.
            ingest.note(&event).await;
        }
    }

    /// The next event, once there is something to tell and the last one is
    /// long enough ago.
    async fn next(&mut self) -> Option<Event> {
        loop {
            self.wake.recv().await?;
            if let Some(told) = self.told {
                kinetio::time::sleep(APART.saturating_sub(told.elapsed())).await;
            }
            let refused = {
                let mut r = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
                std::mem::take(&mut *r)
            };
            // None if woken for some that were told with those before.
            if refused.all > 0 {
                self.told = Some(Instant::now());
                return Some(self.event(&refused));
            }
        }
    }

    fn event(&self, r: &Refused) -> Event {
        let mut e = Event::new(state::now(), source::HUB, Limits::DEFAULT);
        let n = r.all;
        let what = if n == 1 { "connection" } else { "connections" };
        let mut text = format!("Refused {n} {what}");
        let from = r.most();
        let (severity, action) = if r.full {
            let _ = write!(text, ": all {} the hub may have were in use", self.most);
            if let Some((n, ip)) = from {
                let _ = write!(text, "; {n} of them came from {ip}");
            }
            (Severity::High, "connections-used-up")
        } else {
            if let Some((_, ip)) = from {
                let more = if r.from.len() > 1 { " and others" } else { "" };
                let _ = write!(text, " from {ip}{more}");
            }
            let _ = write!(text, ": one address may have {} open", self.each);
            (Severity::Medium, "connections-refused")
        };
        e.set_severity(severity);
        e.set_message(&text);
        e.push_field("event.category", "network");
        e.push_field(ecs::EVENT_ACTION, action);
        if let Some((_, ip)) = from {
            e.push_field(ecs::SOURCE_IP, &ip.to_string());
        }
        e
    }
}

/// How many files are left for other connections than those `settings` allow.
pub fn left(settings: &Settings) -> usize {
    files().map_or(usize::MAX, |f| {
        f.saturating_sub(settings.connections + FILES)
    })
}

/// How many of `wanted` connections there is room for with `files`.
fn room(wanted: usize, files: Option<usize>) -> usize {
    files.map_or(wanted, |f| wanted.min(f.saturating_sub(FILES).max(FILES)))
}

/// How many files this process may have open, where the system says.
fn files() -> Option<usize> {
    files_in(&std::fs::read_to_string("/proc/self/limits").ok()?)
}

fn files_in(limits: &str) -> Option<usize> {
    let line = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?;
    line.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn door() -> Door {
        let settings = Settings::read(|n| match n {
            "WARDEON_HUB_CONNECTIONS" => Some("500".to_owned()),
            "WARDEON_HUB_CONNECTIONS_EACH" => Some("50".to_owned()),
            _ => None,
        });
        Door::new(&settings.unwrap())
    }

    fn told(all: &[(&str, bool)]) -> (String, Option<String>, Option<String>) {
        let mut r = Refused::default();
        for (ip, full) in all {
            r.add(ip.parse().unwrap(), *full);
        }
        let e = door().event(&r);
        let field = |name| e.field(name).map(str::to_owned);
        (
            e.message().to_owned(),
            field(ecs::EVENT_ACTION),
            field(ecs::SOURCE_IP),
        )
    }

    #[test]
    fn it_says_who_was_refused_and_why() {
        for (all, text, action, ip) in [
            (
                &[("203.0.113.7", false)][..],
                "Refused 1 connection from 203.0.113.7: one address may have 50 open",
                "connections-refused",
                "203.0.113.7",
            ),
            (
                &[
                    ("198.51.100.4", false),
                    ("2001:db8::1", false),
                    ("2001:db8::2", false),
                ],
                "Refused 3 connections from 2001:db8::2 and others: one address may have 50 open",
                "connections-refused",
                "2001:db8::2",
            ),
            (
                &[
                    ("::ffff:203.0.113.7", false),
                    ("203.0.113.7", true),
                    ("127.0.0.1", true),
                ],
                "Refused 3 connections: all 500 the hub may have were in use; 2 of them came \
                 from 203.0.113.7",
                "connections-used-up",
                "203.0.113.7",
            ),
        ] {
            let want = (
                text.to_owned(),
                Some(action.to_owned()),
                Some(ip.to_owned()),
            );
            assert_eq!(told(all), want);
        }
    }

    #[test]
    fn it_remembers_so_many_addresses_and_counts_the_rest() {
        let mut r = Refused::default();
        for n in 0..10_000_u32 {
            r.add(IpAddr::from(n.to_be_bytes()), false);
        }
        assert_eq!((r.all, r.from.len()), (10_000, MAX_ADDRESSES));
        r.add(IpAddr::from([0, 0, 0, 9]), false);
        assert_eq!(r.most(), Some((2, IpAddr::from([0, 0, 0, 9]))));
    }

    #[test]
    fn it_tells_at_once_and_then_once_a_minute() {
        let mut door = door();
        let refuse = |door: &Door, wake: &mpsc::Sender<()>| {
            let ip = IpAddr::from([203, 0, 113, 7]);
            door.refused.lock().unwrap().add(ip, false);
            let _ = wake.try_send(());
        };
        let wake;
        (wake, door.wake) = mpsc::channel(1);
        kinetio::block_on(async {
            let soon = Duration::from_millis(50);
            let nothing = kinetio::time::timeout(soon, door.next()).await;
            assert!(nothing.is_err(), "nobody was refused");
            refuse(&door, &wake);
            let first = door.next().await.unwrap();
            assert!(first.message().starts_with("Refused 1 connection from"));
            for _ in 0..3 {
                refuse(&door, &wake);
            }
            assert!(kinetio::time::timeout(soon, door.next()).await.is_err());
            door.told = door.told.and_then(|t| t.checked_sub(APART));
            refuse(&door, &wake);
            let second = door.next().await.unwrap();
            assert!(second.message().starts_with("Refused 4 connections from"));
            // Woken for one that was told already.
            door.told = None;
            let _ = wake.try_send(());
            assert!(kinetio::time::timeout(soon, door.next()).await.is_err());
        });
    }

    #[test]
    fn the_limit_is_what_the_settings_say() {
        let limit = format!("{:?}", door().limit());
        assert!(limit.contains("most: 500, each: 50,"), "{limit}");
    }

    #[test]
    fn it_takes_no_more_than_there_are_files_for() {
        assert_eq!(room(1000, None), 1000);
        assert_eq!(room(1000, Some(4096)), 1000);
        assert_eq!(room(1000, Some(1024)), 768);
        assert_eq!(room(1000, Some(100)), FILES);
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max processes             62789                62789                processes\n\
                      Max open files            1024                 1048576              files\n";
        assert_eq!(files_in(limits), Some(1024));
        assert_eq!(
            files_in("Max open files            unlimited  unlimited  files"),
            None
        );
        assert_eq!(files().is_some(), cfg!(target_os = "linux"));
    }
}
