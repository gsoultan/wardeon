// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agents that wait for something to do: the call of each stays open
//! until there is.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use kinetio::sync::oneshot;
use kinetio_http::Shutdown;

use crate::proto::wardeon::v1::{ActionKind, Responder};

/// The most hosts remembered: more than the agents a hub can have.
const MAX_HOSTS: usize = 10_000;
/// An agent that does something, or calls again after it lost the hub, is
/// still there for this long.
const STAYS: Duration = Duration::from_secs(60);
/// How often calls that wait look whether the hub stops. The server itself
/// looks more often.
const LOOK: Duration = Duration::from_millis(250);

#[derive(Default)]
struct Host {
    able: Vec<ActionKind>,
    /// Its call that waits, by number.
    waits: Option<(u64, oneshot::Sender<()>)>,
    seen: Option<Instant>,
}

#[derive(Default)]
struct Room {
    hosts: HashMap<String, Host>,
    calls: u64,
    /// Somebody looks whether the hub stops.
    watched: bool,
}

/// Who waits.
#[derive(Clone, Default)]
pub struct Desk {
    room: Arc<Mutex<Room>>,
    /// Triggered when the hub stops.
    stop: Arc<OnceLock<Shutdown>>,
}

/// One call that waits. It is forgotten when it is dropped.
pub struct Call {
    desk: Desk,
    host: String,
    number: u64,
    woken: oneshot::Receiver<()>,
}

/// Why a call is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// There may be something to do.
    Woken,
    /// Another agent called with the same name.
    Replaced,
    Late,
}

impl Desk {
    fn room(&self) -> MutexGuard<'_, Room> {
        self.room.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has every call that waits end once `shutdown` is triggered.
    pub fn stop_on(&self, shutdown: Shutdown) {
        let _ = self.stop.set(shutdown);
    }

    /// Whether the hub stops, so that nobody should wait.
    pub fn stops(&self) -> bool {
        self.stop.get().is_some_and(Shutdown::is_shutdown)
    }

    /// Has the agent of `host`, which is able to do `able`, wait. Begun
    /// before looking whether there is something to do, so that nothing
    /// falls between the two. `None` if there are too many hosts.
    pub fn wait(&self, host: &str, able: &[ActionKind]) -> Option<Call> {
        let mut room = self.room();
        if room.hosts.len() >= MAX_HOSTS && !room.hosts.contains_key(host) {
            return None;
        }
        room.calls += 1;
        let number = room.calls;
        let (wake, woken) = oneshot::channel();
        let h = room.hosts.entry(host.to_owned()).or_default();
        h.able.clear();
        // Every kind once, in the order of their numbers.
        for kind in [
            ActionKind::BlockAddress,
            ActionKind::StopProcess,
            ActionKind::LockAccount,
            ActionKind::IsolateHost,
        ] {
            if able.contains(&kind) {
                h.able.push(kind);
            }
        }
        h.seen = Some(Instant::now());
        // Dropping the one that was there tells it so.
        h.waits = Some((number, wake));
        Some(Call {
            desk: self.clone(),
            host: host.to_owned(),
            number,
            woken,
        })
    }

    /// Tells the agent of `host` that there may be something to do.
    pub fn wake(&self, host: &str) {
        let mut room = self.room();
        let Some(h) = room.hosts.get_mut(host) else {
            return;
        };
        if let Some((_, wake)) = h.waits.take() {
            h.seen = Some(Instant::now());
            let _ = wake.send(());
        }
    }

    /// Ends every call that waits once the hub stops, for as long as one
    /// waits. One task does it for all of them.
    pub fn watch(&self) {
        if std::mem::replace(&mut self.room().watched, true) {
            return;
        }
        let desk = self.clone();
        drop(kinetio::spawn(async move {
            loop {
                let stops = desk.stops();
                {
                    let mut room = desk.room();
                    if stops {
                        for h in room.hosts.values_mut() {
                            if let Some((_, wake)) = h.waits.take() {
                                let _ = wake.send(());
                            }
                        }
                    }
                    if room.hosts.values().all(|h| h.waits.is_none()) {
                        room.watched = false;
                        return;
                    }
                }
                kinetio::time::sleep(LOOK).await;
            }
        }));
    }

    /// Whether `host` lets the hub do `kind`.
    pub fn can(&self, host: &str, kind: ActionKind) -> bool {
        let room = self.room();
        room.hosts.get(host).is_some_and(|h| h.able.contains(&kind))
    }

    /// The hosts something can be done on, by name.
    pub fn responders(&self) -> Vec<Responder> {
        let room = self.room();
        let able = room.hosts.iter().filter(|(_, h)| !h.able.is_empty());
        let mut all: Vec<Responder> = able
            .map(|(name, h)| Responder {
                host: name.clone(),
                able: h.able.clone(),
                online: h.waits.is_some() || h.seen.is_some_and(|at| at.elapsed() < STAYS),
            })
            .collect();
        drop(room);
        all.sort_by(|a, b| a.host.cmp(&b.host));
        all
    }

    pub fn forget(&self, host: &str) {
        self.room().hosts.remove(host);
    }
}

impl Call {
    /// Waits until there may be something to do, or until `most` is over.
    pub async fn over(mut self, most: Duration) -> Over {
        match kinetio::time::timeout(most, &mut self.woken).await {
            Err(_) => Over::Late,
            Ok(Ok(())) => Over::Woken,
            Ok(Err(_)) => Over::Replaced,
        }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        if let Some(h) = self.desk.room().hosts.get_mut(&self.host)
            && h.waits.as_ref().is_some_and(|(n, _)| *n == self.number)
        {
            (h.waits, h.seen) = (None, Some(Instant::now()));
        }
    }
}
