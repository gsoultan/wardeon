// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The thread that reads the event logs of Windows.
//!
//! It sleeps until Windows says that one of them has something new. How far
//! each was read is saved with the number of its last event and the time it
//! was written: after a restart it goes on there, and a log that was cleared
//! or made anew meanwhile is read from its beginning.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wardeon_agent::say;
use wardeon_agent::tail::Start;
use wardeon_agent::winlog::{Place, Reader};
use wardeon_core::Limits;
use wardeon_windows::eventlog::{self, From, Log};

use crate::config::Config;
use crate::state::State;
use crate::{GATHER, Shared};

/// How soon a log is opened again after it could not be read.
const AGAIN: Duration = Duration::from_secs(2);
/// The same if that will not soon be different: a log that is not there comes
/// with a program that somebody installs.
const AGAIN_LATER: Duration = Duration::from_secs(60);
/// The longest wait for something new. Windows says when there is, so this
/// is only for the day that it does not.
const PATIENCE: Duration = Duration::from_secs(300);
/// Most events read from one log before the others have their turn.
const AT_ONCE: usize = 512;
/// The log that other hosts send their events to.
const FORWARDED: &str = "ForwardedEvents";

/// A log that is followed.
struct Followed {
    name: String,
    query: String,
    /// `None` while it cannot be read.
    open: Option<Log>,
    /// The last event that was read. With the number 0 there was none, and
    /// all that is there is new.
    place: Option<Place>,
    /// Whether there is more to read that Windows has told of already.
    more: bool,
    /// When to try to open it, if it is not.
    at: Instant,
    /// What was said of it last, so that it is said once.
    said: Option<Option<i32>>,
    /// Whether it was said that an event could not be read.
    said_lost: bool,
}

/// Starts the thread, if there is anything to read.
///
/// # Errors
/// If it cannot be started.
pub fn spawn(shared: Arc<Shared>, config: &Config, state: &mut State) -> io::Result<()> {
    if config.logs.is_empty() {
        return Ok(());
    }
    let mut reader = Reader::new(Limits::DEFAULT);
    let mut new = false;
    let mut place = |name: &str| {
        let saved = state.log(name);
        if saved.is_some() || config.start == Start::Beginning {
            return saved;
        }
        // Written down now and not with the first event, or those would be
        // missed that are written while the agent is not there before that.
        let place = newest(&mut reader, name)?;
        state.took_log(name, place);
        new = true;
        Some(place)
    };
    let logs = config.logs.iter().map(|log| Followed {
        name: log.name.clone(),
        query: log.query(),
        open: None,
        place: place(&log.name),
        at: Instant::now(),
        said: None,
        said_lost: false,
        more: false,
    });
    let logs = logs.collect();
    if new {
        state.save();
    }
    let name = config.name.clone();
    std::thread::Builder::new()
        .name("wardeon-events".into())
        .spawn(move || follow(&shared, &name, logs, reader))?;
    Ok(())
}

/// Where the log `name` ends now. `None` if nobody can say.
fn newest(reader: &mut Reader, name: &str) -> Option<Place> {
    match eventlog::newest(name) {
        Ok(Some((xml, record))) => {
            let (_, place) = reader.read(&xml)?;
            Some(Place { record, ..place })
        }
        // With nothing in it, or not there yet, all it will have is new.
        Ok(None) => Some(Place::default()),
        Err(e) => eventlog::is_missing(&e).then(Place::default),
    }
}

/// Reads `logs` until the agent stops, which ends the whole program.
fn follow(shared: &Shared, host: &str, mut logs: Vec<Followed>, mut reader: Reader) {
    loop {
        let mut any = false;
        for (i, log) in logs.iter_mut().enumerate() {
            if log.open.is_none() {
                if log.at > Instant::now() {
                    continue;
                }
                let opened = log.begin(&mut reader);
                log.note(opened);
            }
            let news = log.open.as_ref().is_some_and(Log::has_news);
            if !news && !log.more {
                continue;
            }
            let before = log.place;
            log.more = false;
            match log.read(i, shared, host, &mut reader) {
                Ok(Read::All) => {}
                Ok(Read::Some) => log.more = true,
                Ok(Read::Stopped) => return,
                Err(e) => {
                    log.open = None;
                    if eventlog::is_cut_short(&e) {
                        log.at = Instant::now();
                    } else {
                        log.note(Err(e));
                    }
                }
            }
            any |= log.place != before;
        }
        if logs.iter().any(|l| l.more) {
            continue;
        }
        if any {
            // The first event after a quiet moment is on its way. Those that
            // come right after it travel together.
            std::thread::sleep(GATHER);
        }
        let soon = |at: Instant| at.saturating_duration_since(Instant::now());
        let patience = logs.iter().filter(|l| l.open.is_none()).map(|l| soon(l.at));
        let patience = patience.min().unwrap_or(PATIENCE).min(PATIENCE);
        if let Err(e) = eventlog::wait(logs.iter().filter_map(|l| l.open.as_ref()), patience) {
            say!("cannot wait for the event logs: {e}; looking again in 2 s");
            std::thread::sleep(AGAIN);
        }
    }
}

enum Read {
    /// All there is for now.
    All,
    /// As much as one may read at once.
    Some,
    /// The agent stops.
    Stopped,
}

impl Followed {
    /// Opens it where it was left.
    fn begin(&mut self, reader: &mut Reader) -> io::Result<()> {
        let from = match self.place {
            None => From::Now,
            Some(Place { record: 0, .. }) => From::Oldest,
            Some(place) => {
                // Another event with the same number is in another log: this
                // one was made anew.
                let there = eventlog::event(&self.name, place.record)?;
                let there = there.and_then(|xml| Some(reader.read(&xml)?.1.time));
                if there == Some(place.time) {
                    From::After(place.record)
                } else {
                    From::Oldest
                }
            }
        };
        self.open = Some(Log::open(&self.name, &self.query, from)?);
        Ok(())
    }

    /// Says why it cannot be read, or that it can again, and when to try.
    fn note(&mut self, opened: io::Result<()>) {
        let Err(e) = opened else {
            if self.said.take().is_some() {
                say!("reading the event log {} again", self.name);
            }
            return;
        };
        let (missing, forbidden) = (eventlog::is_missing(&e), eventlog::is_forbidden(&e));
        let again = self.said.replace(e.raw_os_error()) == Some(e.raw_os_error());
        // Most of what goes wrong once is right the next time.
        let wait = if missing || forbidden || again {
            AGAIN_LATER
        } else {
            AGAIN
        };
        self.at = Instant::now() + wait;
        if again {
            return;
        }
        if missing {
            say!("this host has no event log {} yet", self.name);
        } else {
            say!("cannot read the event log {}: {e}; trying again", self.name);
        }
    }

    /// Reads what is new into the batch. It is log number `i`.
    fn read(
        &mut self,
        i: usize,
        shared: &Shared,
        host: &str,
        reader: &mut Reader,
    ) -> io::Result<Read> {
        let Some(log) = &mut self.open else {
            return Ok(Read::All);
        };
        for _ in 0..AT_ONCE {
            let read = match log.next_event() {
                Ok(None) => return Ok(Read::All),
                Ok(Some(xml)) => reader.read(xml),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => None,
                Err(e) => return Err(e),
            };
            let Some((event, mut place)) = read else {
                if !self.said_lost {
                    self.said_lost = true;
                    say!(
                        "some events of {} cannot be read and are left out",
                        self.name
                    );
                }
                continue;
            };
            if self.name == FORWARDED {
                place.record = log.record()?;
            }
            let pushed = shared.push(host, event, |p| {
                if let Some(at) = p.logs.get_mut(i) {
                    *at = Some(place);
                }
            });
            if !pushed {
                return Ok(Read::Stopped);
            }
            self.place = Some(place);
        }
        Ok(Read::Some)
    }
}
