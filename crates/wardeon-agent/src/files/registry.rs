// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Looks at the registry of Windows when something in it changed.
//!
//! What is the host's is listened to, which costs nothing until something
//! happens. What is somebody's who is signed in is looked at every few
//! seconds and not listened to: Windows could not put it away when they leave,
//! and writes a warning about it each time.

use std::io;
use std::time::{Duration, Instant};

use wardeon_agent::registry::{Area, Checker, ThisHost};
use wardeon_agent::say;
use wardeon_core::Event;
use wardeon_windows::registry::{self, Bell, Heard, Key};

use crate::config::Config;

/// From the first sign of a change to the look at it: one program often makes
/// several.
const SETTLE: Duration = Duration::from_millis(500);
/// The least time between two looks, which doubles each time that nothing of
/// what is checked has changed: a service may write to its own keys all the
/// time, and to look at all of them takes some 20 ms.
const PAUSE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_secs(30);
/// How often to look at what is somebody's.
const THEIRS: Duration = Duration::from_secs(10);
/// How often to look at all of it whatever is heard, and the same if nothing
/// can be.
const ANYWAY: Duration = Duration::from_secs(3600);
const DEAF: Duration = Duration::from_secs(300);

/// The groups of the bell: one for each area. That of people who sign in is
/// about who they are.
const AREAS: [Area; 3] = Area::ALL;

/// What is in the registry, and when to look at it.
pub struct Registry {
    /// `None` if it is not checked.
    checker: Option<Checker>,
    host: ThisHost,
    bell: Option<Bell>,
    /// The keys to listen to, and whether all below them are meant.
    heard: [Vec<(String, bool)>; AREAS.len()],
    turns: [Turn; AREAS.len()],
}

/// When an area is looked at.
struct Turn {
    at: Instant,
    last: Option<Instant>,
    pause: Duration,
    rung: bool,
}

impl Registry {
    pub fn new(config: &Config) -> Registry {
        let scope = config.registry.clone();
        let checker = scope.and_then(|scope| {
            let made = Checker::new(&config.name, scope, config.registry_state.clone());
            made.map_err(|e| say!("the registry is not checked: {e}"))
                .ok()
        });
        let bell = checker.as_ref().and_then(|_| {
            let made = Bell::new(AREAS.len());
            made.map_err(|e| say!("changes to the registry are found later: {e}"))
                .ok()
        });
        let heard = AREAS.map(|area| {
            let scope = checker.as_ref().map(Checker::scope);
            scope.map(|s| s.heard_at(area)).unwrap_or_default()
        });
        Registry {
            checker,
            host: ThisHost::default(),
            bell,
            heard,
            turns: AREAS.map(|_| Turn {
                at: Instant::now(),
                last: None,
                pause: PAUSE,
                rung: true,
            }),
        }
    }

    /// Looks at what it is time for.
    pub fn look(&mut self, send: &mut dyn FnMut(&Event)) {
        let Some(checker) = &mut self.checker else {
            return;
        };
        let turns = self.turns.iter_mut().zip(&self.heard);
        for (i, (area, (turn, keys))) in AREAS.into_iter().zip(turns).enumerate() {
            let now = Instant::now();
            if now < turn.at {
                continue;
            }
            // First listened to and then looked at, so nothing falls between.
            let mut heard = false;
            if let Some(bell) = self.bell.as_mut().filter(|_| turn.rung) {
                heard = listen(bell, i, keys, area).is_ok();
            }
            let found = checker.look(area, &mut self.host, send);
            turn.pause = if found {
                PAUSE
            } else if turn.rung && turn.last.is_some() {
                (turn.pause * 2).min(MAX_PAUSE)
            } else {
                turn.pause
            };
            turn.rung &= !heard;
            turn.last = Some(now);
            let next = if area == Area::Users && checker.has_people() {
                THEIRS
            } else if turn.rung {
                DEAF
            } else {
                ANYWAY
            };
            turn.at = now + next;
        }
    }

    /// When there is something to look at.
    pub fn due(&self) -> Option<Instant> {
        self.checker.as_ref()?;
        self.turns.iter().map(|t| t.at).min()
    }

    /// Waits until something has changed that may have to be looked at.
    pub async fn changed(&mut self) {
        let Some(bell) = &mut self.bell else {
            return std::future::pending().await;
        };
        match bell.rung().await {
            Ok(i) => {
                if let Some(turn) = self.turns.get_mut(i) {
                    let now = Instant::now();
                    let least = turn.last.map_or(now, |t| t + turn.pause);
                    turn.at = turn.at.min(least.max(now + SETTLE));
                    turn.rung = true;
                }
            }
            Err(e) => {
                say!("changes to the registry are found later: {e}");
                self.bell = None;
                for turn in &mut self.turns {
                    turn.rung = true;
                    turn.at = turn.at.min(Instant::now() + DEAF);
                }
            }
        }
    }

    /// Whether there is something to save.
    pub fn unsaved(&self) -> bool {
        self.checker.as_ref().is_some_and(Checker::unsaved)
    }

    /// Saves it.
    pub fn save(&mut self) -> io::Result<()> {
        match &mut self.checker {
            Some(c) if c.unsaved() => c.save(),
            _ => Ok(()),
        }
    }
}

/// Has the group `i` of `bell` ring for all of `keys`. For one that is not
/// there it rings when it may be: when there is another key in the one that
/// it would be in, or the next above that is there.
fn listen(bell: &mut Bell, i: usize, keys: &[(String, bool)], area: Area) -> io::Result<()> {
    let mut wanted: Vec<(String, Heard)> = if area == Area::Users {
        vec![("HKU".to_owned(), Heard::Keys)]
    } else {
        let heard = |deep| if deep { Heard::Tree } else { Heard::Values };
        keys.iter()
            .map(|(k, deep)| (k.clone(), heard(*deep)))
            .collect()
    };
    let mut open: Vec<(Key, Heard)> = Vec::new();
    let mut above: Vec<String> = Vec::new();
    while let Some((path, heard)) = wanted.pop() {
        match Key::open(&path) {
            Ok(key) => open.push((key, heard)),
            Err(e) if registry::is_gone(&e) => {
                let Some((up, _)) = path.rsplit_once('\\') else {
                    continue;
                };
                if !above.iter().any(|a| a == up) {
                    above.push(up.to_owned());
                    wanted.push((up.to_owned(), Heard::Keys));
                }
            }
            // It cannot be read either.
            Err(_) => {}
        }
    }
    bell.listen(i, open)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wardeon_agent::registry::{Scope, USUAL};

    /// What is usual is there on a real host, and to look at it costs little.
    #[test]
    fn this_host_is_looked_at_in_no_time() {
        let scope = Scope {
            paths: USUAL.iter().map(|p| p.parse().unwrap()).collect(),
            skip: Vec::new(),
        };
        let mut checker = Checker::new("web-01", scope, None).unwrap();
        let mut host = ThisHost::default();
        for round in 0..3 {
            for area in AREAS {
                let (began, mut told) = (Instant::now(), 0);
                checker.look(area, &mut host, &mut |e| {
                    println!("{}", e.message());
                    told += 1;
                });
                let (n, took) = (checker.len(), began.elapsed());
                println!("{round} {area:?}: {n} values, {told} told, {took:?}");
                assert!(took < Duration::from_secs(2), "took {took:?}");
            }
        }
        // Each of the services has a few, and a Windows has hundreds of them.
        let least = if wardeon_windows::eventlog::is_wine() {
            20
        } else {
            500
        };
        assert!(checker.len() > least, "{}", checker.len());
    }
}
