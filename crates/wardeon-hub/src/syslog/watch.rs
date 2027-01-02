// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Telling that a device went silent, and that it is back.
//!
//! Turning the log off is what somebody does first who has got into a
//! firewall, and no rule on events can see it: there are none. Nobody but the
//! administrator knows how often a device has something to say, so it is
//! missed after the time set for it, and never if none is.
//!
//! One task looks after all of them. It sleeps until the first moment one
//! could be silent, so it wakes at most once in the shortest such time.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use kinetio::sync::mpsc;
use wardeon_core::{Event, Limits, Severity, ecs, source};

use crate::devices::{Device, Devices};
use crate::ingest::Ingest;
use crate::silence::{AGAIN, LATE, long};
use crate::state;

/// The task that misses devices.
pub struct Watch {
    devices: Arc<Devices>,
    ingest: Ingest,
    wake: mpsc::Receiver<()>,
}

/// Something to tell about a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Word {
    Silent,
    Back,
}

/// What there is to tell about `d` at `clock`. It was told that it is silent
/// at `told`, if it was.
fn word(d: &Device, clock: Duration) -> Option<Word> {
    let over = d.due().is_some_and(|due| due <= clock);
    match d.live.silent.load(Relaxed) {
        // It sent something: nothing else moves the time.
        true if !over => Some(Word::Back),
        false if over => Some(Word::Silent),
        _ => None,
    }
}

fn event(d: &Device, word: Word) -> Event {
    let mut e = Event::new(state::now(), source::HUB, Limits::DEFAULT);
    let name = &d.name;
    let (severity, action, message) = match word {
        Word::Silent => {
            let since = match d.live.seen() {
                0 => "since the hub started or it was added".to_owned(),
                at => format!("for {}", long(state::now().saturating_sub(at))),
            };
            let what = if d.live.sends_both() {
                "nothing of its log"
            } else {
                "nothing"
            };
            let message = format!("The device {name} has sent {what} {since}");
            (Severity::Medium, "device-silent", message)
        }
        Word::Back => {
            let message = format!("The device {name} sends its log again");
            (Severity::Info, "device-back", message)
        }
    };
    e.set_severity(severity);
    e.set_message(&message);
    e.push_field(ecs::EVENT_CATEGORY, "host");
    e.push_field(ecs::EVENT_ACTION, action);
    // The host it is about, not the one it comes from.
    e.push_field(ecs::HOST_NAME, name);
    e
}

impl Watch {
    pub fn new(devices: Arc<Devices>, ingest: Ingest) -> Watch {
        // One is enough: whoever is woken looks at everything.
        let (tell, wake) = mpsc::channel(1);
        devices.tell(tell);
        Watch {
            devices,
            ingest,
            wake,
        }
    }

    /// Tells until the hub stops.
    pub async fn run(mut self) {
        loop {
            let stored = self.tell(self.devices.clock()).await;
            let now = self.devices.clock();
            let Some(next) = self.next(stored, now) else {
                if self.wake.recv().await.is_none() {
                    return;
                }
                continue;
            };
            let wait = next.saturating_sub(now);
            let woken = kinetio::time::timeout(wait, self.wake.recv()).await;
            // A hub that wakes long after it meant to was not running, as in
            // a virtual machine that was paused, and heard nobody.
            self.afresh(next, self.devices.clock());
            if woken.is_ok_and(|w| w.is_none()) {
                return;
            }
        }
    }

    /// When there may be something to tell again.
    fn next(&self, stored: bool, now: Duration) -> Option<Duration> {
        if !stored {
            return Some(now + AGAIN);
        }
        let table = self.devices.table();
        let waited = table
            .devices
            .iter()
            .filter(|d| !d.live.silent.load(Relaxed));
        waited.filter_map(|d| d.due()).min()
    }

    /// Gives everybody all their time again if it is long after `meant`.
    fn afresh(&self, meant: Duration, now: Duration) {
        if now > meant + LATE {
            let table = self.devices.table();
            let waited = table.devices.iter().map(|d| &d.live);
            let waited = waited.filter(|l| !l.silent.load(Relaxed));
            waited.for_each(|l| l.afresh(now));
        }
    }

    /// Records what there is to tell at `clock`, and says whether all of it
    /// could be stored.
    async fn tell(&self, clock: Duration) -> bool {
        for d in &self.devices.table().devices {
            let Some(w) = word(d, clock) else {
                continue;
            };
            if !self.ingest.note(&event(d, w)).await {
                return false;
            }
            d.live.silent.store(w == Word::Silent, Relaxed);
        }
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::access::Access;
    use crate::proto::wardeon::v1::{DeviceSettings, DeviceState, SyslogTransport as Way};
    use crate::testing::{Dir, people};

    const HOUR: Duration = Duration::from_secs(3600);

    /// fw-1 is missed after an hour, sw-1 after two and nobody misses ap-1.
    fn watch(dir: &Dir) -> Watch {
        people(dir.path());
        let devices = Arc::new(Devices::open(dir.path()).unwrap());
        for (name, minutes) in [("fw-1", 60), ("sw-1", 120), ("ap-1", 0)] {
            let given = DeviceSettings {
                name: name.into(),
                from: vec![format!("10.0.0.{}", 1 + devices.table().devices.len())],
                silent_after_minutes: minutes,
                relay: false,
            };
            devices.add(&given, "gembit", 0).unwrap();
        }
        let access = Arc::new(Access::open(dir.path()).unwrap());
        Watch::new(devices, Ingest::closed(&access, dir.path()))
    }

    /// What there is to tell after `hours`, and tells it.
    fn words(w: &Watch, hours: f64) -> Vec<(String, Word)> {
        let table = w.devices.table();
        let at = HOUR.mul_f64(hours);
        let all = table.devices.iter().filter_map(|d| Some((d, word(d, at)?)));
        let told = |(d, w): (&Arc<Device>, Word)| {
            d.live.silent.store(w == Word::Silent, Relaxed);
            (d.name.clone(), w)
        };
        all.map(told).collect()
    }

    fn sends(w: &Watch, name: &str, hours: f64) {
        let table = w.devices.table();
        let d = table.devices.iter().find(|d| d.name == name).unwrap();
        d.live.count(Way::Udp, 7, HOUR.mul_f64(hours));
    }

    #[test]
    fn a_silence_is_told_once_and_so_is_its_end() {
        let dir = Dir::new();
        let w = watch(&dir);
        let due = w.next(true, Duration::ZERO).unwrap();
        assert!(due >= HOUR && due < HOUR.mul_f64(1.1), "{due:?}");
        assert_eq!(words(&w, 0.9), []);
        sends(&w, "fw-1", 0.5);
        assert_eq!(words(&w, 1.4), [], "its time begins with its last line");
        assert_eq!(words(&w, 1.6), [("fw-1".into(), Word::Silent)]);
        assert_eq!(words(&w, 1.9), [], "it was told");
        let due = w.next(true, Duration::ZERO).unwrap();
        assert!(due >= 2 * HOUR, "nothing but its next line wakes for it");
        sends(&w, "fw-1", 2.5);
        let both = [
            ("fw-1".to_owned(), Word::Back),
            ("sw-1".to_owned(), Word::Silent),
        ];
        assert_eq!(words(&w, 2.6), both);
        assert_eq!(words(&w, 1000.0), [("fw-1".into(), Word::Silent)]);
        assert_eq!(w.next(true, Duration::ZERO), None, "the hub can sleep");
    }

    /// That it sends again would be a lie.
    #[test]
    fn a_silent_device_that_is_changed_is_not_said_to_be_back() {
        let dir = Dir::new();
        let w = watch(&dir);
        assert_eq!(words(&w, 1.5).len(), 1);
        let fw = || w.devices.list("fw-1", 0, 1).0.remove(0);
        assert_eq!(fw().state, DeviceState::Silent);
        for minutes in [0, 90] {
            let given = DeviceSettings {
                silent_after_minutes: minutes,
                ..fw().settings.unwrap()
            };
            w.devices.set(&given).unwrap();
            assert_eq!(words(&w, 0.1), []);
            assert_eq!(fw().state, DeviceState::NotSeen);
        }
        assert_eq!(words(&w, 1.6), [("fw-1".into(), Word::Silent)]);
    }

    #[test]
    fn after_a_pause_of_the_hub_everybody_has_their_time_again() {
        let dir = Dir::new();
        let w = watch(&dir);
        assert_eq!(words(&w, 1.1).len(), 1, "fw-1 was told before");
        w.afresh(2 * HOUR, 2 * HOUR + LATE);
        assert_eq!(words(&w, 2.1).len(), 1, "it was only busy");
        let w = watch(&Dir::new());
        w.afresh(HOUR, 9 * HOUR);
        assert_eq!(words(&w, 9.9), []);
        assert_eq!(words(&w, 11.1).len(), 2);
    }

    #[test]
    fn what_could_not_be_stored_is_told_again() {
        let dir = Dir::new();
        let w = watch(&dir);
        assert!(kinetio::block_on(w.tell(HOUR / 2)), "nothing to tell");
        assert!(!kinetio::block_on(w.tell(3 * HOUR)));
        assert_eq!(w.next(false, HOUR), Some(HOUR + AGAIN));
        assert_eq!(words(&w, 3.0).len(), 2);
    }

    #[test]
    fn what_is_told_names_the_device_and_the_time() {
        let dir = Dir::new();
        let w = watch(&dir);
        let d = Arc::clone(w.devices.table().devices.first().unwrap());
        let never = event(&d, Word::Silent);
        let want = "The device fw-1 has sent nothing since the hub started or it was added";
        assert_eq!(never.message(), want);
        let hours = 3 * 3600 * 1_000_000_000;
        d.live.count(Way::Udp, state::now() - hours, HOUR);
        let gone = event(&d, Word::Silent);
        assert_eq!(
            gone.message(),
            "The device fw-1 has sent nothing for 3 hours"
        );
        assert_eq!(gone.field(ecs::EVENT_ACTION), Some("device-silent"));
        d.live.count(Way::Netflow, state::now(), HOUR);
        let gone = event(&d, Word::Silent);
        assert_eq!(
            gone.message(),
            "The device fw-1 has sent nothing of its log for 3 hours"
        );
        let back = event(&d, Word::Back);
        assert_eq!(back.message(), "The device fw-1 sends its log again");
        assert_eq!(back.field(ecs::EVENT_ACTION), Some("device-back"));
        assert_eq!(back.field(ecs::HOST_NAME), Some("fw-1"));
    }
}
