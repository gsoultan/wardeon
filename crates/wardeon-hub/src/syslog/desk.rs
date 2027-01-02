// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The lines that came and are not stored yet.
//!
//! They wait in one batch for each device. Whoever stores takes all there
//! are, and while they are stored the next ones gather. When more wait than
//! may, a connection is not read from until there is room, and a datagram is
//! lost, which is counted and told.

use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use kinetio::sync::Notify;
use kinetio::sync::oneshot::Receiver;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits, Severity, ecs, source};
use wardeon_detect::decode::{NETFLOW, Spare, decode, decode_long, device};

use super::flows::{self, Reader};
use super::overrun::Count;
use super::{MAX_LINE, kind, named};
use crate::devices::{Device, Devices, Table};
use crate::ingest::{Back, Ingest, Refused};
use crate::proto::wardeon::v1::SyslogTransport as Way;
use crate::state;

/// The most that waits, in bytes, those included that are being stored: more
/// than a second of it on a fast disk.
const MAX_WAITING: usize = 4 << 20;
/// A connection waits when this much does: a datagram cannot.
const MAX_FOR_CONNECTIONS: usize = MAX_WAITING / 2;
/// The most in one batch. An event is over 64 bytes, so it is never more than
/// a batch may have.
const MAX_BATCH: usize = 256 * 1024;
/// Batches stored together.
const TOGETHER: usize = 8;
/// Buffers kept for the next lines, and the largest of them.
const KEEP: usize = 16;
const KEEP_BYTES: usize = 64 * 1024;
/// What an event about one connection takes, about.
const FLOW: usize = 400;
/// How long to wait before storing again what could not be: twice as long
/// each time.
const FIRST_WAIT: Duration = Duration::from_millis(500);
const LONGEST_WAIT: Duration = Duration::from_secs(15);
/// The least time between two events about lost lines, and between two looks
/// at what the system threw away.
const APART: Duration = Duration::from_secs(60);
const LOOK: Duration = Duration::from_secs(5);
/// Devices named in such an event.
const MAX_NAMED: usize = 5;

/// A batch of a device.
type Filled = (Arc<Device>, Batch);

/// Lines lost since somebody was told.
#[derive(Default)]
struct Lost {
    /// For which there was no room.
    fast: Gone,
    /// Of which a piece did not come, or that could not be unpacked.
    broken: Gone,
    /// Thrown away before they were read.
    overrun: u64,
    told: Option<Instant>,
}

/// Lines lost for one reason.
#[derive(Default)]
struct Gone {
    lines: u64,
    /// How many of whom, for some of them.
    of: Vec<(String, u64)>,
}

struct State {
    version: u64,
    table: Arc<Table>,
    /// What gathers for each device, by its place in the table.
    gathers: Vec<Batch>,
    /// Those of them in which there is something.
    some: Vec<usize>,
    /// Batches with no room left, and those of a table that is gone.
    full: Vec<Filled>,
    /// Empty ones, to be used again.
    free: Vec<Batch>,
    waiting: usize,
    event: Event,
    spare: Spare,
    /// The address the last line came from, and the same as text.
    from: Option<IpAddr>,
    from_text: String,
    /// To write what an event says.
    text: String,
    lost: Lost,
}

/// Where lines wait.
pub struct Desk {
    devices: Arc<Devices>,
    ingest: Ingest,
    state: RefCell<State>,
    /// Something waits.
    more: Notify,
    /// Something was stored.
    room: Notify,
    stopping: Cell<bool>,
    /// For each socket.
    counts: Vec<Count>,
    /// When what the system threw away is looked at again, if anything came
    /// since.
    look: Cell<Option<Instant>>,
}

impl Gone {
    fn add(&mut self, device: &str, lines: u64) {
        self.lines += lines;
        if let Some((_, n)) = self.of.iter_mut().find(|(n, _)| n == device) {
            *n += lines;
        } else if self.of.len() < 4 * MAX_NAMED {
            self.of.push((device.to_owned(), lines));
        }
    }

    /// Who lost most.
    fn first(&self) -> Option<&str> {
        self.of.first().map(|(name, _)| name.as_str())
    }

    /// Adds to `text` how many there were, `why`, and of whom.
    fn say(&mut self, why: &str, text: &mut String) {
        if self.lines == 0 {
            return;
        }
        self.of.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let _ = write!(text, "{} {} {why}", mark(text), self.lines);
        for (name, n) in self.of.iter().take(MAX_NAMED) {
            let _ = write!(text, ", {n} of {name}");
        }
    }
}

/// What goes before the next reason.
fn mark(text: &str) -> char {
    if text.contains(':') { ';' } else { ':' }
}

impl Lost {
    fn all(&self) -> u64 {
        self.fast.lines + self.broken.lines + self.overrun
    }

    /// How long until it is told, if there is anything to tell.
    fn due(&self, now: Instant) -> Option<Duration> {
        let any = self.all() > 0;
        let wait = self.told.map_or(Duration::ZERO, |t| {
            (t + APART).saturating_duration_since(now)
        });
        any.then_some(wait)
    }

    fn event(&mut self) -> Event {
        let all = self.all();
        let word = if all == 1 { "line" } else { "lines" };
        let mut text = format!("Lost {all} log {word} of devices");
        self.fast
            .say("came faster than the hub could store them", &mut text);
        self.broken
            .say("came broken or not with all their pieces", &mut text);
        if self.overrun > 0 {
            let (mark, n) = (mark(&text), self.overrun);
            let _ = write!(
                text,
                "{mark} {n} the system threw away before the hub could read them"
            );
        }
        let mut e = Event::new(state::now(), source::HUB, Limits::DEFAULT);
        e.set_severity(Severity::Medium);
        e.set_message(&text);
        e.push_field(ecs::EVENT_CATEGORY, "host");
        e.push_field(ecs::EVENT_ACTION, "device-lines-lost");
        // The one there is, or the one that lost most.
        if let Some(name) = self.fast.first().or(self.broken.first()) {
            e.push_field(ecs::HOST_NAME, name);
        }
        e
    }
}

impl State {
    /// Takes the devices as they are now, if they have changed.
    fn renew(&mut self, devices: &Devices) {
        let version = devices.version();
        if version == self.version {
            return;
        }
        for at in std::mem::take(&mut self.some) {
            self.close(at);
        }
        self.version = version;
        self.table = devices.table();
        self.gathers.clear();
        let n = self.table.devices.len();
        self.gathers.resize_with(n, Batch::new);
    }

    /// Puts what gathers for the device at `at` with what is to be stored.
    fn close(&mut self, at: usize) {
        let empty = self.free.pop().unwrap_or_default();
        if let (Some(b), Some(d)) = (self.gathers.get_mut(at), self.table.devices.get(at)) {
            let batch = std::mem::replace(b, empty);
            self.full.push((Arc::clone(d), batch));
        }
    }

    /// What is put down from now on came from `from`.
    fn from(&mut self, from: IpAddr) {
        if self.from != Some(from) {
            self.from = Some(from);
            self.from_text.clear();
            let _ = write!(self.from_text, "{from}");
        }
    }

    /// Puts an event of this `source` with what gathers for the device at
    /// `at`, as `fill` makes it of about `size` bytes. Gives the size of all
    /// that gathers there, or nothing if there is no room.
    fn put(
        &mut self,
        at: usize,
        now: i64,
        source: &str,
        size: usize,
        fill: impl FnOnce(&mut Event, &mut Spare, &Device),
    ) -> Option<usize> {
        let (batch, d) = (self.gathers.get_mut(at)?, self.table.devices.get(at)?);
        if self.waiting.saturating_add(size) > MAX_WAITING {
            d.live.lose(1);
            self.lost.fast.add(&d.name, 1);
            return None;
        }
        let e = &mut self.event;
        e.reset(now, source);
        e.push_field(ecs::LOG_SOURCE_ADDRESS, &self.from_text);
        fill(e, &mut self.spare, d);
        let mut before = batch.encoded_len();
        if batch.is_empty() {
            batch.clear(&d.name);
            self.some.push(at);
            before = 0;
        }
        batch.push(e);
        let size = batch.encoded_len();
        self.waiting += size - before;
        Some(size)
    }

    /// Lets nothing more gather there once it is `size`.
    fn close_if(&mut self, at: usize, size: Option<usize>) {
        if size.is_some_and(|n| n >= MAX_BATCH) {
            self.some.retain(|i| *i != at);
            self.close(at);
        }
    }

    /// Moves everything that waits to `to`, in the order it came from each.
    fn take(&mut self, to: &mut Vec<Filled>) {
        let mut some = std::mem::take(&mut self.some);
        for at in some.drain(..) {
            self.close(at);
        }
        self.some = some;
        to.append(&mut self.full);
    }

    /// The bytes of `batch` wait no longer. Its buffer is used again.
    fn done(&mut self, mut batch: Batch, size: usize) {
        self.waiting = self.waiting.saturating_sub(size);
        if self.free.len() < KEEP && size <= KEEP_BYTES {
            batch.clear("");
            self.free.push(batch);
        }
    }
}

impl Desk {
    /// With `counts` of what the system throws away.
    pub fn new(devices: Arc<Devices>, ingest: Ingest, counts: Vec<Count>) -> Desk {
        Desk {
            state: RefCell::new(State {
                version: 0,
                table: Arc::default(),
                gathers: Vec::new(),
                some: Vec::new(),
                full: Vec::new(),
                free: Vec::new(),
                waiting: 0,
                event: Event::new(0, "", Limits::DEFAULT),
                spare: Spare::default(),
                from: None,
                from_text: String::new(),
                text: String::new(),
                lost: Lost::default(),
            }),
            devices,
            ingest,
            more: Notify::new(),
            room: Notify::new(),
            stopping: Cell::new(false),
            counts,
            look: Cell::new(None),
        }
    }

    /// Whether what comes from `from` is a device's. A connection of anybody
    /// else is counted.
    pub fn knows(&self, from: IpAddr, over: Way) -> bool {
        let from = from.to_canonical();
        let s = &mut *self.state.borrow_mut();
        s.renew(&self.devices);
        let known = s.table.find(from).is_some();
        if !known {
            self.devices
                .stranger(from, over, None, state::now(), |_| "");
        }
        known
    }

    /// Whether what comes from `from` still is a device's.
    pub fn still(&self, from: IpAddr) -> bool {
        let s = &mut *self.state.borrow_mut();
        s.renew(&self.devices);
        s.table.find(from.to_canonical()).is_some()
    }

    /// Takes one line that came from `from`. `cut` says that it was longer. Only
    /// one that is an object may be longer than [`MAX_LINE`]. Says whether it
    /// was a device's.
    pub fn line(&self, from: IpAddr, over: Way, line: &[u8], cut: bool) -> bool {
        // A socket for both kinds has those of IPv4 as ::ffff:10.0.0.1.
        let from = from.to_canonical();
        let s = &mut *self.state.borrow_mut();
        s.renew(&self.devices);
        let now = state::now();
        let Some((at, d)) = s
            .table
            .find(from)
            .and_then(|at| Some((at, s.table.devices.get(at)?)))
        else {
            self.devices.stranger(from, over, Some(line), now, kind);
            return false;
        };
        let look = d.live.count(over, now, self.devices.clock());
        if d.live.silent.load(Relaxed) {
            self.devices.look();
        }
        s.from(from);
        let close = s.put(at, now, source::SYSLOG, line.len(), |e, spare, d| {
            if cut {
                e.add_lost(1);
            }
            // What the line says of it is believed of a relay only.
            if !d.relay {
                e.push_field(ecs::HOST_NAME, &d.name);
            }
            if line.len() > MAX_LINE {
                decode_long(e, &String::from_utf8_lossy(line), spare);
            } else {
                e.set_message_bytes(line);
            }
        });
        if look && close.is_some() {
            decode(&mut s.event, &mut s.spare);
            match (named(line, s.event.source()), s.table.devices.get(at)) {
                ("", _) | (_, None) => {}
                (what, Some(d)) => d.live.is(what),
            }
        }
        s.close_if(at, close);
        self.more.notify_one();
        true
    }

    /// Takes the packet `bytes` of NetFlow that came from `from`.
    pub fn flows(&self, from: IpAddr, bytes: &[u8], reader: &mut Reader) {
        let from = from.to_canonical();
        let s = &mut *self.state.borrow_mut();
        s.renew(&self.devices);
        let (now, clock) = (state::now(), self.devices.clock());
        let Some(at) = s.table.find(from) else {
            // Nothing is remembered of what it says.
            let line = Some(flows::named(bytes).as_bytes());
            let kind = |line: &str| flows::kind(line);
            self.devices.stranger(from, Way::Netflow, line, now, kind);
            return;
        };
        let Some(d) = s.table.devices.get(at).map(Arc::clone) else {
            return;
        };
        // There are packets with nothing but what later ones mean.
        d.live.hear(Way::Netflow, now, clock);
        // Of one that is missed for its log nobody has to look.
        if d.live.silent.load(Relaxed) && !d.live.sends_both() {
            self.devices.look();
        }
        if d.live.kind().is_empty() {
            d.live.is(device(NETFLOW));
        }
        s.from(from);
        let mut text = std::mem::take(&mut s.text);
        let read = reader.read(from, bytes, Instant::now(), |f| {
            if !f.is_connection() {
                return;
            }
            d.live.count(Way::Netflow, now, clock);
            let close = s.put(at, now, NETFLOW, FLOW, |e, _, d| {
                e.push_field(ecs::HOST_NAME, &d.name);
                f.tell(e, &mut text);
            });
            s.close_if(at, close);
        });
        s.text = text;
        if read.is_err() {
            d.live.lose(1);
            s.lost.broken.add(&d.name, 1);
        }
        self.more.notify_one();
    }

    /// Counts a line that came from `from` and cannot be read.
    pub fn broken(&self, from: IpAddr) {
        let s = &mut *self.state.borrow_mut();
        s.renew(&self.devices);
        let at = s.table.find(from.to_canonical());
        // It may have been removed while the rest was waited for.
        let Some(d) = at.and_then(|at| s.table.devices.get(at)) else {
            return;
        };
        d.live.count(Way::Udp, state::now(), self.devices.clock());
        if d.live.silent.load(Relaxed) {
            self.devices.look();
        }
        d.live.lose(1);
        s.lost.broken.add(&d.name, 1);
        self.more.notify_one();
    }

    /// Waits until a connection may be read from.
    pub async fn room(&self) {
        while self.state.borrow().waiting >= MAX_FOR_CONNECTIONS {
            self.room.notified().await;
        }
    }

    /// Lets [`store`](Self::store) end once it has stored what there is.
    pub fn stop(&self) {
        self.stopping.set(true);
        self.more.notify_one();
    }

    /// Stores what comes until the hub stops.
    pub async fn store(self: Rc<Self>) {
        let mut now: Vec<Filled> = Vec::new();
        let mut answers = Vec::with_capacity(TOGETHER);
        loop {
            self.tell().await;
            self.state.borrow_mut().take(&mut now);
            if now.is_empty() {
                if self.stopping.get() {
                    return;
                }
                self.rest().await;
                continue;
            }
            if !self.counts.is_empty() && self.look.get().is_none() {
                self.look.set(Some(Instant::now() + LOOK));
            }
            for part in now.chunks_mut(TOGETHER) {
                self.put(part, &mut answers).await;
            }
            now.clear();
        }
    }

    /// Tells what was lost, if there is anything and the last time is long
    /// enough ago.
    async fn tell(&self) {
        let now = Instant::now();
        if self.look.get().is_some_and(|t| t <= now) {
            self.look.set(None);
            self.count_overrun();
        }
        if self.state.borrow().lost.due(now) != Some(Duration::ZERO) {
            return;
        }
        let event = {
            let mut s = self.state.borrow_mut();
            let event = s.lost.event();
            s.lost = Lost {
                told: Some(now),
                ..Lost::default()
            };
            event
        };
        // One that cannot be stored is in the log.
        self.ingest.note(&event).await;
    }

    /// Waits for more to store or to tell.
    async fn rest(&self) {
        let now = Instant::now();
        let due = self.state.borrow().lost.due(now);
        let look = self.look.get().map(|t| t.saturating_duration_since(now));
        let more = self.more.notified();
        match due.into_iter().chain(look).min() {
            None => more.await,
            Some(wait) => drop(kinetio::time::timeout(wait, more).await),
        }
    }

    /// Counts what the system threw away since the last time.
    fn count_overrun(&self) {
        let n = self.counts.iter().map(Count::more).sum::<u64>();
        if n > 0 {
            self.devices.overrun.fetch_add(n, Relaxed);
            self.state.borrow_mut().lost.overrun += n;
        }
    }

    /// Stores `part`, however often it takes. Only a hub that stops gives
    /// up.
    async fn put(&self, part: &mut [Filled], answers: &mut Vec<(usize, usize, Receiver<Back>)>) {
        let mut wait = FIRST_WAIT;
        loop {
            for (i, (_, batch)) in part.iter_mut().enumerate() {
                let size = batch.encoded_len();
                if batch.is_empty() {
                    continue;
                }
                if let Some(answer) = self.ingest.give(std::mem::take(batch)).await {
                    answers.push((i, size, answer));
                }
            }
            let mut again = false;
            for (i, size, answer) in answers.drain(..) {
                // Gone with the thread that stores, and so is the hub.
                let (Ok((batch, result)), Some((d, slot))) = (answer.await, part.get_mut(i)) else {
                    continue;
                };
                let lost = match result {
                    Ok(_) => None,
                    Err(Refused::Later) if !self.stopping.get() => {
                        (*slot, again) = (batch, true);
                        continue;
                    }
                    Err(Refused::Later) => Some("the hub stops"),
                    Err(Refused::Bad(why)) => Some(why),
                };
                if let Some(why) = lost {
                    let lines = u64::from(batch.len());
                    d.live.lose(lines);
                    eprintln!(
                        "wardeon-hub: {lines} line(s) of {} are not stored: {why}",
                        d.name
                    );
                }
                self.state.borrow_mut().done(batch, size);
                self.room.notify_waiters();
            }
            if !again {
                return;
            }
            let stop = async {
                while !self.stopping.get() {
                    self.more.notified().await;
                }
            };
            let _ = kinetio::time::timeout(wait, stop).await;
            wait = (wait * 2).min(LONGEST_WAIT);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub mod tests {
    use kinetio::sync::mpsc;
    use wardeon_core::wire::decode_event;

    use super::*;
    use crate::access::Access;
    use crate::ingest::Held;
    use crate::proto::wardeon::v1::{DeviceSettings, PushResponse};
    use crate::testing::{Dir, people};

    /// fw-1 sends from 10.0.0.1 and sw-1 from 10.0.0.2.
    fn desk(dir: &Dir) -> (Rc<Desk>, Held) {
        desk_of(dir, &[("fw-1", "10.0.0.1"), ("sw-1", "10.0.0.2")])
    }

    /// Devices with these names and addresses, and what is to be stored of
    /// them.
    pub fn desk_of(dir: &Dir, all: &[(&str, &str)]) -> (Rc<Desk>, Held) {
        people(dir.path());
        let devices = Arc::new(Devices::open(dir.path()).unwrap());
        for &(name, from) in all {
            let given = DeviceSettings {
                name: name.into(),
                from: vec![from.into()],
                ..DeviceSettings::default()
            };
            devices.add(&given, "gembit", 0).unwrap();
        }
        let access = Arc::new(Access::open(dir.path()).unwrap());
        let (ingest, held) = Ingest::held(&access, dir.path());
        (Rc::new(Desk::new(devices, ingest, Vec::new())), held)
    }

    impl Desk {
        fn send(&self, last: u8, line: &str) -> bool {
            let from = IpAddr::from([10, 0, 0, last]);
            self.line(from, Way::Udp, line.as_bytes(), false)
        }

        pub fn waits(&self) -> usize {
            self.state.borrow().waiting
        }

        pub fn lost(&self) -> u64 {
            let table = self.devices.table();
            let told = |d: &Arc<Device>| self.devices.list(&d.name, 0, 1).0.remove(0).lost;
            table.devices.iter().map(told).sum()
        }
    }

    /// Who sent `b` and what it says.
    pub fn said(b: &Batch) -> (String, Vec<String>) {
        let mut e = Event::new(0, "", Limits::DEFAULT);
        let lines = b.events().map(|raw| {
            decode_event(raw.unwrap(), &mut e).unwrap();
            e.message().to_owned()
        });
        (b.sender().to_owned(), lines.collect())
    }

    fn of(sender: &str, lines: &[&str]) -> (String, Vec<String>) {
        let lines = lines.iter().map(|l| (*l).to_owned());
        (sender.to_owned(), lines.collect())
    }

    pub fn fine() -> Result<PushResponse, Refused> {
        Ok(PushResponse::default())
    }

    #[test]
    fn lines_gather_while_others_are_stored() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        kinetio::block_on(async {
            assert!(desk.send(1, "one"));
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let (one, reply) = held.next().await.unwrap();
            assert_eq!(said(&one), of("fw-1", &["one"]), "it waits for nobody");
            for (from, line) in [(1, "two"), (2, "a"), (1, "three"), (2, "b")] {
                assert!(desk.send(from, line));
            }
            assert!(!desk.send(3, "who?"));
            let _ = reply.send((one, fine()));
            let (fw, r1) = held.next().await.unwrap();
            let (sw, r2) = held.next().await.unwrap();
            assert_eq!(said(&fw), of("fw-1", &["two", "three"]));
            assert_eq!(said(&sw), of("sw-1", &["a", "b"]));
            desk.stop();
            let _ = (r1.send((fw, fine())), r2.send((sw, fine())));
            store.await.unwrap();
            assert_eq!(desk.waits(), 0);
        });
    }

    #[test]
    fn what_could_not_be_stored_is_given_again() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        kinetio::block_on(async {
            desk.send(1, "one");
            desk.send(2, "a");
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let mut seen = Vec::new();
            for later in [true, true, false] {
                let (fw, r1) = held.next().await.unwrap();
                if later {
                    // Of two only one could not.
                    if seen.is_empty() {
                        let (sw, r2) = held.next().await.unwrap();
                        let _ = r2.send((sw, fine()));
                    }
                    desk.send(1, "two");
                }
                seen.push(said(&fw));
                let result = if later { Err(Refused::Later) } else { fine() };
                let _ = r1.send((fw, result));
            }
            assert_eq!(seen, [(); 3].map(|()| of("fw-1", &["one"])));
            let (next, reply) = held.next().await.unwrap();
            assert_eq!(said(&next), of("fw-1", &["two", "two"]), "in their order");
            let _ = reply.send((next, fine()));
            desk.stop();
            store.await.unwrap();
            assert_eq!((desk.waits(), desk.lost()), (0, 0));
        });
    }

    /// A hub with a full disk must still be able to stop.
    #[test]
    fn a_hub_that_stops_does_not_wait_for_the_disk() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        kinetio::block_on(async {
            desk.send(1, "one");
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let (b, reply) = held.next().await.unwrap();
            let _ = reply.send((b, Err(Refused::Later)));
            kinetio::time::sleep(FIRST_WAIT / 10).await;
            let start = Instant::now();
            desk.stop();
            let (b, reply) = held.next().await.unwrap();
            assert!(start.elapsed() < FIRST_WAIT / 2, "the last try is at once");
            let _ = reply.send((b, Err(Refused::Later)));
            let ended = kinetio::time::timeout(Duration::from_secs(1), store).await;
            assert!(ended.is_ok());
            assert_eq!((desk.waits(), desk.lost()), (0, 1));
        });
    }

    /// Nothing the hub makes is refused for good. If it were, nobody would
    /// try for ever, and it would not go unseen.
    #[test]
    fn what_is_never_taken_is_counted_and_not_given_again() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        kinetio::block_on(async {
            desk.send(1, "one");
            desk.send(1, "two");
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let (b, reply) = held.next().await.unwrap();
            let _ = reply.send((b, Err(Refused::Bad("no"))));
            desk.send(1, "three");
            let (b, reply) = held.next().await.unwrap();
            assert_eq!(said(&b), of("fw-1", &["three"]));
            let _ = reply.send((b, fine()));
            desk.stop();
            store.await.unwrap();
            assert_eq!((desk.waits(), desk.lost()), (0, 2));
        });
    }

    #[test]
    fn what_there_is_no_room_for_is_lost_and_told_and_a_connection_waits() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        kinetio::block_on(async {
            let line = "x".repeat(16_000);
            let most = (MAX_WAITING / line.len()).try_into().unwrap();
            let fits = async |desk: &Desk| {
                let soon = Duration::from_millis(20);
                kinetio::time::timeout(soon, desk.room()).await.is_ok()
            };
            let mut sent = 0_u64;
            while desk.waits() < MAX_FOR_CONNECTIONS {
                assert!(fits(&desk).await, "{sent}");
                desk.send(1, &line);
                sent += 1;
            }
            assert!(!fits(&desk).await);
            while desk.lost() == 0 {
                desk.send(1, &line);
                sent += 1;
            }
            assert!(desk.waits() <= MAX_WAITING + 64, "{}", desk.waits());
            assert!(sent <= most && sent > most - most / 20, "{sent} of {most}");
            desk.send(2, &line);
            desk.send(2, &line);
            assert_eq!(desk.lost(), 3);

            // A connection that waits is told of the room, and not at the next
            // line: it is not read from, so there is none.
            let waits = kinetio::spawn({
                let desk = Rc::clone(&desk);
                async move { desk.room().await }
            });
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let (told, reply) = held.next().await.unwrap();
            let (who, lines) = said(&told);
            let want = "Lost 3 log lines of devices: 3 came faster than the hub could store \
                        them, 2 of sw-1, 1 of fw-1";
            assert_eq!((&*who, lines), ("wardeon-hub", vec![want.to_owned()]));
            let _ = reply.send((told, fine()));
            let mut stored = 0;
            while stored + 1 < sent {
                let (b, reply) = held.next().await.unwrap();
                assert!(b.encoded_len() < MAX_BATCH + 20_000);
                stored += u64::from(b.len());
                let _ = reply.send((b, fine()));
            }
            let soon = Duration::from_secs(5);
            kinetio::time::timeout(soon, waits).await.unwrap().unwrap();
            // More that is lost is not told at once.
            desk.state.borrow_mut().waiting = MAX_WAITING;
            desk.send(1, &line);
            assert_eq!(desk.lost(), 4);
            desk.state.borrow_mut().waiting = 0;
            let due = desk.state.borrow().lost.due(Instant::now()).unwrap();
            assert!(due > APART / 2, "{due:?}");
            let soon = Duration::from_millis(50);
            assert!(kinetio::time::timeout(soon, held.next()).await.is_err());
            desk.stop();
            store.await.unwrap();
            assert!(desk.state.borrow().free.len() <= KEEP);
        });
    }

    #[test]
    fn a_line_is_kept_with_where_it_came_from() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        desk.devices
            .set(&DeviceSettings {
                name: "fw-1".into(),
                from: vec!["10.0.0.1".into(), "10.0.1.0/24".into()],
                ..DeviceSettings::default()
            })
            .unwrap();
        for (from, cut) in [
            ("10.0.0.1", false),
            ("10.0.1.7", false),
            ("::ffff:10.0.0.1", true),
        ] {
            let from = from.parse().unwrap();
            assert!(desk.knows(from, Way::Tcp) && desk.still(from));
            assert!(desk.line(from, Way::Tcp, b"x", cut));
        }
        kinetio::block_on(async {
            let _store = kinetio::spawn(Rc::clone(&desk).store());
            let (b, _reply) = held.next().await.unwrap();
            let mut e = Event::new(0, "", Limits::DEFAULT);
            let all: Vec<_> = b
                .events()
                .map(|raw| {
                    decode_event(raw.unwrap(), &mut e).unwrap();
                    let from = e.field(ecs::LOG_SOURCE_ADDRESS).unwrap();
                    (from.to_owned(), e.lost())
                })
                .collect();
            let want = [("10.0.0.1", 0), ("10.0.1.7", 0), ("10.0.0.1", 1)];
            assert_eq!(all, want.map(|(a, n)| (a.to_owned(), n)));
        });
        assert_eq!(desk.devices.strangers().0, 0);
    }

    /// Whoever misses it sleeps until it has to be told of the next one.
    #[test]
    fn a_silent_device_that_sends_wakes_whoever_missed_it() {
        let dir = Dir::new();
        let (desk, _held) = desk(&dir);
        let (tell, mut told) = mpsc::channel(1);
        desk.devices.tell(tell);
        let table = desk.devices.table();
        desk.send(1, "one");
        assert_eq!(told.try_recv(), Ok(None), "nobody missed it");
        let live = &table.devices.first().unwrap().live;
        live.silent.store(true, Relaxed);
        desk.send(2, "a");
        assert_eq!(told.try_recv(), Ok(None), "it is another");
        desk.send(1, "two");
        assert_eq!(told.try_recv(), Ok(Some(())));
        desk.broken(IpAddr::from([10, 0, 0, 1]));
        assert_eq!(told.try_recv(), Ok(Some(())), "it is there, if badly");
    }

    /// What a device of this name tells of connections, as softflowd does.
    fn connections(desk: &Desk, last: u8, reader: &mut Reader) {
        for packet in flows::tests::packets() {
            desk.flows(IpAddr::from([10, 0, 0, last]), &packet, reader);
        }
    }

    #[test]
    fn connections_are_stored_as_of_the_device_that_tells_them() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        let mut reader = Reader::default();
        connections(&desk, 9, &mut reader);
        let (all, who) = desk.devices.strangers();
        let who = who.first().unwrap();
        let said = (&*who.line, &*who.kind, who.over);
        assert_eq!(
            (all, said),
            (3, ("NetFlow version 5", "NetFlow", Way::Netflow))
        );
        assert_eq!(desk.waits(), 0);

        connections(&desk, 1, &mut reader);
        kinetio::block_on(async {
            let _store = kinetio::spawn(Rc::clone(&desk).store());
            let (b, _reply) = held.next().await.unwrap();
            assert_eq!((b.sender(), b.len()), ("fw-1", 4 + 6 + 6));
            let mut e = Event::new(0, "", Limits::DEFAULT);
            for raw in b.events() {
                decode_event(raw.unwrap(), &mut e).unwrap();
                let of = (e.source(), e.field(ecs::HOST_NAME));
                assert_eq!(of, (NETFLOW, Some("fw-1")));
                assert_eq!(e.field(ecs::LOG_SOURCE_ADDRESS), Some("10.0.0.1"));
                assert!(e.field(ecs::SOURCE_IP).is_some() && e.lost() == 0);
            }
        });
        let d = desk.devices.list("fw-1", 0, 1).0.remove(0);
        assert_eq!((d.lines, d.lost, &*d.kind), (16, 0, "NetFlow"));
        // Its log says better what it is.
        desk.send(1, "<166>%ASA-6-302013: Built inbound TCP connection 1");
        let d = desk.devices.list("fw-1", 0, 1).0.remove(0);
        assert_eq!(d.kind, "Cisco ASA or Firepower");
        // What cannot be read is counted, and not as a connection.
        desk.flows(IpAddr::from([10, 0, 0, 1]), b"<13>a line", &mut reader);
        let d = desk.devices.list("fw-1", 0, 1).0.remove(0);
        assert_eq!((d.lines, d.lost), (17, 1));
    }

    #[test]
    fn connections_do_not_hide_that_the_log_was_turned_off() {
        let dir = Dir::new();
        let (desk, _held) = desk(&dir);
        let (tell, mut told) = mpsc::channel(1);
        desk.devices.tell(tell);
        let mut reader = Reader::default();
        let table = desk.devices.table();
        let silent = |at: usize| {
            let live = &table.devices.get(at).unwrap().live;
            live.silent.store(true, Relaxed);
        };
        desk.send(1, "one");
        silent(0);
        connections(&desk, 1, &mut reader);
        assert_eq!(told.try_recv(), Ok(None));
        silent(1);
        connections(&desk, 2, &mut reader);
        assert_eq!(told.try_recv(), Ok(Some(())), "it has no other log");
    }

    /// The places of devices in the table change with it.
    #[test]
    fn what_waits_stays_with_its_device_when_others_are_removed() {
        let dir = Dir::new();
        let (desk, mut held) = desk(&dir);
        kinetio::block_on(async {
            desk.send(1, "one");
            desk.send(2, "a");
            desk.devices.remove("fw-1").unwrap();
            assert!(!desk.send(1, "two"));
            assert!(desk.send(2, "b"));
            let store = kinetio::spawn(Rc::clone(&desk).store());
            let mut all = Vec::new();
            for _ in 0..3 {
                let (b, reply) = held.next().await.unwrap();
                all.push(said(&b));
                let _ = reply.send((b, fine()));
            }
            all.sort();
            let want = [of("fw-1", &["one"]), of("sw-1", &["a"]), of("sw-1", &["b"])];
            assert_eq!(all, want);
            desk.stop();
            store.await.unwrap();
        });
    }

    #[test]
    fn what_was_lost_is_told_in_words() {
        let mut lost = Lost::default();
        assert_eq!(lost.due(Instant::now()), None);
        lost.overrun = 1;
        assert_eq!(lost.due(Instant::now()), Some(Duration::ZERO));
        let e = lost.event();
        let want = "Lost 1 log line of devices: 1 the system threw away before the hub could \
                    read them";
        assert_eq!((e.message(), e.field(ecs::HOST_NAME)), (want, None));
        for i in 0..100 {
            lost.fast.add(&format!("d{i}"), i + 1);
        }
        lost.fast.add("d3", 1000);
        let e = lost.event();
        let want = "Lost 6051 log lines of devices: 6050 came faster than the hub could store \
                    them, 1004 of d3, 20 of d19, 19 of d18, 18 of d17, 17 of d16; 1 the system \
                    threw away before the hub could read them";
        assert_eq!((e.message(), e.field(ecs::HOST_NAME)), (want, Some("d3")));
        let mut lost = Lost::default();
        lost.broken.add("docker-1", 2);
        assert_eq!(lost.due(Instant::now()), Some(Duration::ZERO));
        let e = lost.event();
        let want = "Lost 2 log lines of devices: 2 came broken or not with all their pieces, \
                    2 of docker-1";
        let who = e.field(ecs::HOST_NAME);
        assert_eq!((e.message(), who), (want, Some("docker-1")));
        (lost.fast.lines, lost.overrun) = (1, 1);
        let e = lost.event();
        let want = "Lost 4 log lines of devices: 1 came faster than the hub could store them; \
                    2 came broken or not with all their pieces, 2 of docker-1; 1 the system \
                    threw away before the hub could read them";
        assert_eq!(e.message(), want);
    }
}
