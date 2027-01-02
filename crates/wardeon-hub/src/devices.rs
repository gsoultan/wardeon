// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The devices that send their log as syslog (ADR 0017).
//!
//! Nothing in a line of syslog proves who wrote it, so the hub believes only
//! those an administrator has added, by the address they send from. Everybody
//! else is thrown away, counted, and shown as somebody who may be added.
//!
//! Whoever listens has a [`Table`] of its own to look an address up in, and
//! takes a new one when [`Devices::version`] changes, so a line costs no lock.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;
use wardeon_detect::network::{Network, cidr};

use crate::accounts::{Failed, HUB, check_name, replace};
use crate::book::{self, Block};
use crate::proto::wardeon::v1 as pb;
use pb::{DeviceState, SyslogTransport as Way};

use Ordering::Relaxed;

const FILE: &str = "devices";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-devices 1";

const MAX_DEVICES: usize = 1000;
/// Addresses and networks of one device.
const MAX_FROM: usize = 16;
/// Minutes without a line after which a device can be missed: less would
/// be a pause, and more than 30 days nobody waits for.
const SILENT_MINUTES: std::ops::RangeInclusive<u32> = 5..=30 * 24 * 60;
/// A device that sent something this long ago is still at it.
const RECENT: Duration = Duration::from_secs(10 * 60);

/// Those who send without being a device of which more is kept than a
/// number, and how much of their first line.
const MAX_STRANGERS: usize = 32;
const MAX_STRANGERS_LINE: usize = 256;

/// What a device has done since the hub started. It outlives a change of the
/// device.
#[derive(Default)]
pub struct Live {
    /// When its last line came, in nanoseconds since 1970; 0 if none has.
    seen: AtomicI64,
    /// The same on a clock nobody can set: milliseconds of
    /// [`Devices::clock`], and 0 if none has.
    heard: AtomicU64,
    /// From when on it is waited for, on that clock.
    since: AtomicU64,
    lines: AtomicU64,
    lost: AtomicU64,
    /// Each [`Way`] its lines came by, as a bit.
    over: AtomicU8,
    kind: Mutex<&'static str>,
    /// That it is silent was told.
    pub silent: AtomicBool,
}

/// Something that sends its log.
pub struct Device {
    pub name: String,
    from: Vec<Network>,
    /// Minutes without a line until it is silent; 0 for never.
    silent_after: u32,
    /// It passes on the lines of others, which name their hosts.
    pub relay: bool,
    by: String,
    made: i64,
    /// What this version cannot read of it in the file.
    more: String,
    pub live: Arc<Live>,
}

impl Device {
    /// What was asked for as a device.
    ///
    /// # Errors
    /// If it makes no sense, in words for whoever asked.
    fn new(given: &pb::DeviceSettings, by: &str, made: i64) -> Result<Device, String> {
        check_name(&given.name)?;
        let n = given.from.len();
        if n == 0 || n > MAX_FROM {
            return Err(format!(
                "a device sends from 1 to {MAX_FROM} addresses or networks"
            ));
        }
        let mut from = Vec::with_capacity(n);
        for text in &given.from {
            let net = network(text.trim())?;
            if !from.contains(&net) {
                from.push(net);
            }
        }
        let after = given.silent_after_minutes;
        if after != 0 && !SILENT_MINUTES.contains(&after) {
            return Err(format!(
                "a device is missed after {} minutes to {} days, or never",
                SILENT_MINUTES.start(),
                SILENT_MINUTES.end() / 60 / 24
            ));
        }
        Ok(Device {
            name: given.name.clone(),
            from,
            silent_after: after,
            relay: given.relay,
            by: by.to_owned(),
            made,
            more: String::new(),
            live: Arc::default(),
        })
    }

    fn read(block: &Block<'_>) -> Option<Device> {
        let from = block.lines.iter().filter(|(k, _)| *k == "from");
        let given = pb::DeviceSettings {
            name: block.get("name")?.to_owned(),
            from: from.map(|(_, v)| (*v).to_owned()).collect(),
            silent_after_minutes: block.get("silent")?.parse().ok()?,
            relay: block.get("relay").is_some(),
        };
        let made = block.get("made")?.parse().ok()?;
        let mut d = Device::new(&given, block.get("by")?, made).ok()?;
        for (k, v) in &block.lines {
            if !["name", "by", "made", "silent", "relay", "from"].contains(k) {
                let _ = writeln!(d.more, "{k} {v}");
            }
        }
        Some(d)
    }

    fn write(&self, number: usize, out: &mut String) {
        let (name, by, made) = (&self.name, &self.by, self.made);
        let _ = writeln!(out, "device {number}\nname {name}\nby {by}\nmade {made}");
        let _ = writeln!(out, "silent {}", self.silent_after);
        if self.relay {
            out.push_str("relay\n");
        }
        for net in &self.from {
            let _ = writeln!(out, "from {net}");
        }
        out.push_str(&self.more);
    }

    /// Where it sends from, for a sentence.
    pub fn whence(&self) -> String {
        let all: Vec<_> = self.from.iter().map(Network::to_string).collect();
        all.join(", ")
    }

    /// For how long it may send nothing, if somebody said.
    pub fn patience(&self) -> Option<Duration> {
        let minutes = u64::from(self.silent_after);
        (minutes > 0).then(|| Duration::from_secs(minutes * 60))
    }

    /// When it is silent unless it sends, on [`Devices::clock`].
    pub fn due(&self) -> Option<Duration> {
        let (heard, since) = (&self.live.heard, &self.live.since);
        let from = heard.load(Relaxed).max(since.load(Relaxed));
        self.patience().map(|p| Duration::from_millis(from) + p)
    }

    fn state(&self, now: Duration) -> DeviceState {
        let heard = Duration::from_millis(self.live.heard.load(Relaxed));
        if self.live.silent.load(Relaxed) || self.due().is_some_and(|d| d <= now) {
            DeviceState::Silent
        } else if heard.is_zero() {
            DeviceState::NotSeen
        } else if now < heard + RECENT {
            DeviceState::Reporting
        } else {
            DeviceState::Quiet
        }
    }

    fn settings(&self) -> pb::DeviceSettings {
        pb::DeviceSettings {
            name: self.name.clone(),
            from: self.from.iter().map(Network::to_string).collect(),
            silent_after_minutes: self.silent_after,
            relay: self.relay,
        }
    }

    fn told(&self, now: Duration) -> pb::Device {
        let l = &self.live;
        let ways = [Way::Udp, Way::Tcp, Way::Tls, Way::Netflow];
        let over = l.over.load(Relaxed);
        pb::Device {
            settings: Some(self.settings()),
            by: self.by.clone(),
            added_unix_nanos: self.made,
            state: self.state(now),
            last_seen_unix_nanos: l.seen.load(Relaxed),
            lines: l.lines.load(Relaxed),
            lost: l.lost.load(Relaxed),
            over: ways.into_iter().filter(|w| over & bit(*w) != 0).collect(),
            kind: l.kind().to_owned(),
        }
    }

    /// Whether `part`, in small letters, is in its name or where it sends
    /// from.
    fn has(&self, part: &str) -> bool {
        self.name.to_lowercase().contains(part)
            || self.from.iter().any(|n| n.to_string().contains(part))
    }
}

fn bit(way: Way) -> u8 {
    match way {
        Way::Unspecified => 0,
        Way::Udp => 1,
        Way::Tcp => 2,
        Way::Tls => 4,
        Way::Netflow => 8,
    }
}

/// `text` as where a device sends from.
fn network(text: &str) -> Result<Network, String> {
    match cidr(text) {
        Some((_, 0)) => Err(format!(
            "every address is in {text}, so anybody could send as this device"
        )),
        Some((a, bits)) => Ok(Network::new(a, bits)),
        None => Err(format!(
            "{text:?} is no address such as 10.0.0.1 and no network such as 10.0.8.0/24"
        )),
    }
}

impl Live {
    /// Counts a line that came by `way`, and says whether it is one to look
    /// at for what its device is. That stays what it is, so the first of each
    /// way and one now and then are enough.
    pub fn count(&self, way: Way, now: i64, clock: Duration) -> bool {
        let new = self.hear(way, now, clock);
        let n = self.lines.fetch_add(1, Relaxed) + 1;
        new || n.is_power_of_two() || n.is_multiple_of(1024)
    }

    /// It sent something by `way`. Says whether that is the first.
    ///
    /// Its log can be turned off while it goes on to tell of connections, so
    /// of a device that sends both only the log counts.
    pub fn hear(&self, way: Way, now: i64, clock: Duration) -> bool {
        let over = self.over.load(Relaxed);
        if way != Way::Netflow || over & !bit(way) == 0 {
            self.seen.store(now, Relaxed);
            self.heard.store(millis(clock).max(1), Relaxed);
        }
        let new = over & bit(way) == 0;
        if new {
            self.over.fetch_or(bit(way), Relaxed);
        }
        new
    }

    /// Whether it sends both its log and what passes through it.
    pub fn sends_both(&self) -> bool {
        let over = self.over.load(Relaxed);
        over & bit(Way::Netflow) != 0 && over != bit(Way::Netflow)
    }

    /// Counts lines that could not be kept.
    pub fn lose(&self, lines: u64) {
        self.lost.fetch_add(lines, Relaxed);
    }

    /// When its last line came, in nanoseconds since 1970; 0 if none has.
    pub fn seen(&self) -> i64 {
        self.seen.load(Relaxed)
    }

    /// Waits for it as if it had sent something at `clock`.
    pub fn afresh(&self, clock: Duration) {
        self.since.fetch_max(millis(clock), Relaxed);
    }

    /// Its lines are of this `kind`.
    pub fn is(&self, kind: &'static str) {
        *self.kind.lock().unwrap_or_else(PoisonError::into_inner) = kind;
    }

    pub fn kind(&self) -> &'static str {
        *self.kind.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The devices as an address is looked up in them.
#[derive(Default)]
pub struct Table {
    pub devices: Vec<Arc<Device>>,
    /// Those that send from one address, which is nearly all.
    exact: HashMap<IpAddr, usize>,
    /// The networks of the others, the smallest first.
    nets: Vec<(Network, usize)>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

impl Table {
    fn new(devices: Vec<Arc<Device>>, unread: Vec<String>) -> Table {
        let mut t = Table {
            unread,
            ..Table::default()
        };
        for (i, d) in devices.iter().enumerate() {
            for net in &d.from {
                match net.to_string().parse::<IpAddr>() {
                    Ok(a) => drop(t.exact.insert(a, i)),
                    Err(_) => t.nets.push((*net, i)),
                }
            }
        }
        t.nets.sort_by_key(|(n, _)| std::cmp::Reverse(n.bits()));
        t.devices = devices;
        t
    }

    fn parse(text: &str) -> Option<Table> {
        let (mut devices, mut unread) = (Vec::new(), Vec::new());
        for block in book::blocks(text, HEAD, "device")? {
            match Device::read(&block) {
                Some(d) => devices.push(Arc::new(d)),
                None => unread.push(block.raw),
            }
        }
        Some(Table::new(devices, unread))
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        for (i, d) in self.devices.iter().enumerate() {
            d.write(i + 1, &mut s);
        }
        s.extend(self.unread.iter().map(String::as_str));
        s
    }

    /// The place among the devices of the one that sends from `a`, which is
    /// in canonical form.
    pub fn find(&self, a: IpAddr) -> Option<usize> {
        let near = || self.nets.iter().find(|(n, _)| n.contains(a));
        self.exact
            .get(&a)
            .copied()
            .or_else(|| near().map(|(_, i)| *i))
    }

    fn named(&self, name: &str) -> Option<usize> {
        self.devices.iter().position(|d| d.name == name)
    }

    /// Whether `new` can be among the others.
    fn check(&self, new: &Device) -> Result<(), String> {
        let others = || self.devices.iter().filter(|d| d.name != new.name);
        for net in &new.from {
            if let Some(d) = others().find(|d| d.from.contains(net)) {
                return Err(format!("what comes from {net} is from {} already", d.name));
            }
        }
        Ok(())
    }
}

/// Somebody who sends without being a device.
struct Stranger {
    address: IpAddr,
    lines: u64,
    seen: i64,
    line: String,
    kind: &'static str,
    over: Way,
}

#[derive(Default)]
struct Strangers {
    all: u64,
    latest: Vec<Stranger>,
}

/// The devices, for the API and the thread that listens to them.
pub struct Devices {
    data: PathBuf,
    table: Mutex<Arc<Table>>,
    version: AtomicU64,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
    strangers: Mutex<Strangers>,
    started: Instant,
    /// Wakes whoever misses devices.
    wake: Mutex<Option<mpsc::Sender<()>>>,
    /// Datagrams the system threw away before they were read.
    pub overrun: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Devices {
    /// Reads the devices in the hub's folder.
    ///
    /// # Errors
    /// If the file with them is there and cannot be read.
    pub fn open(data: &Path) -> io::Result<Devices> {
        let table = book::open(data, FILE, HEAD, Table::parse)?;
        if !table.unread.is_empty() {
            eprintln!(
                "wardeon-hub: {} device(s) are not listened to: this version cannot read them",
                table.unread.len()
            );
        }
        Ok(Devices {
            data: data.to_owned(),
            table: Mutex::new(Arc::new(table)),
            version: AtomicU64::new(1),
            changing: Mutex::default(),
            strangers: Mutex::default(),
            started: Instant::now(),
            wake: Mutex::default(),
            overrun: AtomicU64::new(0),
        })
    }

    /// Time since the hub started, on a clock nobody can set.
    pub fn clock(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn table(&self) -> Arc<Table> {
        Arc::clone(&lock(&self.table))
    }

    /// Another number than before once the devices have changed.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Whether there is a device called `name`.
    pub fn is_device(&self, name: &str) -> bool {
        self.table().named(name).is_some()
    }

    /// Lets `tell` know when the devices change or one that was silent sends.
    pub fn tell(&self, tell: mpsc::Sender<()>) {
        *lock(&self.wake) = Some(tell);
    }

    /// Wakes whoever misses devices.
    pub fn look(&self) {
        if let Some(t) = &*lock(&self.wake) {
            // Full means it is about to look.
            let _ = t.try_send(());
        }
    }

    /// Changes them, in the file first. Waits for the disk.
    fn change<T>(
        &self,
        change: impl FnOnce(&Table, &mut Vec<Arc<Device>>) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let _one = lock(&self.changing);
        let old = self.table();
        let mut devices = old.devices.clone();
        let done = change(&old, &mut devices).map_err(Failed::Asked)?;
        let new = Table::new(devices, old.unread.clone());
        replace(&self.data, FILE, &new.text()).map_err(Failed::File)?;
        // Who may be added is no longer among those who may be.
        let known = |s: &mut Stranger| new.find(s.address).is_none();
        lock(&self.strangers).latest.retain_mut(known);
        *lock(&self.table) = Arc::new(new);
        self.version.fetch_add(1, Ordering::AcqRel);
        self.look();
        Ok(done)
    }

    /// Adds one, which `by` asks for.
    ///
    /// # Errors
    /// If it makes no sense, or the file cannot be written.
    pub fn add(
        &self,
        given: &pb::DeviceSettings,
        by: &str,
        now: i64,
    ) -> Result<Arc<Device>, Failed> {
        self.change(|old, devices| {
            let new = Device::new(given, by, now)?;
            if new.name == HUB {
                return Err(format!("{HUB} is the hub's own name"));
            }
            if old.named(&new.name).is_some() {
                return Err(format!("there is a device called {} already", new.name));
            }
            old.check(&new)?;
            if devices.len() + old.unread.len() >= MAX_DEVICES {
                return Err(format!("there are {MAX_DEVICES} devices, the most"));
            }
            new.live.afresh(self.clock());
            let new = Arc::new(new);
            devices.push(Arc::clone(&new));
            Ok(new)
        })
    }

    /// Changes the one with the name `given` has, and gives it as it was and
    /// as it is.
    ///
    /// # Errors
    /// If there is none or it makes no sense, or the file cannot be written.
    pub fn set(&self, given: &pb::DeviceSettings) -> Result<(Arc<Device>, Arc<Device>), Failed> {
        self.change(|old, devices| {
            let at = old.named(&given.name);
            let slot = at.and_then(|i| devices.get_mut(i));
            let slot = slot.ok_or_else(|| format!("there is no device called {}", given.name))?;
            let was = Arc::clone(slot);
            let mut new = Device::new(given, &was.by, was.made)?;
            old.check(&new)?;
            new.more.clone_from(&was.more);
            new.live = Arc::clone(&was.live);
            // It has all its time again, and that it is back is not told.
            new.live.afresh(self.clock());
            new.live.silent.store(false, Relaxed);
            *slot = Arc::new(new);
            Ok((was, Arc::clone(slot)))
        })
    }

    /// Removes the one called `name`.
    ///
    /// # Errors
    /// If there is none, or the file cannot be written.
    pub fn remove(&self, name: &str) -> Result<Arc<Device>, Failed> {
        self.change(|old, devices| {
            let at = old.named(name);
            at.map(|i| devices.remove(i))
                .ok_or_else(|| format!("there is no device called {name}"))
        })
    }

    /// Records that `address`, which is no device's, sent `line`, or opened a
    /// connection. `kind` says what wrote the line, if that can be told.
    pub fn stranger(
        &self,
        address: IpAddr,
        over: Way,
        line: Option<&[u8]>,
        now: i64,
        kind: impl FnOnce(&str) -> &'static str,
    ) {
        let mut s = lock(&self.strangers);
        s.all += 1;
        let at = s.latest.iter().position(|s| s.address == address);
        let at = at.unwrap_or_else(|| {
            let new = Stranger {
                address,
                lines: 0,
                seen: now,
                line: String::new(),
                kind: "",
                over,
            };
            if s.latest.len() < MAX_STRANGERS {
                s.latest.push(new);
                return s.latest.len() - 1;
            }
            let all = s.latest.iter().enumerate();
            let (at, _) = all.min_by_key(|(_, s)| s.seen).unwrap_or((0, &new));
            if let Some(oldest) = s.latest.get_mut(at) {
                *oldest = new;
            }
            at
        });
        let Some(s) = s.latest.get_mut(at) else {
            return;
        };
        (s.lines, s.seen, s.over) = (s.lines + 1, now, over);
        if let Some(line) = line.filter(|_| s.line.is_empty()) {
            let line = line.get(..MAX_STRANGERS_LINE).unwrap_or(line);
            s.line = String::from_utf8_lossy(line).into_owned();
            s.kind = kind(&s.line);
        }
    }

    /// Those with `part` in their name or address, the silent ones first and
    /// then by name, of which at most `most` after the first `skip`; and how
    /// many there are.
    pub fn list(&self, part: &str, skip: usize, most: usize) -> (Vec<pb::Device>, usize) {
        let (part, now) = (part.to_lowercase(), self.clock());
        let table = self.table();
        let mut all: Vec<_> = table.devices.iter().filter(|d| d.has(&part)).collect();
        all.sort_by_key(|d| (d.state(now) != DeviceState::Silent, &d.name));
        let shown = all.iter().skip(skip).take(most);
        (shown.map(|d| d.told(now)).collect(), all.len())
    }

    /// How many there are that this version cannot read.
    pub fn unread(&self) -> usize {
        self.table().unread.len()
    }

    /// All lines of those that are no device, and who sent the latest.
    pub fn strangers(&self) -> (u64, Vec<pb::UnknownSender>) {
        let s = lock(&self.strangers);
        let of = |s: &Stranger| pb::UnknownSender {
            address: s.address.to_string(),
            lines: s.lines,
            last_seen_unix_nanos: s.seen,
            line: s.line.clone(),
            kind: s.kind.to_owned(),
            over: s.over,
        };
        let mut latest: Vec<_> = s.latest.iter().map(of).collect();
        latest.sort_by_key(|s| std::cmp::Reverse(s.last_seen_unix_nanos));
        (s.all, latest)
    }
}

/// Whether the hub in `dir` has a device called `name`, for the command line.
///
/// # Errors
/// If the file with them is there and cannot be read.
pub fn is_device(dir: &Path, name: &str) -> io::Result<bool> {
    let table = book::open(dir, FILE, HEAD, Table::parse)?;
    Ok(table.named(name).is_some())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    fn given(name: &str, from: &[&str]) -> pb::DeviceSettings {
        pb::DeviceSettings {
            name: name.into(),
            from: from.iter().map(|f| (*f).to_owned()).collect(),
            silent_after_minutes: 60,
            relay: name.starts_with("relay"),
        }
    }

    fn file(dir: &Dir) -> String {
        std::fs::read_to_string(dir.path().join(FILE)).unwrap()
    }

    fn who(d: &Devices, address: &str) -> Option<String> {
        let t = d.table();
        let at = t.find(address.parse::<IpAddr>().unwrap().to_canonical())?;
        Some(t.devices.get(at)?.name.clone())
    }

    fn refused<T>(r: Result<T, Failed>) -> String {
        match r {
            Err(Failed::Asked(why)) => why,
            Err(Failed::File(e)) => format!("file: {e}"),
            Ok(_) => "taken".to_owned(),
        }
    }

    #[test]
    fn devices_are_there_again_after_a_start() {
        let dir = Dir::new();
        let d = Devices::open(dir.path()).unwrap();
        d.add(&given("fw-1", &["10.0.0.1", "2001:db8::1"]), "gembit", 7)
            .unwrap();
        d.add(&given("relay-1", &[" 10.0.8.9/24 "]), "ann", 8)
            .unwrap();
        let text = "wardeon-devices 1\n\
                    device 1\nname fw-1\nby gembit\nmade 7\nsilent 60\nfrom 10.0.0.1\n\
                    from 2001:db8::1\n\
                    device 2\nname relay-1\nby ann\nmade 8\nsilent 60\nrelay\n\
                    from 10.0.8.0/24\n";
        assert_eq!(file(&dir), text);
        let again = Devices::open(dir.path()).unwrap();
        let (all, n) = again.list("", 0, 10);
        assert_eq!((&all, n), (&d.list("", 0, 10).0, 2));
        let settings = all.last().unwrap().settings.as_ref().unwrap();
        assert!(settings.relay && settings.from == ["10.0.8.0/24"]);
        assert!(is_device(dir.path(), "fw-1").unwrap());
        assert!(!is_device(dir.path(), "fw-2").unwrap());
        assert!(!is_device(Dir::new().path(), "fw-1").unwrap());
    }

    /// A newer hub wrote the file, and this is the one before it after a
    /// rollback.
    #[test]
    fn what_this_version_does_not_know_stays_in_the_file() {
        let dir = Dir::new();
        let known = "name fw-1\nby gembit\nmade 7\nsilent 60\n";
        let text = format!(
            "wardeon-devices 1\ndevice 1\n{known}from 10.0.0.1\ncolour green\n\
             device 2\nname odd\nmade 1\nby x\nsilent 60\nfrom a-serial-port\n"
        );
        std::fs::write(dir.path().join(FILE), text).unwrap();
        let d = Devices::open(dir.path()).unwrap();
        assert_eq!((d.list("", 0, 9).1, d.unread()), (1, 1));
        d.set(&given("fw-1", &["10.0.0.2"])).unwrap();
        d.add(&given("sw-1", &["10.0.0.3"]), "ann", 9).unwrap();
        let want = format!(
            "wardeon-devices 1\ndevice 1\n{known}from 10.0.0.2\ncolour green\n\
             device 2\nname sw-1\nby ann\nmade 9\nsilent 60\nfrom 10.0.0.3\n\
             device 2\nname odd\nmade 1\nby x\nsilent 60\nfrom a-serial-port\n"
        );
        assert_eq!(file(&dir), want);
        for text in ["", "wardeon-devices 2\n", "x"] {
            std::fs::write(dir.path().join(FILE), text).unwrap();
            let e = Devices::open(dir.path()).err().unwrap().to_string();
            assert!(e.contains("devices") && e.contains("begin"), "{e}");
        }
    }

    #[test]
    fn a_line_is_of_the_device_with_the_smallest_network() {
        let dir = Dir::new();
        let d = Devices::open(dir.path()).unwrap();
        d.add(&given("all", &["10.0.0.0/8", "fd00::/8"]), "a", 1)
            .unwrap();
        d.add(&given("site", &["10.1.0.0/16"]), "a", 1).unwrap();
        d.add(&given("fw-1", &["10.1.0.1/32", "::ffff:10.9.9.9"]), "a", 1)
            .unwrap();
        for (address, want) in [
            ("10.1.0.1", Some("fw-1")),
            ("::ffff:10.1.0.1", Some("fw-1")),
            ("10.9.9.9", Some("fw-1")),
            ("10.1.0.2", Some("site")),
            ("10.2.0.1", Some("all")),
            ("fd12::1", Some("all")),
            ("11.0.0.1", None),
            ("::1", None),
            // Not 10.1.0.1, for all its last four bytes.
            ("2001:db8::a01:1", None),
        ] {
            assert_eq!(who(&d, address).as_deref(), want, "{address}");
        }
        d.remove("site").unwrap();
        assert_eq!(who(&d, "10.1.0.2").as_deref(), Some("all"));
    }

    #[test]
    fn what_makes_no_sense_is_refused_and_changes_nothing() {
        let dir = Dir::new();
        let d = Devices::open(dir.path()).unwrap();
        d.add(&given("fw-1", &["10.0.0.1"]), "a", 1).unwrap();
        let (before, version) = (file(&dir), d.version());
        let many: Vec<_> = (0..17).map(|i| format!("10.0.1.{i}")).collect();
        let many: Vec<_> = many.iter().map(String::as_str).collect();
        for (name, from, want) in [
            (
                "fw-1",
                &["10.0.0.9"][..],
                "there is a device called fw-1 already",
            ),
            (
                "fw-2",
                &["10.0.0.1/32"],
                "what comes from 10.0.0.1 is from fw-1 already",
            ),
            (
                "fw-2",
                &[],
                "a device sends from 1 to 16 addresses or networks",
            ),
            (
                "fw-2",
                &many,
                "a device sends from 1 to 16 addresses or networks",
            ),
            ("fw-2", &["0.0.0.0/0"], "every address is in 0.0.0.0/0"),
            ("fw-2", &["::/0"], "every address is in ::/0"),
            (
                "fw-2",
                &["fw.example.com"],
                "\"fw.example.com\" is no address",
            ),
            ("fw-2", &["10.0.0.1\nfrom 10.0.0.2"], "is no address"),
            ("fw-2", &["10.0.0.0/33"], "is no address"),
            (
                "wardeon-hub",
                &["10.0.0.2"],
                "wardeon-hub is the hub's own name",
            ),
        ] {
            let why = refused(d.add(&given(name, from), "a", 1));
            assert!(why.contains(want), "{name} {from:?}: {why}");
        }
        for name in ["", "a b", "a\nname b", &"x".repeat(129)] {
            assert_ne!(refused(d.add(&given(name, &["10.0.0.2"]), "a", 1)), "taken");
        }
        for (minutes, fine) in [
            (0, true),
            (4, false),
            (5, true),
            (43_200, true),
            (43_201, false),
        ] {
            let new = pb::DeviceSettings {
                silent_after_minutes: minutes,
                ..given("fw-1", &["10.0.0.1"])
            };
            assert_eq!(d.set(&new).is_ok(), fine, "{minutes}");
        }
        d.set(&given("fw-1", &["10.0.0.1"])).unwrap();
        assert_eq!((file(&dir), d.version()), (before, version + 4));
    }

    #[test]
    fn a_change_keeps_what_a_device_did_and_wakes_who_misses_devices() {
        let dir = Dir::new();
        let d = Devices::open(dir.path()).unwrap();
        let (tell, mut told) = mpsc::channel(1);
        d.tell(tell);
        d.add(&given("fw-1", &["10.0.0.1"]), "a", 1).unwrap();
        assert_eq!(told.try_recv(), Ok(Some(())), "it may be due first");
        d.add(&given("sw-1", &["10.0.0.2"]), "a", 1).unwrap();
        let of = |name: &str| {
            let t = d.table();
            let found = t.devices.iter().find(|d| d.name == name);
            Arc::clone(found.unwrap())
        };
        of("fw-1").live.count(Way::Udp, 5, d.clock());
        let why = refused(d.set(&given("fw-1", &["10.0.0.9", "10.0.0.2"])));
        assert_eq!(why, "what comes from 10.0.0.2 is from sw-1 already");
        let _ = told.try_recv();
        d.set(&given("fw-1", &["10.0.0.1", "10.0.0.3"])).unwrap();
        assert_eq!(told.try_recv(), Ok(Some(())));
        let (all, _) = d.list("", 0, 9);
        assert_eq!(all.iter().map(|d| d.lines).collect::<Vec<_>>(), [1, 0]);

        // Those that are silent come first.
        let names = || d.list("", 0, 9).0.into_iter().filter_map(|d| d.settings);
        let names = || names().map(|s| s.name).collect::<Vec<_>>();
        assert_eq!(names(), ["fw-1", "sw-1"]);
        of("sw-1").live.silent.store(true, Relaxed);
        assert_eq!(names(), ["sw-1", "fw-1"]);
    }

    #[test]
    fn there_are_never_more_devices_than_may_be() {
        let dir = Dir::new();
        let d = Devices::open(dir.path()).unwrap();
        d.change(|_, all| {
            for i in 0..MAX_DEVICES {
                let from = format!("10.0.{}.{}", i / 256, i % 256);
                all.push(Arc::new(Device::new(
                    &given(&format!("d{i}"), &[&from]),
                    "a",
                    1,
                )?));
            }
            Ok(())
        })
        .unwrap();
        let why = refused(d.add(&given("one-more", &["10.9.0.1"]), "a", 1));
        assert!(why.contains("there are 1000 devices, the most"), "{why}");
        // Nothing of it is past what is read of the file.
        assert_eq!(Devices::open(dir.path()).unwrap().list("", 990, 50).1, 1000);
        assert_eq!(d.list("D99", 0, 50).1, 11);
        assert_eq!(d.list("10.0.3.2", 2, 3).0.len(), 3);
    }

    #[test]
    fn of_those_who_are_no_device_only_the_latest_are_kept() {
        let dir = Dir::new();
        let d = Devices::open(dir.path()).unwrap();
        let from = |i: u8| IpAddr::from([10, 0, 0, i]);
        for i in 0..200 {
            let line = [b'x'; 1000];
            d.stranger(from(i), Way::Udp, Some(&line), i64::from(i), |_| "Acme");
        }
        // The one that came longest ago is heard again and stays.
        d.stranger(from(168), Way::Tcp, None, 300, |_| "");
        d.stranger(from(250), Way::Tcp, None, 301, |_| "");
        let (all, latest) = d.strangers();
        assert_eq!((all, latest.len()), (202, MAX_STRANGERS));
        let first: Vec<_> = latest
            .iter()
            .take(3)
            .map(|s| (&*s.address, s.lines))
            .collect();
        assert_eq!(
            first,
            [("10.0.0.250", 1), ("10.0.0.168", 2), ("10.0.0.199", 1)]
        );
        assert!(latest.iter().all(|s| s.line.len() <= MAX_STRANGERS_LINE));
        assert!(
            !latest.iter().any(|s| s.address == "10.0.0.169"),
            "forgotten"
        );
        // Their first line is shown, with what it looks like.
        let later = Some(&b"later"[..]);
        d.stranger(from(199), Way::Udp, later, 302, |_| "Other");
        let (_, latest) = d.strangers();
        let s = latest.first().unwrap();
        assert!(s.lines == 2 && s.line.starts_with("xxx") && s.kind == "Acme");
        d.add(&given("fw-1", &["10.0.0.0/24"]), "a", 1).unwrap();
        assert_eq!(d.strangers(), (203, Vec::new()));
    }

    #[test]
    fn a_device_is_what_it_did_last() {
        let d = Device::new(&given("fw-1", &["10.0.0.1"]), "a", 1).unwrap();
        let at = |minutes: u64| Duration::from_secs(minutes * 60);
        let state = |minutes| d.state(at(minutes));
        assert_eq!(state(59), DeviceState::NotSeen);
        assert_eq!(state(60), DeviceState::Silent);
        assert!(d.live.count(Way::Udp, 1, at(61)));
        assert_eq!(state(62), DeviceState::Reporting);
        assert_eq!(state(71), DeviceState::Quiet);
        assert_eq!(state(121), DeviceState::Silent);
        d.live.count(Way::Tls, 1, at(122));
        let told = d.told(at(122));
        assert_eq!((told.lines, &*told.over), (2, &[Way::Udp, Way::Tls][..]));
        // That it still tells of connections says nothing of its log.
        d.live.count(Way::Netflow, 2, at(190));
        assert!(d.live.sends_both());
        let told = d.told(at(190));
        assert_eq!((told.lines, told.last_seen_unix_nanos), (3, 1));
        assert_eq!(told.state, DeviceState::Silent);
        // Of one that tells nothing else it is all there is.
        let d = Device::new(&given("sw-1", &["10.0.0.3"]), "a", 1).unwrap();
        for n in 1..=4 {
            let look = d.live.count(Way::Netflow, n, at(61));
            assert_eq!(look, n != 3, "{n}");
        }
        assert_eq!(d.state(at(62)), DeviceState::Reporting);
        assert!(!d.live.sends_both());
        // The one that is never missed.
        let patient = pb::DeviceSettings {
            silent_after_minutes: 0,
            ..given("fw-2", &["10.0.0.2"])
        };
        let d = Device::new(&patient, "a", 1).unwrap();
        assert_eq!(d.state(at(99_999)), DeviceState::NotSeen);
    }
}
