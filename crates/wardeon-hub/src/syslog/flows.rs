// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading NetFlow: versions 5 and 9, and IPFIX, which is version 10
//! (RFC 7011). ADR 0037.
//!
//! From version 9 on a device says now and then what its records have in them,
//! and sends the records without it. What it said is kept for each device and
//! each part of it, as two may use the same number for different things.
//!
//! Anybody who can send from a device's address may have written a packet, so
//! every length in it is held against what there is, and what is kept has a
//! ceiling.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use wardeon_core::{Event, ecs};
use wardeon_detect::decode::{NETFLOW, device, flow};

/// What devices have said about their records, kept for all of them together,
/// and for one of them.
const MAX_TEMPLATES: usize = 1024;
const MAX_OF_ONE: usize = 128;
/// The most fields of one record. Devices use up to about 60.
const MAX_FIELDS: usize = 128;
/// For how long a device may send records without saying what is in them.
/// Devices say it again every few minutes, and 30 is the most in use.
const PATIENCE: Duration = Duration::from_secs(40 * 60);
/// Devices that are waited for like that.
const MAX_AWAITED: usize = 256;

/// What a device saw go from one address to another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    pub from: Option<IpAddr>,
    pub to: Option<IpAddr>,
    pub from_port: u16,
    pub to_port: u16,
    pub protocol: u8,
    /// The flags of TCP that were seen, each as the bit it has there.
    pub flags: u8,
    pub bytes: u64,
    pub packets: u64,
    /// The same the other way, from those that tell both at once.
    pub back_bytes: u64,
    pub back_packets: u64,
    /// The numbers of the interfaces it came in by and went out by.
    pub ingress: u32,
    pub egress: u32,
    /// How long it took, in milliseconds.
    pub millis: u64,
    /// Of so many packets the device looked at one; 0 if it did not say.
    pub sampling: u32,
    pub verdict: Verdict,
}

/// What became of it, as far as the device says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    #[default]
    Unsaid,
    /// It was let through.
    Passed,
    /// It was not.
    Denied,
    /// A firewall let it begin. It tells of it again when it ends.
    Began,
}

impl Verdict {
    fn word(self) -> &'static str {
        match self {
            Verdict::Denied => "denied",
            Verdict::Began => "begins",
            Verdict::Unsaid | Verdict::Passed => "",
        }
    }
}

/// The number of TCP, and its flags from the lowest bit on.
const TCP: u8 = 6;
const SYN: u8 = 1 << 1;
const ACK: u8 = 1 << 4;
const FLAGS: [&str; 8] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];

/// Why a packet, or the rest of one, was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// One field of a record: its number and its length.
type Part = (u16, u16);

/// The length of a field that says its length itself.
const VARIES: u16 = u16::MAX;
/// In place of the number of one that only its maker knows.
const FOREIGN: u16 = 0;

/// What is in the records with this number.
struct Template {
    of: Key,
    parts: Vec<Part>,
    /// What its records are about is the device and not what passed it.
    options: bool,
    used: u64,
}

/// A device, the part of it that counts for itself, the version it speaks and
/// the number of the records.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    device: IpAddr,
    domain: u32,
    version: u16,
    id: u16,
}

/// What devices said of their records.
#[derive(Default)]
pub struct Reader {
    templates: Vec<Template>,
    clock: u64,
    /// Those whose records nobody can read yet, and since when.
    awaited: Vec<(Key, Instant)>,
}

/// What is left of a packet.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Broken> {
        let (now, rest) = self.0.split_at_checked(n).ok_or(Broken)?;
        self.0 = rest;
        Ok(now)
    }

    fn u16(&mut self) -> Result<u16, Broken> {
        Ok(u16::try_from(number(self.take(2)?)).unwrap_or(0))
    }

    fn u32(&mut self) -> Result<u32, Broken> {
        Ok(u32::try_from(number(self.take(4)?)).unwrap_or(0))
    }
}

/// The last 8 bytes as a number, the greatest byte first.
fn number(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// What the packet `bytes` is, for whoever asks who its sender may be.
pub fn named(bytes: &[u8]) -> &'static str {
    match bytes {
        [0, 5, ..] => "NetFlow version 5",
        [0, 9, ..] => "NetFlow version 9",
        [0, 10, ..] => "IPFIX",
        [0, 0, 0, 5, ..] => "sFlow, which Wardeon does not read",
        _ => "Something that is not NetFlow",
    }
}

/// The kind of device that sends what [`named`] calls so.
pub fn kind(name: &str) -> &'static str {
    if name.starts_with("NetFlow") || name == "IPFIX" {
        device(NETFLOW)
    } else {
        ""
    }
}

impl Reader {
    /// Calls `tell` for each flow in the packet `bytes` from `device`.
    ///
    /// # Errors
    /// If some of it makes no sense, or its device has not said for too long
    /// what it means. What came before that is told.
    pub fn read(
        &mut self,
        device: IpAddr,
        bytes: &[u8],
        now: Instant,
        mut tell: impl FnMut(&Flow),
    ) -> Result<(), Broken> {
        let mut b = Bytes(bytes);
        match b.u16()? {
            5 => version_5(b, tell),
            version @ (9 | 10) => {
                // IPFIX has its length there, and version 9 a count of what
                // is in it that devices disagree on.
                let length = usize::from(b.u16()?);
                if version == 10 {
                    b.0 = b.0.get(..length.saturating_sub(4)).ok_or(Broken)?;
                }
                // When it was sent, and the number of the packet.
                b.take(if version == 9 { 12 } else { 8 })?;
                let key = Key {
                    device,
                    domain: b.u32()?,
                    version,
                    id: 0,
                };
                self.sets(key, b, now, &mut tell)
            }
            _ => Err(Broken),
        }
    }

    fn sets(
        &mut self,
        key: Key,
        mut b: Bytes<'_>,
        now: Instant,
        tell: &mut impl FnMut(&Flow),
    ) -> Result<(), Broken> {
        let mut result = Ok(());
        // Some devices fill a packet up with zeros.
        while b.0.len() >= 4 {
            let (id, length) = (b.u16()?, usize::from(b.u16()?));
            let set = Bytes(b.take(length.checked_sub(4).ok_or(Broken)?)?);
            match (key.version, id) {
                (9, 0) | (10, 2) => self.templates(key, set, false)?,
                (9, 1) | (10, 3) => self.templates(key, set, true)?,
                (_, 256..) => {
                    let of = Key { id, ..key };
                    if !self.records(of, set, tell)? {
                        result = result.and(self.wait(of, now));
                    }
                }
                _ => {}
            }
        }
        result
    }

    /// Remembers what the records are like that come later.
    fn templates(&mut self, key: Key, mut b: Bytes<'_>, options: bool) -> Result<(), Broken> {
        // What is shorter fills it up.
        while b.0.len() >= 4 {
            let id = b.u16()?;
            let mut count = usize::from(b.u16()?);
            if id < 256 {
                break;
            }
            let of = Key { id, ..key };
            if count == 0 {
                self.templates.retain(|t| t.of != of);
                continue;
            }
            if options {
                let other = usize::from(b.u16()?);
                if key.version == 9 {
                    // Both are lengths, and four bytes say one field.
                    count = (count + other) / 4;
                }
            }
            if count > MAX_FIELDS {
                return Err(Broken);
            }
            let mut parts = Vec::with_capacity(count);
            for _ in 0..count {
                let (mut kind, length) = (b.u16()?, b.u16()?);
                if key.version == 10 && kind & 0x8000 != 0 {
                    b.take(4)?;
                    kind = FOREIGN;
                }
                parts.push((kind, length));
            }
            // A record of no length would never end.
            if parts.iter().all(|(_, length)| *length == 0) {
                return Err(Broken);
            }
            self.keep(of, parts, options);
        }
        Ok(())
    }

    fn keep(&mut self, of: Key, parts: Vec<Part>, options: bool) {
        self.awaited.retain(|(k, _)| *k != of);
        self.clock += 1;
        let used = self.clock;
        if let Some(t) = self.templates.iter_mut().find(|t| t.of == of) {
            (t.parts, t.options, t.used) = (parts, options, used);
            return;
        }
        for (most, mine) in [(MAX_OF_ONE, true), (MAX_TEMPLATES, false)] {
            let those = || {
                let all = self.templates.iter().enumerate();
                all.filter(|(_, t)| !mine || t.of.device == of.device)
            };
            if those().count() >= most
                && let Some((at, _)) = those().min_by_key(|(_, t)| t.used)
            {
                self.templates.swap_remove(at);
            }
        }
        self.templates.push(Template {
            of,
            parts,
            options,
            used,
        });
    }

    /// Tells the records in `b`. `false` if nobody knows what they are.
    fn records(
        &mut self,
        of: Key,
        mut b: Bytes<'_>,
        tell: &mut impl FnMut(&Flow),
    ) -> Result<bool, Broken> {
        let Some(t) = self.templates.iter_mut().find(|t| t.of == of) else {
            return Ok(false);
        };
        self.clock += 1;
        t.used = self.clock;
        if t.options {
            return Ok(true);
        }
        let least = t.parts.iter().map(|(_, n)| least(*n)).sum::<usize>();
        while b.0.len() >= least {
            let mut f = Flow::default();
            let mut times = Times::default();
            for &(kind, length) in &t.parts {
                let length = match length {
                    VARIES => match number(b.take(1)?) {
                        255 => usize::from(b.u16()?),
                        n => usize::try_from(n).unwrap_or(0),
                    },
                    n => usize::from(n),
                };
                f.field(kind, b.take(length)?, &mut times);
            }
            f.millis = times.took();
            tell(&f);
        }
        Ok(true)
    }

    /// Waits for what the records of `of` are.
    fn wait(&mut self, of: Key, now: Instant) -> Result<(), Broken> {
        if let Some((_, since)) = self.awaited.iter().find(|(k, _)| *k == of) {
            let late = now.saturating_duration_since(*since) > PATIENCE;
            return if late { Err(Broken) } else { Ok(()) };
        }
        if self.awaited.len() >= MAX_AWAITED {
            self.awaited.remove(0);
        }
        self.awaited.push((of, now));
        Ok(())
    }
}

/// The fewest bytes a field of this length takes.
fn least(length: u16) -> usize {
    if length == VARIES {
        1
    } else {
        usize::from(length)
    }
}

/// When a flow began and ended, in milliseconds on one clock of the device,
/// of which it has several.
#[derive(Default)]
struct Times {
    began: Option<u64>,
    ended: Option<u64>,
    took: Option<u64>,
}

impl Times {
    fn took(&self) -> u64 {
        let between = self.began.zip(self.ended);
        let took = self.took.or(between.map(|(a, b)| b.saturating_sub(a)));
        took.unwrap_or(0)
    }
}

impl Flow {
    /// Takes in the field with this number. The numbers are those of IPFIX,
    /// which has kept the ones of version 9.
    fn field(&mut self, kind: u16, bytes: &[u8], t: &mut Times) {
        // A longer one has no room to be a number, and is none.
        let n = if bytes.len() > 8 { 0 } else { number(bytes) };
        let small = |n: u64| u32::try_from(n).unwrap_or(0);
        let port = |n: u64| u16::try_from(n).unwrap_or(0);
        match kind {
            1 | 85 => self.bytes = n,
            2 | 86 => self.packets = n,
            4 => self.protocol = u8::try_from(n).unwrap_or(0),
            // IPFIX has two bytes for it, and the second has the flags.
            6 => self.flags = u8::try_from(n & 0xff).unwrap_or(0),
            7 => self.from_port = port(n),
            8 | 27 => self.from = address(bytes).or(self.from),
            10 => self.ingress = small(n),
            11 => self.to_port = port(n),
            12 | 28 => self.to = address(bytes).or(self.to),
            14 => self.egress = small(n),
            21 | 153 => t.ended = Some(n),
            22 | 152 => t.began = Some(n),
            150 => t.began = Some(n.saturating_mul(1000)),
            151 => t.ended = Some(n.saturating_mul(1000)),
            34 | 305 => self.sampling = small(n),
            // The first two bits say what became of it, and the others why.
            89 => match n >> if bytes.len() == 4 { 30 } else { 6 } {
                1 => self.verdict = Verdict::Passed,
                2 => self.verdict = Verdict::Denied,
                _ => {}
            },
            161 => t.took = Some(n),
            // What a firewall did, as Cisco's ASA says it by either number.
            233 | 40005 => match n {
                1 => self.verdict = Verdict::Began,
                3 => self.verdict = Verdict::Denied,
                _ => {}
            },
            231 => self.bytes = n,
            232 => self.back_bytes = n,
            298 => self.packets = n,
            299 => self.back_packets = n,
            _ => {}
        }
    }

    /// Whether it says who spoke to whom.
    pub fn is_connection(&self) -> bool {
        self.from.is_some() && self.to.is_some()
    }

    /// Whether it is the answers of a connection: it came from a port where a
    /// service is, and went to one that was picked for this connection only.
    ///
    /// Whoever searches for open ports may send from such a port too. What he
    /// asks with has no mark that it answers anything.
    fn is_answer(&self) -> bool {
        if self.protocol == TCP && self.flags & (SYN | ACK) == SYN {
            return false;
        }
        let (from, to) = (self.from_port, self.to_port);
        let picked = |port| port >= 32_768;
        from != 0 && (from < 1024 && to >= 1024 || !picked(from) && picked(to))
    }

    /// Writes it into `e`. `text` is to write in.
    pub fn tell(&self, e: &mut Event, text: &mut String) {
        let (Some(from), Some(to)) = (self.from, self.to) else {
            return;
        };
        write(text, format_args!("{}", self.protocol));
        let over = flow::transport(text).unwrap_or("");
        e.push_field(ecs::EVENT_CATEGORY, "network");
        match self.verdict {
            Verdict::Unsaid => {}
            Verdict::Passed => drop(e.push_field(ecs::EVENT_TYPE, "allowed")),
            Verdict::Denied => drop(e.push_field(ecs::EVENT_TYPE, "denied")),
            Verdict::Began => drop(e.push_field(ecs::EVENT_TYPE, "start")),
        }
        for (name, ip) in [(ecs::SOURCE_IP, from), (ecs::DESTINATION_IP, to)] {
            write(text, format_args!("{ip}"));
            e.push_field(name, text);
        }
        if !over.is_empty() {
            e.push_field(ecs::NETWORK_TRANSPORT, over);
        }
        let nanos = self.millis.saturating_mul(1_000_000);
        // Of one packet in one is of all of them.
        let sampling = if self.sampling > 1 { self.sampling } else { 0 };
        for (name, n) in [
            (ecs::SOURCE_PORT, u64::from(self.from_port)),
            (ecs::DESTINATION_PORT, self.to_port.into()),
            (ecs::SOURCE_BYTES, self.bytes),
            (flow::SOURCE_PACKETS, self.packets),
            (ecs::DESTINATION_BYTES, self.back_bytes),
            (flow::DESTINATION_PACKETS, self.back_packets),
            (ecs::INGRESS_ID, self.ingress.into()),
            (ecs::EGRESS_ID, self.egress.into()),
            (ecs::EVENT_DURATION, nanos),
            (flow::SAMPLING, sampling.into()),
        ] {
            if n > 0 {
                write(text, format_args!("{n}"));
                e.push_field(name, text);
            }
        }
        if self.is_answer() {
            e.push_field(flow::REPLY, "true");
        }
        if self.protocol == TCP && self.flags != 0 {
            text.clear();
            for (i, name) in FLAGS.iter().enumerate() {
                if self.flags >> i & 1 == 1 {
                    let space = if text.is_empty() { "" } else { " " };
                    let _ = write!(text, "{space}{name}");
                }
            }
            e.push_field(flow::FLAGS, text);
        }
        write(text, format_args!("{from} to {to}"));
        if self.to_port > 0 {
            let _ = write!(text, " port {}", self.to_port);
        }
        for word in [over, self.verdict.word()] {
            let space = if word.is_empty() { "" } else { " " };
            let _ = write!(text, "{space}{word}");
        }
        let _ = write!(text, ", {} bytes", self.bytes);
        if self.back_bytes > 0 {
            let _ = write!(text, " and {} back", self.back_bytes);
        }
        e.set_message(text);
    }
}

/// Makes `text` what `what` says.
fn write(text: &mut String, what: std::fmt::Arguments<'_>) {
    text.clear();
    let _ = text.write_fmt(what);
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(four) = <[u8; 4]>::try_from(bytes) {
        return Some(Ipv4Addr::from(four).into());
    }
    let six = Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
    Some(IpAddr::from(six).to_canonical())
}

/// The version without templates: 48 bytes for each.
fn version_5(mut b: Bytes<'_>, mut tell: impl FnMut(&Flow)) -> Result<(), Broken> {
    let count = b.u16()?;
    // Times, its number and the part of the device it is from.
    b.take(18)?;
    // The first two bits say how it was picked.
    let sampling = u32::from(b.u16()? & 0x3fff);
    for _ in 0..count {
        let mut r = Bytes(b.take(48)?);
        let (from, to, _next) = (r.take(4)?, r.take(4)?, r.take(4)?);
        let (ingress, egress) = (r.u16()?, r.u16()?);
        let (packets, bytes) = (r.u32()?, r.u32()?);
        let (began, ended) = (r.u32()?, r.u32()?);
        let (from_port, to_port) = (r.u16()?, r.u16()?);
        let rest = r.take(3)?;
        tell(&Flow {
            from: address(from),
            to: address(to),
            from_port,
            to_port,
            flags: rest.get(1).copied().unwrap_or(0),
            protocol: rest.get(2).copied().unwrap_or(0),
            bytes: bytes.into(),
            packets: packets.into(),
            ingress: ingress.into(),
            egress: egress.into(),
            millis: ended.wrapping_sub(began).into(),
            sampling,
            ..Flow::default()
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub mod tests {
    use wardeon_core::Limits;

    use super::*;

    /// What softflowd 1.1.0 sends of three connections, in each version.
    const SOFTFLOWD: &str = include_str!("flows/softflowd.hex");

    pub fn packets() -> Vec<Vec<u8>> {
        let byte = |two: &[u8]| {
            let text = std::str::from_utf8(two).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        };
        let line = |l: &str| l.as_bytes().chunks(2).map(byte).collect();
        SOFTFLOWD.lines().map(line).collect()
    }

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    fn read(r: &mut Reader, of: IpAddr, packet: &[u8]) -> (Vec<Flow>, Result<(), Broken>) {
        let mut all = Vec::new();
        let result = r.read(of, packet, Instant::now(), |f| all.push(*f));
        (all, result)
    }

    fn event(f: &Flow) -> Event {
        let mut e = Event::new(0, NETFLOW, Limits::DEFAULT);
        f.tell(&mut e, &mut String::new());
        e
    }

    /// Everything in it but the addresses, ports and what it went over.
    fn rest(e: &Event) -> String {
        const SAID: [&str; 6] = [
            ecs::EVENT_CATEGORY,
            ecs::NETWORK_TRANSPORT,
            ecs::SOURCE_IP,
            ecs::SOURCE_PORT,
            ecs::DESTINATION_IP,
            ecs::DESTINATION_PORT,
        ];
        let rest = e.fields().filter(|(n, _)| !SAID.contains(n));
        let rest: Vec<_> = rest.map(|(n, v)| format!("{n}={v}")).collect();
        rest.join(" ")
    }

    /// A packet of IPFIX with these sets, each a number and what is in it.
    fn ipfix(domain: u32, sets: &[(u16, &[u8])]) -> Vec<u8> {
        let mut p = vec![0, 10, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1];
        p.extend(domain.to_be_bytes());
        for (id, set) in sets {
            p.extend(id.to_be_bytes());
            p.extend(u16::try_from(set.len() + 4).unwrap().to_be_bytes());
            p.extend(*set);
        }
        let length = u16::try_from(p.len()).unwrap().to_be_bytes();
        p[2..4].copy_from_slice(&length);
        p
    }

    fn words(all: &[u16]) -> Vec<u8> {
        all.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    /// Source and destination of IPv4 and their ports.
    const FOUR: [u16; 10] = [256, 4, 8, 4, 12, 4, 7, 2, 11, 2];
    const ONE: [u8; 12] = [10, 0, 0, 5, 192, 0, 2, 1, 200, 34, 1, 187];

    #[test]
    fn what_softflowd_sends_is_read_in_every_version() {
        let mut reader = Reader::default();
        let all: Vec<_> = packets()
            .iter()
            .map(|p| {
                let (flows, result) = read(&mut reader, A, p);
                assert_eq!(result, Ok(()));
                flows
            })
            .collect();
        let told = |flows: &[Flow]| -> Vec<(String, String)> {
            let of = |f: &Flow| {
                let e = event(f);
                (e.message().to_owned(), rest(&e))
            };
            flows.iter().map(of).collect()
        };
        let v9 = told(&all[1]);
        let want = [
            (
                "10.0.0.2 to 10.0.0.5 port 40000 udp, 118 bytes",
                "source.bytes=118 source.packets=1 netflow.reply=true",
            ),
            (
                "10.0.0.5 to 10.0.0.2 port 53 udp, 58 bytes",
                "source.bytes=58 source.packets=1",
            ),
            (
                "2001:db8::1 to 2001:db8::5 port 51235 tcp, 2240 bytes",
                "source.bytes=2240 source.packets=4 event.duration=1750000000 \
                 netflow.reply=true netflow.tcp_flags=FIN SYN PSH ACK",
            ),
            (
                "2001:db8::5 to 2001:db8::1 port 22 tcp, 240 bytes",
                "source.bytes=240 source.packets=4 event.duration=1750000000 \
                 netflow.tcp_flags=FIN SYN ACK",
            ),
            (
                "10.0.0.5 to 192.0.2.1 port 443 tcp, 160 bytes",
                "source.bytes=160 source.packets=4 event.duration=2250000000 \
                 netflow.tcp_flags=FIN SYN ACK",
            ),
            (
                "192.0.2.1 to 10.0.0.5 port 51234 tcp, 4240 bytes",
                "source.bytes=4240 source.packets=6 event.duration=2250000000 \
                 netflow.reply=true netflow.tcp_flags=FIN SYN PSH ACK",
            ),
        ];
        let want = want.map(|(a, b)| (a.to_owned(), b.to_owned()));
        assert_eq!(v9, want);
        assert_eq!(told(&all[2]), want, "IPFIX says the same");
        // Version 5 has no IPv6, and another clock.
        let v5: Vec<_> = told(&all[0]).into_iter().map(|(m, _)| m).collect();
        let of = [0, 1, 4, 5].map(|i: usize| want[i].0.clone());
        assert_eq!(v5, of);
        let one = event(&all[1][4]);
        for (name, value) in [
            (ecs::SOURCE_IP, "10.0.0.5"),
            (ecs::SOURCE_PORT, "51234"),
            (ecs::DESTINATION_IP, "192.0.2.1"),
            (ecs::DESTINATION_PORT, "443"),
            (ecs::NETWORK_TRANSPORT, "tcp"),
            (ecs::EVENT_CATEGORY, "network"),
        ] {
            assert_eq!(one.field(name), Some(value), "{name}");
        }
    }

    /// What a Cisco ASA says: both ways at once, and what it did.
    #[test]
    fn what_a_firewall_did_is_told() {
        let template = words(&[
            300, 9, 8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 233, 1, 231, 4, 232, 4, 10, 2,
        ]);
        let mut r = Reader::default();
        let mut of = |event: u8, sent: u8, back: u8| {
            let mut record = ONE.to_vec();
            record.extend([6, event, 0, 0, 0, sent, 0, 0, 0, back, 0, 3]);
            let p = ipfix(1, &[(2, &template), (300, &record)]);
            let (flows, result) = read(&mut r, A, &p);
            assert_eq!((flows.len(), result), (1, Ok(())));
            let e = event_of(&flows[0]);
            (e.message().to_owned(), rest(&e))
        };
        fn event_of(f: &Flow) -> Event {
            event(f)
        }
        let to = "10.0.0.5 to 192.0.2.1 port 443 tcp";
        let what = |a: &str, b: &str| (format!("{to}{a}"), b.to_owned());
        let interface = "observer.ingress.interface.id=3";
        let denied = what(
            " denied, 0 bytes",
            &format!("event.type=denied {interface}"),
        );
        assert_eq!(of(3, 0, 0), denied);
        let began = what(" begins, 0 bytes", &format!("event.type=start {interface}"));
        assert_eq!(of(1, 0, 0), began);
        let ended = what(
            ", 7 bytes and 9 back",
            &format!("source.bytes=7 destination.bytes=9 {interface}"),
        );
        assert_eq!(of(2, 7, 9), ended);
    }

    #[test]
    fn a_router_says_what_it_let_through() {
        let mut r = Reader::default();
        for (status, want) in [
            (0x40, Verdict::Passed),
            (0x80, Verdict::Denied),
            (0xc0, Verdict::Unsaid),
            (0, Verdict::Unsaid),
        ] {
            let p = ipfix(
                1,
                &[
                    (2, &words(&[256, 3, 8, 4, 12, 4, 89, 1])),
                    (256, &[10, 0, 0, 5, 192, 0, 2, 1, status]),
                ],
            );
            assert_eq!(read(&mut r, A, &p).0[0].verdict, want, "{status}");
            let wide = ipfix(
                1,
                &[
                    (2, &words(&[256, 3, 8, 4, 12, 4, 89, 4])),
                    (256, &[10, 0, 0, 5, 192, 0, 2, 1, status, 0, 0, 1]),
                ],
            );
            assert_eq!(read(&mut r, A, &wide).0[0].verdict, want, "{status}");
        }
    }

    #[test]
    fn fields_of_any_length_and_of_a_maker_are_passed_over() {
        // A name that says its length, one of a maker, and the addresses.
        let template = words(&[
            256,
            6,
            82,
            VARIES,
            0x8000 | 8,
            VARIES,
            0,
            9,
            8,
            4,
            12,
            4,
            7,
            2,
            11,
            2,
        ]);
        let mut record = vec![3, b'e', b't', b'h', 255, 1, 4];
        record.extend([7; 260]);
        record.extend(ONE);
        let twice = [record.clone(), record.clone()].concat();
        let p = ipfix(1, &[(2, &template), (256, &twice)]);
        let (flows, result) = read(&mut Reader::default(), A, &p);
        assert_eq!((flows.len(), result), (2, Ok(())));
        assert_eq!(flows[0], flows[1]);
        assert_eq!(event(&flows[1]).field(ecs::SOURCE_IP), Some("10.0.0.5"));
        // One that says it is longer than what there is.
        let short = ipfix(
            1,
            &[(256, &[200, 1, 2, 3, 4, 5, 6, 7, 8, 9, 1, 1, 1, 1, 1])],
        );
        let mut r = Reader::default();
        let _ = read(&mut r, A, &p);
        assert_eq!(read(&mut r, A, &short), (Vec::new(), Err(Broken)));
    }

    /// Two devices, or two parts of one, may use a number for different
    /// things.
    #[test]
    fn what_one_says_of_its_records_holds_for_it_alone() {
        let mut r = Reader::default();
        let template = words(&[&[FOUR[0], 4], &FOUR[2..]].concat());
        let says = ipfix(1, &[(2, &template)]);
        let sends = |domain| ipfix(domain, &[(256, &ONE)]);
        assert_eq!(read(&mut r, A, &sends(1)), (Vec::new(), Ok(())));
        assert_eq!(read(&mut r, A, &says), (Vec::new(), Ok(())));
        assert_eq!(read(&mut r, A, &sends(1)).0.len(), 1);
        assert_eq!(read(&mut r, A, &sends(2)).0.len(), 0);
        assert_eq!(read(&mut r, B, &sends(1)).0.len(), 0);
        // It may say something else later, and take it back.
        let turned = words(&[256, 2, 12, 4, 8, 4]);
        let _ = read(&mut r, A, &ipfix(1, &[(2, &turned)]));
        let (flows, _) = read(&mut r, A, &ipfix(1, &[(256, &ONE[..8])]));
        assert_eq!(flows[0].from, Some(IpAddr::from([192, 0, 2, 1])));
        let _ = read(&mut r, A, &ipfix(1, &[(2, &words(&[256, 0]))]));
        assert_eq!(read(&mut r, A, &sends(1)).0.len(), 0);
        assert!(r.templates.is_empty());
    }

    #[test]
    fn what_nobody_can_read_is_told_only_when_it_lasts() {
        let (mut r, start) = (Reader::default(), Instant::now());
        let p = ipfix(1, &[(256, &ONE)]);
        let mut at = |minutes: u64| {
            let now = start + Duration::from_secs(minutes * 60);
            r.read(A, &p, now, |_| {})
        };
        assert_eq!([at(0), at(39), at(41)], [Ok(()), Ok(()), Err(Broken)]);
        for n in 0..2 * u32::try_from(MAX_AWAITED).unwrap() {
            let _ = read(&mut r, A, &ipfix(n, &[(256, &ONE)]));
        }
        assert_eq!(r.awaited.len(), MAX_AWAITED);
    }

    /// Makers number their own fields from 32768 in version 9, as Cisco's
    /// firewalls do. Only in IPFIX does such a number say that four more bytes
    /// name the maker.
    #[test]
    fn a_maker_is_named_only_in_ipfix() {
        let mut p = words(&[9, 2, 0, 0, 0, 1, 0, 1, 0, 7]);
        let template = words(&[&[256, 5, 33000, 2], &FOUR[2..]].concat());
        for (id, set) in [(0, template), (256, [&[1, 2][..], &ONE].concat())] {
            p.extend(words(&[id, u16::try_from(set.len() + 4).unwrap()]));
            p.extend(set);
        }
        let (flows, read) = read(&mut Reader::default(), A, &p);
        assert_eq!(read, Ok(()));
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].from, Some(IpAddr::from([10, 0, 0, 5])));
        assert_eq!(flows[0].to_port, 443);
    }

    /// A device counts the milliseconds since it started in 32 bits, which are
    /// used up after seven weeks, and begins again.
    #[test]
    fn a_connection_lasts_as_long_as_it_did_when_the_clock_begins_again() {
        let mut p = words(&[5, 1]);
        p.resize(24 + 48, 0);
        p[24 + 24..][..8].copy_from_slice(&words(&[0xffff, 0xff00, 0, 0x100]));
        let (flows, read) = read(&mut Reader::default(), A, &p);
        assert_eq!(read, Ok(()));
        assert_eq!(flows[0].millis, 512);
    }

    #[test]
    fn nobody_makes_the_hub_remember_more_than_it_may() {
        let mut r = Reader::default();
        let template = words(&[&[FOUR[0], 4], &FOUR[2..]].concat());
        let first = ipfix(9, &[(2, &template)]);
        let _ = read(&mut r, B, &first);
        for domain in 0..3 * u32::try_from(MAX_OF_ONE).unwrap() {
            let _ = read(&mut r, A, &ipfix(domain, &[(2, &template)]));
            // One that is used stays.
            let used = read(&mut r, A, &ipfix(0, &[(256, &ONE)]));
            assert_eq!(used.0.len(), 1, "{domain}");
        }
        assert_eq!(r.templates.len(), MAX_OF_ONE + 1);
        assert_eq!(read(&mut r, B, &ipfix(9, &[(256, &ONE)])).0.len(), 1);
        for n in 0..2 * u32::try_from(MAX_TEMPLATES).unwrap() {
            let of = IpAddr::from(Ipv4Addr::from(n));
            let _ = read(&mut r, of, &first);
        }
        assert_eq!(r.templates.len(), MAX_TEMPLATES);
    }

    #[test]
    fn records_that_would_never_end_are_not_believed() {
        let mut r = Reader::default();
        let many = u16::try_from(MAX_FIELDS).unwrap() + 1;
        let long: Vec<u16> = [256, many]
            .into_iter()
            .chain((0..many).flat_map(|_| [1, 1]))
            .collect();
        for wrong in [words(&[256, 2, 8, 0, 12, 0]), words(&long)] {
            let p = ipfix(1, &[(2, &wrong), (256, &ONE)]);
            assert_eq!(read(&mut r, A, &p), (Vec::new(), Err(Broken)));
            assert!(r.templates.is_empty());
        }
        // A set that is shorter than its own beginning.
        let mut p = ipfix(1, &[(256, &ONE)]);
        p[16 + 3] = 3;
        assert_eq!(read(&mut r, A, &p).1, Err(Broken));
    }

    #[test]
    fn the_way_back_is_told_from_the_way_there() {
        let of = |from_port, to_port, protocol, flags| {
            let f = Flow {
                from_port,
                to_port,
                protocol,
                flags,
                ..Flow::default()
            };
            f.is_answer()
        };
        let all = SYN | ACK;
        assert!(of(443, 51234, TCP, all) && !of(51234, 443, TCP, all));
        assert!(of(3389, 51234, TCP, all) && !of(51234, 3389, TCP, all));
        assert!(of(53, 2000, 17, 0) && !of(2000, 53, 17, 0));
        assert!(!of(123, 123, 17, 0) && !of(0, 2048, 1, 0));
        assert!(!of(50000, 51234, TCP, all), "nobody knows");
        // Somebody who searches, from a port that looks like a service.
        assert!(!of(53, 3389, TCP, SYN) && !of(443, 51234, TCP, SYN));
        // And no answer has the flags of TCP who does not speak it.
        assert!(of(53, 51234, 17, SYN));
    }

    /// Whoever can send from a device's address can send anything.
    #[test]
    fn nonsense_harms_nobody() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % u64::try_from(below).unwrap()).unwrap()
        };
        let mut r = Reader::default();
        let (mut all, mut text) = (0_usize, String::new());
        let mut e = Event::new(0, NETFLOW, Limits::DEFAULT);
        let good = packets();
        for _ in 0..60_000 {
            let mut p = good[random(good.len())].clone();
            for _ in 0..random(6) {
                let at = random(p.len());
                p[at] = [0, 1, 4, 255, 128, u8::try_from(random(256)).unwrap()][random(6)];
            }
            if random(4) == 0 {
                p.truncate(random(p.len()) + 1);
            }
            let _ = r.read(A, &p, Instant::now(), |f| {
                e.reset(0, NETFLOW);
                f.tell(&mut e, &mut text);
                all += 1;
            });
            assert!(r.templates.len() <= MAX_OF_ONE && r.awaited.len() <= MAX_AWAITED);
        }
        // Each of the fewest bytes a record has is one flow at most.
        assert!(all > 100_000 && all < 60_000 * 700, "{all}");
    }
}
