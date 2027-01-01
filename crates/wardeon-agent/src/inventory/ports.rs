// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who listens on this host for others to connect.
//!
//! The kernel lists the sockets that listen before all others, and makes the
//! list as it is read. So on a gateway with fifty thousand connections it
//! costs no more than on one with none: reading stops at the first of those.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Duration;

use super::PORTS;
use super::accounts::Names;
use super::body::Body;
use super::read::{Reader, hex, number, split, words};

const MAX_PORTS: usize = 2_000;
/// The most sockets over UDP looked at. A server for names may have thousands
/// for a moment each.
const MAX_LOOKED: usize = 10_000;
/// How long a socket over UDP must be there to be one that somebody listens
/// on. Nothing in it says so, and whoever asks something has one for as long
/// as the answer takes.
const STAYS: Duration = Duration::from_secs(2);

/// The right to see what other programs have open.
const SEE_PROGRAMS: u32 = 19;

const TCP: &str = "tcp";
const UDP: &str = "udp";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Socket {
    transport: &'static str,
    port: u16,
    address: IpAddr,
    user: u64,
    inode: u64,
}

/// The address and port in `0100007F:0035`. Each four bytes of the address are
/// a number as this processor keeps it.
fn address(text: &[u8]) -> Option<(IpAddr, u16)> {
    let (address, port) = split(text, b':');
    let part = |i: usize| {
        let part = hex(address.get(i * 8..i * 8 + 8)?)?;
        u32::try_from(part).ok().map(u32::to_ne_bytes)
    };
    let ip = if address.len() == 8 {
        Ipv4Addr::from(part(0)?).into()
    } else {
        let all = [part(0)?, part(1)?, part(2)?, part(3)?];
        let bits = all
            .iter()
            .flatten()
            .fold(0u128, |n, b| n << 8 | u128::from(*b));
        Ipv6Addr::from(bits).into()
    };
    Some((ip, u16::try_from(hex(port)?).ok()?))
}

/// Who listens, from `/proc/net`.
///
/// # Errors
/// If it cannot be read. What is missing then is not closed.
fn sockets(net: &Path, reader: &mut Reader, all: &mut Vec<Socket>) -> io::Result<()> {
    all.clear();
    for (file, transport, listens) in [
        ("tcp", TCP, &b"0A"[..]),
        ("tcp6", TCP, b"0A"),
        ("udp", UDP, b"07"),
        ("udp6", UDP, b"07"),
    ] {
        let mut looked = 0;
        let read = reader.lines(&net.join(file), |l| {
            let mut words = words(l).skip(1);
            let (own, state) = (words.next(), words.nth(1));
            let (user, inode) = (words.nth(3), words.nth(1));
            let (Some((address, port)), Some(state)) = (own.and_then(address), state) else {
                // What the columns are called.
                return ControlFlow::Continue(());
            };
            looked += 1;
            if state == listens && port != 0 {
                let id = |t: Option<&[u8]>| t.and_then(number).unwrap_or_default();
                all.push(Socket {
                    transport,
                    port,
                    address,
                    user: id(user),
                    inode: id(inode),
                });
            } else if transport == TCP {
                return ControlFlow::Break(());
            }
            if looked < MAX_LOOKED {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        });
        match read {
            // A system without IPv6 has not all of them.
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    all.sort_unstable();
    Ok(())
}

/// Who listens as far as two looks can tell. Over TCP that is who did in
/// either: a service that starts again is gone for a moment, and nobody wants
/// to hear of that. Over UDP it is who did in both, see [`STAYS`].
fn of_both(before: &[Socket], now: &[Socket], all: &mut Vec<Socket>) {
    let was = |s: &&Socket| before.binary_search(s).is_ok();
    let is = |s: &&Socket| now.binary_search(s).is_ok();
    all.clear();
    all.extend(now.iter().filter(|s| s.transport == TCP || was(s)));
    all.extend(before.iter().filter(|s| s.transport == TCP && !is(s)));
    all.sort_unstable();
}

/// What is known of who listens between two looks.
#[derive(Debug, Default)]
pub struct Ports {
    now: Vec<Socket>,
    before: Vec<Socket>,
    here: Vec<Socket>,
    /// What was written last, which is then written again only if it changed.
    told: Vec<Socket>,
    looked: bool,
    /// Whether this program may see which one has a socket.
    sees: bool,
}

impl Ports {
    /// Looks again and writes who listens, if that changed or with `all`. Says
    /// whether it did.
    pub fn write(
        &mut self,
        root: &Path,
        names: &Names,
        all: bool,
        reader: &mut Reader,
        to: &mut Body,
    ) -> bool {
        let net = root.join("proc/net");
        if !self.looked {
            self.looked = true;
            self.sees = sees_programs(root, reader);
            let _ = sockets(&net, reader, &mut self.now);
            std::thread::sleep(STAYS);
        }
        // Into the place of the one before the last.
        if sockets(&net, reader, &mut self.before).is_err() {
            self.before.clone_from(&self.now);
            return false;
        }
        std::mem::swap(&mut self.now, &mut self.before);
        of_both(&self.before, &self.now, &mut self.here);
        if !all && self.here == self.told {
            return false;
        }
        std::mem::swap(&mut self.here, &mut self.told);
        let mut programs = Vec::new();
        if self.sees {
            programs = owners(&root.join("proc"), &self.told, reader);
        }
        // Several that share a port, as a program with one for each processor
        // has them, are one to whoever connects.
        let key = |s: &Socket| (s.transport, s.port, s.address, s.user);
        for same in self.told.chunk_by(|a, b| key(a) == key(b)) {
            let Some(s) = same.first() else { continue };
            let has = |i: u64| same.iter().any(|s| s.inode == i);
            let of = programs.iter().find(|(i, _)| has(*i));
            to.item(PORTS, MAX_PORTS, |p| {
                p.text(1, s.transport.as_bytes());
                p.text(2, s.address.to_string().as_bytes());
                p.number(3, s.port.into());
                p.text(4, &names.of(s.user));
                p.text(5, of.map_or(&[][..], |(_, name)| name));
            });
        }
        true
    }
}

/// Whether this program has the right to.
fn sees_programs(root: &Path, reader: &mut Reader) -> bool {
    let mut has = false;
    let _ = reader.lines(&root.join("proc/self/status"), |l| {
        let (name, rights) = split(l, b':');
        if name == b"CapEff" {
            has = hex(rights.trim_ascii()).unwrap_or(0) >> SEE_PROGRAMS & 1 == 1;
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    });
    has
}

/// The names of the programs that have `sockets` open, by the number of the
/// socket.
fn owners(proc: &Path, sockets: &[Socket], reader: &mut Reader) -> Vec<(u64, Vec<u8>)> {
    let mut wanted: Vec<u64> = sockets
        .iter()
        .map(|s| s.inode)
        .filter(|i| *i != 0)
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    let mut found = Vec::new();
    for pid in super::processes::pids(proc) {
        if wanted.is_empty() {
            break;
        }
        let dir = proc.join(pid.to_string());
        let Ok(open) = std::fs::read_dir(dir.join("fd")) else {
            continue;
        };
        for link in open
            .flatten()
            .filter_map(|f| std::fs::read_link(f.path()).ok())
        {
            let text = link.as_os_str().as_encoded_bytes();
            let inode = text
                .strip_prefix(b"socket:[")
                .and_then(|t| number(split(t, b']').0));
            if let Some(at) = inode.and_then(|i| wanted.binary_search(&i).ok()) {
                found.push((wanted.remove(at), reader.start(&dir.join("comm")).to_vec()));
            }
        }
    }
    found
}
