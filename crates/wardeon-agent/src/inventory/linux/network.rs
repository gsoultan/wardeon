// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How this host is connected: its interfaces, their addresses, and where it
//! sends what is for others.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::path::Path;

use super::NETWORK;
use super::body::Body;
use super::read::{Reader, hex, words};

const MAX_INTERFACES: usize = 200;
const MAX_ADDRESSES: usize = 1_000;
const MAX_ROUTES: usize = 1_000;
/// The most lines of a table of the kernel. A router of the whole internet
/// has a million.
const MAX_LINES: usize = 20_000;

/// The ends of cables to containers and virtual machines, which come and go
/// with them. What they are plugged into is listed.
const INNER: &[&str] = &["veth", "cali", "lxc", "tap", "vnet"];

// Flags of an interface, and of an address that changes every day.
const UP: u64 = 1;
const PROMISCUOUS: u64 = 0x100;
const TEMPORARY: u64 = 1;

/// A network that can be reached through an interface, or everything else.
struct Route {
    interface: Vec<u8>,
    to: u32,
    mask: u32,
    gateway: u32,
}

/// An address of this host.
struct Address {
    interface: Vec<u8>,
    ip: IpAddr,
    size: u32,
}

fn lines(reader: &mut Reader, path: &Path, mut each: impl FnMut(&[u8]) -> bool) {
    let mut left = MAX_LINES;
    let _ = reader.lines(path, |l| {
        left -= 1;
        if each(l) && left > 0 {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
}

/// The kernel writes an address as a number as this processor keeps it.
fn v4(text: Option<&[u8]>) -> Option<u32> {
    let n = u32::try_from(hex(text?)?).ok()?;
    Some(u32::from_be_bytes(n.to_ne_bytes()))
}

fn v6(text: Option<&[u8]>) -> Option<Ipv6Addr> {
    let text = std::str::from_utf8(text?).ok()?;
    u128::from_str_radix(text, 16).ok().map(Ipv6Addr::from)
}

fn routes(net: &Path, reader: &mut Reader) -> Vec<Route> {
    let mut all = Vec::new();
    lines(reader, &net.join("route"), |l| {
        let mut w = words(l);
        let interface = w.next().unwrap_or_default().to_vec();
        if let (Some(to), Some(gateway), Some(mask)) = (v4(w.next()), v4(w.next()), v4(w.nth(4))) {
            all.push(Route {
                interface,
                to,
                mask,
                gateway,
            });
        }
        all.len() < MAX_ROUTES
    });
    all
}

/// The addresses over IPv4. The kernel lists them without saying on which
/// interface each is: that is the one its network is reached through.
fn addresses4(net: &Path, routes: &[Route], reader: &mut Reader, all: &mut Vec<Address>) {
    let mut last: Option<Ipv4Addr> = None;
    let mut own = Vec::new();
    lines(reader, &net.join("fib_trie"), |l| {
        let mut w = words(l);
        match w.next() {
            Some(b"|--") => {
                let text = w.next().and_then(|t| std::str::from_utf8(t).ok());
                last = text.and_then(|t| t.parse().ok());
            }
            Some(b"/32") if w.eq([&b"host"[..], b"LOCAL"]) => own.extend(last),
            _ => {}
        }
        own.len() < MAX_ADDRESSES
    });
    own.sort_unstable();
    own.dedup();
    for ip in own {
        let bits = ip.to_bits();
        let direct = routes.iter().filter(|r| r.gateway == 0 && r.mask != 0);
        let near = direct
            .filter(|r| bits & r.mask == r.to)
            .max_by_key(|r| r.mask);
        let (interface, size) = if ip.is_loopback() {
            (&b"lo"[..], 8)
        } else if let Some(r) = near {
            (r.interface.as_slice(), r.mask.count_ones())
        } else if let Some(r) = routes.iter().find(|r| r.mask == 0) {
            // Many a rented server has an address in a network of its own.
            (r.interface.as_slice(), 32)
        } else {
            continue;
        };
        all.push(Address {
            interface: interface.to_vec(),
            ip: ip.into(),
            size,
        });
    }
}

fn addresses6(net: &Path, reader: &mut Reader, all: &mut Vec<Address>) {
    lines(reader, &net.join("if_inet6"), |l| {
        let mut w = words(l);
        let (ip, size) = (v6(w.next()), w.nth(1).and_then(hex));
        let (flags, interface) = (w.nth(1).and_then(hex), w.next());
        if let (Some(ip), Some(size), Some(flags), Some(interface)) = (ip, size, flags, interface)
            && flags & TEMPORARY == 0
        {
            all.push(Address {
                interface: interface.to_vec(),
                ip: ip.into(),
                size: u32::try_from(size).unwrap_or(0),
            });
        }
        all.len() < MAX_ADDRESSES
    });
}

fn gateways(net: &Path, routes: &[Route], reader: &mut Reader) -> Vec<IpAddr> {
    let out = routes.iter().filter(|r| r.mask == 0 && r.gateway != 0);
    let mut all: Vec<IpAddr> = out.map(|r| Ipv4Addr::from_bits(r.gateway).into()).collect();
    lines(reader, &net.join("ipv6_route"), |l| {
        let mut w = words(l);
        let (to, size) = (v6(w.next()), w.next().and_then(hex));
        let next = v6(w.nth(2)).filter(|n| !n.is_unspecified());
        if to.is_some_and(|t| t.is_unspecified()) && size == Some(0) {
            all.extend(next.map(IpAddr::from));
        }
        all.len() < MAX_ROUTES
    });
    all.sort_unstable();
    all.dedup();
    all
}

/// Whom this host asks for names, or whom its own resolver asks.
fn dns(root: &Path, reader: &mut Reader) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = Vec::new();
    for file in ["etc/resolv.conf", "run/systemd/resolve/resolv.conf"] {
        all.clear();
        lines(reader, &root.join(file), |l| {
            let mut w = words(l);
            if w.next() == Some(b"nameserver") {
                all.extend(w.next().map(<[u8]>::to_vec));
            }
            all.len() < 16
        });
        if !all.iter().all(|a| a.starts_with(b"127.0.0.53")) {
            break;
        }
    }
    all
}

/// The addresses that something has to get through to or this host is lost.
#[derive(Clone, Debug, Default)]
pub struct Around {
    /// Those of this host.
    pub own: Vec<IpAddr>,
    /// Where it sends what is for other networks.
    pub gateways: Vec<IpAddr>,
    /// Whom it asks for names.
    pub resolvers: Vec<IpAddr>,
}

/// What is around the host whose files are below `root`.
#[must_use]
pub fn around(root: &Path) -> Around {
    let (net, mut reader) = (root.join("proc/net"), Reader::default());
    let routes = routes(&net, &mut reader);
    let mut own = Vec::new();
    addresses4(&net, &routes, &mut reader, &mut own);
    addresses6(&net, &mut reader, &mut own);
    let named = dns(root, &mut reader);
    let parse = |t: &Vec<u8>| std::str::from_utf8(t).ok()?.parse().ok();
    Around {
        own: own.into_iter().map(|a| a.ip).collect(),
        gateways: gateways(&net, &routes, &mut reader),
        resolvers: named.iter().filter_map(parse).collect(),
    }
}

/// Writes it.
pub fn write(root: &Path, reader: &mut Reader, to: &mut Body) {
    let net = root.join("proc/net");
    let routes = routes(&net, reader);
    let mut addresses = Vec::new();
    addresses4(&net, &routes, reader, &mut addresses);
    addresses6(&net, reader, &mut addresses);
    let gateways = gateways(&net, &routes, reader);
    let dns = dns(root, reader);
    let class = root.join("sys/class/net");
    let listed = std::fs::read_dir(&class).into_iter().flatten().flatten();
    let mut names: Vec<String> = listed
        .filter_map(|e| e.file_name().into_string().ok())
        // There is a file among them, too.
        .filter(|n| class.join(n).join("flags").exists())
        .filter(|n| !INNER.iter().any(|i| n.starts_with(i)))
        .collect();
    names.sort_unstable();
    to.item(NETWORK, 1, |all| {
        for name in names.iter().take(MAX_INTERFACES) {
            let dir = class.join(name);
            let flags = reader.start(&dir.join("flags"));
            let flags = flags.strip_prefix(b"0x").and_then(hex).unwrap_or(0);
            let mac = reader.start(&dir.join("address"));
            all.item(1, |i| {
                i.text(1, name.as_bytes());
                if mac.iter().any(|b| !matches!(b, b'0' | b':')) {
                    i.text(2, mac);
                }
                let own = |a: &&Address| a.interface == name.as_bytes();
                for a in addresses.iter().filter(own) {
                    i.text(3, format!("{}/{}", a.ip, a.size).as_bytes());
                }
                i.number(4, flags & UP);
                i.number(5, u64::from(flags & PROMISCUOUS != 0));
            });
        }
        for g in &gateways {
            all.text(2, g.to_string().as_bytes());
        }
        for d in &dns {
            all.text(3, d);
        }
    });
}
