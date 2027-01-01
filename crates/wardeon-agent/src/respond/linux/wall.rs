// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Holding back what is sent: a table of Wardeon's own in the firewall of
//! the kernel. What others have there stays as it is, and can let through
//! nothing that this one drops.
//!
//! It is written anew as a whole each time, in one step. Each entry has its
//! end in it, so the kernel opens the way again by itself.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

use super::standing::{Stand, Way};
use super::{NANOS, Rules, host_of};
use crate::inventory::Around;
use crate::respond::Allowed;

/// Most addresses of the hub.
pub const MAX_HUBS: usize = 16;

/// Takes the table away. It is made first, for what is not there cannot be
/// taken away.
pub const NONE: &str = "add table inet wardeon\ndelete table inet wardeon\n";

/// Whether nothing is lost when `ip` is blocked.
///
/// # Errors
/// If so much is that it is refused, in words.
pub fn may_block(
    ip: IpAddr,
    allowed: &Allowed,
    around: &Around,
    hub: &[(IpAddr, u16)],
) -> Result<(), String> {
    let why = if ip.is_loopback() || ip.is_unspecified() {
        "is this host itself"
    } else if ip.is_multicast() || ip == IpAddr::from([255; 4]) {
        "is no single host"
    } else if around.own.contains(&ip) {
        "is an address of this host"
    } else if around.gateways.contains(&ip) {
        "is where this host sends what is for others"
    } else if around.resolvers.contains(&ip) {
        "is whom this host asks for names"
    } else if hub.iter().any(|(h, _)| *h == ip) {
        "is the hub"
    } else if allowed.keep.iter().any(|n| n.has(ip)) {
        "is never to be blocked, says WARDEON_AGENT_RESPOND_KEEP"
    } else {
        return Ok(());
    };
    Err(format!("{ip} {why}"))
}

/// What `nft` is to do so that it drops what `all` says at `now`.
pub fn script(all: &[Stand], rules: &Rules, around: &Around, now: i64) -> String {
    let mut blocked: BTreeMap<IpAddr, i64> = BTreeMap::new();
    let mut alone: Option<(i64, Vec<(IpAddr, u16)>)> = None;
    for s in all.iter().filter(|s| s.until > now) {
        match &s.way {
            Way::Blocked(ip) => {
                let until = blocked.entry(*ip).or_default();
                *until = s.until.max(*until);
            }
            Way::Alone(hub) => {
                let (until, hubs) = alone.get_or_insert_default();
                *until = s.until.max(*until);
                hubs.extend(
                    hub.iter()
                        .filter(|h| !hubs.contains(h))
                        .copied()
                        .collect::<Vec<_>>(),
                );
            }
            Way::Locked { .. } | Way::Stopped => {}
        }
    }
    let mut t = NONE.to_owned();
    if blocked.is_empty() && alone.is_none() {
        return t;
    }
    // At least a second, for one without an end stays.
    let left = |until: i64| ((until - now) / NANOS).max(1);
    t.push_str("table inet wardeon {\n");
    for (name, of, v4) in [
        ("blocked4", "ipv4_addr", true),
        ("blocked6", "ipv6_addr", false),
    ] {
        let of_it = blocked.iter().filter(|(ip, _)| ip.is_ipv4() == v4);
        let items = of_it.map(|(ip, until)| format!("{ip} timeout {}s", left(*until)));
        set(&mut t, name, of, "timeout", items);
    }
    let end = alone.as_ref().map(|(until, _)| left(*until));
    let items = end
        .into_iter()
        .flat_map(|s| ["ipv4", "ipv6"].map(|v| format!("{v} timeout {s}s")));
    set(&mut t, "alone", "nf_proto", "timeout", items);
    t.push_str(
        "chain in {\n\
         type filter hook prerouting priority -300; policy accept;\n\
         iif lo accept\n\
         ip saddr @blocked4 drop\n\
         ip6 saddr @blocked6 drop\n\
         meta nfproto @alone jump alone_in\n\
         }\n\
         chain out {\n\
         type filter hook postrouting priority 300; policy accept;\n\
         oif lo accept\n\
         ip daddr @blocked4 drop\n\
         ip6 daddr @blocked6 drop\n\
         meta nfproto @alone jump alone_out\n\
         }\n",
    );
    let hubs = alone.map(|(_, hubs)| hubs).unwrap_or_default();
    // It finds the hub by its name.
    let named = host_of(&rules.hub).is_some_and(|(h, _)| h.parse::<IpAddr>().is_err());
    for (chain, side) in [("alone_in", Side::In), ("alone_out", Side::Out)] {
        let _ = writeln!(t, "chain {chain} {{");
        for net in &rules.allowed.keep {
            let _ = writeln!(t, "{} {net} accept", side.address(net.is_v4()));
        }
        for (ip, port) in &hubs {
            let of = side.address(ip.is_ipv4());
            let _ = writeln!(
                t,
                "{of} {ip} tcp {} {port} {}accept",
                side.port(),
                side.answer()
            );
        }
        for ip in around
            .resolvers
            .iter()
            .filter(|ip| named && !ip.is_loopback())
        {
            let (of, port) = (side.address(ip.is_ipv4()), side.port());
            let _ = writeln!(t, "{of} {ip} udp {port} 53 accept");
            let _ = writeln!(t, "{of} {ip} tcp {port} 53 {}accept", side.answer());
        }
        t.push_str(side.always());
        t.push_str("drop\n}\n");
    }
    t.push_str("}\n");
    t
}

/// Which way something goes.
#[derive(Clone, Copy)]
enum Side {
    In,
    Out,
}

impl Side {
    /// The address of whoever is at the other end.
    fn address(self, v4: bool) -> &'static str {
        match (self, v4) {
            (Side::In, true) => "ip saddr",
            (Side::In, false) => "ip6 saddr",
            (Side::Out, true) => "ip daddr",
            (Side::Out, false) => "ip6 daddr",
        }
    }

    /// Their port.
    fn port(self) -> &'static str {
        match self {
            Side::In => "sport",
            Side::Out => "dport",
        }
    }

    /// Nobody begins a connection from there.
    fn answer(self) -> &'static str {
        match self {
            Side::In => "tcp flags & (syn|ack) != syn ",
            Side::Out => "",
        }
    }

    /// What a host needs to keep its own address and to find its neighbours,
    /// without which it reaches nobody.
    fn always(self) -> &'static str {
        match self {
            Side::In => {
                "udp sport 67 udp dport 68 accept\n\
                 udp sport 547 udp dport 546 accept\n\
                 icmp type destination-unreachable accept\n\
                 icmpv6 type { packet-too-big, nd-router-advert, nd-neighbor-solicit, \
                 nd-neighbor-advert } accept\n"
            }
            Side::Out => {
                "udp sport 68 udp dport 67 accept\n\
                 udp sport 546 udp dport 547 accept\n\
                 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n"
            }
        }
    }
}

fn set(t: &mut String, name: &str, of: &str, flags: &str, items: impl Iterator<Item = String>) {
    let _ = write!(t, "set {name} {{\ntype {of}\nflags {flags}\n");
    let items: Vec<String> = items.collect();
    if !items.is_empty() {
        let _ = writeln!(t, "elements = {{ {} }}", items.join(", "));
    }
    t.push_str("}\n");
}
