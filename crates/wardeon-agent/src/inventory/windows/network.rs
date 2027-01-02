// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How this host is connected.

use std::io;
use std::net::IpAddr;

use wardeon_windows::network::{self, Adapter};

use super::NETWORK;
use super::body::Body;
use crate::inventory::Around;

const MAX_INTERFACES: usize = 200;

/// What Windows makes to send IPv6 through IPv4.
const TUNNEL: u32 = 131;

/// What Windows asks for names over IPv6 if nobody said whom to ask. There is
/// nobody at these addresses.
fn is_nobody(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.segments().first().is_some_and(|s| s & 0xffc0 == 0xfec0))
}

/// Whether there is something to say of `a`. Windows has more than it shows:
/// what it may need one day has a star in its name.
fn matters(a: &Adapter) -> bool {
    a.up || !(a.kind == TUNNEL || a.name.contains('*'))
}

/// `all` without those that are there twice.
fn once(all: impl Iterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut each = Vec::new();
    for ip in all {
        if !each.contains(&ip) {
            each.push(ip);
        }
    }
    each
}

/// Whom `all` lead to: where what is for others is sent, and who is asked for
/// names.
fn led_to(all: &[Adapter]) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let asked = all.iter().filter(|a| a.up).flat_map(|a| &a.dns);
    (
        once(all.iter().flat_map(|a| a.gateways.iter().copied())),
        once(asked.copied().filter(|ip| !is_nobody(ip))),
    )
}

/// Who is around this host.
///
/// # Errors
/// If Windows does not say.
pub fn around() -> io::Result<Around> {
    let all = network::adapters()?;
    let (gateways, resolvers) = led_to(&all);
    let own = all.iter().flat_map(|a| &a.addresses);
    Ok(Around {
        own: own.map(|(ip, _)| *ip).collect(),
        gateways,
        resolvers,
    })
}

/// Writes it.
///
/// # Errors
/// If Windows does not say.
pub fn write(to: &mut Body) -> io::Result<()> {
    let mut all = network::adapters()?;
    all.retain(matters);
    all.sort_by(|a, b| a.name.cmp(&b.name));
    let (gateways, dns) = led_to(&all);
    to.item(NETWORK, 1, |to| {
        for a in all.iter().take(MAX_INTERFACES) {
            to.item(1, |i| {
                i.text(1, a.name.as_bytes());
                let mac: Vec<String> = a.mac.iter().map(|b| format!("{b:02x}")).collect();
                i.text(2, mac.join(":").as_bytes());
                for (ip, size) in &a.addresses {
                    i.text(3, format!("{ip}/{size}").as_bytes());
                }
                i.number(4, a.up.into());
            });
        }
        for g in &gateways {
            to.text(2, g.to_string().as_bytes());
        }
        for d in &dns {
            to.text(3, d.to_string().as_bytes());
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_nobody_sees_is_not_told() {
        let of = |name: &str, kind, up| {
            let name = name.to_owned();
            matters(&Adapter {
                name,
                kind,
                up,
                ..Adapter::default()
            })
        };
        assert!(of("Ethernet", 6, false) && of("Teredo", TUNNEL, true));
        assert!(of("Local Area Connection* 1", 71, true));
        assert!(!of("Local Area Connection* 1", 71, false) && !of("isatap", TUNNEL, false));
        let ip = |t: &str| t.parse::<IpAddr>().ok();
        let nobody = |t| ip(t).is_some_and(|ip| is_nobody(&ip));
        assert!(nobody("fec0:0:0:ffff::1") && nobody("fec0:0:0:ffff::3"));
        assert!(!nobody("fe80::1") && !nobody("fd00::1") && !nobody("10.0.0.1"));
        let twice = ["10.0.0.1", "::1", "10.0.0.1"].into_iter().filter_map(ip);
        assert_eq!(once(twice).len(), 2);
    }
}
