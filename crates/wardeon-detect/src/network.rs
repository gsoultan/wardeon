// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Networks such as `10.0.0.0/8`.

use std::net::IpAddr;

/// A network, IPv4 as its IPv6-mapped form, so `10.0.0.1` and
/// `::ffff:10.0.0.1` are one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    net: u128,
    mask: u128,
}

impl Network {
    /// The addresses whose first `bits` bits are those of `a`.
    pub fn new(a: IpAddr, bits: u8) -> Network {
        let bits = u32::from(bits) + if a.is_ipv4() { 96 } else { 0 };
        let mask = u128::MAX
            .checked_shl(128u32.saturating_sub(bits))
            .unwrap_or(0);
        Network {
            net: number(a) & mask,
            mask,
        }
    }

    /// Whether `value` is an address in it.
    pub fn has(&self, value: &str) -> bool {
        value
            .parse()
            .is_ok_and(|a: IpAddr| number(a) & self.mask == self.net)
    }
}

fn number(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
        IpAddr::V6(a) => a.to_bits(),
    }
}

/// An address and how many of its first bits count, as in `10.0.0.0/8`. A
/// lone address is a network of one.
pub fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = match text.split_once('/') {
        Some((a, b)) => (a.parse::<IpAddr>().ok()?, b.parse::<u8>().ok()?),
        None => {
            let a = text.parse::<IpAddr>().ok()?;
            (a, if a.is_ipv4() { 32 } else { 128 })
        }
    };
    (bits <= if addr.is_ipv4() { 32 } else { 128 }).then_some((addr, bits))
}
