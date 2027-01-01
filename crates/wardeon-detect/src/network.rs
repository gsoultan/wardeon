// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Networks such as `10.0.0.0/8`.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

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
        value.parse().is_ok_and(|a| self.contains(a))
    }

    /// Whether `a` is in it.
    pub fn contains(&self, a: IpAddr) -> bool {
        number(a) & self.mask == self.net
    }

    /// How many of the 128 bits of an address it fixes, 96 more than what is
    /// written for IPv4. Of two networks an address is in, the one that fixes
    /// more is the closer one.
    pub fn bits(&self) -> u32 {
        self.mask.leading_ones()
    }
}

/// As it is written: `10.0.0.0/8`, or only the address if it has one.
impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let net = IpAddr::from(Ipv6Addr::from_bits(self.net)).to_canonical();
        // One of IPv6 that holds the IPv4 addresses and more is no network
        // of IPv4.
        let (net, bits) = match net {
            IpAddr::V4(_) if self.bits() >= 96 => (net, self.bits() - 96),
            _ => (Ipv6Addr::from_bits(self.net).into(), self.bits()),
        };
        if self.mask == u128::MAX {
            return write!(f, "{net}");
        }
        write!(f, "{net}/{bits}")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_is_written_as_people_write_it() {
        for (given, want, bits) in [
            ("10.1.2.3/8", "10.0.0.0/8", 104),
            ("10.1.2.3", "10.1.2.3", 128),
            ("10.1.2.3/32", "10.1.2.3", 128),
            ("0.0.0.0/0", "0.0.0.0/0", 96),
            ("2001:db8::1/64", "2001:db8::/64", 64),
            ("2001:db8::1", "2001:db8::1", 128),
            ("::ffff:10.1.2.3", "10.1.2.3", 128),
            ("::ffff:10.1.2.3/104", "10.0.0.0/8", 104),
            ("::ffff:0:0/80", "::/80", 80),
            ("::/0", "::/0", 0),
        ] {
            let net = cidr(given).map(|(a, bits)| Network::new(a, bits));
            let got = net.map(|n| (n.to_string(), n.bits()));
            assert_eq!(got, Some((want.to_owned(), bits)), "{given}");
        }
    }
}
