// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the owner of this host allows.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use super::Kind;

/// The setting that says what the hub may ask for.
const RESPOND: &str = "WARDEON_AGENT_RESPOND";
/// The one with the addresses that are never blocked.
const KEEP: &str = "WARDEON_AGENT_RESPOND_KEEP";

/// Most networks in it.
const MAX_KEPT: usize = 64;

/// Addresses that begin alike, such as 10.0.0.0/8, or one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    at: IpAddr,
    bits: u32,
}

impl Network {
    /// Whether `ip` is in it.
    #[must_use]
    pub fn has(&self, ip: IpAddr) -> bool {
        match (self.at, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => alike(
                u128::from(a.to_bits()),
                u128::from(b.to_bits()),
                32 - self.bits,
            ),
            (IpAddr::V6(a), IpAddr::V6(b)) => alike(a.to_bits(), b.to_bits(), 128 - self.bits),
            _ => false,
        }
    }

    /// An address in it, and how many bits of that are its own.
    #[must_use]
    pub fn parts(&self) -> (IpAddr, u8) {
        // At most 128.
        (self.at, u8::try_from(self.bits).unwrap_or(u8::MAX))
    }

    /// Whether it is of IPv4.
    #[must_use]
    pub fn is_v4(&self) -> bool {
        self.at.is_ipv4()
    }
}

/// Whether `a` and `b` are the same but for the last `free` bits.
fn alike(a: u128, b: u128, free: u32) -> bool {
    (a ^ b).checked_shr(free).unwrap_or(0) == 0
}

impl FromStr for Network {
    type Err = String;

    fn from_str(text: &str) -> Result<Network, String> {
        let bad = || format!("{text:?} is no network such as 10.0.0.0/8, and no address");
        let (at, bits) = text.split_once('/').unwrap_or((text, ""));
        let at: IpAddr = at.parse().map_err(|_| bad())?;
        let most = if at.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            "" if !text.contains('/') => most,
            b => b.parse().ok().filter(|b| *b <= most).ok_or_else(bad)?,
        };
        Ok(Network { at, bits })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.at, self.bits)
    }
}

/// What may be done on this host, and to whom never.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    /// In the order of [`Kind`], each once.
    pub kinds: Vec<Kind>,
    /// Who is never blocked, and is still reached from a host that is cut
    /// off: the computer of whoever looks after it.
    pub keep: Vec<Network>,
}

impl Allowed {
    /// Reads it from the settings.
    ///
    /// # Errors
    /// If one makes no sense: its name, and why.
    pub fn read(get: &impl Fn(&str) -> Option<String>) -> Result<Allowed, (&'static str, String)> {
        let list = |name| get(name).unwrap_or_default();
        let mut allowed = Allowed::default();
        for word in list(RESPOND).split(',').map(str::trim) {
            match word {
                "" | "off" => {}
                "all" => allowed.kinds.extend(Kind::ALL),
                _ => match Kind::of(word) {
                    Some(kind) => allowed.kinds.push(kind),
                    None => {
                        let why = format!(
                            "must be off, all, or some of block, stop, lock and isolate with \
                             commas between them, got {word:?}"
                        );
                        return Err((RESPOND, why));
                    }
                },
            }
        }
        allowed.kinds.sort_unstable();
        allowed.kinds.dedup();
        for text in list(KEEP).split(',').map(str::trim) {
            if !text.is_empty() {
                allowed.keep.push(text.parse().map_err(|e| (KEEP, e))?);
            }
        }
        if allowed.keep.len() > MAX_KEPT {
            let why = format!("at most {MAX_KEPT}, got {}", allowed.keep.len());
            return Err((KEEP, why));
        }
        Ok(allowed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn read(respond: &str, keep: &str) -> Result<Allowed, (&'static str, String)> {
        Allowed::read(&|name| {
            let value = if name == RESPOND { respond } else { keep };
            (!value.is_empty()).then(|| value.to_owned())
        })
    }

    #[test]
    fn nothing_is_allowed_that_was_not_named() {
        assert_eq!(read("", "").unwrap(), Allowed::default());
        assert!(read("off", "").unwrap().kinds.is_empty());
        let some = read(" lock, block,lock ", "").unwrap().kinds;
        assert_eq!(some, [Kind::Block, Kind::Lock]);
        assert_eq!(read("all", "").unwrap().kinds, Kind::ALL);
        for wrong in ["on", "Block", "block lock", "reboot"] {
            let (name, why) = read(wrong, "").unwrap_err();
            assert!(name == RESPOND && why.contains(wrong), "{why}");
        }
    }

    #[test]
    fn a_network_has_what_begins_like_it() {
        let has = |net: &str, ip: &str| -> bool {
            let net: Network = net.parse().unwrap();
            net.has(ip.parse().unwrap())
        };
        assert!(has("10.0.0.0/8", "10.255.0.1"));
        assert!(has("10.1.2.3/8", "10.255.0.1"));
        assert!(!has("10.0.0.0/8", "11.0.0.1"));
        assert!(has("192.0.2.7", "192.0.2.7"));
        assert!(!has("192.0.2.7", "192.0.2.6"));
        assert!(has("0.0.0.0/0", "203.0.113.9"));
        assert!(!has("0.0.0.0/0", "2001:db8::1"));
        assert!(has("2001:db8::/32", "2001:db8:ffff::1"));
        assert!(!has("2001:db8::/32", "2001:db9::1"));
        assert!(has("::/0", "2001:db8::1"));
        // The same address, written for a program that speaks IPv6.
        assert!(has("10.0.0.0/8", "::ffff:10.0.0.1"));
        for wrong in [
            "10.0.0.0/33",
            "10.0.0.0/",
            "::/129",
            "office",
            "10.0.0.0/-1",
        ] {
            let (name, why) = read("", wrong).unwrap_err();
            assert!(name == KEEP && why.contains(wrong), "{why}");
        }
    }
}
