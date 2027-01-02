// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the kernel is to drop.

use std::net::IpAddr;

use wardeon_windows::firewall::{Filter, Is, Layer};

use crate::inventory::Around;
use crate::respond::helper::Rules;
use crate::respond::standing::{Stand, Wall};

/// As many addresses as one filter has.
const PIECE: usize = 100;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP6: u8 = 58;

/// `ip` alone.
fn one(ip: IpAddr, is: fn(IpAddr, u8) -> Is) -> Is {
    is(ip, if ip.is_ipv4() { 32 } else { 128 })
}

/// What lets through or drops what `all` says at `now`, and nothing more.
pub fn filters(all: &[Stand], rules: &Rules, around: &Around, now: i64) -> Vec<Filter> {
    let Wall { blocked, alone } = Wall::of(all, now);
    let mut filters = Vec::new();
    for v4 in [true, false] {
        let mut add = |layer, permit, when| {
            filters.push(Filter {
                layer,
                v4,
                permit,
                when,
            });
        };
        let of_it: Vec<IpAddr> = blocked
            .keys()
            .filter(|ip| ip.is_ipv4() == v4)
            .copied()
            .collect();
        for some in of_it.chunks(PIECE) {
            let each = |is: fn(IpAddr, u8) -> Is| some.iter().map(|ip| one(*ip, is)).collect();
            add(Layer::PacketIn, false, each(Is::With));
            add(Layer::PacketOut, false, each(Is::With));
            add(Layer::Forward, false, each(Is::From));
            add(Layer::Forward, false, each(Is::To));
        }
        let Some((_, hubs)) = &alone else { continue };
        // What is passed on to others goes nowhere.
        add(Layer::Forward, false, vec![]);
        let both = [Layer::In, Layer::Out];
        for layer in both {
            add(layer, true, vec![Is::Loopback]);
            add(layer, false, vec![]);
        }
        // Nobody begins a connection from the hub's port, for that is not
        // the hub.
        add(Layer::Accept, true, vec![Is::Loopback]);
        add(Layer::Accept, false, vec![Is::Protocol(TCP)]);
        for net in rules.allowed.keep.iter().filter(|n| n.is_v4() == v4) {
            let (at, bits) = net.parts();
            for layer in [Layer::In, Layer::Out, Layer::Accept] {
                add(layer, true, vec![Is::With(at, bits)]);
            }
        }
        for (ip, port) in hubs.iter().filter(|(ip, _)| ip.is_ipv4() == v4) {
            let hub = [one(*ip, Is::With), Is::Protocol(TCP), Is::There(*port)];
            both.iter().for_each(|l| add(*l, true, hub.to_vec()));
        }
        // It finds the hub by its name.
        let asked = around
            .resolvers
            .iter()
            .filter(|ip| rules.hub_is_named() && ip.is_ipv4() == v4 && !ip.is_loopback());
        for ip in asked {
            for protocol in [UDP, TCP] {
                let it = [one(*ip, Is::With), Is::Protocol(protocol), Is::There(53)];
                both.iter().for_each(|l| add(*l, true, it.to_vec()));
            }
        }
        // What a host needs to keep its own address and to find its
        // neighbours, without which it reaches nobody.
        let (here, there) = if v4 { (68, 67) } else { (546, 547) };
        let lease = [Is::Protocol(UDP), Is::Here(here), Is::There(there)];
        both.iter().for_each(|l| add(*l, true, lease.to_vec()));
        let types = |protocol, types: &[u16]| {
            let types = types.iter().map(|t| Is::Here(*t));
            std::iter::once(Is::Protocol(protocol))
                .chain(types)
                .collect()
        };
        if v4 {
            // What cannot be reached.
            add(Layer::In, true, types(ICMP, &[3]));
        } else {
            // What is too big, and who is there.
            add(Layer::In, true, types(ICMP6, &[2, 134, 135, 136]));
            add(Layer::Out, true, types(ICMP6, &[133, 135, 136]));
        }
    }
    filters
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::respond::{Allowed, Way};

    const NOW: i64 = 1_000;

    fn stand(id: u64, until: i64, way: Way) -> Stand {
        Stand { id, until, way }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn rules(hub: &str, keep: &[&str]) -> Rules {
        Rules {
            allowed: Allowed {
                keep: keep.iter().map(|k| k.parse().unwrap()).collect(),
                ..Allowed::default()
            },
            hub: hub.into(),
        }
    }

    /// A packet, and whether it stays on this host.
    #[derive(Clone, Copy)]
    struct Packet {
        with: IpAddr,
        protocol: u8,
        here: u16,
        there: u16,
        loopback: bool,
    }

    fn packet(with: &str, protocol: u8, here: u16, there: u16) -> Packet {
        Packet {
            with: ip(with),
            protocol,
            here,
            there,
            loopback: false,
        }
    }

    /// What Windows does with a packet: the one that is right of it, and of
    /// two the one that lets it through.
    fn passes(all: &[Filter], layer: Layer, p: Packet) -> bool {
        let right = |f: &&Filter| {
            let one_of = |which: fn(&Is) -> bool| {
                let mut of = f.when.iter().filter(|i| which(i)).peekable();
                of.peek().is_none()
                    || of.any(|i| match *i {
                        Is::Loopback => p.loopback,
                        Is::With(at, bits) | Is::From(at, bits) | Is::To(at, bits) => {
                            let net = format!("{at}/{bits}");
                            net.parse::<crate::respond::Network>().unwrap().has(p.with)
                        }
                        Is::Protocol(n) => n == p.protocol,
                        Is::Here(n) => n == p.here,
                        Is::There(n) => n == p.there,
                    })
            };
            f.layer == layer
                && f.v4 == p.with.is_ipv4()
                && one_of(|i| matches!(i, Is::Loopback))
                && one_of(|i| matches!(i, Is::With(..)))
                && one_of(|i| matches!(i, Is::From(..)))
                && one_of(|i| matches!(i, Is::To(..)))
                && one_of(|i| matches!(i, Is::Protocol(_)))
                && one_of(|i| matches!(i, Is::Here(_)))
                && one_of(|i| matches!(i, Is::There(_)))
        };
        let right: Vec<&Filter> = all.iter().filter(right).collect();
        right.is_empty() || right.iter().any(|f| f.permit)
    }

    #[test]
    fn nothing_is_dropped_that_is_over() {
        let over = [
            stand(1, NOW, Way::Blocked(ip("203.0.113.9"))),
            stand(2, NOW - 1, Way::Alone(vec![(ip("198.51.100.1"), 443)])),
            stand(3, NOW + 9, Way::Stopped),
        ];
        let none = filters(&over, &Rules::default(), &Around::default(), NOW);
        assert!(none.is_empty(), "{none:?}");
    }

    #[test]
    fn a_block_drops_what_comes_from_there_and_what_goes_there() {
        let (four, six) = ("203.0.113.9", "2001:db8::9");
        let all = [
            stand(1, NOW + 9, Way::Blocked(ip(four))),
            stand(2, NOW + 9, Way::Blocked(ip(six))),
        ];
        let all = filters(&all, &Rules::default(), &Around::default(), NOW);
        for layer in [Layer::PacketIn, Layer::PacketOut, Layer::Forward] {
            for it in [four, six] {
                assert!(!passes(&all, layer, packet(it, TCP, 22, 5000)), "{layer:?}");
            }
            for other in ["203.0.113.8", "2001:db8::8"] {
                assert!(passes(&all, layer, packet(other, TCP, 22, 5000)));
            }
        }
        // Many come in few pieces, and none is left out.
        let many: Vec<Stand> = (0..250u8)
            .map(|n| stand(n.into(), NOW + 9, Way::Blocked([198, 18, 0, n].into())))
            .collect();
        let all = filters(&many, &Rules::default(), &Around::default(), NOW);
        assert_eq!(all.len(), 3 * 4);
        for n in 0..=255u8 {
            let with = format!("198.18.0.{n}");
            let passes = passes(&all, Layer::PacketIn, packet(&with, UDP, 1, 1));
            assert_eq!(passes, n >= 250);
        }
    }

    #[test]
    fn a_host_that_is_cut_off_reaches_the_hub_and_whom_it_needs() {
        let hub = vec![(ip("198.51.100.1"), 7880), (ip("2001:db8::1"), 7880)];
        let all = [stand(1, NOW + 9, Way::Alone(hub))];
        let around = Around {
            resolvers: vec![ip("10.0.0.53"), ip("127.0.0.1"), ip("fe80::53")],
            ..Around::default()
        };
        let keep = ["10.9.0.0/16", "2001:db8:9::/48"];
        let named = rules("https://hub.example:7880", &keep);
        let all_of = |rules: &Rules| filters(&all, rules, &around, NOW);
        let all_named = all_of(&named);
        let both = [Layer::In, Layer::Out];
        let goes = |all: &[Filter], p: Packet| both.map(|l| passes(all, l, p));
        for p in [
            packet("198.51.100.1", TCP, 50_000, 7880),
            packet("2001:db8::1", TCP, 50_000, 7880),
            packet("10.9.3.4", TCP, 3389, 60_000),
            packet("2001:db8:9::1", UDP, 1, 1),
            packet("10.0.0.53", UDP, 50_000, 53),
            packet("fe80::53", TCP, 50_000, 53),
            packet("10.0.0.1", UDP, 68, 67),
            packet("fe80::1", UDP, 546, 547),
            packet("fe80::1", ICMP6, 135, 0),
        ] {
            assert_eq!(goes(&all_named, p), [true; 2], "{}:{}", p.with, p.there);
        }
        for p in [
            packet("198.51.100.1", TCP, 50_000, 443),
            packet("198.51.100.1", UDP, 50_000, 7880),
            packet("198.51.100.2", TCP, 50_000, 7880),
            packet("10.0.0.53", UDP, 53, 50_000),
            packet("10.0.0.9", UDP, 50_000, 53),
            packet("10.0.0.1", TCP, 68, 67),
            packet("10.0.0.1", ICMP, 8, 0),
            packet("fe80::1", ICMP6, 128, 0),
            packet("2001:db8::2", TCP, 50_000, 7880),
        ] {
            assert_eq!(goes(&all_named, p), [false; 2], "{}:{}", p.with, p.there);
        }
        // What stays here does not go anywhere.
        let own = Packet {
            loopback: true,
            ..packet("127.0.0.1", TCP, 445, 50_000)
        };
        assert_eq!(goes(&all_named, own), [true; 2]);
        assert!(passes(&all_named, Layer::Accept, own));
        // Nobody gets in, not from the hub's port either; but for who keeps it.
        let accepts = |with, here| passes(&all_named, Layer::Accept, packet(with, TCP, here, 7880));
        assert!(!accepts("198.51.100.1", 3389) && !accepts("2001:db8::1", 3389));
        assert!(accepts("10.9.3.4", 3389) && accepts("2001:db8:9::1", 3389));
        // Nor is anything passed on.
        for with in ["198.51.100.1", "2001:db8::1"] {
            let p = packet(with, TCP, 1, 7880);
            assert!(!passes(&all_named, Layer::Forward, p));
        }
        // With an address nobody is asked for a name.
        let by_address = all_of(&rules("https://198.51.100.1:7880", &keep));
        let asks = packet("10.0.0.53", UDP, 50_000, 53);
        assert_eq!(goes(&by_address, asks), [false; 2]);
    }
}
