// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Windows lets through the network and what it drops, through the
//! Windows Filtering Platform: what the firewall of Windows itself is built
//! on. It works when that is switched off, and no rule of it lets through
//! what is dropped here.

use std::io;
use std::net::IpAddr;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16,
    FWP_UINT32, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_DESTINATION_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_CONDITION_IP_SOURCE_ADDRESS, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_NONE,
    FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_INBOUND_IPPACKET_V4, FWPM_LAYER_INBOUND_IPPACKET_V6,
    FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_LAYER_INBOUND_TRANSPORT_V6, FWPM_LAYER_IPFORWARD_V4,
    FWPM_LAYER_IPFORWARD_V6, FWPM_LAYER_OUTBOUND_IPPACKET_V4, FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4, FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_PROVIDER0,
    FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
    FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::core::GUID;

use crate::wide::wide;

/// By which Windows knows what is ours. They stay for ever.
const PROVIDER: GUID = GUID::from_u128(0x5f0d3c52_8d0e_4a6b_9f5c_2b7c1e6a9d41);
const SUBLAYER: GUID = GUID::from_u128(0x5f0d3c52_8d0e_4a6b_9f5c_2b7c1e6a9d42);
const NAME: &str = "Wardeon";
/// Who asks: whoever this program runs as.
const WINNT: u32 = 10;
/// How long somebody else may be changing something before this gives up.
const WAIT_MS: u32 = 10_000;
/// As many as Windows is asked for at once.
const PIECE: u32 = 256;

/// Where a packet is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// One that comes, before anything else.
    PacketIn,
    /// One that goes, after everything else.
    PacketOut,
    /// One that comes for a program here, when its ports are known.
    In,
    /// The same of one that goes.
    Out,
    /// Somebody begins to speak with a program here.
    Accept,
    /// One that is passed on from one network to another.
    Forward,
}

impl Layer {
    /// All there are.
    pub const ALL: [Layer; 6] = [
        Layer::PacketIn,
        Layer::PacketOut,
        Layer::In,
        Layer::Out,
        Layer::Accept,
        Layer::Forward,
    ];

    fn key(self, v4: bool) -> GUID {
        let (four, six) = match self {
            Layer::PacketIn => (
                FWPM_LAYER_INBOUND_IPPACKET_V4,
                FWPM_LAYER_INBOUND_IPPACKET_V6,
            ),
            Layer::PacketOut => (
                FWPM_LAYER_OUTBOUND_IPPACKET_V4,
                FWPM_LAYER_OUTBOUND_IPPACKET_V6,
            ),
            Layer::In => (
                FWPM_LAYER_INBOUND_TRANSPORT_V4,
                FWPM_LAYER_INBOUND_TRANSPORT_V6,
            ),
            Layer::Out => (
                FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            ),
            Layer::Accept => (
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ),
            Layer::Forward => (FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6),
        };
        if v4 { four } else { six }
    }
}

/// What is so of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Is {
    /// It stays on this computer.
    Loopback,
    /// The other end has an address that begins with so many bits of this one.
    With(IpAddr, u8),
    /// It comes from there. Only where it is passed on.
    From(IpAddr, u8),
    /// It goes there. Only where it is passed on.
    To(IpAddr, u8),
    /// It is of the protocol with this number.
    Protocol(u8),
    /// The port at this end. Of ICMP, the type.
    Here(u16),
    /// The port at the other end.
    There(u16),
}

/// What is done with some packets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Filter {
    /// Where.
    pub layer: Layer,
    /// Whether with those of IPv4, or of IPv6.
    pub v4: bool,
    /// Whether they are let through here. Others may still drop them. Else
    /// they are dropped, if none that lets them through is right as well.
    pub permit: bool,
    /// What has to be so, or nothing for all. Of those that speak of the same
    /// thing, one.
    pub when: Vec<Is>,
}

fn worked(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// As [`worked`], and fine if it was so before.
fn or_was(code: u32, was: i32) -> io::Result<()> {
    if code.cast_signed() == was {
        Ok(())
    } else {
        worked(code)
    }
}

/// What the kernel's firewall is changed through.
struct Engine {
    it: HANDLE,
    /// Whether what was changed is still to be taken up.
    open: bool,
}

impl Engine {
    fn open() -> io::Result<Engine> {
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: WAIT_MS,
            ..FWPM_SESSION0::default()
        };
        let mut it = null_mut();
        // SAFETY: all that is given is there until the call is over, and `it`
        // is ours to write to.
        worked(unsafe { FwpmEngineOpen0(null(), WINNT, null(), &raw const session, &raw mut it) })?;
        Ok(Engine { it, open: false })
    }

    fn begin(&mut self) -> io::Result<()> {
        // SAFETY: it is open.
        worked(unsafe { FwpmTransactionBegin0(self.it, 0) })?;
        self.open = true;
        Ok(())
    }

    fn commit(&mut self) -> io::Result<()> {
        // SAFETY: as above.
        worked(unsafe { FwpmTransactionCommit0(self.it) })?;
        self.open = false;
        Ok(())
    }

    /// The keys of our filters at one layer.
    fn ours(&self, layer: GUID, all: &mut Vec<GUID>) -> io::Result<()> {
        let mut provider = PROVIDER;
        let which = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &raw mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            actionMask: u32::MAX,
            ..FWPM_FILTER_ENUM_TEMPLATE0::default()
        };
        let mut list = null_mut();
        // SAFETY: what is given is there until the call is over, and `list`
        // is ours to write to.
        worked(unsafe { FwpmFilterCreateEnumHandle0(self.it, &raw const which, &raw mut list) })?;
        let mut result = Ok(());
        loop {
            let (mut at, mut count) = (null_mut::<*mut FWPM_FILTER0>(), 0u32);
            // SAFETY: both are open, and the rest is ours to write to.
            let code =
                unsafe { FwpmFilterEnum0(self.it, list, PIECE, &raw mut at, &raw mut count) };
            if let Err(e) = worked(code) {
                result = Err(e);
                break;
            }
            for i in 0..count as usize {
                // SAFETY: Windows put as many there as it says, each of which
                // leads to a filter.
                let filter = unsafe { &**at.add(i) };
                // SAFETY: it is null, or leads to the key of whoever made it.
                let by = unsafe { filter.providerKey.as_ref() };
                if by.is_some_and(|b| same(b, &PROVIDER)) {
                    all.push(filter.filterKey);
                }
            }
            if !at.is_null() {
                // SAFETY: it is ours to give back, and nobody uses it after
                // this.
                unsafe { FwpmFreeMemory0((&raw mut at).cast()) };
            }
            if count < PIECE {
                break;
            }
        }
        // SAFETY: it is open, and nobody uses it after this.
        unsafe { FwpmFilterDestroyEnumHandle0(self.it, list) };
        result
    }

    fn all_ours(&self) -> io::Result<Vec<GUID>> {
        let mut all = Vec::new();
        for layer in Layer::ALL {
            for v4 in [true, false] {
                self.ours(layer.key(v4), &mut all)?;
            }
        }
        Ok(all)
    }

    /// Takes away all that is ours.
    fn clear(&self) -> io::Result<()> {
        for key in self.all_ours()? {
            // SAFETY: it is open, and the key is there.
            let code = unsafe { FwpmFilterDeleteByKey0(self.it, &raw const key) };
            or_was(code, FWP_E_FILTER_NOT_FOUND)?;
        }
        // SAFETY: as above.
        let code = unsafe { FwpmSubLayerDeleteByKey0(self.it, &SUBLAYER) };
        or_was(code, FWP_E_SUBLAYER_NOT_FOUND)?;
        // SAFETY: as above.
        let code = unsafe { FwpmProviderDeleteByKey0(self.it, &PROVIDER) };
        or_was(code, FWP_E_PROVIDER_NOT_FOUND)
    }

    /// Makes what our filters belong to.
    fn found(&self, name: FWPM_DISPLAY_DATA0) -> io::Result<()> {
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: name,
            ..FWPM_PROVIDER0::default()
        };
        // SAFETY: it is open, and what is given is there until the call is
        // over.
        let code = unsafe { FwpmProviderAdd0(self.it, &raw const provider, null_mut()) };
        or_was(code, FWP_E_ALREADY_EXISTS)?;
        let mut by = PROVIDER;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: name,
            providerKey: &raw mut by,
            // Before all others.
            weight: u16::MAX,
            ..FWPM_SUBLAYER0::default()
        };
        // SAFETY: as above.
        let code = unsafe { FwpmSubLayerAdd0(self.it, &raw const sublayer, null_mut()) };
        or_was(code, FWP_E_ALREADY_EXISTS)
    }

    fn add(&self, f: &Filter, name: FWPM_DISPLAY_DATA0) -> io::Result<()> {
        // Conditions lead to these, so they are all made first.
        let mut nets = Vec::with_capacity(f.when.len());
        for is in &f.when {
            nets.push(match is {
                Is::With(ip, bits) | Is::From(ip, bits) | Is::To(ip, bits) => {
                    // Left out, it would be right of all there are.
                    let net = Net::new(*ip, *bits).filter(|_| ip.is_ipv4() == f.v4);
                    net.ok_or(io::ErrorKind::InvalidInput)?
                }
                _ => Net::None,
            });
        }
        let pairs = f.when.iter().zip(&mut nets);
        let mut conditions: Vec<_> = pairs.map(|(is, net)| condition(is, net)).collect();
        let mut by = PROVIDER;
        let mut filter = FWPM_FILTER0 {
            displayData: name,
            providerKey: &raw mut by,
            layerKey: f.layer.key(f.v4),
            subLayerKey: SUBLAYER,
            numFilterConditions: u32::try_from(conditions.len()).unwrap_or(0),
            filterCondition: conditions.as_mut_ptr(),
            flags: if f.permit {
                FWPM_FILTER_FLAG_NONE
            } else {
                // For good: nobody after this lets it through again.
                FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
            },
            ..FWPM_FILTER0::default()
        };
        filter.action.r#type = if f.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        // What lets through is asked first.
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if f.permit { 15 } else { 0 };
        // SAFETY: it is open, and all that the filter leads to is there until
        // the call is over.
        worked(unsafe { FwpmFilterAdd0(self.it, &raw const filter, null_mut(), null_mut()) })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: it is open, and nobody uses it after this.
        unsafe {
            if self.open {
                FwpmTransactionAbort0(self.it);
            }
            FwpmEngineClose0(self.it);
        }
    }
}

fn same(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// Addresses that begin alike.
enum Net {
    None,
    Four(FWP_V4_ADDR_AND_MASK),
    Six(FWP_V6_ADDR_AND_MASK),
}

impl Net {
    fn new(ip: IpAddr, bits: u8) -> Option<Net> {
        match ip {
            IpAddr::V4(ip) => Some(Net::Four(FWP_V4_ADDR_AND_MASK {
                addr: ip.to_bits(),
                mask: u32::MAX
                    .checked_shl(32u32.checked_sub(bits.into())?)
                    .unwrap_or(0),
            })),
            IpAddr::V6(ip) => (bits <= 128).then(|| {
                Net::Six(FWP_V6_ADDR_AND_MASK {
                    addr: ip.octets(),
                    prefixLength: bits,
                })
            }),
        }
    }
}

/// `is` as Windows has it. It leads to `net`, which has to stay there.
fn condition(is: &Is, net: &mut Net) -> FWPM_FILTER_CONDITION0 {
    let mut value = FWP_CONDITION_VALUE0::default();
    let mut matches = FWP_MATCH_EQUAL;
    let key = match is {
        Is::Loopback => {
            value.r#type = FWP_UINT32;
            value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            matches = FWP_MATCH_FLAGS_ALL_SET;
            FWPM_CONDITION_FLAGS
        }
        Is::With(..) => FWPM_CONDITION_IP_REMOTE_ADDRESS,
        Is::From(..) => FWPM_CONDITION_IP_SOURCE_ADDRESS,
        Is::To(..) => FWPM_CONDITION_IP_DESTINATION_ADDRESS,
        Is::Protocol(number) => {
            value.r#type = FWP_UINT8;
            value.Anonymous.uint8 = *number;
            FWPM_CONDITION_IP_PROTOCOL
        }
        Is::Here(port) | Is::There(port) => {
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = *port;
            if matches!(is, Is::Here(_)) {
                FWPM_CONDITION_IP_LOCAL_PORT
            } else {
                FWPM_CONDITION_IP_REMOTE_PORT
            }
        }
    };
    match net {
        Net::None => {}
        Net::Four(net) => {
            value.r#type = FWP_V4_ADDR_MASK;
            value.Anonymous.v4AddrMask = net;
        }
        Net::Six(net) => {
            value.r#type = FWP_V6_ADDR_MASK;
            value.Anonymous.v6AddrMask = net;
        }
    }
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: matches,
        conditionValue: value,
    }
}

/// Has the kernel do what `all` says from now on, and nothing that this was
/// told before. All of it, or nothing if it fails. It stays so when this
/// program ends, and until the computer starts again.
///
/// # Errors
/// If Windows does not take it, as from somebody who is no administrator.
pub fn replace(all: &[Filter]) -> io::Result<()> {
    let mut name = wide(NAME)?;
    let name = FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: null_mut(),
    };
    let mut engine = Engine::open()?;
    engine.begin()?;
    engine.clear()?;
    if !all.is_empty() {
        engine.found(name)?;
        for f in all {
            engine.add(f, name)?;
        }
    }
    engine.commit()
}

/// How many filters there are of those that [`replace`] was given.
///
/// # Errors
/// If Windows does not say.
pub fn count() -> io::Result<usize> {
    Ok(Engine::open()?.all_ours()?.len())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn filter(layer: Layer, v4: bool, permit: bool, when: &[Is]) -> Filter {
        Filter {
            layer,
            v4,
            permit,
            when: when.to_vec(),
        }
    }

    #[test]
    fn a_network_is_its_first_bits() {
        let mask = |bits| match Net::new([10, 1, 2, 3].into(), bits) {
            Some(Net::Four(net)) => Some((net.addr, net.mask)),
            _ => None,
        };
        assert_eq!(mask(8), Some((0x0a01_0203, 0xff00_0000)));
        assert_eq!(mask(32), Some((0x0a01_0203, 0xffff_ffff)));
        assert_eq!(mask(0), Some((0x0a01_0203, 0)));
        assert_eq!(mask(33), None);
        assert!(Net::new([0u16; 8].into(), 128).is_some());
        assert!(Net::new([0u16; 8].into(), 129).is_none());
    }

    /// Addresses that nobody has, so nothing is cut that is needed.
    #[test]
    fn what_is_dropped_is_replaced_as_a_whole() {
        // Wine has nothing behind these calls.
        if crate::eventlog::is_wine() {
            return;
        }
        let (four, six): (IpAddr, IpAddr) =
            ([203, 0, 113, 7].into(), "2001:db8::7".parse().unwrap());
        let mut all = Vec::new();
        for (ip, bits, v4) in [(four, 32, true), (six, 128, false)] {
            let with = Is::With(ip, bits);
            all.push(filter(Layer::PacketIn, v4, false, &[with]));
            all.push(filter(Layer::PacketOut, v4, false, &[with]));
            all.push(filter(Layer::Forward, v4, false, &[Is::From(ip, bits)]));
            all.push(filter(Layer::Forward, v4, false, &[Is::To(ip, bits)]));
            let tcp = [with, Is::Protocol(6), Is::There(443)];
            all.push(filter(Layer::Out, v4, true, &tcp));
            all.push(filter(Layer::In, v4, true, &tcp));
            all.push(filter(Layer::In, v4, true, &[Is::Loopback]));
            all.push(filter(Layer::Accept, v4, false, &[with, Is::Protocol(6)]));
            let icmp = [with, Is::Protocol(1), Is::Here(3)];
            all.push(filter(Layer::In, v4, true, &icmp));
        }
        // More than Windows gives at once, and several to a filter.
        for i in 0..300u16 {
            let [a, b] = i.to_be_bytes();
            let when: Vec<Is> = (0..3)
                .map(|n| Is::With([198, 18 + a, b, n].into(), 32))
                .collect();
            all.push(filter(Layer::PacketOut, true, false, &when));
        }
        match replace(&all) {
            // Who runs the tests is no administrator.
            Err(e) if e.raw_os_error() == Some(5) => return,
            done => done.unwrap(),
        }
        assert_eq!(count().unwrap(), all.len());
        let to = std::net::SocketAddr::new(four, 9);
        let sent = std::net::UdpSocket::bind("0.0.0.0:0")
            .unwrap()
            .send_to(b"x", to);
        println!("to an address that is blocked: {sent:?}");
        // The same again, and then less of it.
        replace(&all).unwrap();
        assert_eq!(count().unwrap(), all.len());
        // One that makes no sense, and what was there stays.
        let wrong = filter(Layer::PacketIn, false, false, &[Is::With(four, 32)]);
        assert!(replace(&[wrong]).is_err());
        assert_eq!(count().unwrap(), all.len());
        replace(all.get(..3).unwrap()).unwrap();
        assert_eq!(count().unwrap(), 3);
        replace(&[]).unwrap();
        assert_eq!(count().unwrap(), 0);
        // With nothing there, too.
        replace(&[]).unwrap();
    }
}
