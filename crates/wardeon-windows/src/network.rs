// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who listens on this computer, and how it is connected.

use std::ffi::c_void;
use std::io;
use std::mem::offset_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;

use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_NOT_SUPPORTED,
    ERROR_SUCCESS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, IP_ADAPTER_ADDRESSES_LH,
    MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6TABLE_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE,
    MIB_TCPTABLE_OWNER_MODULE, MIB_UDP6ROW_OWNER_MODULE, MIB_UDP6TABLE_OWNER_MODULE,
    MIB_UDPROW_OWNER_MODULE, MIB_UDPTABLE_OWNER_MODULE, TCP_TABLE_OWNER_MODULE_LISTENER,
    UDP_TABLE_OWNER_MODULE,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IpSuffixOriginRandom, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

use crate::wide::narrow_at;

/// The most bytes of a table. A server for names may have thousands of
/// sockets, each with 200.
const MAX_TABLE: usize = 16 * 1024 * 1024;
/// As much of that is kept until the next one.
const KEEP_TABLE: usize = 64 * 1024;
/// The bit that says that whoever made a socket asked for that port and not
/// for any.
const ASKED_FOR: i32 = 1;

/// A socket that waits for somebody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listener {
    /// Whether it is TCP. Else it is UDP.
    pub tcp: bool,
    /// Where.
    pub address: IpAddr,
    /// Where.
    pub port: u16,
    /// The number of the program that has it.
    pub pid: u32,
    /// When it was made, as Windows counts.
    pub made: i64,
}

/// The room in which tables are read, kept from one time to the next.
/// Of numbers, because there are some of eight bytes in them.
#[derive(Debug, Default)]
pub struct Tables(Vec<u64>);

impl Tables {
    /// Has `call` write to the room, and makes that larger if it has to be.
    /// Says how many bytes there are.
    fn read(&mut self, mut call: impl FnMut(*mut c_void, *mut u32) -> u32) -> io::Result<usize> {
        // It may grow meanwhile, but not each time.
        for _ in 0..8 {
            let room = size_of_val(self.0.as_slice());
            let mut size = u32::try_from(room).unwrap_or(0);
            let code = call(self.0.as_mut_ptr().cast(), &raw mut size);
            let size = size as usize;
            match code {
                ERROR_SUCCESS => return Ok(size.min(room)),
                // A computer without IPv6, or without a network.
                ERROR_NOT_SUPPORTED | ERROR_NO_DATA => return Ok(0),
                ERROR_INSUFFICIENT_BUFFER | ERROR_BUFFER_OVERFLOW if size <= MAX_TABLE => {
                    let more = size.max(room) + size / 8 + 1024;
                    self.0.resize(more.div_ceil(size_of::<u64>()), 0);
                }
                code => return Err(io::Error::from_raw_os_error(code.cast_signed())),
            }
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }

    /// The rows of the table in the first `size` bytes, which begins with how
    /// many there are, and the first of them `from` bytes after that.
    ///
    /// # Safety
    /// Any bytes are a `T`.
    unsafe fn rows<T>(&self, size: usize, from: usize) -> &[T] {
        const { assert!(align_of::<T>() <= align_of::<u64>()) };
        let size = size.min(size_of_val(self.0.as_slice()));
        if size < from || !from.is_multiple_of(align_of::<T>()) {
            return &[];
        }
        let start = self.0.as_ptr();
        // SAFETY: there are more than four bytes, for `from` is after them.
        let count = unsafe { *start.cast::<u32>() } as usize;
        let count = count.min((size - from) / size_of::<T>());
        // SAFETY: so many are in there, at an address made for them, and any
        // bytes are one.
        unsafe { std::slice::from_raw_parts(start.byte_add(from).cast(), count) }
    }

    /// Gives `each` socket that waits for somebody to connect, and over UDP
    /// each that was made for a certain port. Whoever asks something gets any
    /// that is free, so those do not count.
    ///
    /// # Errors
    /// If they cannot be read.
    pub fn listeners(&mut self, mut each: impl FnMut(Listener)) -> io::Result<()> {
        let [four, six] = [AF_INET, AF_INET6].map(u32::from);
        let tcp = |family| {
            move |at, size| {
                // SAFETY: there is room for so many bytes as `size` says.
                unsafe {
                    GetExtendedTcpTable(at, size, 0, family, TCP_TABLE_OWNER_MODULE_LISTENER, 0)
                }
            }
        };
        let udp = |family| {
            move |at, size| {
                // SAFETY: as above.
                unsafe { GetExtendedUdpTable(at, size, 0, family, UDP_TABLE_OWNER_MODULE, 0) }
            }
        };
        let mut give = |tcp, address: IpAddr, port: u32, pid, made| {
            // In the first two bytes, as it goes over the network.
            let [a, b, ..] = port.to_ne_bytes();
            each(Listener {
                tcp,
                address,
                port: u16::from_be_bytes([a, b]),
                pid,
                made,
            });
        };
        let v4 = |address: u32| IpAddr::from(Ipv4Addr::from(address.to_ne_bytes()));
        let v6 = |address: [u8; 16]| IpAddr::from(Ipv6Addr::from(address));

        let size = self.read(tcp(four))?;
        // SAFETY: rows of numbers.
        for r in unsafe {
            self.rows::<MIB_TCPROW_OWNER_MODULE>(size, offset_of!(MIB_TCPTABLE_OWNER_MODULE, table))
        } {
            let (at, port) = (v4(r.dwLocalAddr), r.dwLocalPort);
            give(true, at, port, r.dwOwningPid, r.liCreateTimestamp);
        }
        let size = self.read(tcp(six))?;
        // SAFETY: as above.
        for r in unsafe {
            self.rows::<MIB_TCP6ROW_OWNER_MODULE>(
                size,
                offset_of!(MIB_TCP6TABLE_OWNER_MODULE, table),
            )
        } {
            let (at, port) = (v6(r.ucLocalAddr), r.dwLocalPort);
            give(true, at, port, r.dwOwningPid, r.liCreateTimestamp);
        }
        let size = self.read(udp(four))?;
        // SAFETY: as above.
        for r in unsafe {
            self.rows::<MIB_UDPROW_OWNER_MODULE>(size, offset_of!(MIB_UDPTABLE_OWNER_MODULE, table))
        } {
            // SAFETY: both that it can be are this number.
            if unsafe { r.Anonymous.dwFlags } & ASKED_FOR != 0 {
                let (at, port) = (v4(r.dwLocalAddr), r.dwLocalPort);
                give(false, at, port, r.dwOwningPid, r.liCreateTimestamp);
            }
        }
        let size = self.read(udp(six))?;
        // SAFETY: as above.
        for r in unsafe {
            self.rows::<MIB_UDP6ROW_OWNER_MODULE>(
                size,
                offset_of!(MIB_UDP6TABLE_OWNER_MODULE, table),
            )
        } {
            // SAFETY: as above.
            if unsafe { r.Anonymous.dwFlags } & ASKED_FOR != 0 {
                let (at, port) = (v6(r.ucLocalAddr), r.dwLocalPort);
                give(false, at, port, r.dwOwningPid, r.liCreateTimestamp);
            }
        }
        self.0.truncate(KEEP_TABLE / size_of::<u64>());
        self.0.shrink_to(KEEP_TABLE / size_of::<u64>());
        Ok(())
    }
}

/// What connects this computer to a network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adapter {
    /// What people see, such as `Ethernet`.
    pub name: String,
    /// What kind it is, as `IF_TYPE_ETHERNET_CSMACD`.
    pub kind: u32,
    /// Whether it is connected.
    pub up: bool,
    /// Its number on that network, if it has one.
    pub mac: Vec<u8>,
    /// Its addresses, each with how many bits of it are its network's. Not
    /// those that Windows makes up for a day, so that nobody knows it again.
    pub addresses: Vec<(IpAddr, u8)>,
    /// Where what is for other networks is sent.
    pub gateways: Vec<IpAddr>,
    /// Whom this computer asks for names.
    pub dns: Vec<IpAddr>,
}

/// The address in `a`.
///
/// # Safety
/// What it leads to is there, and so long as it says.
unsafe fn address(a: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let len = usize::try_from(a.iSockaddrLength).ok()?;
    if a.lpSockaddr.is_null() || len < size_of::<u16>() {
        return None;
    }
    // SAFETY: each of them begins with its kind.
    let family = unsafe { (*a.lpSockaddr).sa_family };
    if family == AF_INET && len >= size_of::<SOCKADDR_IN>() {
        // SAFETY: it is one of these, and all ways to read the address are
        // the same four bytes.
        let bytes = unsafe { (*a.lpSockaddr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr };
        return Some(Ipv4Addr::from(bytes.to_ne_bytes()).into());
    }
    if family == AF_INET6 && len >= size_of::<SOCKADDR_IN6>() {
        // SAFETY: as above, with sixteen.
        let bytes = unsafe { (*a.lpSockaddr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte };
        return Some(Ipv6Addr::from(bytes).into());
    }
    None
}

/// What is in a list of which each leads to the next one.
///
/// # Safety
/// `first` is null or leads to a `T`, and so does what `next` gives of each,
/// for as long as the list is used.
unsafe fn list<'a, T: 'a>(
    first: *const T,
    next: impl Fn(&T) -> *const T,
) -> impl Iterator<Item = &'a T> {
    // SAFETY: as the caller says.
    let mut at = unsafe { first.as_ref() };
    std::iter::from_fn(move || {
        let this = at?;
        // SAFETY: as the caller says.
        at = unsafe { next(this).as_ref() };
        Some(this)
    })
}

/// Everything that connects this computer to a network.
///
/// # Errors
/// If Windows does not say.
pub fn adapters() -> io::Result<Vec<Adapter>> {
    let mut room = Tables::default();
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let size = room.read(|at, size| {
        // SAFETY: there is room for as many bytes as `size` says.
        unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, null(), at.cast(), size) }
    })?;
    if size < size_of::<IP_ADAPTER_ADDRESSES_LH>() {
        return Ok(Vec::new());
    }
    let first: *const IP_ADAPTER_ADDRESSES_LH = room.0.as_ptr().cast();
    // SAFETY: Windows has made a list in `room`, which is there until the end
    // of this function. All that it leads to is in there, too.
    let all = unsafe { list(first, |a| a.Next.cast_const()) };
    let all = all.map(|a| {
        let mac = a.PhysicalAddress.get(..a.PhysicalAddressLength as usize);
        // SAFETY: as above.
        unsafe {
            Adapter {
                name: narrow_at(a.FriendlyName),
                kind: a.IfType,
                up: a.OperStatus == IfOperStatusUp,
                mac: mac.unwrap_or_default().to_vec(),
                addresses: list(a.FirstUnicastAddress.cast_const(), |u| u.Next.cast_const())
                    .filter(|u| u.SuffixOrigin != IpSuffixOriginRandom)
                    .filter_map(|u| Some((address(&u.Address)?, u.OnLinkPrefixLength)))
                    .collect(),
                gateways: list(a.FirstGatewayAddress.cast_const(), |g| g.Next.cast_const())
                    .filter_map(|g| address(&g.Address))
                    .collect(),
                dns: list(a.FirstDnsServerAddress.cast_const(), |d| {
                    d.Next.cast_const()
                })
                .filter_map(|d| address(&d.Address))
                .collect(),
            }
        }
    });
    Ok(all.collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{TcpListener, UdpSocket};

    use super::*;

    fn listeners(tables: &mut Tables) -> Vec<Listener> {
        let mut all = Vec::new();
        tables.listeners(|l| all.push(l)).unwrap();
        all
    }

    #[test]
    fn whoever_listens_is_found() {
        let mut tables = Tables::default();
        let four = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let asked = udp.local_addr().unwrap();
        drop(udp);
        let udp = UdpSocket::bind(asked).unwrap();
        let any = UdpSocket::bind("127.0.0.1:0").unwrap();
        let all = listeners(&mut tables);
        let has = |tcp, at: std::net::SocketAddr| {
            let is = |l: &&Listener| (l.tcp, l.address, l.port) == (tcp, at.ip(), at.port());
            all.iter().find(is).copied()
        };
        let found = has(true, four.local_addr().unwrap()).unwrap();
        if let Ok(six) = TcpListener::bind("[::1]:0") {
            let at = six.local_addr().unwrap();
            let all = listeners(&mut tables);
            assert!(
                all.iter()
                    .any(|l| (l.address, l.port) == (at.ip(), at.port()))
            );
        }
        // Wine cannot always tell whose it is, nor the rest.
        if !crate::eventlog::is_wine() {
            assert_eq!(found.pid, std::process::id());
            assert_ne!(found.made, 0);
            let found = has(false, udp.local_addr().unwrap()).unwrap();
            assert_eq!(found.pid, std::process::id());
            assert_eq!(has(false, any.local_addr().unwrap()), None);
        }
        drop(four);
        let again = listeners(&mut tables);
        assert!(
            !again
                .iter()
                .any(|l| l.tcp && l.port == found.port && l.made == found.made)
        );
        assert!(tables.0.capacity() <= KEEP_TABLE / 8);
    }

    #[test]
    fn a_table_that_says_more_than_is_there_gives_what_is() {
        let mut t = Tables::default();
        // SAFETY: rows of numbers.
        unsafe {
            assert!(t.rows::<u64>(100, 8).is_empty());
            t.0 = vec![u64::from(u32::MAX), 7, 8, 9];
            assert_eq!(t.rows::<u64>(24, 8), [7, 8]);
            assert_eq!(t.rows::<u64>(1000, 8), [7, 8, 9]);
            assert!(t.rows::<u64>(4, 8).is_empty() && t.rows::<u64>(32, 4).is_empty());
        }
    }

    #[test]
    fn this_computer_has_an_address() {
        let all = adapters().unwrap();
        if crate::eventlog::is_wine() {
            return;
        }
        let own = all.iter().flat_map(|a| &a.addresses);
        assert!(own.clone().any(|(ip, _)| ip.is_loopback()), "{all:?}");
        assert!(all.iter().all(|a| !a.name.is_empty()), "{all:?}");
        let far = all.iter().find(|a| !a.gateways.is_empty()).unwrap();
        assert!(far.up && far.mac.len() == 6, "{far:?}");
        assert!(!far.dns.is_empty(), "{far:?}");
    }
}
