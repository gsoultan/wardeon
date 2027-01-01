// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many datagrams the system threw away because nobody read them in
//! time.
//!
//! Nothing tells a program that this happens, and a log that has holes and
//! does not say so is worse than one that does. Linux counts them for each
//! socket in `/proc/net/udp`.

use std::cell::Cell;
use std::fmt::Write as _;
use std::net::SocketAddr;

/// Counts for one socket.
pub struct Count {
    /// Where its line is.
    file: &'static str,
    /// Its address as the line begins with it.
    at: String,
    last: Cell<u64>,
}

impl Count {
    /// For the socket bound to `at`.
    pub fn new(at: SocketAddr) -> Count {
        let (file, text) = written(at);
        let count = Count {
            file,
            at: text,
            last: Cell::new(0),
        };
        count.more();
        count
    }

    /// How many there were since the last time it was asked. None, where the
    /// system does not say.
    pub fn more(&self) -> u64 {
        let text = std::fs::read_to_string(self.file).unwrap_or_default();
        let now = find(&text, &self.at).unwrap_or(0);
        now.saturating_sub(self.last.replace(now))
    }
}

/// The file `at` is listed in, and how: each 32 bits as the number this
/// computer reads in them.
fn written(at: SocketAddr) -> (&'static str, String) {
    let mut text = String::new();
    let file = match at {
        SocketAddr::V4(a) => {
            let _ = write!(text, "{:08X}", u32::from_ne_bytes(a.ip().octets()));
            "/proc/self/net/udp"
        }
        SocketAddr::V6(a) => {
            for part in a.ip().octets().as_chunks().0 {
                let _ = write!(text, "{:08X}", u32::from_ne_bytes(*part));
            }
            "/proc/self/net/udp6"
        }
    };
    let _ = write!(text, ":{:04X}", at.port());
    (file, text)
}

/// The last column of the line for `at`, which is how many it lost.
fn find(text: &str, at: &str) -> Option<u64> {
    let mut lines = text.lines().map(str::split_ascii_whitespace);
    let line = lines.find_map(|mut l| (l.nth(1) == Some(at)).then_some(l))?;
    line.last()?.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    use super::*;

    #[cfg(target_endian = "little")]
    #[test]
    fn an_address_is_found_as_the_system_writes_it() {
        const TEXT: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
retrnsmt   uid  timeout inode ref pointer drops
  201: 00000000:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000   998        0 \
21000 2 0000000000000000 37
  202: 0100007F:0202 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 \
21001 2 0000000000000000 5
";
        let of = |at: &str| {
            let (file, text) = written(at.parse().unwrap());
            (file.ends_with('6'), find(TEXT, &text))
        };
        assert_eq!(of("0.0.0.0:514"), (false, Some(37)));
        assert_eq!(of("127.0.0.1:514"), (false, Some(5)));
        assert_eq!(of("127.0.0.1:515"), (false, None));
        assert_eq!(of("[::]:514"), (true, None));
        let (_, v6) = written("[::1]:514".parse().unwrap());
        assert_eq!(v6, "00000000000000000000000001000000:0202");
    }

    /// Against the system itself: a socket nobody reads.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_the_system_throws_away_is_counted_once() {
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(deaf) = UdpSocket::bind(at) else {
                continue;
            };
            let to = deaf.local_addr().unwrap();
            let count = Count::new(to);
            assert_eq!(count.more(), 0);
            let from = UdpSocket::bind(at).unwrap();
            let sent: u64 = 5000;
            for _ in 0..sent {
                from.send_to(&[b'x'; 1000], to).unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut lost = count.more();
            while lost == 0 && Instant::now() < deadline {
                lost = count.more();
            }
            assert!(lost > 0 && lost < sent, "{lost}");
            assert_eq!(count.more(), 0);
        }
    }
}
