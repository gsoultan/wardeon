// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which country each address on the internet is in, as one table.
//!
//! It is where each stretch of addresses begins and what country that is, so
//! looking is a search by halves that allocates nothing. Addresses of IPv6
//! are told apart by their first half only, which is one network: a stretch
//! takes 5 bytes, and 9 for IPv6.

use std::net::IpAddr;

use kinetio_http::compress::crc32;

/// The most stretches in a table, of both kinds: three times what there are.
const MAX_STRETCHES: usize = 2_000_000;
/// A country is a number of one byte, and 0 is none.
const MAX_COUNTRIES: usize = 255;

/// The first bytes of a file with a table.
const HEAD: &[u8] = b"wardeon-countries 1\n";
/// What comes before the stretches: when it was got, which month it is of,
/// and how many countries, stretches, and stretches of IPv6 there are.
const COUNTS: usize = 8 + 4 + 4 + 4 + 4;

/// Two capital letters, as in ISO 3166.
type Code = [u8; 2];

/// Where each stretch begins, in order, and the country of each.
#[derive(Debug, Default, PartialEq, Eq)]
struct Stretches<N> {
    first: Vec<N>,
    of: Vec<u8>,
}

impl<N: Copy + Ord> Stretches<N> {
    /// Those in `all`, each from its first to its last. Of two that overlap
    /// the one that begins first has what both have.
    fn new(mut all: Vec<(N, N, u8)>, after: impl Fn(N) -> Option<N>) -> Stretches<N> {
        all.sort_by_key(|(first, _, _)| *first);
        let mut s = Stretches {
            first: Vec::new(),
            of: Vec::new(),
        };
        // From where on nothing is said yet.
        let mut from: Option<N> = None;
        for (first, last, of) in all {
            let first = from.map_or(first, |f| f.max(first));
            if first > last {
                continue;
            }
            if from.is_some_and(|f| f < first) {
                s.add(from, 0);
            }
            s.add(Some(first), of);
            from = after(last);
            if from.is_none() {
                break;
            }
        }
        s.add(from, 0);
        s.first.shrink_to_fit();
        s.of.shrink_to_fit();
        s
    }

    fn add(&mut self, first: Option<N>, of: u8) {
        if let Some(first) = first
            && self.of.last() != Some(&of)
        {
            self.first.push(first);
            self.of.push(of);
        }
    }

    fn find(&self, a: N) -> Option<u8> {
        let at = self.first.partition_point(|f| *f <= a).checked_sub(1)?;
        self.of.get(at).copied()
    }

    fn is_sound(&self, countries: usize) -> bool {
        self.first.is_sorted_by(|a, b| a < b)
            && self.of.iter().all(|n| usize::from(*n) <= countries)
    }
}

/// The table.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Table {
    codes: Vec<Code>,
    v4: Stretches<u32>,
    v6: Stretches<u64>,
    /// When it was got, and of which month it is, as year × 12 + month - 1.
    /// 0 if nobody says.
    pub got: i64,
    pub month: u32,
}

impl Table {
    pub fn is_empty(&self) -> bool {
        self.codes.is_empty()
    }

    /// The country the address `text` is in, if it is one and in any.
    pub fn find(&self, text: &str) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        let n = match text.parse::<IpAddr>().ok()?.to_canonical() {
            IpAddr::V4(a) => self.v4.find(a.to_bits()),
            IpAddr::V6(a) => self.v6.find(half(a.to_bits())),
        }?;
        let code = self.codes.get(usize::from(n.checked_sub(1)?))?;
        std::str::from_utf8(code).ok()
    }

    /// How many stretches it has.
    pub fn len(&self) -> usize {
        self.v4.of.len() + self.v6.of.len()
    }

    /// What is in `text`, whose lines are the first address, the last one and
    /// the country, as DB-IP publishes them.
    ///
    /// # Errors
    /// If that is no such thing, in words.
    pub fn read(text: &str) -> Result<Table, String> {
        let mut codes: Vec<Code> = Vec::new();
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let mut others = 0usize;
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            let Some((first, last, code)) = line(l) else {
                others += 1;
                continue;
            };
            if v4.len() + v6.len() >= MAX_STRETCHES {
                return Err(format!("it has more than {MAX_STRETCHES} lines, the most"));
            }
            let of = match code {
                None => 0,
                Some(code) => match codes.iter().position(|c| *c == code) {
                    Some(at) => u8::try_from(at + 1).unwrap_or(0),
                    None if codes.len() < MAX_COUNTRIES => {
                        codes.push(code);
                        u8::try_from(codes.len()).unwrap_or(0)
                    }
                    None => return Err("it has more countries than there are".into()),
                },
            };
            match (first, last) {
                (IpAddr::V4(a), IpAddr::V4(b)) => v4.push((a.to_bits(), b.to_bits(), of)),
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    v6.push((half(a.to_bits()), half(b.to_bits()), of));
                }
                _ => others += 1,
            }
        }
        if codes.is_empty() || others > v4.len() + v6.len() {
            return Err("what is there is no list of addresses and their countries".into());
        }
        Ok(Table {
            codes,
            v4: Stretches::new(v4, |n| n.checked_add(1)),
            v6: Stretches::new(v6, |n| n.checked_add(1)),
            got: 0,
            month: 0,
        })
    }

    /// The table as a file has it.
    pub fn bytes(&self) -> Vec<u8> {
        let size = HEAD.len() + COUNTS + self.codes.len() * 2;
        let size = size + self.v4.of.len() * 5 + self.v6.of.len() * 9 + 4;
        let count = |n: usize| u32::try_from(n).unwrap_or(0).to_le_bytes();
        let mut b = Vec::with_capacity(size);
        b.extend_from_slice(HEAD);
        b.extend_from_slice(&self.got.to_le_bytes());
        b.extend_from_slice(&self.month.to_le_bytes());
        b.extend_from_slice(&count(self.codes.len()));
        b.extend_from_slice(&count(self.v4.of.len()));
        b.extend_from_slice(&count(self.v6.of.len()));
        self.codes.iter().for_each(|c| b.extend_from_slice(c));
        for f in &self.v4.first {
            b.extend_from_slice(&f.to_le_bytes());
        }
        b.extend_from_slice(&self.v4.of);
        for f in &self.v6.first {
            b.extend_from_slice(&f.to_le_bytes());
        }
        b.extend_from_slice(&self.v6.of);
        let sum = crc32(0, &b);
        b.extend_from_slice(&sum.to_le_bytes());
        b
    }

    /// The table in a file. Nothing if it is none, or not whole.
    pub fn of_bytes(b: &[u8]) -> Option<Table> {
        let (b, sum) = b.split_last_chunk::<4>()?;
        if crc32(0, b) != u32::from_le_bytes(*sum) {
            return None;
        }
        let mut b = b.strip_prefix(HEAD)?;
        let mut count = || -> Option<u32> {
            let (n, rest) = b.split_first_chunk::<4>()?;
            b = rest;
            Some(u32::from_le_bytes(*n))
        };
        let (low, high, month) = (count()?, count()?, count()?);
        let got = (i64::from(high) << 32) | i64::from(low);
        let (codes, v4, v6) = (count()?, count()?, count()?);
        let [codes, v4, v6] = [codes, v4, v6].map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        if codes > MAX_COUNTRIES || v4.max(v6) > MAX_STRETCHES * 2 + 1 {
            return None;
        }
        let (codes, b) = b.split_at_checked(codes * 2)?;
        let (first4, b) = b.split_at_checked(v4 * 4)?;
        let (of4, b) = b.split_at_checked(v4)?;
        let (first6, b) = b.split_at_checked(v6 * 8)?;
        let (of6, b) = b.split_at_checked(v6)?;
        let table = Table {
            codes: codes.as_chunks::<2>().0.to_vec(),
            v4: Stretches {
                first: first4
                    .as_chunks()
                    .0
                    .iter()
                    .map(|n| u32::from_le_bytes(*n))
                    .collect(),
                of: of4.to_vec(),
            },
            v6: Stretches {
                first: first6
                    .as_chunks()
                    .0
                    .iter()
                    .map(|n| u64::from_le_bytes(*n))
                    .collect(),
                of: of6.to_vec(),
            },
            got,
            month,
        };
        let n = table.codes.len();
        let sound = b.is_empty() && table.v4.is_sound(n) && table.v6.is_sound(n);
        sound.then_some(table)
    }
}

/// The first half of an address of IPv6.
fn half(a: u128) -> u64 {
    u64::try_from(a >> 64).unwrap_or(u64::MAX)
}

/// The first address of a line, the last, and the country. No country is one
/// that nobody knows.
fn line(l: &str) -> Option<(IpAddr, IpAddr, Option<Code>)> {
    let mut parts = l.split(',').map(|p| p.trim().trim_matches('"'));
    let (first, last, code) = (parts.next()?, parts.next()?, parts.next()?);
    let code: Code = code.as_bytes().try_into().ok()?;
    if !code.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    let code = code.map(|b| b.to_ascii_uppercase());
    let known = code != *b"ZZ" && code != *b"XX";
    Some((
        first.parse().ok()?,
        last.parse().ok()?,
        known.then_some(code),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const LIST: &str = "\
0.0.0.0,0.255.255.255,ZZ
1.0.0.0,1.0.0.255,AU
1.0.1.0,1.0.3.255,CN
1.0.4.0,1.0.7.255,AU
\"8.8.8.0\",\"8.8.8.255\",\"us\"
255.255.255.0,255.255.255.255,DE
2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,NL
2001:db8:1::,2001:db8:1:0:7fff:ffff:ffff:ffff,FR
ffff::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,SE
";

    #[test]
    fn an_address_is_in_the_country_of_its_stretch() {
        let t = Table::read(LIST).unwrap();
        for (a, want) in [
            ("0.1.2.3", None),
            ("1.0.0.0", Some("AU")),
            ("1.0.0.255", Some("AU")),
            ("1.0.1.0", Some("CN")),
            ("1.0.7.255", Some("AU")),
            ("1.0.8.0", None),
            ("8.8.7.255", None),
            ("8.8.8.8", Some("US")),
            ("::ffff:8.8.8.8", Some("US")),
            ("8.8.9.0", None),
            ("255.255.255.255", Some("DE")),
            ("2001:db7::1", None),
            ("2001:db8:0:5::1", Some("NL")),
            ("2001:db8:1::1", Some("FR")),
            ("2001:db8:1:1::1", None),
            ("ffff:ffff:ffff:ffff::1", Some("SE")),
            ("localhost", None),
            ("", None),
        ] {
            assert_eq!(t.find(a), want, "{a}");
            assert_eq!(Table::of_bytes(&t.bytes()).unwrap().find(a), want, "{a}");
        }
        assert_eq!(Table::default().find("8.8.8.8"), None);
    }

    #[test]
    fn stretches_that_overlap_or_come_in_any_order_are_no_trouble() {
        let t = Table::read(
            "9.0.0.0,9.0.0.9,NL\n8.0.0.0,9.0.0.4,US\n8.0.0.1,8.0.0.2,FR\n9.0.0.9,9.0.0.1,SE\n",
        )
        .unwrap();
        for (a, want) in [
            ("8.0.0.1", Some("US")),
            ("9.0.0.4", Some("US")),
            ("9.0.0.5", Some("NL")),
            ("9.0.0.9", Some("NL")),
            ("9.0.0.10", None),
        ] {
            assert_eq!(t.find(a), want, "{a}");
        }
        // What is next to each other in one country is one stretch.
        let t = Table::read("1.0.0.0,1.0.0.9,AU\n1.0.0.10,1.0.0.255,AU\n").unwrap();
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn what_is_no_such_list_is_refused() {
        for text in [
            "",
            "<html>Sign in</html>",
            "1.0.0.0,1.0.0.255\n",
            "1.0.0.0,1.0.0.255,Australia\n",
            "1.0.0.0,2001:db8::,AU\n2001:db8::,1.0.0.0,AU\n",
            "a,b,AU\nc,d,AU\n1.0.0.0,1.0.0.255,AU\n",
            "1.0.0.0,1.0.0.255,ZZ\n",
        ] {
            assert!(Table::read(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_file_that_is_not_whole_is_none() {
        let mut t = Table::read(LIST).unwrap();
        (t.got, t.month) = (-5_000_000_000, 24_323);
        let good = t.bytes();
        assert_eq!(Table::of_bytes(&good), Some(t));
        for n in 0..good.len() {
            assert_eq!(Table::of_bytes(&good[..n]), None, "{n}");
            let mut b = good.clone();
            b[n] ^= 1;
            assert_eq!(Table::of_bytes(&b), None, "{n}");
        }
        // Nor one whose sum is right and whose content is not.
        let sign = |mut b: Vec<u8>| {
            let at = b.len() - 4;
            let sum = crc32(0, &b[..at]).to_le_bytes();
            b[at..].copy_from_slice(&sum);
            b
        };
        for (at, byte) in [
            (HEAD.len() + 12, 200),
            (HEAD.len() + 19, 255),
            (good.len() - 5, 99),
        ] {
            let mut b = good.clone();
            b[at] = byte;
            assert_eq!(Table::of_bytes(&sign(b)), None, "{at}");
        }
    }
}
