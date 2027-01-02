// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading a list of whatever form.
//!
//! Whoever publishes one has a form of their own: an address to a line, a
//! table with commas, an object to a line, a file of hosts. All have one
//! thing to a line, so the first thing in a line that can be looked for is
//! what the line is about. A list is believed for what it names and nothing
//! else, and never for a network so wide, or so close to home, that half of
//! what happens would be on it.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use wardeon_core::Limits;
use wardeon_detect::network::cidr;

/// The widest networks that somebody else may put on a list.
const WIDEST: (u8, u8) = (8, 16);
/// What no list of somebody else is believed on: addresses that are private,
/// of the host itself, or nobody's.
const OURS: [(Ipv4Addr, u8); 11] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];
/// What ends the name of a file and never that of a host.
const FILES: [&str; 14] = [
    "bin", "csv", "dll", "doc", "elf", "exe", "gif", "htm", "html", "jpg", "json", "pdf", "php",
    "txt",
];
const MAX_NAME_BYTES: usize = 253;

/// Something that can be looked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry<'a> {
    /// A network, or one address.
    Net(IpAddr, u8),
    /// A host by its name, and all below it.
    Name(&'a str),
    /// A file, by its MD5, SHA-1 or SHA-256.
    Hash(&'a str),
}

/// As it is kept.
impl fmt::Display for Entry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Net(a, bits) if *bits == whole(*a) => write!(f, "{a}"),
            Entry::Net(a, bits) => write!(f, "{a}/{bits}"),
            Entry::Name(t) | Entry::Hash(t) => t
                .chars()
                .try_for_each(|c| write!(f, "{}", c.to_ascii_lowercase())),
        }
    }
}

fn whole(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

/// What a line is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line<'a> {
    /// Empty, or a remark.
    Nothing,
    Entry(Entry<'a>),
    /// It names a page, and no more than that is known to be bad: the same
    /// host may serve a million others.
    Page,
    Other,
}

/// Whether `text` is the hash of a file.
pub fn is_hash(text: &str) -> bool {
    [32, 40, 64].contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `text` is the name of a host with a domain.
fn is_name(text: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let Some((rest, top)) = text.rsplit_once('.') else {
        return false;
    };
    let top_is = top.len() >= 2
        && (top.bytes().all(|b| b.is_ascii_alphabetic())
            || top.get(..4).is_some_and(|x| x.eq_ignore_ascii_case("xn--")))
        && !FILES.iter().any(|f| top.eq_ignore_ascii_case(f));
    text.len() <= MAX_NAME_BYTES && top_is && label(top) && rest.split('.').all(label)
}

/// What a word of a line names.
fn word(w: &str) -> Option<Entry<'_>> {
    // An address and its port.
    let host = w
        .rsplit_once(':')
        .filter(|(h, p)| !h.contains(':') && p.parse::<u16>().is_ok())
        .map_or(w, |(h, _)| h);
    if let Some((a, bits)) = cidr(host) {
        // The same address of IPv4, however it is written.
        return Some(match a.to_canonical() {
            b @ IpAddr::V4(_) if a.is_ipv6() && bits >= 96 => Entry::Net(b, bits - 96),
            _ => Entry::Net(a, bits),
        });
    }
    if is_hash(w) {
        return Some(Entry::Hash(w));
    }
    let name = host.trim_start_matches(['*', '.']).trim_end_matches('.');
    is_name(name).then_some(Entry::Name(name))
}

/// What `line` is about.
pub fn line(text: &str) -> Line<'_> {
    let text = text.trim().trim_start_matches('\u{feff}');
    if text.is_empty() || text.starts_with(['#', ';', '!']) || text.starts_with("//") {
        return Line::Nothing;
    }
    let text = text.split('#').next().unwrap_or_default();
    let apart = |c: char| c.is_whitespace() || ",;\"'|{}[]()^=<>".contains(c);
    let mut words = text.split(apart).filter(|w| !w.is_empty());
    let mut page = false;
    while let Some(w) = words.next() {
        if w.contains("://") {
            page = true;
            // What follows is about that page, such as where it was seen.
            break;
        }
        match word(w) {
            // As a file of hosts has it, so that the name leads nowhere.
            Some(e @ Entry::Net(a, _)) if a.is_unspecified() || a.is_loopback() => {
                let name = words.find_map(|w| word(w).filter(|e| matches!(e, Entry::Name(_))));
                return Line::Entry(name.unwrap_or(e));
            }
            Some(e) => return Line::Entry(e),
            None => {}
        }
    }
    if page { Line::Page } else { Line::Other }
}

/// Whether `e` is believed when somebody else says it.
fn is_sound(e: &Entry<'_>) -> bool {
    match *e {
        Entry::Net(IpAddr::V4(a), bits) => {
            let (from, to) = bounds(a, bits);
            let ours = |(b, n): &(Ipv4Addr, u8)| {
                let (first, last) = bounds(*b, *n);
                from <= last && first <= to
            };
            bits >= WIDEST.0 && !OURS.iter().any(ours)
        }
        // Those that are given out begin with 001.
        Entry::Net(IpAddr::V6(a), bits) => bits >= WIDEST.1 && a.to_bits() >> 125 == 1,
        Entry::Name(_) | Entry::Hash(_) => true,
    }
}

/// The first and the last address of a network.
pub fn bounds(a: Ipv4Addr, bits: u8) -> (u32, u32) {
    let rest = u32::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
    (a.to_bits() & !rest, a.to_bits() | rest)
}

/// What came of a list.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Read {
    /// Its entries as they are kept, one to a line.
    pub text: String,
    /// The lines that are not in it.
    pub left_out: u32,
}

/// The list that somebody else publishes as `bytes`.
///
/// # Errors
/// If that is no list, or has more than `most` entries, in words.
pub fn published(bytes: &[u8], most: usize) -> Result<Read, String> {
    use std::fmt::Write as _;
    let text = String::from_utf8_lossy(bytes);
    let start = text.trim_start().trim_start_matches('\u{feff}');
    if start.is_empty() {
        return Err("what is there is empty".into());
    }
    if start.starts_with('<') {
        return Err("what is there is a page for people and no list".into());
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(&[0x1f, 0x8b]) {
        return Err("what is there is packed; give the address of the same as text".into());
    }
    let mut read = Read::default();
    let (mut entries, mut pages, mut others) = (0usize, 0usize, 0usize);
    for l in text.lines() {
        match line(l) {
            Line::Nothing => {}
            Line::Entry(e) if is_sound(&e) => {
                entries += 1;
                if entries > most {
                    return Err(format!("it has more than {most} entries, the most"));
                }
                let _ = writeln!(read.text, "{e}");
            }
            Line::Entry(_) => read.left_out += 1,
            Line::Page => pages += 1,
            Line::Other => others += 1,
        }
    }
    if others > entries + pages {
        return Err("what is there is no list of addresses, names or hashes".into());
    }
    if entries == 0 && pages > 1 {
        return Err(
            "it has the addresses of pages only, and Wardeon looks for those of hosts".into(),
        );
    }
    let out = u32::try_from(pages + others).unwrap_or(u32::MAX);
    read.left_out = read.left_out.saturating_add(out);
    Ok(read)
}

/// Whether `text` is a list as somebody writes it here, of at most `most`
/// entries.
///
/// # Errors
/// If it has nothing on it, or a line that is none, in words for whoever
/// wrote it.
pub fn written(text: &str, most: usize) -> Result<(), String> {
    let mut entries = 0usize;
    for (n, l) in (1u32..).zip(text.lines()) {
        match line(l) {
            Line::Nothing => {}
            Line::Entry(Entry::Net(_, 0)) => {
                return Err(format!("line {n}: every address is in that"));
            }
            Line::Entry(_) => entries += 1,
            Line::Page | Line::Other => {
                let mut shown = l.trim().to_owned();
                if let Some((at, _)) = shown.char_indices().nth(80) {
                    shown.truncate(at);
                }
                return Err(format!(
                    "line {n}: {shown:?} is no address, network, domain or hash of a file"
                ));
            }
        }
    }
    match entries {
        0 => Err("write at least one address, network, domain or hash of a file".into()),
        n if n > most => Err(format!("it has {n} entries, and {most} is the most")),
        _ => Ok(()),
    }
}

const _: () = assert!(MAX_NAME_BYTES < Limits::DEFAULT.max_value_bytes);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn is(text: &str) -> String {
        match line(text) {
            Line::Entry(e) => e.to_string(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn a_line_is_about_the_first_thing_in_it_that_can_be_looked_for() {
        let sha = "A".repeat(64);
        for (given, want) in [
            ("203.0.113.7", "203.0.113.7"),
            (" 1.10.16.0/20 ; SBL256894", "1.10.16.0/20"),
            (
                r#"{"cidr":"2a06:5280::/29","sblid":"SBL1","rir":"ripencc"}"#,
                "2a06:5280::/29",
            ),
            (
                r#"{"type":"metadata","records":2,"terms":"https://www.spamhaus.org/drop/terms/"}"#,
                "Page",
            ),
            (
                r#""2021-01-17 07:30:05","67.213.75.205","443","online""#,
                "67.213.75.205",
            ),
            (
                r#""2027-01-01 10:00:00", "1234", "185.1.2.3:4443", "ip:port""#,
                "185.1.2.3",
            ),
            ("2001:db8::7", "2001:db8::7"),
            ("::ffff:185.1.2.3", "185.1.2.3"),
            ("127.0.0.1\tBad.Example.COM", "bad.example.com"),
            ("0.0.0.0 bad.example.com # seen", "bad.example.com"),
            ("127.0.0.1 localhost", "127.0.0.1"),
            ("*.bad.example.com", "bad.example.com"),
            ("||bad.example.com^", "bad.example.com"),
            ("bad.example.com.:8080", "bad.example.com."),
            ("# 203.0.113.7", "Nothing"),
            ("; list", "Nothing"),
            ("", "Nothing"),
            ("https://shop.example.com/x.exe bad.example.com", "Page"),
            ("malware.exe", "Other"),
            ("first_seen,ioc", "Other"),
            ("-", "Other"),
            (&sha, &"a".repeat(64)),
            (&"b".repeat(32), &"b".repeat(32)),
            (&"b".repeat(33), "Other"),
        ] {
            let want = want.trim_end_matches('.');
            assert_eq!(is(given), want, "{given}");
        }
    }

    #[test]
    fn nobody_else_puts_what_is_ours_or_half_of_the_world_on_a_list() {
        let all = "8.0.0.0/7\n10.1.2.3\n172.0.0.0/8\n192.168.0.0/16\n::1\nfe80::1\nfd00::1\n\
                   2000::/3\n0.0.0.0\n255.255.255.255\n185.1.0.0/16\n2a06::/29\n";
        let read = published(all.as_bytes(), 99).unwrap();
        assert_eq!(read.text, "185.1.0.0/16\n2a06::/29\n");
        assert_eq!(read.left_out, 10);
        // Whoever writes one here knows better.
        assert_eq!(written("10.1.2.3\n\n# the lab\n192.168.0.0/16", 2), Ok(()));
        for (bad, want) in [
            ("10.1.2.3\nhttps://a.example/x", "line 2"),
            ("0.0.0.0/0", "every address"),
            ("# none", "at least one"),
            ("1.1.1.1\n2.2.2.2\n3.3.3.3", "2 is the most"),
        ] {
            let got = written(bad, 2).unwrap_err();
            assert!(got.contains(want), "{got}");
        }
    }

    #[test]
    fn what_is_no_list_is_refused_and_one_with_nothing_on_it_is_not() {
        let empty = "# Feodo Tracker\n# DstIP\n# END 0 entries\n";
        assert_eq!(published(empty.as_bytes(), 9), Ok(Read::default()));
        for (bad, want) in [
            ("", "empty"),
            (" \n", "empty"),
            ("<!DOCTYPE html>\n1.1.1.1", "page for people"),
            ("PK\x03\x04", "packed"),
            ("Sorry, no key\nAsk for one\n", "no list"),
            ("http://a.example/1\nhttp://a.example/2\n", "pages only"),
            ("8.8.8.8\n8.8.4.4\n1.1.1.1\n", "more than 2"),
        ] {
            let got = published(bad.as_bytes(), 2).unwrap_err();
            assert!(got.contains(want), "{bad:?}: {got}");
        }
        let odd = published(b"first,second\n\xff8.8.8.8\n1.1.1.1,x\n9.9.9.9", 9).unwrap();
        assert_eq!((&*odd.text, odd.left_out), ("1.1.1.1\n9.9.9.9\n", 2));
    }
}
