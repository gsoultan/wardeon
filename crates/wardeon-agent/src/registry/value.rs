// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is in a value, as people and rules read it.

use std::fmt::Write as _;

use aws_lc_rs::digest::{SHA256, digest};

/// The kinds that are text or a number. Others are only told from each other.
const SZ: u32 = 1;
const EXPAND_SZ: u32 = 2;
const DWORD: u32 = 4;
const MULTI_SZ: u32 = 7;
const QWORD: u32 = 11;

/// Most bytes kept of the text of one value. A command line that is longer
/// has something to hide, and begins in the same way.
pub const MAX_TEXT: usize = 1024;

/// What is in a value of the registry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Value {
    /// `REG_SZ` and so on, as Windows numbers them.
    pub kind: u32,
    /// What it says: numbers as Sysmon writes them, `DWORD (0x00000001)`.
    pub text: String,
    /// The SHA-256 of all of it, if `text` does not say it all.
    pub hash: Option<[u8; 32]>,
}

impl Value {
    /// Of what was read: the `bytes`, which are `size` unless they are too
    /// many to be read.
    #[must_use]
    pub fn new(kind: u32, bytes: &[u8], size: usize) -> Value {
        let mut value = Value::default();
        value.read(kind, bytes, size);
        value
    }

    /// Becomes another one, in the same room.
    pub fn read(&mut self, kind: u32, bytes: &[u8], size: usize) {
        let text = &mut self.text;
        text.clear();
        let whole = match kind {
            _ if bytes.len() != size => None,
            SZ | EXPAND_SZ => words(bytes, false, text),
            MULTI_SZ => words(bytes, true, text),
            DWORD => bytes.try_into().ok().map(|n| {
                let n = u32::from_le_bytes(n);
                write!(text, "DWORD (0x{n:08x})").is_ok()
            }),
            QWORD => bytes.try_into().ok().map(|n| {
                let n = u64::from_le_bytes(n);
                let (high, low) = (n >> 32, n & u64::from(u32::MAX));
                write!(text, "QWORD (0x{high:08x}-0x{low:08x})").is_ok()
            }),
            _ => None,
        };
        if whole.is_none() {
            let _ = write!(text, "Binary Data ({size} bytes)");
        }
        let hash = || digest(&SHA256, bytes).as_ref().try_into().ok();
        self.hash = if whole == Some(true) { None } else { hash() };
        self.kind = kind;
    }

    /// What its kind is called.
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            0 => "REG_NONE",
            SZ => "REG_SZ",
            EXPAND_SZ => "REG_EXPAND_SZ",
            3 => "REG_BINARY",
            DWORD => "REG_DWORD",
            5 => "REG_DWORD_BIG_ENDIAN",
            6 => "REG_LINK",
            MULTI_SZ => "REG_MULTI_SZ",
            QWORD => "REG_QWORD",
            _ => "other",
        }
    }
}

/// Writes the text in `bytes` to `text`, or the texts with commas between them,
/// and says whether that is all there is. What comes after its end is shown
/// too: Windows does not look at it, and somebody may have put it there for
/// that reason.
fn words(bytes: &[u8], many: bool, text: &mut String) -> Option<bool> {
    let (units, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut units = units.iter().map(|u| u16::from_le_bytes(*u));
    let len = units.len() - units.clone().rev().take_while(|u| *u == 0).count();
    let mut whole = true;
    for c in char::decode_utf16(units.by_ref().take(len)) {
        let c = c.unwrap_or_else(|_| {
            whole = false;
            char::REPLACEMENT_CHARACTER
        });
        if text.len() + 4 > MAX_TEXT {
            whole = false;
            break;
        }
        let _ = match c {
            '\0' if many => text.write_str(", "),
            '\0' => text.write_str("\\0"),
            c => text.write_char(c),
        };
    }
    Some(whole)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_value_is_text_that_people_can_read() {
        let of = |kind, bytes: &[u8]| Value::new(kind, bytes, bytes.len());
        for (kind, bytes, text) in [
            (SZ, utf16("C:\\a b\\é🦀.exe\0"), "C:\\a b\\é🦀.exe"),
            (EXPAND_SZ, utf16("%a%"), "%a%"),
            (SZ, vec![], ""),
            (SZ, utf16("a\0evil\0\0"), "a\\0evil"),
            (MULTI_SZ, utf16("msv1_0\0tspkg\0\0"), "msv1_0, tspkg"),
            (DWORD, vec![1, 0, 0, 0], "DWORD (0x00000001)"),
            (
                QWORD,
                vec![1, 2, 0, 0, 3, 0, 0, 0],
                "QWORD (0x00000003-0x00000201)",
            ),
        ] {
            let v = of(kind, &bytes);
            assert_eq!((&v.text[..], v.hash), (text, None));
        }
        assert_eq!(of(SZ, &[]).kind_name(), "REG_SZ");
    }

    #[test]
    fn what_cannot_be_shown_is_still_told_from_something_else() {
        let long = |end: &str| {
            let bytes = utf16(&("x".repeat(5000) + end));
            Value::new(SZ, &bytes, bytes.len())
        };
        assert!(long("a").text.len() <= MAX_TEXT && long("a").text == long("b").text);
        assert!(long("a") != long("b") && long("a") == long("a"));
        for (kind, one, other) in [
            (3, vec![1u8], vec![2u8]),
            (SZ, vec![97, 0, 98], vec![97, 0, 99]),
            (SZ, vec![0, 0xd8], vec![1, 0xd8]),
            (DWORD, vec![1], vec![2]),
        ] {
            let [one, other] = [one, other].map(|b| Value::new(kind, &b, b.len()));
            assert!(one != other && one.hash.is_some(), "{one:?} {other:?}");
        }
        // Too long to be read: only how long is known.
        let [a, b] = [5_000_000, 5_000_001].map(|size| Value::new(SZ, &[], size));
        assert_ne!(a, b);
    }
}
