// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `wardeon.v1.Inventory` on the wire, written as it is read: a host may have
//! thousands of packages, and a `String` for each word of each would take more
//! memory than the whole agent.
//!
//! A test in the hub reads what is written here with the generated types, so
//! the two cannot drift apart.

use kinetio_http::protobuf::{WireType, put_key, put_varint};

/// The most bytes of one part, well under the hub's 1 MiB a message.
const MAX_BYTES: usize = 900 * 1024;

const LEFT_OUT: u32 = 2;

/// One part of the inventory.
#[derive(Debug, Default)]
pub struct Body {
    bytes: Vec<u8>,
    /// The item that is written now: its length comes before it.
    item: Vec<u8>,
    inner: Vec<u8>,
    items: usize,
    left_out: u32,
}

impl Body {
    /// Empties it and keeps its buffers.
    pub fn clear(&mut self) {
        self.bytes.clear();
        (self.items, self.left_out) = (0, 0);
    }

    /// Adds an item as the field `tag`, if fewer than `most` are there and it
    /// fits. Else it is counted.
    pub fn item(&mut self, tag: u32, most: usize, fill: impl FnOnce(&mut Item<'_>)) {
        self.item.clear();
        fill(&mut Item {
            out: &mut self.item,
            inner: &mut self.inner,
        });
        // Its key and its length take six bytes at most.
        if self.items >= most || self.bytes.len() + self.item.len() + 6 > MAX_BYTES {
            self.left_out = self.left_out.saturating_add(1);
            return;
        }
        self.items += 1;
        bytes(&mut self.bytes, tag, &self.item);
    }

    /// All of it, once nothing more is added.
    pub fn done(&mut self) -> &[u8] {
        if self.left_out > 0 {
            number(&mut self.bytes, LEFT_OUT, u64::from(self.left_out));
            self.left_out = 0;
        }
        &self.bytes
    }
}

/// An item that is being written. What is empty, zero or false is left out, as
/// in any protobuf.
pub struct Item<'a> {
    out: &'a mut Vec<u8>,
    inner: &'a mut Vec<u8>,
}

impl Item<'_> {
    /// Writes text. What is not UTF-8 in it is marked as such.
    pub fn text(&mut self, tag: u32, text: &[u8]) {
        if text.is_empty() {
            return;
        }
        match std::str::from_utf8(text) {
            Ok(_) => bytes(self.out, tag, text),
            Err(_) => bytes(self.out, tag, String::from_utf8_lossy(text).as_bytes()),
        }
    }

    /// Writes a number.
    pub fn number(&mut self, tag: u32, n: u64) {
        number(self.out, tag, n);
    }

    /// Writes an item inside this one. It has none inside itself.
    pub fn item(&mut self, tag: u32, fill: impl FnOnce(&mut Item<'_>)) {
        let mut inner = std::mem::take(self.inner);
        inner.clear();
        fill(&mut Item {
            out: &mut inner,
            inner: &mut Vec::new(),
        });
        bytes(self.out, tag, &inner);
        *self.inner = inner;
    }
}

fn bytes(out: &mut Vec<u8>, tag: u32, bytes: &[u8]) {
    put_key(out, tag, WireType::Len);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn number(out: &mut Vec<u8>, tag: u32, n: u64) {
    if n != 0 {
        put_key(out, tag, WireType::Varint);
        put_varint(out, n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_does_not_fit_is_counted_and_nothing_is_written_half() {
        let mut b = Body::default();
        for i in 0..5 {
            b.item(5, 3, |p| p.number(1, i));
        }
        assert_eq!(b.done(), [42, 0, 42, 2, 8, 1, 42, 2, 8, 2, 16, 2]);
        b.clear();
        assert!(b.done().is_empty());
        let long = vec![b'a'; 1000];
        for _ in 0..1000 {
            b.item(5, usize::MAX, |p| p.text(1, &long));
        }
        let fit = MAX_BYTES / 1006;
        assert_eq!(b.items, fit);
        assert_eq!(b.left_out as usize, 1000 - fit);
        assert!(b.done().len() <= MAX_BYTES + 4);
    }

    #[test]
    fn what_is_no_text_is_still_sent_as_some() {
        let mut b = Body::default();
        b.item(5, 1, |p| {
            p.text(1, b"a\xff");
            p.text(2, b"");
        });
        assert_eq!(b.done(), [42, 6, 10, 4, b'a', 0xef, 0xbf, 0xbd]);
    }
}
