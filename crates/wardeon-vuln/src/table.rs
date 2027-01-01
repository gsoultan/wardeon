// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Keys and what belongs to each, sorted, in a file that is read a piece at a
//! time.
//!
//! The pieces are compressed each on its own, and the last one says with
//! which key each begins. So what is looked up costs one piece of 64 KB and
//! not the whole file, which for Ubuntu would be 20 MB.

use std::io::{self, Read, Seek, SeekFrom};

use kinetio_http_compress::{Deflater, crc32, inflate};

/// What a file begins and ends with.
const MARK: &[u8; 8] = b"wardeon\x01";
/// What comes before the last mark: where the index is, how long, as it is in
/// the file and as it was, and its checksum.
const TAIL: usize = 8 + 4 + 4 + 4;
/// How long a piece is at least, unless it is the last.
const PIECE: usize = 32 << 10;
/// The most that may belong to a key.
pub const MAX_VALUE_BYTES: usize = 1 << 20;
const MAX_KEY_BYTES: usize = 256;
/// The longest piece there is: one that was not full yet when the longest
/// value came.
const MAX_PIECE_BYTES: usize = PIECE + MAX_KEY_BYTES + MAX_VALUE_BYTES + 16;
/// Of a file with more in it than this only its maker could say why.
const MAX_INDEX_BYTES: usize = 4 << 20;

fn broken(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("the list {what}"))
}

/// Writes `n` in as few bytes as it takes.
pub(crate) fn put_number(mut n: u64, to: &mut Vec<u8>) {
    while n >= 0x80 {
        to.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    to.push(n as u8);
}

/// Takes what [`put_number`] wrote from the start of `from`.
pub(crate) fn number(from: &mut &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for shift in (0..64).step_by(7) {
        let (b, rest) = from.split_first()?;
        *from = rest;
        n |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

/// Writes `bytes` with how many they are.
pub(crate) fn put_bytes(bytes: &[u8], to: &mut Vec<u8>) {
    put_number(bytes.len() as u64, to);
    to.extend_from_slice(bytes);
}

/// Takes what [`put_bytes`] wrote from the start of `from`.
pub(crate) fn bytes<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::try_from(number(from)?).ok()?;
    let (b, rest) = from.split_at_checked(n)?;
    *from = rest;
    Some(b)
}

/// Writes a table.
pub struct Writer {
    file: Vec<u8>,
    piece: Vec<u8>,
    first: Vec<u8>,
    last: Option<Vec<u8>>,
    index: Vec<u8>,
    deflater: Deflater,
}

impl Default for Writer {
    fn default() -> Writer {
        Writer {
            file: MARK.to_vec(),
            piece: Vec::new(),
            first: Vec::new(),
            last: None,
            index: Vec::new(),
            deflater: Deflater::new(),
        }
    }
}

impl Writer {
    /// Adds `value` for `key`, which comes after all that were added.
    ///
    /// # Errors
    /// If it does not, or one of them is too long.
    pub fn add(&mut self, key: &[u8], value: &[u8]) -> io::Result<()> {
        if self.last.as_deref().is_some_and(|l| l >= key) {
            return Err(broken("is not sorted"));
        }
        if key.len() > MAX_KEY_BYTES || value.len() > MAX_VALUE_BYTES {
            return Err(broken("has something too long in it"));
        }
        if self.piece.is_empty() {
            self.first = key.to_vec();
        }
        put_bytes(key, &mut self.piece);
        put_bytes(value, &mut self.piece);
        self.last = Some(key.to_vec());
        if self.piece.len() >= PIECE {
            self.end();
        }
        Ok(())
    }

    fn end(&mut self) {
        let start = self.file.len();
        self.deflater.compress(&self.piece, &mut self.file);
        put_bytes(&self.first, &mut self.index);
        put_number((self.file.len() - start) as u64, &mut self.index);
        put_number(self.piece.len() as u64, &mut self.index);
        self.index
            .extend_from_slice(&crc32(0, &self.piece).to_le_bytes());
        self.piece.clear();
    }

    /// The whole file.
    ///
    /// # Errors
    /// If more was added than a reader takes.
    pub fn finish(mut self) -> io::Result<Vec<u8>> {
        if !self.piece.is_empty() {
            self.end();
        }
        let at = self.file.len();
        self.deflater.compress(&self.index, &mut self.file);
        let long = || broken("is too long");
        let size = |n: usize| u32::try_from(n).map_err(|_| long());
        if self.index.len() > MAX_INDEX_BYTES {
            return Err(long());
        }
        let (packed, raw) = (size(self.file.len() - at)?, size(self.index.len())?);
        self.file.extend_from_slice(&(at as u64).to_le_bytes());
        self.file.extend_from_slice(&packed.to_le_bytes());
        self.file.extend_from_slice(&raw.to_le_bytes());
        self.file
            .extend_from_slice(&crc32(0, &self.index).to_le_bytes());
        self.file.extend_from_slice(MARK);
        Ok(self.file)
    }
}

/// One piece of a file.
struct Piece {
    /// The first key in it.
    first: Box<[u8]>,
    at: u64,
    packed: usize,
    raw: usize,
    sum: u32,
}

/// A table in a file.
pub struct Table<R> {
    from: R,
    pieces: Vec<Piece>,
    /// Which of them is in `raw`.
    open: Option<usize>,
    /// Where in it what was asked for last begins, or what comes after it.
    next: usize,
    packed: Vec<u8>,
    raw: Vec<u8>,
}

impl<R: Read + Seek> Table<R> {
    /// The one in `from`, of which only the index is read.
    ///
    /// # Errors
    /// If it cannot be read or is none.
    pub fn open(mut from: R) -> io::Result<Table<R>> {
        let size = from.seek(SeekFrom::End(0))?;
        let end = (TAIL + MARK.len()) as u64;
        let tail = size.checked_sub(end).ok_or_else(|| broken("is cut off"))?;
        let mut last = [0; TAIL + MARK.len()];
        from.seek(SeekFrom::Start(tail))?;
        from.read_exact(&mut last)?;
        let (at, rest) = last.split_first_chunk::<8>().ok_or_else(|| broken(""))?;
        let (packed, rest) = rest.split_first_chunk::<4>().ok_or_else(|| broken(""))?;
        let (raw, rest) = rest.split_first_chunk::<4>().ok_or_else(|| broken(""))?;
        let (sum, mark) = rest.split_first_chunk::<4>().ok_or_else(|| broken(""))?;
        let (at, packed) = (u64::from_le_bytes(*at), u32::from_le_bytes(*packed));
        let raw = u32::from_le_bytes(*raw) as usize;
        let ends = at.checked_add(u64::from(packed)) == Some(tail);
        if mark != MARK || !ends || raw > MAX_INDEX_BYTES {
            return Err(broken("is none that this version can read"));
        }
        let mut table = Table {
            from,
            pieces: Vec::new(),
            open: None,
            next: 0,
            packed: Vec::new(),
            raw: Vec::new(),
        };
        table.read(at, packed as usize, raw, u32::from_le_bytes(*sum))?;
        let index = std::mem::take(&mut table.raw);
        table.pieces = pieces(&index, at).ok_or_else(|| broken("has an index that is broken"))?;
        Ok(table)
    }

    /// Reads and unpacks what is at `at`, whose checksum is `sum`.
    fn read(&mut self, at: u64, packed: usize, raw: usize, sum: u32) -> io::Result<()> {
        (self.open, self.next) = (None, 0);
        self.packed.clear();
        self.from.seek(SeekFrom::Start(at))?;
        // What it says it has is made room for as it comes.
        let most = (&mut self.from).take(packed as u64);
        { most }.read_to_end(&mut self.packed)?;
        self.raw.clear();
        let done = inflate(&self.packed, &mut self.raw, raw);
        if done.is_err() || self.raw.len() != raw || crc32(0, &self.raw) != sum {
            return Err(broken("is damaged"));
        }
        Ok(())
    }

    fn piece(&mut self, i: usize) -> io::Result<&[u8]> {
        if self.open != Some(i) {
            let p = self.pieces.get(i).ok_or_else(|| broken("ends here"))?;
            let (at, packed, raw, sum) = (p.at, p.packed, p.raw, p.sum);
            self.read(at, packed, raw, sum)?;
            self.open = Some(i);
        }
        Ok(&self.raw)
    }

    /// What belongs to `key`. Those asked for in their order cost least.
    ///
    /// # Errors
    /// If the file cannot be read or is damaged.
    pub fn get(&mut self, key: &[u8]) -> io::Result<Option<&[u8]>> {
        let after = self.pieces.partition_point(|p| &*p.first <= key);
        let Some(i) = after.checked_sub(1) else {
            return Ok(None);
        };
        self.piece(i)?;
        // Those asked for in their order go on where the last one was.
        let mut left = self.raw.get(self.next..).unwrap_or_default();
        let mut ahead = left;
        if ahead.is_empty() || entry(&mut ahead)?.0 > key {
            left = &self.raw;
        }
        while !left.is_empty() {
            self.next = self.raw.len() - left.len();
            let (k, v) = entry(&mut left)?;
            match k.cmp(key) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Ok(Some(v)),
                std::cmp::Ordering::Greater => break,
            }
        }
        Ok(None)
    }

    /// Gives all there is to `each`, in order.
    ///
    /// # Errors
    /// If the file cannot be read or is damaged.
    pub fn each(&mut self, each: impl FnMut(&[u8], &[u8])) -> io::Result<()> {
        self.each_from(&[], each)
    }

    /// Gives what belongs to `first` and all after it to `each`, in order.
    ///
    /// # Errors
    /// If the file cannot be read or is damaged.
    pub fn each_from(
        &mut self,
        first: &[u8],
        mut each: impl FnMut(&[u8], &[u8]),
    ) -> io::Result<()> {
        let after = self.pieces.partition_point(|p| &*p.first <= first);
        for i in after.saturating_sub(1)..self.pieces.len() {
            let mut left = self.piece(i)?;
            while !left.is_empty() {
                let (k, v) = entry(&mut left)?;
                if k >= first {
                    each(k, v);
                }
            }
        }
        Ok(())
    }
}

fn entry<'a>(left: &mut &'a [u8]) -> io::Result<(&'a [u8], &'a [u8])> {
    let both = bytes(left).and_then(|k| Some((k, bytes(left)?)));
    both.ok_or_else(|| broken("is damaged"))
}

/// The pieces that `index` tells of, which are all before `end`.
fn pieces(mut index: &[u8], end: u64) -> Option<Vec<Piece>> {
    let mut all: Vec<Piece> = Vec::new();
    let mut at = MARK.len() as u64;
    while !index.is_empty() {
        let first = bytes(&mut index)?;
        let (packed, raw) = (number(&mut index)?, number(&mut index)?);
        let (sum, rest) = index.split_first_chunk::<4>()?;
        index = rest;
        let sorted = all.last().is_none_or(|l| &*l.first < first);
        if !sorted || raw > MAX_PIECE_BYTES as u64 {
            return None;
        }
        all.push(Piece {
            first: first.into(),
            at,
            packed: usize::try_from(packed).ok()?,
            raw: usize::try_from(raw).ok()?,
            sum: u32::from_le_bytes(*sum),
        });
        at = at.checked_add(packed).filter(|a| *a <= end)?;
    }
    (at == end).then_some(all)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn table(n: u32) -> Vec<u8> {
        let mut w = Writer::default();
        for i in 0..n {
            let value = "x".repeat((i % 97) as usize);
            w.add(format!("key {i:06}").as_bytes(), value.as_bytes())
                .unwrap();
        }
        w.finish().unwrap()
    }

    #[test]
    fn what_was_written_is_found_and_nothing_else() {
        for n in [0, 1, 2, 9_999] {
            let mut t = Table::open(Cursor::new(table(n))).unwrap();
            for i in (0..n).step_by(13).chain(n.checked_sub(1)) {
                let got = t.get(format!("key {i:06}").as_bytes()).unwrap();
                assert_eq!(got.unwrap().len(), (i % 97) as usize, "{i} of {n}");
            }
            for not in ["", "a", "key 000000x", "key 009999", "z"] {
                assert_eq!(t.get(not.as_bytes()).unwrap(), None, "{not} of {n}");
            }
            let mut all = 0;
            t.each(|k, _| {
                assert_eq!(k, format!("key {all:06}").as_bytes());
                all += 1;
            })
            .unwrap();
            assert_eq!(all, n);
        }
        let pieces = Table::open(Cursor::new(table(9_999))).unwrap().pieces.len();
        assert!((10..40).contains(&pieces), "{pieces} pieces");
    }

    #[test]
    fn what_is_asked_for_is_found_in_whatever_order() {
        let mut t = Table::open(Cursor::new(table(3_000))).unwrap();
        let on: Vec<u32> = (0..3_000).collect();
        let back = on.iter().rev().copied();
        let jumps = on.iter().map(|i| i * 1_237 % 3_000);
        for i in on.iter().copied().chain(back).chain(jumps) {
            for _ in 0..2 {
                let got = t.get(format!("key {i:06}").as_bytes()).unwrap();
                assert_eq!(got.unwrap().len(), (i % 97) as usize, "{i}");
            }
            let not = format!("key {i:06}x");
            assert_eq!(t.get(not.as_bytes()).unwrap(), None, "{not}");
        }
    }

    #[test]
    fn what_comes_after_a_key_is_given_alone() {
        let mut t = Table::open(Cursor::new(table(3_000))).unwrap();
        for (first, wanted) in [
            ("", 0),
            ("key 000000", 0),
            ("key 000007", 7),
            ("key 000007x", 8),
            ("key 002999", 2_999),
            ("key 002999x", 3_000),
        ] {
            let mut all = Vec::new();
            t.each_from(first.as_bytes(), |k, _| all.push(k.to_vec()))
                .unwrap();
            let wanted: Vec<_> = (wanted..3_000)
                .map(|i| format!("key {i:06}").into_bytes())
                .collect();
            assert!(all == wanted, "from {first}: {}", all.len());
        }
    }

    #[test]
    fn the_longest_value_is_taken_and_a_longer_one_is_not() {
        let mut w = Writer::default();
        w.add(b"a", &vec![1; PIECE - 10]).unwrap();
        w.add(b"b", &vec![2; MAX_VALUE_BYTES]).unwrap();
        assert!(w.add(b"c", &vec![3; MAX_VALUE_BYTES + 1]).is_err());
        assert!(w.add(b"b", b"again").is_err());
        assert!(w.add(b"a", b"before").is_err());
        assert!(w.add(&[b'c'; MAX_KEY_BYTES + 1], b"").is_err());
        let mut t = Table::open(Cursor::new(w.finish().unwrap())).unwrap();
        assert_eq!(t.get(b"b").unwrap().unwrap().len(), MAX_VALUE_BYTES);
    }

    /// It comes over the network, and a disk can lie.
    #[test]
    fn a_damaged_file_is_an_error_and_no_panic() {
        let good = table(400);
        for cut in 0..good.len() {
            let read = Table::open(Cursor::new(&good[..cut]));
            assert!(read.is_err(), "cut to {cut}");
        }
        // All but the mark at the start, which nobody reads.
        for at in MARK.len()..good.len() {
            for bit in [0x01, 0x80] {
                let mut bad = good.clone();
                bad[at] ^= bit;
                let Ok(mut t) = Table::open(Cursor::new(bad)) else {
                    continue;
                };
                let all = t.each(|_, _| ());
                // What only fills up the last byte changes nothing.
                let mut n = 0;
                if all.is_ok() {
                    t.each(|k, _| n += usize::from(k.starts_with(b"key ")))
                        .unwrap();
                }
                assert!(all.is_err() || n == 400, "{at} with {bit}: {n}");
                let _ = t.get(b"key 000200");
            }
        }
    }

    #[test]
    fn a_file_that_claims_to_be_huge_takes_no_memory() {
        let mut bad = MARK.to_vec();
        bad.extend_from_slice(&8u64.to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.extend_from_slice(&u32::MAX.to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.extend_from_slice(MARK);
        assert!(Table::open(Cursor::new(bad)).is_err());
        let mut index = Vec::new();
        put_bytes(b"a", &mut index);
        put_number(0, &mut index);
        put_number(MAX_PIECE_BYTES as u64 + 1, &mut index);
        index.extend_from_slice(&[0; 4]);
        assert!(pieces(&index, 8).is_none());
    }
}
