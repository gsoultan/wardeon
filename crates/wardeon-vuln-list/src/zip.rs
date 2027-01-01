// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads the files of a zip, of which Ubuntu's has more than the format had
//! room for at first.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use kinetio_http_compress::{crc32, inflate};

/// The most that is unpacked of one file. The largest record has 20 MB.
const MAX_FILE_BYTES: usize = 256 << 20;
/// The most of the list of files. That of Ubuntu is 8 MB.
const MAX_INDEX_BYTES: u64 = 256 << 20;

/// A file in it.
#[derive(Debug)]
pub struct Entry {
    pub name: String,
    at: u64,
    packed: u64,
    raw: u64,
    sum: u32,
    deflated: bool,
}

/// A zip.
pub struct Zip {
    path: PathBuf,
    pub entries: Vec<Entry>,
}

fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// The little-endian number of `N` bytes at `at`.
fn number<const N: usize>(from: &[u8], at: usize) -> io::Result<u64> {
    let bytes = from.get(at..at + N).ok_or_else(|| broken("it ends"))?;
    let all = bytes.iter().rev();
    Ok(all.fold(0, |n, b| n << 8 | u64::from(*b)))
}

impl Zip {
    /// Opens `path` and reads which files are in it.
    pub fn open(path: &Path) -> io::Result<Zip> {
        let mut file = File::open(path)?;
        let size = file.seek(SeekFrom::End(0))?;
        // The last record has a comment behind it, of up to 64 KiB.
        let tail = size.min(22 + 65_535 + 20);
        let mut end = Vec::new();
        file.seek(SeekFrom::Start(size - tail))?;
        file.read_to_end(&mut end)?;
        let last = end.windows(4).rposition(|w| w == b"PK\x05\x06");
        let last = last.ok_or_else(|| broken("it is no zip"))?;
        let of = |at| end.get(at..).unwrap_or_default();
        if of(last).len() as u64 != 22 + number::<2>(of(last), 20)? {
            return Err(broken("it ends too early"));
        }
        let (mut count, mut bytes, mut at) = (
            number::<2>(of(last), 10)?,
            number::<4>(of(last), 12)?,
            number::<4>(of(last), 16)?,
        );
        let wide = last.checked_sub(20).map(of);
        if let Some(wide) = wide.filter(|w| w.starts_with(b"PK\x06\x07")) {
            let mut head = [0; 56];
            file.seek(SeekFrom::Start(number::<8>(wide, 8)?))?;
            file.read_exact(&mut head)?;
            if !head.starts_with(b"PK\x06\x06") {
                return Err(broken("its end is broken"));
            }
            count = number::<8>(&head, 32)?;
            bytes = number::<8>(&head, 40)?;
            at = number::<8>(&head, 48)?;
        }
        if bytes > MAX_INDEX_BYTES {
            return Err(broken("it has too many files"));
        }
        let mut index = Vec::new();
        file.seek(SeekFrom::Start(at))?;
        file.take(bytes).read_to_end(&mut index)?;
        let mut entries = Vec::new();
        let mut rest = index.as_slice();
        for _ in 0..count {
            let (entry, more) = entry(rest)?;
            entries.push(entry);
            rest = more;
        }
        let path = path.to_owned();
        Ok(Zip { path, entries })
    }

    /// The same once more, for another thread to read from.
    pub fn reader(&self) -> io::Result<Reader> {
        Ok(Reader {
            file: File::open(&self.path)?,
            packed: Vec::new(),
            raw: Vec::new(),
        })
    }
}

/// Reads one record of the list, and gives what follows it.
fn entry(from: &[u8]) -> io::Result<(Entry, &[u8])> {
    if !from.starts_with(b"PK\x01\x02") {
        return Err(broken("its list of files is broken"));
    }
    let of = |at: usize, n: usize| {
        let part = from.get(at..at + n);
        part.ok_or_else(|| broken("its list of files ends"))
    };
    let small = |at| number::<2>(from, at).map(|n| n as usize);
    let (name, extra, comment) = (small(28)?, small(30)?, small(32)?);
    let mut raw = number::<4>(from, 24)?;
    let mut packed = number::<4>(from, 20)?;
    let mut at = number::<4>(from, 42)?;
    let mut extras = of(46 + name, extra)?;
    while extras.len() >= 4 {
        let (id, n) = (number::<2>(extras, 0)?, number::<2>(extras, 2)? as usize);
        let part = extras.get(4..4 + n).ok_or_else(|| broken("a name ends"))?;
        if id == 1 {
            // Those that had no room, in this order.
            let mut next = 0;
            for n in [&mut raw, &mut packed, &mut at] {
                if *n == 0xffff_ffff {
                    *n = number::<8>(part, next)?;
                    next += 8;
                }
            }
        }
        extras = extras.get(4 + n..).unwrap_or_default();
    }
    let method = number::<2>(from, 10)?;
    if method != 0 && method != 8 {
        return Err(broken("a file is packed in a way that is not known"));
    }
    let entry = Entry {
        name: String::from_utf8_lossy(of(46, name)?).into_owned(),
        at,
        packed,
        raw,
        sum: number::<4>(from, 16)? as u32,
        deflated: method == 8,
    };
    let more = from.get(46 + name + extra + comment..);
    Ok((entry, more.ok_or_else(|| broken("its list of files ends"))?))
}

/// Reads files of a zip one after the other.
pub struct Reader {
    file: File,
    packed: Vec<u8>,
    raw: Vec<u8>,
}

impl Reader {
    /// What is in `entry`.
    pub fn read(&mut self, entry: &Entry) -> io::Result<&[u8]> {
        let wrong = |why: &str| broken(&format!("{}: {why}", entry.name));
        let raw = usize::try_from(entry.raw).unwrap_or(usize::MAX);
        if raw > MAX_FILE_BYTES || entry.packed > MAX_FILE_BYTES as u64 {
            return Err(wrong("it is too large"));
        }
        let mut head = [0; 30];
        self.file.seek(SeekFrom::Start(entry.at))?;
        self.file.read_exact(&mut head)?;
        if !head.starts_with(b"PK\x03\x04") {
            return Err(wrong("there is no file where it should be"));
        }
        let skip = number::<2>(&head, 26)? + number::<2>(&head, 28)?;
        self.file.seek_relative(skip as i64)?;
        self.packed.clear();
        self.raw.clear();
        let packed = (&mut self.file).take(entry.packed);
        if entry.deflated {
            { packed }.read_to_end(&mut self.packed)?;
            inflate(&self.packed, &mut self.raw, raw).map_err(|_| wrong("it does not unpack"))?;
        } else {
            { packed }.read_to_end(&mut self.raw)?;
        }
        if self.raw.len() != raw || crc32(0, &self.raw) != entry.sum {
            return Err(wrong("it is damaged"));
        }
        Ok(&self.raw)
    }
}

/// Makes zips for tests.
#[cfg(test)]
pub mod testing {
    use kinetio_http_compress::{Deflater, crc32};

    fn put(to: &mut Vec<u8>, numbers: &[(u64, usize)]) {
        for (n, bytes) in numbers {
            to.extend(n.to_le_bytes().iter().take(*bytes));
        }
    }

    /// One of `files`, every second of them packed. If it is `wide` its
    /// numbers are where the format has them for zips that are too large.
    pub fn zip(files: &[(&str, &str)], wide: bool) -> Vec<u8> {
        let (mut all, mut index) = (Vec::new(), Vec::new());
        for (i, (name, text)) in files.iter().enumerate() {
            let at = all.len() as u64;
            let (sum, raw) = (crc32(0, text.as_bytes()), text.len() as u64);
            let (mut body, mut method) = (text.as_bytes().to_vec(), 0);
            if i % 2 == 1 {
                body.clear();
                Deflater::new().compress(text.as_bytes(), &mut body);
                method = 8;
            }
            let (packed, n) = (body.len() as u64, name.len() as u64);
            let sum = u64::from(sum);
            all.extend_from_slice(b"PK\x03\x04");
            put(&mut all, &[(20, 2), (0, 2), (method, 2), (0, 4), (sum, 4)]);
            put(&mut all, &[(packed, 4), (raw, 4), (n, 2), (3, 2)]);
            all.extend_from_slice(name.as_bytes());
            all.extend_from_slice(b"abc");
            all.extend_from_slice(&body);

            index.extend_from_slice(b"PK\x01\x02");
            let most = 0xffff_ffff;
            let (p, r, a) = if wide {
                (most, most, most)
            } else {
                (packed, raw, at)
            };
            let extra = if wide { 6 + 28 } else { 0 };
            put(&mut index, &[(20, 2), (20, 2), (0, 2), (method, 2), (0, 4)]);
            put(&mut index, &[(sum, 4), (p, 4), (r, 4), (n, 2), (extra, 2)]);
            put(&mut index, &[(4, 2), (0, 2), (0, 2), (0, 4), (a, 4)]);
            index.extend_from_slice(name.as_bytes());
            if wide {
                put(&mut index, &[(9, 2), (2, 2), (0, 2), (1, 2), (24, 2)]);
                put(&mut index, &[(raw, 8), (packed, 8), (at, 8)]);
            }
            index.extend_from_slice(b"note");
        }
        let (at, bytes, n) = (all.len() as u64, index.len() as u64, files.len() as u64);
        all.extend_from_slice(&index);
        if wide {
            let end = all.len() as u64;
            all.extend_from_slice(b"PK\x06\x06");
            put(&mut all, &[(44, 8), (45, 2), (45, 2), (0, 4), (0, 4)]);
            put(&mut all, &[(n, 8), (n, 8), (bytes, 8), (at, 8)]);
            all.extend_from_slice(b"PK\x06\x07");
            put(&mut all, &[(0, 4), (end, 8), (1, 4)]);
        }
        // What does not fit says nothing.
        let n = if wide { 0xffff } else { n };
        all.extend_from_slice(b"PK\x05\x06");
        put(
            &mut all,
            &[(0, 2), (0, 2), (n, 2), (n, 2), (bytes, 4), (at, 4), (5, 2)],
        );
        all.extend_from_slice(b"zip!!");
        all
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wardeon_update::testing::Dir;

    fn read(bytes: &[u8]) -> io::Result<Vec<(String, String)>> {
        let dir = Dir::new();
        let path = dir.path().join("a.zip");
        std::fs::write(&path, bytes)?;
        let zip = Zip::open(&path)?;
        let mut reader = zip.reader()?;
        let mut all = Vec::new();
        for e in &zip.entries {
            let text = String::from_utf8(reader.read(e)?.to_vec()).unwrap();
            all.push((e.name.clone(), text));
        }
        Ok(all)
    }

    #[test]
    fn it_reads_what_is_in_one() {
        let long = "the same again and ".repeat(5000);
        let files = [("a.json", "{}"), ("b.json", long.as_str()), ("c", "")];
        let want = files.map(|(n, t)| (n.to_owned(), t.to_owned()));
        for wide in [false, true] {
            assert_eq!(read(&testing::zip(&files, wide)).unwrap(), want, "{wide}");
        }
        assert!(read(&testing::zip(&[], false)).unwrap().is_empty());
    }

    #[test]
    fn what_is_damaged_is_told() {
        let files = [("a.json", "{}"), ("b.json", "some text, and some text")];
        let want = files.map(|(n, t)| (n.to_owned(), t.to_owned()));
        for wide in [false, true] {
            let good = testing::zip(&files, wide);
            for cut in 0..good.len() {
                let got = read(good.get(..cut).unwrap());
                assert!(got.is_err(), "{cut} of {}", good.len());
            }
            for at in 0..good.len() {
                let mut bad = good.clone();
                *bad.get_mut(at).unwrap() ^= 0x41;
                // Names and notes have no checksum, and some numbers nobody
                // needs. What was packed comes out right or not at all.
                if let Ok(all) = read(&bad) {
                    let texts = all.iter().map(|(_, t)| t.as_str());
                    let texts: Vec<_> = texts.collect();
                    let whole: Vec<_> = want.iter().map(|(_, t)| t.as_str()).collect();
                    assert!(whole.starts_with(&texts), "{at}");
                }
            }
        }
    }
}
