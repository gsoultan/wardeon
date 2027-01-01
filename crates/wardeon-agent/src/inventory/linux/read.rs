// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reading the small files in which Linux says what it is.

use std::fs::File;
use std::io::{self, Read as _};
use std::ops::ControlFlow;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// What is read at once. Files of the kernel give a page at a time.
const CHUNK: usize = 16 * 1024;

/// The most of one file. A machine with a thousand accounts and ten thousand
/// packages has less.
const MAX_FILE_BYTES: u64 = 64 << 20;

/// A buffer for one file after another.
#[derive(Debug, Default)]
pub struct Reader(Vec<u8>);

impl Reader {
    /// Gives `each` line of the file at `path`, without its end, until it
    /// breaks. Of a line longer than the buffer only what fits.
    ///
    /// # Errors
    /// If it is not there or cannot be read.
    pub fn lines(
        &mut self,
        path: &Path,
        mut each: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> io::Result<()> {
        self.0.resize(CHUNK, 0);
        let mut file = File::open(path)?.take(MAX_FILE_BYTES);
        // `held` bytes of a line that has no end yet are at the start.
        let (mut held, mut skipping) = (0, false);
        loop {
            let Some(free) = self.0.get_mut(held..).filter(|f| !f.is_empty()) else {
                if each(&self.0).is_break() {
                    return Ok(());
                }
                (held, skipping) = (0, true);
                continue;
            };
            let n = file.read(free)?;
            let filled = held + n;
            let mut rest = self.0.get(..filled).unwrap_or_default();
            if n == 0 {
                if !rest.is_empty() && !skipping {
                    let _ = each(rest);
                }
                return Ok(());
            }
            while let Some(end) = rest.iter().position(|b| *b == b'\n') {
                let (line, more) = rest.split_at(end);
                rest = more.get(1..).unwrap_or_default();
                if !std::mem::take(&mut skipping) && each(line).is_break() {
                    return Ok(());
                }
            }
            held = if skipping { 0 } else { rest.len() };
            self.0.copy_within(filled - held..filled, 0);
        }
    }

    /// The beginning of the file at `path`, without spaces around it. Nothing
    /// if it cannot be read.
    pub fn start(&mut self, path: &Path) -> &[u8] {
        self.0.resize(CHUNK, 0);
        let mut filled = 0;
        if let Ok(mut file) = File::open(path) {
            while let Some(free) = self.0.get_mut(filled..).filter(|f| !f.is_empty()) {
                match file.read(free) {
                    Ok(n) if n > 0 => filled += n,
                    _ => break,
                }
            }
        }
        self.0.get(..filled).unwrap_or_default().trim_ascii()
    }
}

/// Tells one state of a file from the next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp(u64, u64, u64);

impl Stamp {
    /// Of the file at `path`; the same for every one that is not there.
    pub fn of(path: &Path) -> Stamp {
        let Ok(m) = std::fs::metadata(path) else {
            return Stamp::default();
        };
        let changed = m.modified().ok();
        let changed = changed.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        let changed = changed.map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(0));
        // With an inode of its own if it was replaced, as most of these are.
        let inode = crate::os::seen_at(path).map_or(0, |s| s.ino);
        Stamp(changed, m.len(), inode)
    }
}

/// The part of `line` before `at`, and the one after, if it is there.
pub fn split(line: &[u8], at: u8) -> (&[u8], &[u8]) {
    let mut parts = line.splitn(2, |b| *b == at);
    let first = parts.next().unwrap_or_default();
    (first, parts.next().unwrap_or_default())
}

/// The words of `line`.
pub fn words(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty())
}

/// The number that is `text`, and nothing else.
pub fn number(text: &[u8]) -> Option<u64> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// The same in hexadecimal.
pub fn hex(text: &[u8]) -> Option<u64> {
    u64::from_str_radix(std::str::from_utf8(text).ok()?, 16).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn read(name: &str, text: &[u8]) -> Vec<Vec<u8>> {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wardeon-lines-{name}-{}", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let mut all = Vec::new();
        let done = Reader::default().lines(&path, |l| {
            all.push(l.to_vec());
            ControlFlow::Continue(())
        });
        done.unwrap();
        std::fs::remove_file(&path).unwrap();
        all
    }

    #[test]
    fn lines_come_whole_wherever_a_read_ends() {
        assert_eq!(read("few", b"a\n\nbc"), [&b"a"[..], b"", b"bc"]);
        assert!(read("none", b"").is_empty());
        let many: Vec<String> = (0..9000).map(|i| format!("line {i}")).collect();
        let got = read("many", (many.join("\n") + "\n").as_bytes());
        assert!(got.iter().zip(&many).all(|(g, m)| g == m.as_bytes()));
        assert_eq!(got.len(), many.len());
    }

    #[test]
    fn of_a_line_without_an_end_only_what_fits_is_kept() {
        let mut text = vec![b'x'; 3 * CHUNK + 5];
        text.extend(b"\nnext\n");
        let got = read("long", &text);
        assert_eq!(got.len(), 2);
        assert_eq!(got.first().unwrap().len(), CHUNK);
        assert_eq!(got.get(1).unwrap(), b"next");
        // One that ends where the buffer does is not taken for two.
        let mut text = vec![b'x'; CHUNK];
        text.extend(b"\nnext");
        let got = read("full", &text);
        assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), [CHUNK, 4]);
    }

    #[test]
    fn reading_stops_where_it_is_told_to() {
        let path = std::env::temp_dir().join(format!("wardeon-stop-{}", std::process::id()));
        std::fs::write(&path, "1\n2\n3\n").unwrap();
        let mut n = 0;
        let mut r = Reader::default();
        r.lines(&path, |_| {
            n += 1;
            if n == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(r.start(&path), b"1\n2\n3");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(r.start(&path), b"");
        assert_eq!(Stamp::of(&path), Stamp::default());
    }
}
