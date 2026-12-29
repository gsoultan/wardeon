// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What each file was like when it was last looked at, in memory and on
//! disk.
//!
//! On disk it is a text file with a line for each file. A change adds a
//! line at its end, and the last line about a file is the one that counts;
//! once those lines take more room than the files do, it is written whole
//! again, beside the old one and then in its place. A crash cuts the last
//! line short at worst, and that line is not believed.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The first line, up to what it was made from. Another version starts over.
const HEAD: &[u8] = b"wardeon-integrity 1";
/// How much may be added before it is written whole, whatever its size.
const SLACK: u64 = 256 * 1024;
/// Longer than any line this writes: a path of 4 KiB, every byte escaped,
/// and the numbers.
const MAX_LINE: u64 = 16 * 1024;

/// A SHA-256.
pub type Hash = [u8; 32];

/// What is at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Link,
    /// A device, a socket or a pipe.
    Other,
}

impl Kind {
    /// Its letter on disk, and its name as `file.type` has it.
    const ALL: [(Kind, u8, &'static str); 4] = [
        (Kind::File, b'f', "file"),
        (Kind::Dir, b'd', "dir"),
        (Kind::Link, b'l', "symlink"),
        (Kind::Other, b'o', "other"),
    ];

    /// Its name in the Elastic Common Schema.
    #[must_use]
    pub fn name(self) -> &'static str {
        let of = Kind::ALL.iter().find(|(k, ..)| *k == self);
        of.map_or("other", |(.., name)| name)
    }

    fn letter(self) -> u8 {
        let of = Kind::ALL.iter().find(|(k, ..)| *k == self);
        of.map_or(b'o', |(_, letter, _)| *letter)
    }
}

/// What a file is like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub kind: Kind,
    /// The permission bits, with set-user-ID, set-group-ID and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// When its content and its inode last changed, in nanoseconds. The
    /// second cannot be set back by whoever changes a file.
    pub mtime: i64,
    pub ctime: i64,
    pub ino: u64,
    /// Of its content, or of where a link points. `None` for what has no
    /// content, is too large, or could not be read.
    pub hash: Option<Hash>,
}

/// A file as it was, and whether the scan now running has come by it.
#[derive(Clone, Debug)]
pub struct Entry {
    pub found: Found,
    pub scan: u32,
}

/// Every file by its path. A folder comes right before what is in it.
pub type Files = BTreeMap<PathBuf, Entry>;

/// Where the baseline is kept.
pub struct Store {
    path: Option<PathBuf>,
    /// The size of the file when it was last written whole.
    whole: u64,
    /// What was added since.
    added: u64,
}

impl Store {
    /// The baseline at `path`, or one that is never saved.
    #[must_use]
    pub fn new(path: Option<PathBuf>) -> Store {
        Store {
            path,
            whole: 0,
            added: 0,
        }
    }

    /// The paths the saved baseline was made of, and what was at them.
    /// Empty if there is none, or it is not one.
    ///
    /// # Errors
    /// If there is one and it cannot be read.
    pub fn load(&mut self) -> io::Result<(Vec<PathBuf>, Files)> {
        let mut files = Files::new();
        let Some(path) = &self.path else {
            return Ok((Vec::new(), files));
        };
        let file = match File::open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), files)),
            f => f?,
        };
        let mut from = BufReader::with_capacity(64 * 1024, file);
        let mut line = Vec::new();
        let mut paths = None;
        loop {
            line.clear();
            let n = io::Read::take(&mut from, MAX_LINE).read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            self.added += n as u64;
            if line.pop() != Some(b'\n') {
                // Cut short, by a crash or by a hand that is not ours.
                break;
            }
            if paths.is_none() {
                let Some(rest) = line.strip_prefix(HEAD) else {
                    return Ok((Vec::new(), files));
                };
                let listed = rest.split(|b| *b == b' ').filter(|p| !p.is_empty());
                paths = Some(listed.map(unescape).collect::<Vec<_>>());
                continue;
            }
            match read_line(&line) {
                Some((path, Some(found))) => {
                    files.insert(path, Entry { found, scan: 0 });
                }
                Some((path, None)) => {
                    files.remove(&path);
                }
                None => {}
            }
        }
        // Written whole soon, so that what a crash cut short is not added to.
        self.added += SLACK;
        Ok((paths.unwrap_or_default(), files))
    }

    /// Whether it is time to write it whole and not only what is new.
    #[must_use]
    pub fn is_due(&self) -> bool {
        self.added >= self.whole + SLACK
    }

    /// Writes all of `files`, found at `paths`, in place of what was saved.
    ///
    /// # Errors
    /// If it cannot be written. What was saved before is still there.
    pub fn write(&mut self, paths: &[PathBuf], files: &Files) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let new = path.with_extension("new");
        // It names files that not everyone may see.
        let mut open = OpenOptions::new();
        let open = open.write(true).create(true).truncate(true).mode(0o600);
        let mut to = BufWriter::with_capacity(64 * 1024, open.open(&new)?);
        to.write_all(HEAD)?;
        for p in paths {
            to.write_all(b" ")?;
            escape(p, &mut to)?;
        }
        to.write_all(b"\n")?;
        for (path, e) in files {
            write_line(path, Some(&e.found), &mut to)?;
        }
        let file = to.into_inner().map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        self.whole = file.metadata()?.len();
        self.added = 0;
        std::fs::rename(&new, path)
    }

    /// Adds what is now known of the files in `changed`.
    ///
    /// # Errors
    /// If it cannot be written.
    pub fn add<'a>(
        &mut self,
        changed: impl Iterator<Item = &'a PathBuf>,
        files: &Files,
    ) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = OpenOptions::new().append(true).open(path)?;
        let before = file.metadata()?.len();
        let mut to = BufWriter::new(file);
        for p in changed {
            write_line(p, files.get(p).map(|e| &e.found), &mut to)?;
        }
        let file = to.into_inner().map_err(io::IntoInnerError::into_error)?;
        self.added += file.metadata()?.len().saturating_sub(before);
        Ok(())
    }
}

/// `- PATH` for a file that is gone, else its kind and numbers before PATH.
fn write_line(path: &Path, found: Option<&Found>, to: &mut impl Write) -> io::Result<()> {
    match found {
        None => to.write_all(b"- ")?,
        Some(f) => {
            write!(
                to,
                "{} {:o} {} {} {} {} {} {} ",
                char::from(f.kind.letter()),
                f.mode,
                f.uid,
                f.gid,
                f.size,
                f.mtime,
                f.ctime,
                f.ino
            )?;
            for b in f.hash.iter().flatten() {
                write!(to, "{b:02x}")?;
            }
            to.write_all(b" ")?;
        }
    }
    escape(path, to)?;
    to.write_all(b"\n")
}

fn read_line(line: &[u8]) -> Option<(PathBuf, Option<Found>)> {
    let mut parts = line.splitn(10, |b| *b == b' ');
    let kind = parts.next()?;
    if kind == b"-" {
        return Some((unescape(line.get(2..)?), None));
    }
    let (kind, ..) = Kind::ALL.iter().find(|(_, l, _)| kind == [*l])?;
    let mode = u32::from_str_radix(std::str::from_utf8(parts.next()?).ok()?, 8).ok()?;
    fn number<T: std::str::FromStr>(part: Option<&[u8]>) -> Option<T> {
        std::str::from_utf8(part?).ok()?.parse().ok()
    }
    let found = Found {
        kind: *kind,
        mode,
        uid: number(parts.next())?,
        gid: number(parts.next())?,
        size: number(parts.next())?,
        mtime: number(parts.next())?,
        ctime: number(parts.next())?,
        ino: number(parts.next())?,
        hash: match parts.next()? {
            b"" => None,
            hex => Some(unhex(hex)?),
        },
    };
    Some((unescape(parts.next()?), Some(found)))
}

fn unhex(hex: &[u8]) -> Option<Hash> {
    let mut out = [0; 32];
    let pairs = hex.chunks(2);
    if hex.len() != out.len() * 2 {
        return None;
    }
    for (to, pair) in out.iter_mut().zip(pairs) {
        *to = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A path may have any byte in it but 0. A space, a line's end and the
/// percent sign are written as `%20` and so on.
fn escape(path: &Path, to: &mut impl Write) -> io::Result<()> {
    for part in path.as_os_str().as_bytes().split_inclusive(|b| special(*b)) {
        match part.split_last() {
            Some((b, before)) if special(*b) => {
                to.write_all(before)?;
                write!(to, "%{b:02x}")?;
            }
            _ => to.write_all(part)?,
        }
    }
    Ok(())
}

fn special(b: u8) -> bool {
    matches!(b, b' ' | b'\n' | b'%')
}

fn unescape(text: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(text.len());
    let mut parts = text.split(|b| *b == b'%');
    out.extend_from_slice(parts.next().unwrap_or_default());
    for part in parts {
        let code = part.get(..2).and_then(|h| std::str::from_utf8(h).ok());
        match code.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) => {
                out.push(b);
                out.extend_from_slice(part.get(2..).unwrap_or_default());
            }
            None => out.extend_from_slice(part),
        }
    }
    std::ffi::OsString::from_vec(out).into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn found(n: u64) -> Found {
        Found {
            kind: Kind::File,
            mode: 0o4755,
            uid: 0,
            gid: 7,
            size: n,
            mtime: -5,
            ctime: 1_767_000_000_000_000_001,
            ino: u64::MAX,
            hash: n.is_multiple_of(2).then_some([0xa5; 32]),
        }
    }

    fn entry(n: u64) -> Entry {
        Entry {
            found: found(n),
            scan: 9,
        }
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let d = std::env::temp_dir()
                .join(format!("wardeon-baseline-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            Dir(d)
        }
        fn store(&self) -> Store {
            Store::new(Some(self.0.join("files")))
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn same(a: &Files, b: &Files) -> bool {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|((p, e), (q, f))| p == q && e.found == f.found)
    }

    #[test]
    fn it_is_read_back_as_it_was_whatever_a_file_is_called() {
        let dir = Dir::new("back");
        let names = [
            "/etc/passwd",
            "/etc/a b",
            "/etc/100%",
            "/etc/%20",
            "/etc/line\nend",
            "/etc/- x",
        ];
        let mut files: Files = names
            .iter()
            .zip(1..)
            .map(|(n, i)| (PathBuf::from(n), entry(i)))
            .collect();
        let odd = PathBuf::from(std::ffi::OsString::from_vec(b"/etc/\xff\x01".to_vec()));
        files.insert(odd.clone(), entry(8));
        let paths = vec![PathBuf::from("/etc"), PathBuf::from("/a dir/*/b")];
        let mut s = dir.store();
        assert!(s.load().unwrap().1.is_empty(), "nothing there yet");
        s.write(&paths, &files).unwrap();
        let (p, f) = dir.store().load().unwrap();
        assert!(p == paths && same(&f, &files), "{p:?} {f:?}");

        // One changed, one gone, one new.
        files.insert("/etc/passwd".into(), entry(100));
        files.remove(&odd);
        files.insert("/etc/new one".into(), entry(3));
        let changed = ["/etc/passwd".into(), odd, "/etc/new one".into()];
        s.add(changed.iter(), &files).unwrap();
        let (_, f) = dir.store().load().unwrap();
        assert!(same(&f, &files), "{f:?}");
    }

    #[test]
    fn a_line_cut_short_is_not_believed_and_the_rest_is() {
        let dir = Dir::new("cut");
        let files: Files = (0..3)
            .map(|i| (PathBuf::from(format!("/etc/{i}")), entry(i)))
            .collect();
        let mut s = dir.store();
        s.write(&["/etc".into()], &files).unwrap();
        let whole = std::fs::read(dir.0.join("files")).unwrap();
        for cut in 0..whole.len() {
            std::fs::write(dir.0.join("files"), whole.get(..cut).unwrap()).unwrap();
            let mut s = dir.store();
            let (_, f) = s.load().unwrap();
            assert!(f.len() < 3, "{cut}");
            assert!(
                f.iter()
                    .all(|(p, e)| files.get(p).unwrap().found == e.found)
            );
            assert!(s.is_due(), "nothing may be added after half a line");
        }
        std::fs::write(dir.0.join("files"), b"something else\n1 2 3\n").unwrap();
        let (p, f) = dir.store().load().unwrap();
        assert!(p.is_empty() && f.is_empty());
    }

    #[test]
    fn nobody_else_may_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("mode");
        let mut store = dir.store();
        store.write(&[], &Files::new()).unwrap();
        let mode = || {
            let m = std::fs::metadata(dir.0.join("files"));
            m.unwrap().permissions().mode() & 0o7777
        };
        assert_eq!(mode(), 0o600);
        store.add([].into_iter(), &Files::new()).unwrap();
        store.write(&[], &Files::new()).unwrap();
        assert_eq!(mode(), 0o600);
    }

    #[test]
    fn it_is_written_whole_when_what_was_added_outgrows_it() {
        let dir = Dir::new("grow");
        let one = PathBuf::from("/etc/passwd");
        let files: Files = [(one.clone(), entry(2))].into();
        let mut s = dir.store();
        s.write(&["/etc".into()], &files).unwrap();
        let mut n = 0;
        while !s.is_due() {
            s.add([&one].into_iter(), &files).unwrap();
            n += 1;
        }
        assert!((1000..5000).contains(&n), "{n}");
        s.write(&["/etc".into()], &files).unwrap();
        assert!(!s.is_due());
        assert!(std::fs::metadata(dir.0.join("files")).unwrap().len() < 300);
    }
}
