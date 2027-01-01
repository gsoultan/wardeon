// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a file is like on Linux: its mode, and the user and the group it
//! belongs to.

use std::fmt::Write as _;
use std::fs::{File, Metadata};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use wardeon_core::Event;

use super::baseline::{Found, Kind};
use super::put;

/// Opening a pipe waits for its other end without this (`O_NONBLOCK`).
const NO_WAIT: i32 = 0o4000;
/// A link is not opened with this (`O_NOFOLLOW`).
const NO_LINK: i32 = if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
    0o100_000
} else {
    0o400_000
};

/// What `file.changed` says of a change to `mode`, and to `uid` or `gid`.
pub const MODE: &str = "mode";
/// See [`MODE`].
pub const OWNER: &str = "owner";

/// Looks at one file after another.
#[derive(Default)]
pub struct Eyes {}

impl Eyes {
    /// What is at `path`: a link itself, and not what it leads to.
    pub fn look(&mut self, path: &Path) -> io::Result<Found> {
        std::fs::symlink_metadata(path).map(|m| found(&m))
    }

    /// Says who may do what with the file that was looked at last.
    pub fn tell(&mut self, event: &mut Event, text: &mut String, is: &Found, _: bool) {
        put(event, text, "file.mode", format_args!("{:04o}", is.mode));
        put(event, text, "file.uid", format_args!("{}", is.uid));
        put(event, text, "file.gid", format_args!("{}", is.gid));
    }

    /// Says what `b` was, of what is not the same in `n`, and in words in
    /// `text` what is different.
    pub fn tell_change(
        &self,
        event: &mut Event,
        text: &mut String,
        b: &Found,
        n: &Found,
        mut sep: &str,
    ) {
        let mut before = String::new();
        if b.mode != n.mode {
            let m = format_args!("{:04o}", b.mode);
            put(event, &mut before, "file.previous.mode", m);
            let _ = write!(text, "{sep}its mode, from {:04o} to {:04o}", b.mode, n.mode);
            sep = "; ";
        }
        if (b.uid, b.gid) != (n.uid, n.gid) {
            let (uid, gid) = (format_args!("{}", b.uid), format_args!("{}", b.gid));
            put(event, &mut before, "file.previous.uid", uid);
            put(event, &mut before, "file.previous.gid", gid);
            let _ = write!(
                text,
                "{sep}its owner, from {}:{} to {}:{}",
                b.uid, b.gid, n.uid, n.gid
            );
        }
    }
}

fn found(m: &Metadata) -> Found {
    let t = m.file_type();
    let kind = if t.is_file() {
        Kind::File
    } else if t.is_dir() {
        Kind::Dir
    } else if t.is_symlink() {
        Kind::Link
    } else {
        Kind::Other
    };
    let nanos = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
    Found {
        kind,
        mode: m.mode() & 0o7777,
        uid: m.uid(),
        gid: m.gid(),
        size: m.size(),
        mtime: nanos(m.mtime(), m.mtime_nsec()),
        ctime: nanos(m.ctime(), m.ctime_nsec()),
        ino: m.ino(),
        hash: None,
    }
}

/// Opens the file at `path` to read it, if it is still the one that was seen.
/// Something else may have taken its place just now, or a link that of a
/// folder above it. The agent may read more than whoever did that.
pub fn open(path: &Path, seen: &Found) -> Option<File> {
    let mut open = File::options();
    let open = open.read(true).custom_flags(NO_WAIT | NO_LINK);
    let file = open.open(path).ok()?;
    let m = file.metadata().ok()?;
    (m.is_file() && m.ino() == seen.ino).then_some(file)
}

/// Whether two parts of paths are the same name.
pub fn same(a: Component<'_>, b: Component<'_>) -> bool {
    a == b
}

/// Where everything is that `paths` could be about.
pub fn roots(_: &[PathBuf]) -> Vec<PathBuf> {
    vec!["/".into()]
}

/// A path may have any byte in it but 0. A space, a line's end and the
/// percent sign are written as `%20` and so on.
pub fn escape(path: &Path, to: &mut impl Write) -> io::Result<()> {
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

/// The path that [`escape`] wrote.
pub fn unescape(text: &[u8]) -> PathBuf {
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
