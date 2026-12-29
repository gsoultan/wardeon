// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a file is like on Windows: its attributes, and its security
//! descriptor, which says whose it is and who may do what with it.
//!
//! The baseline has the same numbers for every system. Here its `mode` has the
//! attributes that matter, and `uid` and `gid` are the first 8 bytes of the
//! SHA-256 of the descriptor: enough to know that it is another one, and as
//! long as what they stand for never.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::digest::{SHA256, digest};
use wardeon_core::Event;
use wardeon_windows::file::{self, DIRECTORY, Facts, Rights, Security};

use super::baseline::{Found, Kind};
use super::put;

/// The attributes that are told of. Others say how a file is stored, or that
/// it was written to.
const TOLD: [(u32, &str); 4] = [
    (0x1, "readonly"),
    (0x2, "hidden"),
    (0x4, "system"),
    (0x4000, "encrypted"),
];

/// What `file.changed` says of a change to `mode`, and to `uid` or `gid`.
pub const MODE: &str = "attributes";
/// See [`MODE`].
pub const OWNER: &str = "rights";

/// Looks at one file after another.
#[derive(Default)]
pub struct Eyes {
    /// Of the file that was looked at last.
    rights: Security,
    /// The same in words, with the `uid` and `gid` that stand for it. Most
    /// files have the same as the one before.
    said: Option<((u32, u32), Rights)>,
}

/// The attributes in `mode`, as `hidden system` or `none`.
struct Attributes(u32);

impl std::fmt::Display for Attributes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if TOLD.iter().all(|(bit, _)| self.0 & bit == 0) {
            return f.write_str("none");
        }
        let mut sep = "";
        for (_, name) in TOLD.iter().filter(|(bit, _)| self.0 & bit != 0) {
            write!(f, "{sep}{name}")?;
            sep = " ";
        }
        Ok(())
    }
}

impl Eyes {
    /// What is at `path`: a link itself, and not what it leads to.
    pub fn look(&mut self, path: &Path) -> io::Result<Found> {
        let facts = file::facts_at(path, &mut self.rights)?;
        let kind = if facts.link {
            Kind::Link
        } else if facts.attributes & DIRECTORY != 0 {
            Kind::Dir
        } else {
            Kind::File
        };
        let rights = self.rights.bytes();
        let [uid, gid] = if rights.is_empty() {
            [0, 0]
        } else {
            let digest = digest(&SHA256, rights);
            let (first, _) = digest.as_ref().as_chunks::<4>();
            [0, 1].map(|i| first.get(i).map_or(0, |b| u32::from_le_bytes(*b)))
        };
        let told = TOLD.iter().fold(0, |all, (bit, _)| all | bit);
        Ok(Found {
            kind,
            mode: facts.attributes & told,
            uid,
            gid,
            size: facts.size,
            mtime: facts.written,
            ctime: facts.changed,
            ino: number(&facts),
            hash: None,
        })
    }

    /// Says who may do what with the file that was looked at last, unless it
    /// is `gone`.
    pub fn tell(&mut self, event: &mut Event, text: &mut String, is: &Found, gone: bool) {
        if is.mode != 0 {
            let words = format_args!("{}", Attributes(is.mode));
            put(event, text, "file.attributes", words);
        }
        let id = (is.uid, is.gid);
        if gone {
            return;
        }
        if self.said.as_ref().is_none_or(|(of, _)| *of != id) {
            self.said = self.rights.rights().map(|r| (id, r));
        }
        if let Some((_, r)) = &self.said {
            event.push_field("file.owner", &r.owner);
            event.push_field("file.rights", &r.text);
        }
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
        if b.mode != n.mode {
            let (was, is) = (Attributes(b.mode).to_string(), Attributes(n.mode));
            event.push_field("file.previous.attributes", &was);
            let _ = write!(text, "{sep}its attributes, from {was} to {is}");
            sep = "; ";
        }
        if (b.uid, b.gid) != (n.uid, n.gid) {
            let _ = write!(text, "{sep}who may do what with it");
            if let Some((_, r)) = &self.said {
                let _ = write!(text, ", which is now {}", r.text);
            }
        }
    }
}

/// Which file it is, on all disks.
fn number(facts: &Facts) -> u64 {
    facts.id ^ facts.volume.rotate_left(17)
}

/// Opens the file at `path` to read it, if it is still the one that was seen.
/// Something else may have taken its place just now, or a link that of a
/// folder above it. The agent may read more than whoever did that.
pub fn open(path: &Path, seen: &Found) -> Option<File> {
    let file = file::open(path).ok()?;
    let is = file::facts(&file).ok()?;
    (number(&is) == seen.ino).then_some(file)
}

/// Whether two parts of paths are the same name. Which capitals they have
/// makes no difference here.
pub fn same(a: Component<'_>, b: Component<'_>) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

/// Where everything is that `paths` could be about: the disks they are on.
pub fn roots(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for p in paths {
        let root: PathBuf = p.components().take(2).collect();
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
}

/// A space, a line's end and the percent sign are written as `%20` and so on,
/// and half of a pair, which a name may have here and no text can, as `%ud800`.
pub fn escape(path: &Path, to: &mut impl Write) -> io::Result<()> {
    for c in char::decode_utf16(path.as_os_str().encode_wide()) {
        match c {
            Ok(c @ (' ' | '\n' | '%')) => write!(to, "%{:02x}", u32::from(c))?,
            Ok(c) => write!(to, "{c}")?,
            Err(half) => write!(to, "%u{:04x}", half.unpaired_surrogate())?,
        }
    }
    Ok(())
}

/// The path that [`escape`] wrote.
pub fn unescape(text: &[u8]) -> PathBuf {
    let text = String::from_utf8_lossy(text);
    let mut out: Vec<u16> = Vec::with_capacity(text.len());
    let mut parts = text.split('%');
    out.extend(parts.next().unwrap_or_default().encode_utf16());
    for part in parts {
        let (code, len) = match part.strip_prefix('u') {
            Some(half) => (half.get(..4), 5),
            None => (part.get(..2), 2),
        };
        match code.and_then(|h| u16::from_str_radix(h, 16).ok()) {
            Some(unit) => {
                out.push(unit);
                out.extend(part.get(len..).unwrap_or_default().encode_utf16());
            }
            None => out.extend(part.encode_utf16()),
        }
    }
    std::ffi::OsString::from_wide(&out).into()
}
