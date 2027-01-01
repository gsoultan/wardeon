// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Text as Windows wants and gives it.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, Prefix};

/// How a path begins that a function of the kernel (`Nt…`) is given.
pub const KERNEL: &str = r"\??\";
/// How one begins that any other function takes as it is.
pub const EXACT: &str = r"\\?\";

/// `s` with a 0 at its end.
///
/// # Errors
/// If there is a 0 in it: Windows would take what is before it for all.
pub fn wide(s: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut out = Vec::new();
    widen(s, &mut out)?;
    Ok(out)
}

/// The same in place of what is in `out`.
///
/// # Errors
/// As [`wide`].
pub fn widen(s: impl AsRef<OsStr>, out: &mut Vec<u16>) -> io::Result<()> {
    out.clear();
    out.extend(s.as_ref().encode_wide());
    if out.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    out.push(0);
    Ok(())
}

/// Puts `path` after `start` in `out`, without a 0 at its end. Windows changes
/// any other path before it looks for the file: it takes the spaces and dots
/// off the end of a name, a file called `nul` is a device, and one at a path
/// that is longer than 260 letters is not found. Whoever wants to hide
/// something knows all three.
///
/// # Errors
/// If it does not begin with a disk or a server, or goes up (`..`).
pub fn exact(path: &Path, start: &str, out: &mut Vec<u16>) -> io::Result<()> {
    let wrong = || {
        let what = format!("{} is not a whole path, from the disk on", path.display());
        io::Error::new(io::ErrorKind::InvalidInput, what)
    };
    out.clear();
    out.extend(start.encode_utf16());
    let mut parts = path.components();
    let Some(Component::Prefix(p)) = parts.next() else {
        return Err(wrong());
    };
    match p.kind() {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => out.extend([d, b':'].map(u16::from)),
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            for part in ["UNC".as_ref(), server, share] {
                out.extend(part.encode_wide());
                out.push(b'\\'.into());
            }
            out.pop();
        }
        _ => return Err(wrong()),
    }
    if parts.next() != Some(Component::RootDir) {
        return Err(wrong());
    }
    out.push(b'\\'.into());
    for (i, part) in parts.enumerate() {
        let Component::Normal(name) = part else {
            return Err(wrong());
        };
        if i > 0 {
            out.push(b'\\'.into());
        }
        out.extend(name.encode_wide());
    }
    if out.contains(&0) {
        return Err(wrong());
    }
    Ok(())
}

/// The text in `buf` up to the first 0, or all of it.
pub fn narrow(buf: &[u16]) -> OsString {
    let text = buf.split(|u| *u == 0).next().unwrap_or_default();
    OsString::from_wide(text)
}

/// The text at `at`, which has a 0 at its end.
///
/// # Safety
/// It is null, or there is such a text.
pub unsafe fn narrow_at(at: *const u16) -> String {
    if at.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: none of these is behind the 0 at the end.
    while unsafe { *at.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: so many letters are there.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(at, len) })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn text_goes_there_and_back() {
        for s in ["", "C:\\a b", "Zażółć 🦀"] {
            assert_eq!(narrow(&wide(s).unwrap()), s);
        }
        assert!(wide("a\0b").is_err());
        assert_eq!(narrow(&[97, 98]), "ab");
    }

    #[test]
    fn a_path_is_taken_as_it_is() {
        let mut got = Vec::new();
        for (path, want) in [
            (r"C:\", r"\??\C:\"),
            (r"C:/a/b ", r"\??\C:\a\b "),
            (r"\\?\d:\nul.", r"\??\D:\nul."),
            (r"\\files\all\x", r"\??\UNC\files\all\x"),
            (r"\\files\all", r"\??\UNC\files\all\"),
        ] {
            exact(Path::new(path), KERNEL, &mut got).unwrap();
            assert_eq!(OsString::from_wide(&got), want, "{path}");
        }
        for path in [
            "",
            "a",
            r"\a",
            "C:a",
            r"C:\a\..\b",
            r"\\.\pipe\x",
            "C:\\a\0b",
        ] {
            assert!(exact(Path::new(path), EXACT, &mut got).is_err(), "{path}");
        }
    }
}
