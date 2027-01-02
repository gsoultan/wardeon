// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How this host is set up, as far as that decides who can break into it:
//! each setting by a name of its own, with where it is written down. What is
//! good and what is not the hub knows, so that a new check needs no new agent
//! (ADR 0023).
//!
//! Only what is named here is told. No file is sent, and no password, key or
//! hash.

mod accounts;
mod files;
mod kernel;
mod pam;
mod services;
mod sshd;
mod sudo;
#[cfg(test)]
mod tests;

use std::io;
use std::path::{Path, PathBuf};

use super::SETTINGS;
use super::accounts::Names;
use super::body::Body;
use super::read::Reader;

/// The most of them that are told of one host.
const MAX_SETTINGS: usize = 2_000;
/// The most files that are read of one folder.
const MAX_FILES: usize = 200;
/// The most bytes of a value, a path or a name.
const MAX_TEXT: usize = 512;

/// Where settings are read, and where they are told.
struct At<'a> {
    root: &'a Path,
    reader: &'a mut Reader,
    names: &'a Names,
    to: &'a mut Body,
}

/// One setting.
#[derive(Clone, Copy, Default)]
struct Setting<'a> {
    name: &'a str,
    value: &'a [u8],
    /// Where it is from. Empty if it is in no file.
    file: &'a [u8],
    /// For whom it holds, if not for all.
    only: &'a [u8],
}

fn cut(text: &[u8]) -> &[u8] {
    text.get(..MAX_TEXT).unwrap_or(text)
}

impl At<'_> {
    fn tell(&mut self, s: Setting<'_>) {
        self.to.item(SETTINGS, MAX_SETTINGS, |i| {
            i.text(1, s.name.as_bytes());
            i.text(2, cut(s.value));
            i.text(3, cut(s.file));
            i.text(4, cut(s.only));
        });
    }

    /// Tells that `name` is there and cannot be read, which is neither good
    /// nor bad.
    fn unread(&mut self, name: &str, file: &[u8]) {
        self.to.item(SETTINGS, MAX_SETTINGS, |i| {
            i.text(1, name.as_bytes());
            i.text(3, cut(file));
            i.number(5, 1);
        });
    }

    /// What `path` is called on the host, and not below the folder that is
    /// taken for it in a test.
    fn called<'p>(&self, path: &'p Path) -> std::borrow::Cow<'p, [u8]> {
        use std::os::unix::ffi::OsStrExt as _;
        let inside = path.strip_prefix(self.root).unwrap_or(path);
        let mut all = b"/".to_vec();
        all.extend_from_slice(inside.as_os_str().as_bytes());
        all.into()
    }
}

/// The files in `dir` that `which` picks by name, in order of their names.
fn in_order(dir: &Path, which: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(all) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = all
        .flatten()
        .filter_map(|f| f.file_name().into_string().ok())
        .filter(|n| which(n))
        .collect();
    names.sort_unstable();
    names.truncate(MAX_FILES);
    names.into_iter().map(|n| dir.join(n)).collect()
}

/// Writes them all.
///
/// # Errors
/// If the list of accounts cannot be read. Any other file that cannot be is
/// told as such, and the rest as it is.
pub fn write(root: &Path, names: &Names, reader: &mut Reader, to: &mut Body) -> io::Result<()> {
    let mut at = At {
        root,
        reader,
        names,
        to,
    };
    // What is not told of this host is then not there, rather than of another
    // system.
    at.tell(Setting {
        name: "linux.there",
        value: b"yes",
        ..Setting::default()
    });
    sshd::write(&mut at);
    sudo::write(&mut at);
    accounts::write(&mut at)?;
    pam::write(&mut at);
    files::write(&mut at);
    kernel::write(&mut at);
    services::write(&mut at);
    Ok(())
}
