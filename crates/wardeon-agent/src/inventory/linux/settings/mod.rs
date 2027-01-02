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

use super::accounts::Names;
use super::body::Body;
use super::read::Reader;
use super::setting::{self, Setting};

/// The most files that are read of one folder.
const MAX_FILES: usize = 200;

/// Where settings are read, and where they are told.
struct At<'a> {
    root: &'a Path,
    reader: &'a mut Reader,
    names: &'a Names,
    to: &'a mut Body,
}

impl At<'_> {
    fn tell(&mut self, s: Setting<'_>) {
        s.tell(self.to);
    }

    /// Tells that `name` is there and cannot be read, which is neither good
    /// nor bad.
    fn unread(&mut self, name: &str, file: &[u8]) {
        setting::unread(name, file, self.to);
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
