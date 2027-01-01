// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! On Linux.

use std::fs::{File, Metadata, OpenOptions, ReadDir};
use std::io;
use std::os::unix::fs::{DirEntryExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::Seen;

fn of(m: &Metadata) -> Seen {
    Seen {
        dev: m.dev(),
        ino: m.ino(),
        len: m.len(),
    }
}

/// What an open file is.
///
/// # Errors
/// If its file system does not say.
pub fn seen(file: &File) -> io::Result<Seen> {
    file.metadata().map(|m| of(&m))
}

/// What the file at `path` is, or the one a link there leads to.
///
/// # Errors
/// If there is none, or it cannot be looked at.
pub fn seen_at(path: &Path) -> io::Result<Seen> {
    std::fs::metadata(path).map(|m| of(&m))
}

/// Opens the file at `path` to read it.
///
/// # Errors
/// If there is none, or it cannot be read.
pub fn open(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Opens the file with the number `ino` on the disk `dev`, if it is among the
/// first `most` in the folder `dir`.
#[must_use]
pub fn find(dir: &Path, dev: u64, ino: u64, most: usize) -> Option<File> {
    let is = |m: Metadata| m.is_file() && (m.dev(), m.ino()) == (dev, ino);
    let mut names = std::fs::read_dir(dir).ok()?.take(most).flatten();
    let found = names.find(|e| e.ino() == ino && e.metadata().is_ok_and(is))?;
    File::open(found.path()).ok()
}

/// What is in the folder `dir`.
///
/// # Errors
/// If it is none, or cannot be read.
pub fn read_dir(dir: &Path) -> io::Result<ReadDir> {
    std::fs::read_dir(dir)
}

/// Whether there is a folder at `path`, and not a link to one.
#[must_use]
pub fn is_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Where the link at `path` leads.
///
/// # Errors
/// If it is none.
pub fn read_link(path: &Path) -> io::Result<PathBuf> {
    std::fs::read_link(path)
}

/// The path of what is at `path`, if that is not what it is called there.
#[must_use]
pub fn real(_: &Path) -> Option<PathBuf> {
    None
}

/// `path` with each of its parts by the name it has.
#[must_use]
pub fn whole(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Has a file that `open` makes be for its owner only.
pub fn private(open: &mut OpenOptions) -> &mut OpenOptions {
    open.mode(0o600)
}

/// Has the names in `dir` reach the disk.
///
/// # Errors
/// If that fails.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Puts what was written to `file`, which is at `from`, in place of what is
/// at `to`. After a crash either is there, whole.
///
/// # Errors
/// If that cannot be done. What is at `to` is then still there.
pub fn replace(file: File, from: &Path, to: &Path) -> io::Result<()> {
    drop(file);
    std::fs::rename(from, to)
}
