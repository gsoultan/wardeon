// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Hearing of changes where each folder is watched by itself.

use std::io;
use std::path::{Path, PathBuf};

pub use kinetio::fs::{Change, Changes, WatchId, Watcher};

use super::Ear;

/// What to hear of. Each folder has all of it, as one watch has one set.
/// A file is looked at once whoever wrote it has closed it.
const HEARD: Changes = Changes::WRITTEN
    .with(Changes::ATTRIBUTES)
    .with(Changes::CREATED)
    .with(Changes::REMOVED)
    .with(Changes::MOVED_IN)
    .with(Changes::MOVED_OUT)
    .with(Changes::GONE)
    .with(Changes::MOVED);

/// Most folders watched, of the host and of its users together twice that.
/// Each keeps about 1 KiB in the kernel.
pub const MAX_WATCHED: usize = 4096;

/// Whether a watch of a folder is of all that is below it too.
pub const IS_DEEP: bool = false;

/// Has `watcher` say what happens in `dir`.
pub fn watch(watcher: &mut Watcher, dir: &Path, _: Ear) -> io::Result<WatchId> {
    watcher.add(dir, HEARD)
}

/// Where to look when something happened at `path`.
pub fn place(path: PathBuf) -> PathBuf {
    path
}
