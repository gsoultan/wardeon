// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Hearing of changes where one watch is enough for a folder and all that is
//! below it. The fewer there are the better: as long as a folder is watched,
//! nobody can rename those that it is in.

use std::io;
use std::path::{Path, PathBuf};

use wardeon_agent::os;
use wardeon_windows::watch::Reach;
pub use wardeon_windows::watch::{Change, Changes, WatchId, Watcher};

use super::Ear;

#[path = "registry.rs"]
mod registry;

pub use registry::Registry;

/// Most folders watched, of the host and of its users together twice that.
pub const MAX_WATCHED: usize = 1024;

/// Whether a watch of a folder is of all that is below it too.
pub const IS_DEEP: bool = true;

/// How many bytes of changes Windows keeps of a folder until they are taken,
/// which is at once unless the processor is busy. It is twice as much memory,
/// so a folder of one of many users has less.
const ROOM: usize = 16 * 1024;
const ROOM_OF_A_USER: usize = 4 * 1024;

/// Has `watcher` say what happens in `dir`, and below it if that is checked.
pub fn watch(watcher: &mut Watcher, dir: &Path, ear: Ear) -> io::Result<WatchId> {
    let reach = if ear.deep { Reach::Tree } else { Reach::Folder };
    let room = if ear.of_a_user { ROOM_OF_A_USER } else { ROOM };
    watcher.add(dir, reach, room)
}

/// Where to look when something happened at `path`. Windows may say one of its
/// short names (`PASSWD~1`), if whoever did it used that. What has one is
/// found by it, and when it is gone it may be anything in the folder.
pub fn place(path: PathBuf) -> PathBuf {
    if !path.as_os_str().as_encoded_bytes().contains(&b'~') {
        return path;
    }
    let mut path = os::whole(&path);
    if os::seen_itself(&path).is_err() {
        path.pop();
    }
    path
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_short_name_that_is_gone_may_have_been_anything_in_its_folder() {
        let dir = os::whole(&std::env::temp_dir());
        let dir = dir.join(format!("wardeon-place-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for plain in [dir.join("none"), dir.join("none\\x")] {
            assert_eq!(place(plain.clone()), plain);
        }
        std::fs::write(dir.join("notes~"), "").unwrap();
        assert_eq!(place(dir.join("NOTES~")), dir.join("notes~"));
        assert_eq!(place(dir.join("PASSWD~1")), dir);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
