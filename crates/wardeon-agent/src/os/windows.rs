// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! On Windows.

use std::fs::{File, OpenOptions, ReadDir};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use wardeon_windows::file::{self, Facts, Security};

use super::Seen;

/// How often a file is tried to be put in place of another one, with twice as
/// long a pause each time: a second and a quarter in all. An antivirus or a
/// backup opens each new file for a moment, and nobody else may move it then.
const TRIES: u32 = 7;
const FIRST_PAUSE: Duration = Duration::from_millis(10);

fn of(f: &Facts) -> Seen {
    Seen {
        dev: f.volume,
        ino: f.id,
        len: f.size,
    }
}

/// What an open file is.
///
/// # Errors
/// If its file system does not say.
pub fn seen(file: &File) -> io::Result<Seen> {
    file::facts(file).map(|f| of(&f))
}

/// What the file at `path` is, or the one a link there leads to.
///
/// # Errors
/// If there is none, or it cannot be looked at.
pub fn seen_at(path: &Path) -> io::Result<Seen> {
    file::facts_behind(path).map(|f| of(&f))
}

/// What is at `path`: a link itself, and not what it leads to.
///
/// # Errors
/// If there is nothing, or it cannot be looked at.
pub fn seen_itself(path: &Path) -> io::Result<Seen> {
    file::facts_itself(path).map(|f| of(&f))
}

/// Opens the file at `path` to read it. Others may write to it, move it and
/// delete it meanwhile.
///
/// # Errors
/// If there is none, or it cannot be read.
pub fn open(path: &Path) -> io::Result<File> {
    file::open(path)
}

/// Opens the file with the number `ino` on the disk `dev`, if it is among the
/// first `most` in the folder `dir`.
#[must_use]
pub fn find(dir: &Path, dev: u64, ino: u64, most: usize) -> Option<File> {
    let mut paths = read_dir(dir).ok()?.take(most).flatten().map(|e| e.path());
    let mut rights = Security::default();
    let mut is = |p: &PathBuf| {
        let facts = file::facts_at(p, &mut rights);
        facts.is_ok_and(|f| (f.volume, f.id) == (dev, ino))
    };
    open(&paths.find(|p| is(p))?).ok()
}

/// What is in the folder `dir`. The paths of what it gives are longer ways to
/// say the same: join the names to `dir`.
///
/// # Errors
/// If it is none, or cannot be read.
pub fn read_dir(dir: &Path) -> io::Result<ReadDir> {
    std::fs::read_dir(file::as_it_is(dir))
}

/// Whether there is a folder at `path`, and not a link to one. A disk is one
/// wherever it leads.
#[must_use]
pub fn is_dir(path: &Path) -> bool {
    let facts = file::facts_itself(path);
    facts.is_ok_and(|f| f.attributes & file::DIRECTORY != 0 && (!f.link || path.parent().is_none()))
}

/// Where the link at `path` leads.
///
/// # Errors
/// If it is none.
pub fn read_link(path: &Path) -> io::Result<PathBuf> {
    std::fs::read_link(file::as_it_is(path))
}

/// The path of what is at `path`, if that is not what it is called there: it
/// is found with any capitals, and by a short name that old programs use
/// (`PROGRA~1`). Of the last part only.
#[must_use]
pub fn real(path: &Path) -> Option<PathBuf> {
    file::real_name(path).ok()?.map(|n| path.with_file_name(n))
}

/// `path` with each of its parts by the name it has, and not by a short one.
/// A part that is not there stays as it is.
#[must_use]
pub fn whole(path: &Path) -> PathBuf {
    let mut whole = PathBuf::new();
    for part in path {
        whole.push(part);
        if part.as_encoded_bytes().contains(&b'~')
            && let Some(real) = real(&whole)
        {
            whole = real;
        }
    }
    whole
}

/// Nothing to do: a file is for whoever its folder is for, and `setup` sees to
/// that of the agent's.
pub fn private(open: &mut OpenOptions) -> &mut OpenOptions {
    open
}

/// Nothing to do: NTFS writes down a change to a name before it makes it.
///
/// # Errors
/// None.
pub fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

/// Puts what was written to `file`, which is at `from`, in place of what is
/// at `to`. After a crash either is there, whole.
///
/// # Errors
/// If that cannot be done. What is at `to` is then still there.
pub fn replace(file: File, from: &Path, to: &Path) -> io::Result<()> {
    // Or its name may reach the disk before what is in it.
    file.sync_all()?;
    drop(file);
    let mut pause = FIRST_PAUSE;
    for _ in 0..TRIES {
        match std::fs::rename(from, to) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => std::thread::sleep(pause),
            done => return done,
        }
        pause *= 2;
    }
    std::fs::rename(from, to)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn a_file_is_found_by_another_name_and_said_to_be_called_its_own() {
        let dir = std::env::temp_dir().join(format!("wardeon-real-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Hosts"), "").unwrap();
        assert_eq!(real(&dir.join("HOSTS")), Some(dir.join("Hosts")));
        assert_eq!(real(&dir.join("Hosts")), None);
        assert_eq!(real(&dir.join("nothing")), None);
        assert_eq!(real(Path::new("C:\\")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_somebody_looks_at_is_replaced_once_they_are_done() {
        let dir = std::env::temp_dir().join(format!("wardeon-os-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (new, old) = (dir.join("new"), dir.join("old"));
        std::fs::write(&old, "old").unwrap();
        // Shared with nobody.
        let held = File::options().read(true).share_mode(0).open(&old).unwrap();
        let other = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(held);
        });
        std::fs::write(&new, "new").unwrap();
        let file = File::options().write(true).open(&new).unwrap();
        replace(file, &new, &old).unwrap();
        other.join().unwrap();
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "new");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
