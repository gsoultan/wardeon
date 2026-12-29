// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! File integrity: says when a file that matters is created, changed or
//! deleted, and what about it is different.
//!
//! A [`Checker`] keeps what each file was like and compares. It looks at
//! one path when told that something happened there ([`Checker::check`]),
//! and at everything now and then ([`Checker::scan`]), which finds what
//! changed while nobody was looking: before the agent started, or on a file
//! system that does not say.
//!
//! A file is only read when its times, size or inode differ from before.
//! The time its inode changed is among them, and that one cannot be set
//! back, so a look at a file that did not change costs one system call.
//!
//! Reading every program on a host takes minutes, so the files that are there
//! when the checks begin are read after that ([`Checker::read_on`]), and what
//! changes meanwhile is told all the same.

mod baseline;
mod scope;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::ops::Bound;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA256, digest};
use wardeon_core::{Event, Limits, ecs, source};

use baseline::{Entry, Files, Found, Hash, Kind, Store};
pub use scope::{Place, Scope};

/// Most files one agent keeps track of: about 12 MiB. Those over it are
/// counted and said to be left out.
pub const MAX_FILES: usize = 50_000;
/// A larger file is told apart by its size and times only.
const MAX_HASHED: u64 = 256 * 1024 * 1024;
/// Most files, and the largest that is read, of each path that a pattern with
/// a `*` fits, such as the `.ssh` of one user. No user may take the place, or
/// the time, that the rest of the host needs.
const MAX_OF_A_USER: usize = 1000;
const MAX_HASHED_OF_A_USER: u64 = 1024 * 1024;
/// How much of a file is read at once.
const PIECE: usize = 64 * 1024;
/// [`Host::rest`] is called after so many bytes read.
const STRETCH: usize = 4 * PIECE;
/// With more changes than this to save, the baseline is written whole.
const MAX_TOUCHED: usize = 4096;
/// How long a file with a name that a package manager gives it while it is
/// being installed is left alone. Most are gone or renamed by then, and what
/// matters is the file that they become.
const PASSING: Duration = Duration::from_secs(120);
/// Opening a pipe waits for its other end without this (`O_NONBLOCK`).
const NO_WAIT: i32 = 0o4000;
/// A link is not opened with this (`O_NOFOLLOW`).
const NO_LINK: i32 = if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
    0o100_000
} else {
    0o400_000
};

/// What a [`Checker`] asks of the program it is in.
pub trait Host {
    /// Says what happens in `dir` from now on.
    fn watch(&mut self, dir: &Path);
    /// Takes an event.
    fn send(&mut self, event: &Event);
    /// Leaves the disk and the processor to others for a while.
    fn rest(&mut self);
}

/// Knows what the files in a [`Scope`] are like, and says what changes.
pub struct Checker {
    scope: Scope,
    files: Files,
    /// The paths the baseline was made of. What is found below others is
    /// new to us and not new on this host.
    known: Vec<PathBuf>,
    store: Store,
    /// Files to save, or with `whole` all of them.
    touched: BTreeSet<PathBuf>,
    whole: bool,
    scan: u32,
    /// Files left alone for now, and for how long.
    passing: BTreeSet<PathBuf>,
    patience: Duration,
    /// Files over [`MAX_FILES`], and whether that has been said.
    over: usize,
    said_over: bool,
    /// The last file read of those that were not when they were first seen,
    /// with others after it that may not have been. Empty before the first.
    unread: Option<PathBuf>,
    /// The one after it, if some of it has been read.
    reading: Option<(PathBuf, Found, Reading)>,
    read_some: bool,
    /// Bytes read since the last rest.
    read: usize,
    /// The name this host's events carry.
    name: String,
    event: Event,
    text: String,
    buf: Box<[u8]>,
}

/// A file of which some has been read.
struct Reading {
    file: File,
    hash: Context,
    /// How much more of it may be read.
    left: u64,
}

impl Checker {
    /// For the files in `scope`, with the baseline saved in `state` if there
    /// is one. Without a path it is made again at each start, and what
    /// changed in between is not found.
    ///
    /// # Errors
    /// If there is a baseline and it cannot be read.
    pub fn new(name: &str, scope: Scope, state: Option<PathBuf>) -> io::Result<Checker> {
        let mut store = Store::new(state);
        let (known, mut files) = store.load()?;
        files.retain(|p, _| scope.place(p) == Place::Inside);
        Ok(Checker {
            scope,
            files,
            known,
            store,
            touched: BTreeSet::new(),
            whole: false,
            scan: 0,
            passing: BTreeSet::new(),
            patience: PASSING,
            over: 0,
            said_over: false,
            // An agent that was stopped early leaves some.
            unread: Some(PathBuf::new()),
            reading: None,
            read_some: false,
            read: 0,
            name: name.to_owned(),
            event: Event::new(0, source::INTEGRITY, Limits::DEFAULT),
            text: String::new(),
            buf: vec![0; PIECE].into_boxed_slice(),
        })
    }

    /// Whether what happens at `path` could matter.
    #[must_use]
    pub fn cares(&self, path: &Path) -> bool {
        self.scope.place(path) != Place::Outside
    }

    /// Whether `path` itself is checked, and not only what may be below it.
    #[must_use]
    pub fn checks(&self, path: &Path) -> bool {
        self.scope.place(path) == Place::Inside
    }

    /// Whether `path` belongs to one of many users and not to the host: any
    /// of them may be hostile, so the host's come first.
    #[must_use]
    pub fn is_a_users(&self, path: &Path) -> bool {
        self.scope.is_a_users(path)
    }

    /// How many files are kept track of.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether no file is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Looks at every file, and has every folder on the way watched.
    pub fn scan(&mut self, host: &mut dyn Host) {
        self.over = 0;
        self.check(Path::new("/"), host);
        if self.known != self.scope.paths {
            self.known.clone_from(&self.scope.paths);
            self.whole = true;
            self.tell_baseline(host);
        }
        if self.over > 0 && !self.said_over {
            self.said_over = true;
            self.tell_over(host);
        }
    }

    /// Looks at what is at `path` now, and below it.
    pub fn check(&mut self, path: &Path, host: &mut dyn Host) {
        let place = self.scope.place(path);
        if place == Place::Outside {
            return;
        }
        self.scan = self.scan.wrapping_add(1);
        let known = place == Place::OnTheWay || self.look(path, host);
        if known && std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
            self.walk(path, host);
        }
        // What this did not come by is not there any more.
        let scan = self.scan;
        let below = self.files.range::<Path, _>(from(path));
        let below = below.take_while(|(p, _)| p.starts_with(path));
        let gone: Vec<PathBuf> = below
            .filter(|(_, e)| e.scan != scan)
            .map(|(p, _)| p.clone())
            .collect();
        for p in gone {
            self.gone(&p, host);
        }
    }

    /// Looks at everything below the folder `start`.
    fn walk(&mut self, start: &Path, host: &mut dyn Host) {
        let mut dirs = vec![start.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            // Watched first and read after, so nothing falls in between.
            host.watch(&dir);
            // Few of the names in a folder on the way matter, and it may have
            // a great many, so those that do are asked for.
            if self.scope.place(&dir) == Place::OnTheWay
                && let Some(names) = self.scope.next(&dir)
            {
                let paths: Vec<PathBuf> = names.iter().map(|n| dir.join(n)).collect();
                for path in paths {
                    let is_dir = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
                    self.step(path, is_dir, &mut dirs, host);
                }
                continue;
            }
            let read = std::fs::read_dir(&dir).and_then(|entries| {
                for entry in entries {
                    let entry = entry?;
                    let is_dir = entry.file_type()?.is_dir();
                    self.step(entry.path(), is_dir, &mut dirs, host);
                }
                Ok(())
            });
            if read.is_err_and(|e| !is_gone(&e)) {
                self.keep(&dir);
            }
        }
    }

    /// Looks at `path`, found on a walk, and puts it in `dirs` if what is in
    /// it matters too. Links are not followed: what they point to is checked
    /// where it is, or not at all.
    fn step(&mut self, path: PathBuf, is_dir: bool, dirs: &mut Vec<PathBuf>, host: &mut dyn Host) {
        let known = match self.scope.place(&path) {
            Place::Outside => false,
            Place::OnTheWay => true,
            Place::Inside => self.look(&path, host),
        };
        if known && is_dir {
            dirs.push(path);
        }
    }

    /// Looks at the file at `path`, which is inside the scope. Says whether
    /// it is there and kept track of.
    fn look(&mut self, path: &Path, host: &mut dyn Host) -> bool {
        let mut now = match std::fs::symlink_metadata(path) {
            Ok(m) => found(&m),
            Err(e) if is_gone(&e) => {
                self.gone(path, host);
                return false;
            }
            Err(_) => {
                self.keep(path);
                return false;
            }
        };
        let before = self.files.get_mut(path).map(|e| {
            e.scan = self.scan;
            e.found
        });
        match before {
            Some(b) if looks_same(&b, &now) => return true,
            None if self.leaves(path, &now) => return false,
            None if !self.has_room(path) => {
                self.over += 1;
                return false;
            }
            _ => {}
        }
        let tell = before.is_some() || scope::covered(&self.known, path);
        // The files that are there from the start are read later.
        if tell || now.kind != Kind::File {
            now.hash = self.hash(path, &now, host);
        }
        let entry = Entry {
            found: now,
            scan: self.scan,
        };
        if let Some(e) = self.files.get_mut(path) {
            *e = entry;
        } else {
            self.files.insert(path.to_path_buf(), entry);
        }
        self.touch(path);
        if tell {
            self.tell(path, before.as_ref(), Some(&now), host);
        }
        true
    }

    /// Whether there may be files to [`read_on`](Self::read_on) with.
    #[must_use]
    pub fn has_unread(&self) -> bool {
        self.unread.is_some()
    }

    /// Reads files that were there before the checks began, so that a change
    /// to their content is known by more than their times. Stops at `until`,
    /// also in the middle of a file.
    pub fn read_on(&mut self, until: Instant, host: &mut dyn Host) {
        while let Some(last) = self.unread.take() {
            let next = self.reading.take().or_else(|| self.next_unread(&last));
            let Some((path, seen, mut reading)) = next else {
                break;
            };
            let hash = loop {
                match self.piece(&mut reading, host) {
                    Some(false) if Instant::now() >= until => {
                        self.reading = Some((path, seen, reading));
                        self.unread = Some(last);
                        return;
                    }
                    Some(false) => {}
                    Some(true) => break hash_of(reading.hash.finish().as_ref()),
                    None => break None,
                }
            };
            let now = std::fs::symlink_metadata(&path).map(|m| found(&m));
            if now.is_ok_and(|n| looks_same(&seen, &n)) {
                if let Some(e) = self.files.get_mut(&path) {
                    e.found.hash = hash;
                }
                self.read_some = true;
            } else {
                // It is not what it was when it was first seen.
                self.check(&path, host);
            }
            self.unread = Some(path);
        }
        // All at once: there are a great many of them.
        if std::mem::take(&mut self.read_some) {
            self.whole = true;
            self.touched.clear();
        }
    }

    /// The first file after `last` that can be read and has not been.
    fn next_unread(&self, last: &Path) -> Option<(PathBuf, Found, Reading)> {
        let after = (Bound::Excluded(last), Bound::Unbounded);
        self.files.range::<Path, _>(after).find_map(|(p, e)| {
            let unread = e.found.kind == Kind::File && e.found.hash.is_none();
            let reading = unread.then(|| self.open(p, &e.found)).flatten()?;
            Some((p.clone(), e.found, reading))
        })
    }

    /// Whether the new file at `path` is likely to be gone soon, so that it is
    /// left alone until [`look_again`](Self::look_again).
    fn leaves(&mut self, path: &Path, now: &Found) -> bool {
        let made = u64::try_from(now.ctime).map(Duration::from_nanos);
        let young = made
            .ok()
            .and_then(|t| since_1970().checked_sub(t))
            .is_some_and(|age| age < self.patience);
        let leaves = young
            && self.passing.len() < MAX_TOUCHED
            && path.file_name().is_some_and(is_passing)
            && !self.scope.is_a_users(path);
        if leaves {
            self.passing.insert(path.to_path_buf());
        }
        leaves
    }

    /// Whether there are files to [`look_again`](Self::look_again) at.
    #[must_use]
    pub fn has_passing(&self) -> bool {
        !self.passing.is_empty()
    }

    /// Looks again at the files that were expected to be gone soon. Those
    /// that are still there after two minutes are told of.
    pub fn look_again(&mut self, host: &mut dyn Host) {
        for path in std::mem::take(&mut self.passing) {
            self.check(&path, host);
        }
    }

    /// Whether one more file can be kept track of, at `path`.
    fn has_room(&self, path: &Path) -> bool {
        if self.files.len() >= MAX_FILES {
            return false;
        }
        let Some(root) = self.scope.of_a_user(path) else {
            return true;
        };
        let theirs = self.files.range::<Path, _>(from(root));
        let theirs = theirs.take_while(|(p, _)| p.starts_with(root));
        theirs.take(MAX_OF_A_USER).count() < MAX_OF_A_USER
    }

    /// Nothing is at `path` any more.
    fn gone(&mut self, path: &Path, host: &mut dyn Host) {
        if let Some(e) = self.files.remove(path) {
            self.touch(path);
            self.tell(path, Some(&e.found), None, host);
        }
    }

    /// `path` cannot be read, which does not mean that nothing is there.
    fn keep(&mut self, path: &Path) {
        let below = self.files.range_mut::<Path, _>(from(path));
        for (_, e) in below.take_while(|(p, _)| p.starts_with(path)) {
            e.scan = self.scan;
        }
    }

    fn touch(&mut self, path: &Path) {
        if self.whole {
            return;
        }
        if !self.touched.contains(path) {
            self.touched.insert(path.to_path_buf());
        }
        if self.touched.len() > MAX_TOUCHED {
            self.whole = true;
            self.touched.clear();
        }
    }

    fn most_hashed(&self, path: &Path) -> u64 {
        match self.scope.of_a_user(path) {
            Some(_) => MAX_HASHED_OF_A_USER,
            None => MAX_HASHED,
        }
    }

    fn hash(&mut self, path: &Path, now: &Found, host: &mut dyn Host) -> Option<Hash> {
        match now.kind {
            Kind::Link => {
                let to = std::fs::read_link(path).ok()?;
                hash_of(digest(&SHA256, to.as_os_str().as_bytes()).as_ref())
            }
            Kind::File => {
                let mut reading = self.open(path, now)?;
                while !self.piece(&mut reading, host)? {}
                hash_of(reading.hash.finish().as_ref())
            }
            _ => None,
        }
    }

    /// Opens the file at `path` to read it, unless it is too large for that.
    fn open(&self, path: &Path, now: &Found) -> Option<Reading> {
        let left = self.most_hashed(path);
        if now.size > left {
            return None;
        }
        let mut open = std::fs::OpenOptions::new();
        let file = open
            .read(true)
            .custom_flags(NO_WAIT | NO_LINK)
            .open(path)
            .ok()?;
        // Something else may have taken its place just now, or a link that of
        // a folder above it. The agent may read more than whoever did that.
        let m = file.metadata().ok()?;
        if !m.is_file() || m.ino() != now.ino {
            return None;
        }
        let hash = Context::new(&SHA256);
        Some(Reading { file, hash, left })
    }

    /// Reads one piece of a file. Says whether that was all of it, or nothing
    /// if it cannot be read or has grown too large.
    fn piece(&mut self, of: &mut Reading, host: &mut dyn Host) -> Option<bool> {
        let n = of.file.read(&mut self.buf).ok()?;
        of.left = of.left.checked_sub(n as u64)?;
        of.hash.update(self.buf.get(..n)?);
        self.read += n;
        if self.read >= STRETCH {
            self.read = 0;
            host.rest();
        }
        Some(n == 0)
    }

    /// Whether there is something to [`save`](Self::save).
    #[must_use]
    pub fn unsaved(&self) -> bool {
        self.whole || !self.touched.is_empty()
    }

    /// Saves what is known. To be called once the hub has every event this
    /// gave: what is saved is not told again.
    ///
    /// # Errors
    /// If it cannot be written. Call it again later: nothing is forgotten.
    pub fn save(&mut self) -> io::Result<()> {
        let mut whole = self.whole || self.store.is_due();
        if !whole {
            match self.store.add(self.touched.iter(), &self.files) {
                // Somebody took it away.
                Err(e) if e.kind() == io::ErrorKind::NotFound => whole = true,
                r => r?,
            }
        }
        if whole {
            self.store.write(&self.known, &self.files)?;
        }
        self.whole = false;
        self.touched.clear();
        Ok(())
    }

    /// Says how the file at `path` went from `before` to `now`, if it is
    /// different in more than its times.
    fn tell(
        &mut self,
        path: &Path,
        before: Option<&Found>,
        now: Option<&Found>,
        host: &mut dyn Host,
    ) {
        let (content, mode, owner) = match (before, now) {
            (Some(b), Some(n)) => (
                other_content(b, n),
                b.mode != n.mode,
                (b.uid, b.gid) != (n.uid, n.gid),
            ),
            _ => (true, true, true),
        };
        let Some(is) = now.or(before) else { return };
        let action = match (before, now) {
            (None, _) => "created",
            (_, None) => "deleted",
            _ if content => "modified",
            _ if mode || owner => "attributes-modified",
            _ => return,
        };
        self.begin(action);
        let Checker { event, text, .. } = self;
        let at = path;
        let path = path.to_string_lossy();
        event.push_field(ecs::FILE_PATH, &path);
        event.push_field("file.type", is.kind.name());
        put(event, text, "file.mode", format_args!("{:04o}", is.mode));
        put(event, text, "file.uid", format_args!("{}", is.uid));
        put(event, text, "file.gid", format_args!("{}", is.gid));
        if is.kind != Kind::Dir {
            put(event, text, "file.size", format_args!("{}", is.size));
            put(
                event,
                text,
                "file.mtime",
                format_args!("{}", Time(is.mtime)),
            );
        }
        if let Some(h) = &is.hash {
            put(event, text, "file.hash.sha256", format_args!("{}", Hex(h)));
        }
        if is.kind == Kind::Link
            && now.is_some()
            && let Ok(to) = std::fs::read_link(at)
        {
            event.push_field("file.target_path", &to.to_string_lossy());
        }
        if let (Some(b), Some(n)) = (before, now) {
            // What it was, for what is different now.
            if content && let Some(h) = &b.hash {
                let hex = format_args!("{}", Hex(h));
                put(event, text, "file.previous.hash.sha256", hex);
            }
            if b.size != n.size && b.kind != Kind::Dir {
                put(
                    event,
                    text,
                    "file.previous.size",
                    format_args!("{}", b.size),
                );
            }
            if mode {
                let m = format_args!("{:04o}", b.mode);
                put(event, text, "file.previous.mode", m);
            }
            if owner {
                put(event, text, "file.previous.uid", format_args!("{}", b.uid));
                put(event, text, "file.previous.gid", format_args!("{}", b.gid));
            }
            let changed = [(content, "content"), (mode, "mode"), (owner, "owner")];
            text.clear();
            for (_, what) in changed.iter().filter(|(is, _)| *is) {
                if !text.is_empty() {
                    text.push(' ');
                }
                text.push_str(what);
            }
            event.push_field("file.changed", text);
        }
        text.clear();
        let was = match (before, now) {
            (Some(_), Some(_)) => "changed",
            _ => action,
        };
        let _ = write!(text, "{path} was {was}");
        if let (Some(b), Some(n)) = (before, now) {
            let mut sep = ": ";
            if content {
                let _ = write!(
                    text,
                    "{sep}its content, from {} to {} bytes",
                    b.size, n.size
                );
                sep = "; ";
            }
            if mode {
                let _ = write!(text, "{sep}its mode, from {:04o} to {:04o}", b.mode, n.mode);
                sep = "; ";
            }
            if owner {
                let _ = write!(
                    text,
                    "{sep}its owner, from {}:{} to {}:{}",
                    b.uid, b.gid, n.uid, n.gid
                );
            }
        }
        event.set_message(text);
        host.send(event);
    }

    /// An event of ours about `action`, with nothing else in it yet.
    fn begin(&mut self, action: &str) {
        let now = i64::try_from(since_1970().as_nanos()).unwrap_or(i64::MAX);
        self.event.reset(now, source::INTEGRITY);
        self.event.push_field(ecs::HOST_NAME, &self.name);
        self.event.push_field(ecs::EVENT_ACTION, action);
    }

    fn tell_baseline(&mut self, host: &mut dyn Host) {
        self.begin("baseline");
        let n = self.files.len();
        put(
            &mut self.event,
            &mut self.text,
            "file.count",
            format_args!("{n}"),
        );
        self.text.clear();
        let _ = write!(self.text, "Began to check {n} files and folders, in ");
        for (i, p) in self.scope.paths.iter().enumerate() {
            let _ = write!(
                self.text,
                "{}{}",
                if i == 0 { "" } else { ", " },
                p.display()
            );
        }
        self.event.set_message(&self.text);
        host.send(&self.event);
    }

    fn tell_over(&mut self, host: &mut dyn Host) {
        self.begin("not-checked");
        let n = self.over;
        put(
            &mut self.event,
            &mut self.text,
            "file.count",
            format_args!("{n}"),
        );
        self.text.clear();
        let _ = write!(
            self.text,
            "{n} files are not checked: an agent keeps track of {MAX_FILES} at most, and of \
             {MAX_OF_A_USER} for each user"
        );
        self.event.set_message(&self.text);
        host.send(&self.event);
    }
}

fn put(event: &mut Event, text: &mut String, name: &str, value: std::fmt::Arguments<'_>) {
    text.clear();
    let _ = text.write_fmt(value);
    event.push_field(name, text);
}

fn since_1970() -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default()
}

/// Whether this is a name that a file has only while its package is being
/// installed: `ls.dpkg-new` and `ls.dpkg-tmp`, or `ls;66f0a1b2` with RPM.
fn is_passing(name: &OsStr) -> bool {
    let name = name.as_bytes();
    let rpm = || {
        let mut parts = name.rsplitn(2, |b| *b == b';');
        parts.next().is_some_and(|s| s.len() == 8)
            && parts.next().is_some_and(|s| !s.is_empty())
            && name.iter().rev().take(8).all(u8::is_ascii_hexdigit)
    };
    name.ends_with(b".dpkg-new") || name.ends_with(b".dpkg-tmp") || rpm()
}

/// `path` and all after it, among which those below it come first.
fn from(path: &Path) -> (Bound<&Path>, Bound<&Path>) {
    (Bound::Included(path), Bound::Unbounded)
}

/// Nothing is at the path, or a part of it is no folder any more.
fn is_gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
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

/// Whether there is no need to read the file. A folder's times and size
/// change with what is in it, and that is told of by itself.
fn looks_same(before: &Found, now: &Found) -> bool {
    let mut b = *before;
    b.hash = None;
    if (b.kind, now.kind) == (Kind::Dir, Kind::Dir) {
        (b.size, b.mtime, b.ctime, b.ino) = (now.size, now.mtime, now.ctime, now.ino);
    }
    b == *now
}

fn other_content(before: &Found, now: &Found) -> bool {
    if before.kind != now.kind {
        return true;
    }
    match (before.hash, now.hash) {
        (Some(b), Some(n)) => b != n,
        _ if now.kind == Kind::File => (before.size, before.mtime) != (now.size, now.mtime),
        _ => false,
    }
}

fn hash_of(bytes: &[u8]) -> Option<Hash> {
    bytes.try_into().ok()
}

struct Hex<'a>(&'a Hash);

impl std::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Nanoseconds since 1970 as `2026-12-29T14:03:07Z`.
struct Time(i64);

impl std::fmt::Display for Time {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secs = self.0.div_euclid(1_000_000_000);
        let (days, s) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        // Counted from 1 March of the year 0, so that a leap day is the
        // last of its year.
        let z = days + 719_468;
        let (era, day) = (z.div_euclid(146_097), z.rem_euclid(146_097));
        let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let m = (5 * day + 2) / 153;
        let day = day - (153 * m + 2) / 5 + 1;
        let month = if m < 10 { m + 3 } else { m - 9 };
        let year = era * 400 + year + i64::from(month <= 2);
        let (h, min, s) = (s / 3600, s / 60 % 60, s % 60);
        write!(f, "{year:04}-{month:02}-{day:02}T{h:02}:{min:02}:{s:02}Z")
    }
}
