// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The thread that watches files whose integrity matters.
//!
//! It has a thread of its own because it reads files, and a slow disk must
//! not hold up the lines of a log. It sleeps until the kernel says that
//! something happened in a folder it watches.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};

use kinetio::sync::mpsc::Receiver;
use wardeon_agent::integrity::{Checker, Host, Place, Scope};
use wardeon_agent::say;
use wardeon_core::Event;

use crate::Shared;
use crate::config::Config;

#[cfg_attr(unix, path = "unix.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod own;

use own::{Change, Changes, MAX_WATCHED, Registry, WatchId, Watcher};

/// What is not the same of all folders that are watched.
#[derive(Clone, Copy)]
struct Ear {
    /// All that is below it is checked too.
    deep: bool,
    /// It is one user's, and not the host's.
    of_a_user: bool,
}

/// Something came to where it is, or went away.
const CAME: Changes = Changes::CREATED.with(Changes::MOVED_IN);
const WENT: Changes = Changes::REMOVED.with(Changes::MOVED_OUT);

/// From the first sign of a change to the look at it, so that the steps in
/// which an editor or a package manager replaces a file are one change. It
/// is also why a folder that never rests costs two looks a second at most.
const SETTLE: Duration = Duration::from_millis(500);
/// How often everything is looked at. Finds what the kernel does not tell
/// of, such as a file that is written to and never closed.
const SCAN_EVERY: Duration = Duration::from_secs(3600);
/// The same, where not every folder can be watched.
const SCAN_BLIND: Duration = Duration::from_secs(300);
/// The least time between two of them, whatever happens.
const SCAN_LEAST: Duration = Duration::from_secs(30);
/// How often to look at files that were expected to be gone soon.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// How soon to try again to save what files are like after it failed.
const SAVE_AGAIN: Duration = Duration::from_secs(30);
/// How long files are read that were there before the checks began, before
/// it is time to look at what has changed.
const READ_FOR: Duration = Duration::from_millis(250);
/// The pause in it to hear of changes.
const HEAR: Duration = Duration::from_millis(1);
/// The pause after each quarter of a MiB read: 25 MiB a second at most, or
/// about 2% of a core.
const REST: Duration = Duration::from_millis(10);
/// Most paths to look at apart. With more, everything is looked at.
const MAX_CHANGED: usize = 1024;
/// Most files of users looked at before the host's are again.
const THEIRS_AT_ONCE: usize = 16;
/// Most changes taken at once: what the kernel keeps for a watcher unless
/// told otherwise. More come only if somebody makes them without a pause.
const MAX_TAKEN: usize = 16_384;

/// Starts the thread. `taken` says each time that the hub has taken events.
///
/// # Errors
/// If it cannot be started.
pub fn spawn(
    shared: Arc<Shared>,
    config: &Config,
    scope: Scope,
    taken: Receiver<()>,
) -> io::Result<()> {
    let (name, state) = (config.name.clone(), config.baseline.clone());
    let registry = Registry::new(config);
    std::thread::Builder::new()
        .name("wardeon-files".into())
        .spawn(move || {
            let checked = run(&shared, &name, scope, state, registry, taken);
            if let Err(e) = kinetio::try_block_on(checked).and_then(|r| r) {
                say!("file integrity is not checked: {e}");
            }
            shared.integrity_unsaved.store(false, Ordering::Release);
        })?;
    Ok(())
}

/// The folders being watched, and the way to the hub.
struct Here<'a> {
    shared: &'a Shared,
    /// The name this host's events carry.
    name: &'a str,
    scope: &'a Scope,
    host: Ears,
    /// A user can make more changes in their own folders than the kernel
    /// keeps. Watched apart, they drown out nothing but their own.
    users: Ears,
    scan: u32,
    /// A folder that is not watched, and why.
    blind: Option<String>,
    /// Events given to the hub's next batch so far.
    sent: u64,
}

impl Host for Here<'_> {
    fn watch(&mut self, dir: &Path) {
        let is_deep = |dir| own::IS_DEEP && self.scope.place(dir) == Place::Inside;
        let ear = Ear {
            deep: is_deep(dir),
            of_a_user: self.scope.is_a_users(dir),
        };
        // With the one it is in, all that happens in this one is heard.
        if ear.deep && dir.parent().is_some_and(is_deep) {
            return;
        }
        let ears = if ear.of_a_user {
            &mut self.users
        } else {
            &mut self.host
        };
        if let Err(e) = ears.watch(dir, ear, self.scan) {
            let blind = || format!("{}: {e}", dir.display());
            self.blind.get_or_insert_with(blind);
        }
    }

    fn send(&mut self, event: &Event) {
        let sent = &mut self.sent;
        self.shared.push(self.name, event, |p| {
            // Before the hub can have it, so that a stop right after waits.
            self.shared.integrity_unsaved.store(true, Ordering::Release);
            *sent += 1;
            p.integrity = *sent;
        });
    }

    fn rest(&mut self) {
        std::thread::sleep(REST);
    }
}

/// Some folders being watched.
#[derive(Default)]
struct Ears {
    /// `None` if there is none to be had.
    watcher: Option<Watcher>,
    heard: Heard,
}

/// What was heard of them and not looked at yet.
#[derive(Default)]
struct Heard {
    /// The folders, each with the scan that last came by it.
    dirs: HashMap<WatchId, (PathBuf, u32)>,
    paths: BTreeSet<PathBuf>,
    /// Folders that are not where they were.
    moved: BTreeSet<PathBuf>,
    /// More than could be told apart: look at everything.
    all: bool,
}

impl Ears {
    fn watch(&mut self, dir: &Path, ear: Ear, scan: u32) -> io::Result<()> {
        let Some(w) = &mut self.watcher else {
            return Err(io::Error::other("there are no watchers left"));
        };
        let id = match own::watch(w, dir, ear) {
            Ok(id) => id,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let dirs = &mut self.heard.dirs;
        if dirs.len() >= MAX_WATCHED && !dirs.contains_key(&id) {
            let _ = w.remove(id);
            let why = format!("{MAX_WATCHED} others are watched already");
            return Err(io::Error::other(why));
        }
        dirs.insert(id, (dir.to_path_buf(), scan));
        Ok(())
    }

    /// Stops watching the folders for which `gone` says so.
    fn unwatch(&mut self, gone: impl Fn(&Path, u32) -> bool) {
        let watcher = &mut self.watcher;
        self.heard.dirs.retain(|id, (dir, scan)| {
            let keep = !gone(dir, *scan);
            if !keep && let Some(w) = watcher {
                // Fails if the folder is gone, and its watch with it.
                let _ = w.remove(*id);
            }
            keep
        });
    }

    /// Waits until something happens in one of them.
    async fn changed(&mut self, checker: &Checker) -> io::Result<()> {
        let Some(w) = &mut self.watcher else {
            return std::future::pending().await;
        };
        self.heard.note(&w.next().await?, checker);
        Ok(())
    }

    /// Takes what else has happened by now.
    async fn drain(&mut self, checker: &Checker) -> io::Result<()> {
        for _ in 0..MAX_TAKEN {
            let Some(w) = &mut self.watcher else { break };
            let mut next = pin!(w.next());
            // A watcher lets others run whenever it has read some, so only
            // the second time does pending mean that there are no more.
            let now = std::future::poll_fn(|cx| {
                Poll::Ready(match next.as_mut().poll(cx) {
                    Poll::Ready(c) => Some(c),
                    Poll::Pending => match next.as_mut().poll(cx) {
                        Poll::Ready(c) => Some(c),
                        Poll::Pending => None,
                    },
                })
            });
            let Some(c) = now.await else { break };
            self.heard.note(&c?, checker);
        }
        Ok(())
    }
}

impl Heard {
    fn note(&mut self, change: &Change<'_>, checker: &Checker) {
        let (what, name) = (change.what(), change.name());
        if what.has(Changes::MISSED) {
            self.all = true;
        }
        let Some(id) = change.id() else { return };
        if what.has(Changes::ENDED) {
            self.dirs.remove(&id);
            return;
        }
        let Some((dir, _)) = self.dirs.get(&id) else {
            return;
        };
        let path = match name {
            Some(name) => own::place(dir.join(name)),
            None => dir.clone(),
        };
        let cares = checker.cares(&path);
        // Not every system tells a folder itself that it was moved.
        if (name.is_none() && what.has(Changes::MOVED)) || (own::IS_DEEP && cares && what.has(WENT))
        {
            keep(&mut self.moved, path.clone(), &mut self.all);
        }
        // Of a folder on the way, only what comes and goes in it matters.
        let comes_or_goes = name.is_some() && what.has(CAME.with(WENT));
        if checker.checks(&path) || (comes_or_goes && cares) {
            keep(&mut self.paths, path, &mut self.all);
        }
    }
}

/// Puts `path` in `set`, or says that there is no room.
fn keep(set: &mut BTreeSet<PathBuf>, path: PathBuf, full: &mut bool) {
    if set.len() < MAX_CHANGED {
        set.insert(path);
    } else if !set.contains(&path) {
        *full = true;
    }
}

impl Here<'_> {
    /// Looks at everything, and stops watching what is not there any more.
    fn scan(&mut self, checker: &mut Checker) {
        for ears in [&mut self.host, &mut self.users] {
            ears.heard.all = false;
            ears.heard.paths.clear();
        }
        self.scan = self.scan.wrapping_add(1);
        checker.scan(self);
        let scan = self.scan;
        self.host.unwatch(|_, at| at != scan);
        self.users.unwatch(|_, at| at != scan);
    }

    /// The watches of a folder that was moved went with it. They end here, and
    /// where it is now it is watched again if that matters.
    fn follow(&mut self) {
        let mut moved = std::mem::take(&mut self.host.heard.moved);
        moved.append(&mut self.users.heard.moved);
        if !moved.is_empty() {
            let moved = |dir: &Path, _| dir.ancestors().any(|d| moved.contains(d));
            self.host.unwatch(moved);
            self.users.unwatch(moved);
        }
    }

    /// Looks at what was heard of: what is the host's, and then some of what
    /// is its users', so that none of them can keep it busy.
    fn look(&mut self, checker: &mut Checker) {
        for path in std::mem::take(&mut self.host.heard.paths) {
            checker.check(&path, self);
        }
        for _ in 0..THEIRS_AT_ONCE {
            let Some(path) = self.users.heard.paths.pop_first() else {
                break;
            };
            checker.check(&path, self);
        }
    }
}

async fn run(
    shared: &Shared,
    name: &str,
    scope: Scope,
    state: Option<PathBuf>,
    mut registry: Registry,
    mut taken: Receiver<()>,
) -> io::Result<()> {
    let all = scope.clone();
    let mut checker = Checker::new(name, scope, state)?;
    let ears = || Ears {
        watcher: Watcher::new().ok(),
        ..Ears::default()
    };
    let mut here = Here {
        shared,
        name,
        scope: &all,
        host: ears(),
        users: ears(),
        scan: 0,
        blind: None,
        sent: 0,
    };
    let mut save = Save::default();
    let mut scanned = None::<Instant>;
    let mut again = None::<Instant>;
    let mut said = false;
    loop {
        let every = if here.host.heard.all || here.users.heard.all {
            SCAN_LEAST
        } else if here.blind.is_some() {
            SCAN_BLIND
        } else {
            SCAN_EVERY
        };
        if scanned.is_none_or(|t| t.elapsed() >= every) {
            here.scan(&mut checker);
            scanned = Some(Instant::now());
            if let Some(why) = here.blind.as_ref().filter(|_| !said) {
                say!(
                    "not every folder with files to check can be watched ({why}); \
                     looking at all of them every {} minutes instead",
                    SCAN_BLIND.as_secs() / 60
                );
                said = true;
            }
            // The time to the next one is another now.
            continue;
        }
        here.look(&mut checker);
        registry.look(&mut |event| here.send(event));
        if again.is_some_and(|t| Instant::now() >= t) {
            checker.look_again(&mut here);
            again = None;
        }
        if checker.has_passing() {
            again.get_or_insert_with(|| Instant::now() + LOOK_AGAIN);
        }
        checker.read_on(Instant::now() + READ_FOR, &mut here);
        save.now(shared, &mut checker, &mut registry, here.sent);
        let mut until = scanned.unwrap_or_else(Instant::now) + every;
        if checker.has_unread() {
            // Long enough to hear what has happened.
            until = until.min(Instant::now() + HEAR);
        }
        for t in [save.again, again, registry.due()].into_iter().flatten() {
            until = until.min(t);
        }
        if !here.users.heard.paths.is_empty() {
            until = until.min(Instant::now() + SETTLE);
        }
        kinetio::select! {
            r = here.host.changed(&checker) => r?,
            r = here.users.changed(&checker) => r?,
            () = registry.changed() => continue,
            _ = taken.recv() => continue,
            () = kinetio::time::sleep_until(until) => continue,
        }
        let settled = Instant::now() + SETTLE;
        loop {
            kinetio::select! {
                () = kinetio::time::sleep_until(settled) => break,
                _ = taken.recv() => {
                    save.now(shared, &mut checker, &mut registry, here.sent);
                }
            }
        }
        here.host.drain(&checker).await?;
        here.users.drain(&checker).await?;
        here.follow();
    }
}

/// Saves what files are like, once the hub knows of it.
#[derive(Default)]
struct Save {
    /// When to try again, if it failed.
    again: Option<Instant>,
    said: bool,
}

impl Save {
    /// Saves what is known of files and of the registry if the hub has all
    /// `sent` events.
    fn now(&mut self, shared: &Shared, checker: &mut Checker, registry: &mut Registry, sent: u64) {
        if (checker.unsaved() || registry.unsaved())
            && shared.integrity_taken.load(Ordering::Acquire) == sent
            && self.again.is_none_or(|t| Instant::now() >= t)
        {
            self.again = None;
            let of_files = if checker.unsaved() {
                checker.save()
            } else {
                Ok(())
            };
            if let Err(e) = of_files.and_then(|()| registry.save()) {
                self.again = Some(Instant::now() + SAVE_AGAIN);
                if !self.said {
                    say!("cannot save what files are like: {e}");
                    self.said = true;
                }
            }
        }
        let unsaved = checker.unsaved() || registry.unsaved();
        shared.integrity_unsaved.store(unsaved, Ordering::Release);
    }
}
