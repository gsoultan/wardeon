// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Knows which files have something to read, and waits until one does.
//!
//! The kernel reports a write to a file and a new name in a folder, so a
//! quiet agent sleeps and a line is read as soon as it is written. Each
//! path has two watches: one on the file that is there now, and one on its
//! folder, for the file that takes its place after a rotation.
//!
//! What another machine writes to a network file system is not reported,
//! and neither is a folder that does not exist yet. So the agent also calls
//! [`Watch::look`] every [`LOOK_EVERY`], which reads every file and watches
//! what is at each path by then.
//!
//! On Windows nothing is reported of a file that somebody has open and writes
//! to, which is what a log is. There the agent asks each open file how long it
//! is, up to ten times a second ([`Tail::changed`](crate::tail::Tail::changed)).

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use kinetio::fs::{Change, Changes, WatchId, Watcher};

/// The time between looks at files nothing was heard of. Two system calls
/// and a read for each file, so an idle agent uses next to no CPU on them.
pub const LOOK_EVERY: Duration = Duration::from_secs(2);

struct Watched {
    path: PathBuf,
    file: Option<WatchId>,
    folder: Option<WatchId>,
    /// There may be something to read.
    ready: bool,
    /// What is at the path may be another file now.
    replaced: bool,
}

/// Watches the files the agent follows.
pub struct Watch {
    /// `None` where there is none, or no more to be had.
    watcher: Option<Watcher>,
    files: Vec<Watched>,
    /// The system refused to watch something that is there.
    refused: Option<io::ErrorKind>,
}

impl Watch {
    /// Watches what is at `paths`, each of which is ready to be read. Call
    /// it on the core that will wait.
    pub fn new(paths: &[PathBuf]) -> Watch {
        let (watcher, refused) = match Watcher::new() {
            Ok(w) => (Some(w), None),
            // Nobody misses it with nothing to watch.
            Err(e) => (None, (!paths.is_empty()).then_some(e.kind())),
        };
        let mut watch = Watch {
            watcher,
            files: paths
                .iter()
                .map(|p| Watched {
                    path: p.clone(),
                    file: None,
                    folder: None,
                    ready: true,
                    replaced: true,
                })
                .collect(),
            refused,
        };
        watch.look();
        watch
    }

    /// Watches `path` too, which is ready to be read. Gives its number, which
    /// may be one that was [removed](Self::remove).
    pub fn add(&mut self, path: PathBuf) -> usize {
        let new = Watched {
            path,
            file: None,
            folder: None,
            ready: true,
            replaced: true,
        };
        let free = self
            .files
            .iter()
            .position(|f| f.path.as_os_str().is_empty());
        let at = free.unwrap_or(self.files.len());
        match self.files.get_mut(at) {
            Some(slot) => *slot = new,
            None => self.files.push(new),
        }
        self.settle();
        at
    }

    /// Forgets file `i`. The others keep their numbers.
    pub fn remove(&mut self, i: usize) {
        let Some(f) = self.files.get_mut(i) else {
            return;
        };
        let before = [f.folder.take(), f.file.take()];
        (f.path, f.ready, f.replaced) = (PathBuf::new(), false, false);
        self.release(before);
    }

    /// Why some files cannot be watched, such as too many watches on this
    /// host. They must be looked at instead: see [`mark_all`](Self::mark_all).
    pub fn refused(&self) -> Option<io::ErrorKind> {
        self.refused
    }

    /// Whether file `i` may have something to read, once: it is not ready
    /// again until it changes or is marked.
    pub fn take(&mut self, i: usize) -> bool {
        self.files
            .get_mut(i)
            .is_some_and(|f| std::mem::take(&mut f.ready))
    }

    /// File `i` has more to read than there was room for.
    pub fn mark(&mut self, i: usize) {
        if let Some(f) = self.files.get_mut(i) {
            f.ready = true;
        }
    }

    /// Every file may have something to read.
    pub fn mark_all(&mut self) {
        for f in self
            .files
            .iter_mut()
            .filter(|f| !f.path.as_os_str().is_empty())
        {
            f.ready = true;
        }
    }

    /// Whether any file is ready.
    pub fn any(&self) -> bool {
        self.files.iter().any(|f| f.ready)
    }

    /// Marks every file, and watches what is at each path now.
    pub fn look(&mut self) {
        for f in self
            .files
            .iter_mut()
            .filter(|f| !f.path.as_os_str().is_empty())
        {
            f.replaced = true;
        }
        if self.watcher.is_some() {
            self.refused = None;
        }
        self.settle();
    }

    /// Waits until a file is ready. Dropping the future loses nothing.
    pub async fn changed(&mut self) {
        while !self.any() {
            let Some(watcher) = &mut self.watcher else {
                return std::future::pending().await;
            };
            match watcher.next().await {
                Ok(c) => note(&mut self.files, &c),
                Err(e) => {
                    // Does not happen; looking at the files goes on.
                    self.refused = Some(e.kind());
                    self.watcher = None;
                    self.mark_all();
                    return;
                }
            }
            // A file written line by line has more than one waiting, and
            // reading it once is enough for all of them.
            while let Some(Ok(c)) = now(watcher.next()).await {
                note(&mut self.files, &c);
            }
            self.settle();
        }
    }

    /// Watches the files that may have taken another's place.
    fn settle(&mut self) {
        for i in 0..self.files.len() {
            let Some(f) = self.files.get_mut(i).filter(|f| f.replaced) else {
                continue;
            };
            // Watched first and read after, so nothing falls in between.
            (f.replaced, f.ready) = (false, true);
            let Some(w) = &mut self.watcher else { continue };
            let new = Changes::CREATED | Changes::MOVED_IN;
            let folder = f.path.parent().map(|p| w.add(p, new)).transpose();
            let file = w.add(&f.path, Changes::MODIFIED);
            for e in [folder.as_ref().err(), file.as_ref().err()] {
                match e.map(io::Error::kind) {
                    // Nothing there to watch, or to read either.
                    None | Some(io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => {}
                    kind => self.refused = kind,
                }
            }
            let before = [f.folder, f.file];
            (f.folder, f.file) = (folder.ok().flatten(), file.ok());
            self.release(before);
        }
    }

    /// Gives up those of the watches `before` that nobody uses any more.
    fn release(&mut self, before: [Option<WatchId>; 2]) {
        let Some(w) = &mut self.watcher else { return };
        for old in before.into_iter().flatten() {
            let used = |f: &Watched| f.file == Some(old) || f.folder == Some(old);
            if !self.files.iter().any(used) {
                // Fails if the file is gone, and its watch with it.
                let _ = w.remove(old);
            }
        }
    }
}

/// Marks the files `c` is about.
fn note(files: &mut [Watched], c: &Change<'_>) {
    let missed = c.what().has(Changes::MISSED);
    for f in files.iter_mut().filter(|f| !f.path.as_os_str().is_empty()) {
        if missed {
            f.replaced = true;
            continue;
        }
        if f.file == c.id() && f.file.is_some() {
            f.ready = true;
            if c.what().has(Changes::ENDED) {
                f.file = None;
            }
        }
        if f.folder == c.id() && f.folder.is_some() {
            if c.what().has(Changes::ENDED) {
                (f.folder, f.replaced) = (None, true);
            } else if c.name().is_some() && c.name() == f.path.file_name() {
                f.replaced = true;
            }
        }
    }
}

/// What `f` gives without waiting, if anything.
async fn now<F: Future>(f: F) -> Option<F::Output> {
    let mut f = pin!(f);
    std::future::poll_fn(|cx| {
        Poll::Ready(match f.as_mut().poll(cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        })
    })
    .await
}

#[cfg(test)]
mod everywhere {
    use super::*;

    #[test]
    fn the_place_of_a_file_that_is_forgotten_is_for_the_next() {
        let none = |n: &str| std::env::temp_dir().join("wardeon-none").join(n);
        let mut w = Watch::new(&[none("a")]);
        assert_eq!((w.add(none("b")), w.add(none("c"))), (1, 2));
        w.remove(1);
        w.mark_all();
        w.look();
        assert!(w.take(0) && !w.take(1) && w.take(2));
        assert_eq!((w.add(none("d")), w.add(none("e"))), (1, 3));
        assert!(w.take(1) && !w.take(2) && w.take(3));
    }

    /// Windows says that a file was written to once whoever does that closes
    /// it, and nobody closes a log.
    #[cfg(windows)]
    #[test]
    fn files_are_looked_at_and_nothing_is_if_there_are_none() {
        let mut w = Watch::new(&["C:\\a.log".into()]);
        assert_eq!(w.refused(), Some(io::ErrorKind::Unsupported));
        w.look();
        assert!(w.refused().is_some() && w.take(0) && !w.take(0));
        assert_eq!(Watch::new(&[]).refused(), None);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::Path;

    use kinetio::time::timeout;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let p =
                std::env::temp_dir().join(format!("wardeon-watch-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn append(path: &Path, s: &str) {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path);
        f.unwrap().write_all(s.as_bytes()).unwrap();
    }

    /// The files that become ready, or none if nothing changes for a while.
    async fn ready(w: &mut Watch) -> Vec<usize> {
        let _ = timeout(Duration::from_millis(100), w.changed()).await;
        (0..w.files.len()).filter(|i| w.take(*i)).collect()
    }

    fn run(name: &str, files: &[&str], test: impl AsyncFnOnce(&mut Watch, &[PathBuf])) {
        let dir = Dir::new(name);
        let paths: Vec<_> = files.iter().map(|f| dir.0.join(f)).collect();
        kinetio::block_on(async {
            let mut w = Watch::new(&paths);
            assert_eq!(w.refused(), None);
            let all: Vec<_> = (0..files.len()).collect();
            assert_eq!(ready(&mut w).await, all, "each is read once at the start");
            assert!(ready(&mut w).await.is_empty(), "nothing changed");
            test(&mut w, &paths).await;
        });
    }

    #[test]
    fn a_line_makes_its_file_ready_and_no_other() {
        run("write", &["a.log", "b.log"], async |w, p| {
            for path in p {
                append(path, "first\n");
            }
            assert_eq!(ready(w).await, [0, 1], "both are new");
            // Many writes, one read: they are all in the file by then.
            for _ in 0..100 {
                append(&p[1], "line\n");
            }
            assert_eq!(ready(w).await, [1]);
            append(&p[0].with_file_name("other.log"), "not followed\n");
            assert!(ready(w).await.is_empty());
        });
    }

    #[test]
    fn a_rotated_file_is_followed_to_the_new_one() {
        run("rotate", &["a.log"], async |w, p| {
            let old = p[0].with_file_name("a.log.1");
            append(&p[0], "1\n");
            assert_eq!(ready(w).await, [0]);
            std::fs::rename(&p[0], &old).unwrap();
            // The writer has not opened the new one yet.
            append(&old, "2\n");
            assert_eq!(ready(w).await, [0]);
            append(&p[0], "3\n");
            assert_eq!(ready(w).await, [0]);
            append(&p[0], "4\n");
            assert_eq!(ready(w).await, [0]);
            append(&old, "nobody reads this\n");
            assert!(ready(w).await.is_empty(), "the old watch is gone");
            // Emptied in place, and put there by a rename.
            std::fs::File::create(&p[0]).unwrap();
            assert_eq!(ready(w).await, [0]);
            std::fs::rename(&old, &p[0]).unwrap();
            assert_eq!(ready(w).await, [0]);
            append(&p[0], "5\n");
            assert_eq!(ready(w).await, [0]);
        });
    }

    #[test]
    fn a_folder_that_comes_later_is_found_by_looking() {
        run("later", &["app/a.log", "app/b.log"], async |w, p| {
            let folder = p[0].parent().unwrap();
            for _ in 0..2 {
                std::fs::create_dir(folder).unwrap();
                append(&p[0], "1\n");
                assert!(ready(w).await.is_empty(), "nobody can say");
                w.look();
                assert_eq!(ready(w).await, [0, 1]);
                append(&p[1], "1\n");
                assert_eq!(ready(w).await, [1]);
                append(&p[0], "2\n");
                assert_eq!(ready(w).await, [0]);
                std::fs::remove_dir_all(folder).unwrap();
                let _ = ready(w).await;
                assert!(ready(w).await.is_empty());
            }
        });
    }

    #[test]
    fn a_file_with_more_to_read_stays_ready() {
        run("more", &["a.log"], async |w, _| {
            w.mark(0);
            assert!(w.any());
            assert_eq!(ready(w).await, [0]);
            assert!(!w.any());
        });
    }
}
