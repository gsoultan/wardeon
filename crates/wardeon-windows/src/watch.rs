// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Learning that something in a folder changed, without looking at it again
//! and again.
//!
//! Windows tells of what happens in a folder, and on request in all that are
//! below it, whoever has asked and left a place to write it to. A thread does
//! that here: it sleeps until there is something, takes it, and asks again at
//! once. What happens in between is kept by Windows, up to the size of that
//! place, and if that was not enough it says so.
//!
//! A folder that is watched is open, so the folders it is in cannot be
//! renamed meanwhile. It can be renamed itself, and deleted.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use windows_sys::Win32::Foundation::{ERROR_NOTIFY_ENUM_DIR, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ACTION_ADDED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_ACTION_RENAMED_OLD_NAME, FILE_NOTIFY_CHANGE, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE,
    ReadDirectoryChangesW,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::Threading::INFINITE;

use crate::{Owned, check, file};

/// Anything but that a file was read.
const ALL: FILE_NOTIFY_CHANGE = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_CREATION
    | FILE_NOTIFY_CHANGE_SECURITY;

/// Most changes kept until somebody takes them, and the most letters in all of
/// their names.
const MAX_CHANGES: usize = 8192;
const MAX_LETTERS: usize = 256 * 1024;
/// How much room is kept for them when there are fewer again.
const KEEP_CHANGES: usize = 256;
const KEEP_LETTERS: usize = 16 * 1024;
/// The message that the watcher is no longer needed. Folders begin at 1.
const CLOSE: usize = 0;

/// What a [`Change`] was: several of these at once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes(u32);

impl Changes {
    /// A file was written to, or its attributes, times or rights changed.
    pub const WRITTEN: Changes = Changes(1);
    /// Something was renamed: this is its old name.
    pub const MOVED_OUT: Changes = Changes(2);
    /// Something was renamed: this is its new name.
    pub const MOVED_IN: Changes = Changes(4);
    /// Something was created, or moved there from elsewhere.
    pub const CREATED: Changes = Changes(8);
    /// Something was removed, or moved elsewhere.
    pub const REMOVED: Changes = Changes(16);
    /// The watched folder itself was removed.
    pub const GONE: Changes = Changes(32);
    /// The watched folder itself was moved. Windows does not say that; the
    /// folder it was in does.
    pub const MOVED: Changes = Changes(64);
    /// More happened than could be kept, so some changes are not told.
    pub const MISSED: Changes = Changes(128);
    /// The watch is over.
    pub const ENDED: Changes = Changes(256);

    /// Whether any of `other` is among these.
    #[must_use]
    pub const fn has(self, other: Changes) -> bool {
        self.0 & other.0 != 0
    }

    /// These and `other`.
    #[must_use]
    pub const fn with(self, other: Changes) -> Changes {
        Changes(self.0 | other.0)
    }
}

/// Names one watch of a [`Watcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WatchId(u32);

/// What of a folder is watched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// What is directly in it.
    Folder,
    /// Everything below it. Links are not followed.
    Tree,
}

/// Something that happened in a watched folder.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    id: Option<WatchId>,
    what: Changes,
    name: Option<&'a OsStr>,
}

impl<'a> Change<'a> {
    /// The watch it belongs to. `None` with [`Changes::MISSED`] if it is about
    /// all of them.
    #[must_use]
    pub fn id(&self) -> Option<WatchId> {
        self.id
    }

    /// What happened.
    #[must_use]
    pub fn what(&self) -> Changes {
        self.what
    }

    /// To what: the way to it from the watched folder on. One of the names in
    /// it may be a short one (`PROGRA~1`). `None` if it is about the folder
    /// itself.
    #[must_use]
    pub fn name(&self) -> Option<&'a OsStr> {
        self.name
    }
}

/// What was heard and not handed out yet.
#[derive(Default)]
struct Heard {
    /// Each with where its name ends in `letters`.
    changes: Vec<(Option<WatchId>, Changes, usize)>,
    letters: Vec<u16>,
    missed: bool,
}

impl Heard {
    fn push(&mut self, id: WatchId, what: Changes, name: &[u16]) {
        let (id, end) = (Some(id), self.letters.len());
        // A file that is written to is told of many times in a row.
        if let Some((last, same, _)) = self.changes.last()
            && (*last, *same) == (id, what)
            && self.name(self.changes.len() - 1) == Some(name)
        {
            return;
        }
        if self.changes.len() >= MAX_CHANGES || end + name.len() > MAX_LETTERS {
            self.missed = true;
            return;
        }
        self.letters.extend_from_slice(name);
        self.changes.push((id, what, self.letters.len()));
    }

    fn name(&self, i: usize) -> Option<&[u16]> {
        let from = match i.checked_sub(1) {
            Some(before) => self.changes.get(before)?.2,
            None => 0,
        };
        self.letters.get(from..self.changes.get(i)?.2)
    }

    /// Everything, for whoever takes it. `into` is empty, and is filled next.
    fn hand(&mut self, into: &mut Heard) -> bool {
        if std::mem::take(&mut self.missed) {
            self.changes
                .push((None, Changes::MISSED, self.letters.len()));
        }
        std::mem::swap(self, into);
        !into.changes.is_empty()
    }

    fn clear(&mut self) {
        self.changes.clear();
        self.letters.clear();
        self.changes.shrink_to(KEEP_CHANGES);
        self.letters.shrink_to(KEEP_LETTERS);
    }
}

/// The place that Windows writes to, which stays where it is until Windows is
/// done with it.
struct Place {
    request: *mut OVERLAPPED,
    buf: *mut [u32],
}

// SAFETY: both are memory of our own that no other thread knows of. Windows
// writes to it from wherever it likes, and nobody else meanwhile.
unsafe impl Send for Place {}

impl Place {
    fn new(bytes: usize) -> Place {
        Place {
            request: Box::into_raw(Box::default()),
            // Of numbers because Windows wants it at an even address.
            buf: Box::into_raw(vec![0u32; bytes / 4].into_boxed_slice()),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // SAFETY: both came from a box in `new`, and whoever drops this knows
        // that Windows is done with them (see `Folder`).
        unsafe {
            drop(Box::from_raw(self.request));
            drop(Box::from_raw(self.buf));
        }
    }
}

/// A folder that is watched.
struct Folder {
    dir: File,
    /// Which folder it is, whatever it is called.
    is: (u64, u64),
    reach: Reach,
    /// `None` only while it is dropped.
    place: Option<Place>,
    /// Windows has the place and may write to it.
    asked: bool,
    /// Nobody wants to hear of it any more.
    over: bool,
}

impl Folder {
    /// Asks Windows to say what happens next.
    fn ask(&mut self) -> io::Result<()> {
        let Some(place) = self.place.as_ref().filter(|_| !self.asked) else {
            return Ok(());
        };
        let bytes = u32::try_from(place.buf.len() * 4).unwrap_or(0);
        // SAFETY: the request and the buffer are on the heap, and freed only
        // once `asked` is false again (`drop`), which is when Windows has said
        // that it is done with them. Nobody reads them before that either.
        check(unsafe {
            place.request.write(OVERLAPPED::default());
            ReadDirectoryChangesW(
                self.dir.as_raw_handle(),
                place.buf.cast(),
                bytes,
                i32::from(self.reach == Reach::Tree),
                ALL,
                null_mut(),
                place.request,
                None,
            )
        })?;
        self.asked = true;
        Ok(())
    }

    /// What Windows wrote, `bytes` of it.
    fn said(&self, bytes: usize) -> &[u16] {
        let Some(place) = self.place.as_ref().filter(|_| !self.asked) else {
            return &[];
        };
        let bytes = bytes.min(place.buf.len() * 4);
        // SAFETY: the buffer has that many bytes, all of them numbers, and
        // Windows is done with it until it is asked again, which takes a
        // mutable reference to this.
        unsafe { std::slice::from_raw_parts(place.buf.cast::<u16>(), bytes / 2) }
    }

    /// Takes the question back. Windows then says that it is done.
    fn cancel(&mut self) {
        self.over = true;
        // SAFETY: the folder is open. If nothing was asked, this does nothing.
        unsafe { CancelIoEx(self.dir.as_raw_handle(), null()) };
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if self.asked {
            // Does not happen. To lose it is better than to let Windows write
            // to memory that somebody else has by then.
            std::mem::forget(self.place.take());
        }
    }
}

/// What the watcher and its thread share.
struct Shared {
    port: Owned,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    folders: HashMap<u32, Folder>,
    last: u32,
    heard: Heard,
    waiting: Option<Waker>,
    /// The watcher is gone.
    closing: bool,
    /// The thread is gone, and why.
    broken: Option<i32>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes what Windows says until the watcher is gone.
    fn listen(&self) {
        loop {
            let (mut bytes, mut of, mut request) = (0, 0, null_mut());
            // SAFETY: the port is open, and the rest is ours to write to.
            let taken = check(unsafe {
                GetQueuedCompletionStatus(
                    self.port.0,
                    &raw mut bytes,
                    &raw mut of,
                    &raw mut request,
                    INFINITE,
                )
            });
            let mut state = self.state();
            match taken {
                Err(e) if request.is_null() => {
                    // Does not happen: the port itself does not work.
                    state.broken = Some(e.raw_os_error().unwrap_or_default());
                    state.closing = true;
                }
                Ok(()) if of == CLOSE => {
                    state.closing = true;
                    for folder in state.folders.values_mut() {
                        folder.cancel();
                    }
                    state.folders.retain(|_, f| f.asked);
                }
                taken => {
                    let id = u32::try_from(of).unwrap_or(0);
                    state.take(id, bytes as usize, taken.err());
                }
            }
            let waiting = (!state.heard.changes.is_empty() || state.heard.missed)
                .then(|| state.waiting.take())
                .flatten();
            let done = state.closing && (state.folders.is_empty() || state.broken.is_some());
            drop(state);
            if let Some(w) = waiting {
                w.wake();
            }
            if done {
                return;
            }
        }
    }
}

impl State {
    /// Windows is done with what it was asked about the folder `id`.
    fn take(&mut self, id: u32, bytes: usize, error: Option<io::Error>) {
        let Some(folder) = self.folders.get_mut(&id) else {
            return;
        };
        folder.asked = false;
        let (id, heard) = (WatchId(id), &mut self.heard);
        let full = ERROR_NOTIFY_ENUM_DIR.cast_signed();
        let mut ended = folder.over || self.closing;
        match error.map(|e| e.raw_os_error()) {
            _ if ended => {}
            None if bytes > 0 => {
                for (action, name) in records(folder.said(bytes)) {
                    heard.push(id, what(action), name);
                }
            }
            None => heard.push(id, Changes::MISSED, &[]),
            Some(code) if code == Some(full) => heard.push(id, Changes::MISSED, &[]),
            // It was deleted, or its disk is gone.
            Some(_) => {
                heard.push(id, Changes::GONE, &[]);
                ended = true;
            }
        }
        if !ended {
            let again = match folder.ask() {
                Err(e) if e.raw_os_error() == Some(full) => {
                    heard.push(id, Changes::MISSED, &[]);
                    folder.ask()
                }
                asked => asked,
            };
            if again.is_ok() {
                return;
            }
            heard.push(id, Changes::GONE, &[]);
        }
        heard.push(id, Changes::ENDED, &[]);
        self.folders.remove(&id.0);
    }
}

fn what(action: u32) -> Changes {
    match action {
        FILE_ACTION_ADDED => Changes::CREATED,
        FILE_ACTION_REMOVED => Changes::REMOVED,
        FILE_ACTION_RENAMED_OLD_NAME => Changes::MOVED_OUT,
        FILE_ACTION_RENAMED_NEW_NAME => Changes::MOVED_IN,
        _ => Changes::WRITTEN,
    }
}

/// The actions and names in what Windows wrote: `FILE_NOTIFY_INFORMATION`, one
/// after another. Ends where that is broken.
fn records(mut said: &[u16]) -> impl Iterator<Item = (u32, &[u16])> {
    std::iter::from_fn(move || {
        let number = |at: usize| {
            let (low, high) = (said.get(at)?, said.get(at + 1)?);
            Some(u32::from(*low) | u32::from(*high) << 16)
        };
        let (next, action, bytes) = (number(0)?, number(2)?, number(4)?);
        let letters = usize::try_from(bytes / 2).ok()?;
        let name = said.get(6..)?.get(..letters)?;
        // The last one has no next.
        let next = usize::try_from(next / 2).ok().filter(|n| *n > 0);
        said = next.and_then(|n| said.get(n..)).unwrap_or_default();
        Some((action, name))
    })
}

/// Watches folders for changes. Waiting costs nothing.
///
/// Changes are hints: of several to one file one may be told, and with
/// [`Changes::MISSED`] some were not. So look at the file to learn what it is
/// like now, and look now and then at what must not be missed.
pub struct Watcher {
    shared: Arc<Shared>,
    /// What is handed out, and how much of it was.
    taken: Heard,
    next: usize,
    name: OsString,
}

impl Watcher {
    /// A watcher that watches nothing yet.
    ///
    /// # Errors
    /// If there is no memory or no thread for it.
    pub fn new() -> io::Result<Watcher> {
        // SAFETY: a call with numbers, which makes a new port.
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if port.is_null() {
            return Err(io::Error::last_os_error());
        }
        let shared = Arc::new(Shared {
            port: Owned(port),
            state: Mutex::default(),
        });
        let its = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("wardeon-watch".into())
            .stack_size(128 * 1024)
            .spawn(move || its.listen())?;
        Ok(Watcher {
            shared,
            taken: Heard::default(),
            next: 0,
            name: OsString::new(),
        })
    }

    /// Watches the folder at `path`, as far as `reach`. Windows keeps up to
    /// `room` bytes of what happens there while this is not listening: a
    /// change takes 12 and 2 for each letter of its name.
    ///
    /// The watch is on the folder that is there now, and goes with it if it is
    /// moved. To watch the same one again, by any of its names, gives the same
    /// id.
    ///
    /// # Errors
    /// If there is no folder, or it may not be read, or its disk cannot tell.
    pub fn add(&mut self, path: &Path, reach: Reach, room: usize) -> io::Result<WatchId> {
        let dir = file::open_folder(path)?;
        let facts = file::facts(&dir)?;
        let is = (facts.volume, facts.id);
        let mut state = self.shared.state();
        let known = state
            .folders
            .iter_mut()
            .find(|(_, f)| f.is == is && !f.over);
        if let Some((id, folder)) = known {
            if folder.reach == reach {
                return Ok(WatchId(*id));
            }
            folder.cancel();
        }
        state.last += 1;
        let id = state.last;
        // SAFETY: both are open. The folder then says to the port, with this
        // number, what it was asked.
        let port = unsafe {
            CreateIoCompletionPort(dir.as_raw_handle(), self.shared.port.0, id as usize, 0)
        };
        if port.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut folder = Folder {
            dir,
            is,
            reach,
            place: Some(Place::new(room)),
            asked: false,
            over: false,
        };
        folder.ask()?;
        state.folders.insert(id, folder);
        Ok(WatchId(id))
    }

    /// Ends the watch `id`. Changes from before may still come, and then one
    /// that says [`Changes::ENDED`].
    ///
    /// # Errors
    /// If it is over already.
    pub fn remove(&mut self, id: WatchId) -> io::Result<()> {
        let mut state = self.shared.state();
        let folder = state.folders.get_mut(&id.0).filter(|f| !f.over);
        folder.ok_or(io::ErrorKind::NotFound)?.cancel();
        Ok(())
    }

    /// The next change. Those that come while nobody waits are kept, and a
    /// call whose future is dropped loses none.
    ///
    /// # Errors
    /// If Windows does not say any more, which does not happen.
    pub async fn next(&mut self) -> io::Result<Change<'_>> {
        if self.next >= self.taken.changes.len() {
            self.taken.clear();
            self.next = 0;
            let (shared, taken) = (&self.shared, &mut self.taken);
            std::future::poll_fn(|cx| {
                let mut state = shared.state();
                if state.heard.hand(taken) {
                    return Poll::Ready(Ok(()));
                }
                if let Some(code) = state.broken {
                    return Poll::Ready(Err(io::Error::from_raw_os_error(code)));
                }
                match &mut state.waiting {
                    Some(w) => w.clone_from(cx.waker()),
                    none => *none = Some(cx.waker().clone()),
                }
                Poll::Pending
            })
            .await?;
        }
        let Some((id, what, _)) = self.taken.changes.get(self.next).copied() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let name = self.taken.name(self.next).unwrap_or_default();
        self.next += 1;
        narrow_to(name, &mut self.name);
        Ok(Change {
            id,
            what,
            name: (!name.is_empty()).then_some(&*self.name),
        })
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        // SAFETY: the port is open. The thread reads `CLOSE` and no request.
        unsafe { PostQueuedCompletionStatus(self.shared.port.0, 0, CLOSE, null()) };
    }
}

/// Puts `text` in `out`, and allocates only if that has too little room, or if
/// it is no text: Windows allows half of a letter in a name.
fn narrow_to(text: &[u16], out: &mut OsString) {
    out.clear();
    for c in char::decode_utf16(text.iter().copied()) {
        let Ok(c) = c else {
            *out = OsString::from_wide(text);
            return;
        };
        out.push(c.encode_utf8(&mut [0; 4]));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::pin::pin;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::task::{Context, Wake};
    use std::time::Duration;

    /// A change, with the name as text.
    type Told = (Option<WatchId>, Changes, String);

    struct Call(Mutex<Sender<()>>);
    impl Wake for Call {
        fn wake(self: Arc<Self>) {
            let _ = self.0.lock().unwrap().send(());
        }
    }

    /// Takes changes as a program does that has other things to do.
    struct Ear {
        w: Watcher,
        waker: Waker,
        called: Receiver<()>,
    }

    impl Ear {
        fn new() -> Ear {
            let (call, called) = channel();
            Ear {
                w: Watcher::new().unwrap(),
                waker: Arc::new(Call(Mutex::new(call))).into(),
                called,
            }
        }

        /// The next change, if one comes before long.
        fn next(&mut self) -> Option<Told> {
            loop {
                let mut next = pin!(self.w.next());
                match next.as_mut().poll(&mut Context::from_waker(&self.waker)) {
                    Poll::Ready(c) => {
                        let c = c.unwrap();
                        let name = c.name().unwrap_or_default().to_str().unwrap();
                        return Some((c.id(), c.what(), name.to_owned()));
                    }
                    Poll::Pending => {}
                }
                self.called.recv_timeout(Duration::from_millis(300)).ok()?;
            }
        }

        /// What comes until it is quiet, each once.
        fn all(&mut self) -> Vec<Told> {
            let mut all = Vec::new();
            while let Some(c) = self.next() {
                if !all.contains(&c) {
                    all.push(c);
                }
            }
            all
        }

        fn watched(&self) -> usize {
            self.w.shared.state().folders.len()
        }
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let at =
                std::env::temp_dir().join(format!("wardeon-see-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&at);
            fs::create_dir_all(at.join("in/deep")).unwrap();
            Dir(at)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const ROOM: usize = 4096;

    #[test]
    fn what_happens_below_a_folder_is_told_with_the_way_to_it() {
        let dir = Dir::new("tree");
        let mut ear = Ear::new();
        let id = ear.w.add(&dir.0, Reach::Tree, ROOM).unwrap();
        assert_eq!(ear.all(), []);
        if crate::eventlog::is_wine() {
            // It does not look into the folders that were there before.
            fs::remove_dir_all(dir.0.join("in")).unwrap();
            fs::create_dir(dir.0.join("in")).unwrap();
            ear.all();
            fs::create_dir(dir.0.join("in/deep")).unwrap();
            ear.all();
        }
        let deep = |name: &str| dir.0.join("in/deep").join(name);
        let has = |all: &[Told], what: Changes, name: &str| {
            let name = format!("in\\deep\\{name}");
            let found = all.iter().any(|c| *c == (Some(id), what, name.clone()));
            assert!(found, "no {what:?} of {name} in {all:?}");
        };
        fs::write(deep("é🦀"), "1").unwrap();
        has(&ear.all(), Changes::CREATED, "é🦀");
        fs::write(deep("é🦀"), "22").unwrap();
        has(&ear.all(), Changes::WRITTEN, "é🦀");
        let mut p = fs::metadata(deep("é🦀")).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(deep("é🦀"), p.clone()).unwrap();
        has(&ear.all(), Changes::WRITTEN, "é🦀");
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        fs::set_permissions(deep("é🦀"), p).unwrap();
        ear.all();
        fs::rename(deep("é🦀"), deep("b")).unwrap();
        let all = ear.all();
        has(&all, Changes::MOVED_OUT, "é🦀");
        has(&all, Changes::MOVED_IN, "b");
        fs::remove_file(deep("b")).unwrap();
        has(&ear.all(), Changes::REMOVED, "b");
    }

    #[test]
    fn a_folder_alone_does_not_tell_of_what_is_further_down() {
        let dir = Dir::new("folder");
        let mut ear = Ear::new();
        ear.w.add(&dir.0, Reach::Folder, ROOM).unwrap();
        fs::write(dir.0.join("in/deep/x"), "").unwrap();
        fs::write(dir.0.join("in/x"), "").unwrap();
        let deeper = ear.all().into_iter().filter(|(_, _, n)| n.contains('\\'));
        assert_eq!(deeper.collect::<Vec<_>>(), []);
        fs::write(dir.0.join("x"), "").unwrap();
        assert!(ear.all().iter().any(|(_, _, n)| n == "x"));
    }

    #[test]
    fn the_same_folder_is_watched_once_and_goes_on_by_its_new_name() {
        let dir = Dir::new("same");
        let mut ear = Ear::new();
        let (one, two) = (dir.0.join("in"), dir.0.join("out"));
        let id = ear.w.add(&one, Reach::Tree, ROOM).unwrap();
        assert_eq!(ear.w.add(&one, Reach::Tree, ROOM).unwrap(), id);
        // A watched folder can be renamed, and nobody is in the way.
        fs::rename(&one, &two).unwrap();
        assert_eq!(ear.w.add(&two, Reach::Tree, ROOM).unwrap(), id);
        fs::create_dir(&one).unwrap();
        let other = ear.w.add(&one, Reach::Tree, ROOM).unwrap();
        assert_ne!(other, id);
        ear.all();
        fs::write(two.join("x"), "").unwrap();
        assert!(ear.all().iter().all(|(i, _, n)| *i == Some(id) && n == "x"));
        assert_eq!(ear.watched(), 2);
        // Further or less far is another watch, and the one before ends.
        let near = ear.w.add(&two, Reach::Folder, ROOM).unwrap();
        assert_ne!(near, id);
        assert_eq!(ear.all(), [(Some(id), Changes::ENDED, String::new())]);
        assert_eq!(ear.watched(), 2);
    }

    #[test]
    fn a_watch_ends_when_it_is_told_to_or_its_folder_is_gone() {
        let dir = Dir::new("end");
        let mut ear = Ear::new();
        let gone = dir.0.join("in/deep");
        let id = ear.w.add(&gone, Reach::Tree, ROOM).unwrap();
        fs::remove_dir(&gone).unwrap();
        let none = String::new();
        // Wine does not say it.
        if !crate::eventlog::is_wine() {
            let told = [Changes::GONE, Changes::ENDED].map(|c| (Some(id), c, none.clone()));
            assert_eq!(ear.all(), told);
            assert!(!gone.exists() && ear.watched() == 0);
        } else {
            ear.w.remove(id).unwrap();
            ear.all();
        }
        assert!(ear.w.remove(id).is_err());

        let id = ear.w.add(&dir.0, Reach::Tree, ROOM).unwrap();
        ear.w.remove(id).unwrap();
        assert!(ear.w.remove(id).is_err());
        assert_eq!(ear.all(), [(Some(id), Changes::ENDED, none)]);
        fs::write(dir.0.join("x"), "").unwrap();
        assert!(ear.all().is_empty() && ear.watched() == 0);
        for nothing in ["none", "x"] {
            let wrong = ear.w.add(&dir.0.join(nothing), Reach::Tree, ROOM);
            assert!(wrong.is_err(), "{nothing}");
        }
    }

    /// The thread keeps nothing of a watcher that is gone.
    #[test]
    fn a_watcher_leaves_nothing_behind() {
        let dir = Dir::new("drop");
        let mut ear = Ear::new();
        ear.w.add(&dir.0, Reach::Tree, ROOM).unwrap();
        ear.w.add(&dir.0.join("in"), Reach::Tree, ROOM).unwrap();
        let shared = Arc::downgrade(&ear.w.shared);
        drop(ear);
        for _ in 0..500 {
            if shared.strong_count() > 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(shared.strong_count(), 0, "the thread is still there");
    }

    /// Whoever can make many changes could hide one among them otherwise.
    #[test]
    fn more_than_there_is_room_for_is_said_to_be_missed() {
        let dir = Dir::new("many");
        let mut ear = Ear::new();
        let id = ear.w.add(&dir.0, Reach::Tree, 1024).unwrap();
        {
            // The thread waits for this, and cannot ask again meanwhile.
            let shared = Arc::clone(&ear.w.shared);
            let _state = shared.state();
            for i in 0..200 {
                fs::write(dir.0.join(format!("a file with a long name {i}")), "").unwrap();
            }
        }
        let missed = (Some(id), Changes::MISSED, String::new());
        let all = ear.all();
        assert!(all.contains(&missed), "{all:?}");
        // And it goes on.
        fs::write(dir.0.join("x"), "").unwrap();
        assert!(
            ear.all()
                .contains(&(Some(id), Changes::CREATED, "x".into()))
        );
    }

    #[test]
    fn what_nobody_takes_is_bounded_and_told_of() {
        let mut heard = Heard::default();
        let name: Vec<u16> = "a name".encode_utf16().collect();
        for i in 0..MAX_CHANGES + 10 {
            let what = [Changes::WRITTEN, Changes::CREATED][i % 2];
            heard.push(WatchId(1), what, &name);
        }
        let mut taken = Heard::default();
        assert!(heard.hand(&mut taken));
        assert_eq!(taken.changes.len(), MAX_CHANGES + 1);
        assert_eq!(taken.name(MAX_CHANGES - 1), Some(&*name));
        assert_eq!(taken.changes.last().unwrap().1, Changes::MISSED);
        taken.clear();
        assert!(taken.letters.capacity() <= 2 * KEEP_LETTERS && !heard.hand(&mut taken));
        // The same again and again is one.
        for _ in 0..3 {
            heard.push(WatchId(1), Changes::WRITTEN, &name);
        }
        heard.push(WatchId(2), Changes::WRITTEN, &name);
        heard.push(WatchId(2), Changes::WRITTEN, &name[1..]);
        assert_eq!(heard.changes.len(), 3);
        let long = vec![b'x'.into(); MAX_LETTERS];
        heard.push(WatchId(1), Changes::CREATED, &long);
        assert!(heard.missed && heard.changes.len() == 3);
    }

    #[test]
    fn what_windows_wrote_is_read_to_its_end_and_no_further() {
        let one = |next: u16, action: u16, bytes: u16, name: &str| {
            let mut all = vec![next, 0, action, 0, bytes, 0];
            all.extend(name.encode_utf16());
            all
        };
        let whole = [one(16, 1, 4, "ab"), one(0, 3, 2, "c"), vec![7; 9]].concat();
        let read: Vec<_> = records(&whole).map(|(a, n)| (a, n.len())).collect();
        assert_eq!(read, [(1, 2), (3, 1)]);
        for end in 0..whole.len() {
            assert!(records(&whole[..end]).count() <= 2);
        }
        for odd in [
            one(1, 1, 4, "ab"),
            one(0, 1, 9, "ab"),
            one(u16::MAX, 1, 4, "ab"),
        ] {
            assert!(records(&odd).count() <= 8);
        }
        assert_eq!(records(&[u16::MAX; 64]).count(), 0);
    }

    #[test]
    fn a_name_is_what_it_was() {
        let mut out = OsString::new();
        for name in ["", "a", "é🦀"] {
            narrow_to(&name.encode_utf16().collect::<Vec<_>>(), &mut out);
            assert_eq!(out, name);
        }
        let half = [97, 0xd800, 98];
        narrow_to(&half, &mut out);
        assert_eq!(out, OsString::from_wide(&half));
    }
}
