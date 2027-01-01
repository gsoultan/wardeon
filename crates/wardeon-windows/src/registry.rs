// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The registry, read and listened to.
//!
//! A key is named as people do it: `HKLM\SOFTWARE\Microsoft`, and with `HKU`
//! what belongs to one of the users. Programs of 32 bits have some keys of
//! their own, below `WOW6432Node`, and see those by the plain name. Here each
//! key is what it is.

use std::io;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    FILETIME, HANDLE, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC, REG_QWORD,
    REG_SZ, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegNotifyChangeKeyValue, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW, RegSetKeyValueW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};

use crate::wide::widen;
use crate::{Owned, nanos};

/// The letters in the longest name of a value, and a 0 after them.
const MAX_NAME: usize = 16 * 1024;
/// The letters in the longest name of a key, and a 0 after them.
const MAX_KEY_NAME: usize = 256;
/// Most bytes read of one value. Windows itself advises against more than
/// 2 KiB.
pub const MAX_DATA: usize = 1024 * 1024;
/// As much of that is kept until the next one.
const KEEP_DATA: usize = 16 * 1024;
/// Most groups of keys a [`Bell`] can have: what Windows waits for at once,
/// and one of them is needed otherwise.
pub const MAX_GROUPS: usize = 63;

fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// Whether `e` says that there is no such key or value.
#[must_use]
pub fn is_gone(e: &io::Error) -> bool {
    [ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED]
        .iter()
        .any(|code| e.raw_os_error() == Some(code.cast_signed()))
}

/// Where a key at `path` is looked for, and by which name.
fn part(path: &str) -> io::Result<(HKEY, &str)> {
    let (root, below) = path.split_once('\\').unwrap_or((path, ""));
    match root {
        "HKLM" => Ok((HKEY_LOCAL_MACHINE, below)),
        "HKU" => Ok((HKEY_USERS, below)),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

/// The text in the value `name` of the key at `path`, with the names of
/// variables as they are written.
///
/// # Errors
/// If there is none, or it cannot be read.
pub fn text(path: &str, name: &str) -> io::Result<String> {
    let mut room = Room::default();
    let data = Key::open(path)?.value(&mut room, name)?;
    if ![REG_SZ, REG_EXPAND_SZ].contains(&data.kind) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data.text())
}

fn since_1970(t: FILETIME) -> i64 {
    let at = u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
    nanos(at.cast_signed())
}

/// Puts `text` in the value `name` of the key at `path`, which is there
/// already.
///
/// # Errors
/// If there is none, or it may not be changed.
pub fn set_text(path: &str, name: &str, text: &str) -> io::Result<()> {
    // Otherwise Windows would make one.
    drop(Key::open(path)?);
    let (root, below) = part(path)?;
    let (mut key, mut value, mut data) = (Vec::new(), Vec::new(), Vec::new());
    widen(below, &mut key)?;
    widen(name, &mut value)?;
    widen(text, &mut data)?;
    let size = u32::try_from(size_of_val(data.as_slice())).unwrap_or(0);
    // SAFETY: each text has a 0 at its end, and `data` has `size` bytes.
    check(unsafe {
        RegSetKeyValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            REG_SZ,
            data.as_ptr().cast(),
            size,
        )
    })
}

/// The room in which keys and values are read. One for all of them, so that
/// reading many allocates little.
pub struct Room {
    /// What is asked for.
    path: Vec<u16>,
    name: Vec<u16>,
    data: Vec<u8>,
    text: String,
}

impl Default for Room {
    fn default() -> Room {
        Room {
            path: Vec::new(),
            name: vec![0; MAX_NAME],
            data: vec![0; KEEP_DATA],
            text: String::new(),
        }
    }
}

/// What is in a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data<'a> {
    /// How it is meant: `REG_SZ` and so on.
    pub kind: u32,
    /// All of it, or nothing with more than [`MAX_DATA`].
    pub bytes: &'a [u8],
    /// How many bytes it has.
    pub size: usize,
}

impl Data<'_> {
    fn text(&self) -> String {
        let (letters, _) = self.bytes.as_chunks::<2>();
        let letters: Vec<u16> = letters.iter().map(|b| u16::from_le_bytes(*b)).collect();
        let text = String::from_utf16_lossy(&letters);
        text.trim_end_matches('\0').to_owned()
    }
}

/// A key that is open.
pub struct Key(HKEY);

// SAFETY: it is a number that every thread of the process may use.
unsafe impl Send for Key {}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: it is open and ours, and nobody uses it after this.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Opens the key at `path` to read it.
    ///
    /// # Errors
    /// If there is none, or it may not be read.
    pub fn open(path: &str) -> io::Result<Key> {
        Key::open_in(&mut Vec::new(), path)
    }

    fn open_in(room: &mut Vec<u16>, path: &str) -> io::Result<Key> {
        let (root, below) = part(path)?;
        widen(below, room)?;
        let mut key = null_mut();
        let how = KEY_READ | KEY_WOW64_64KEY;
        // SAFETY: `room` has a 0 at its end, and `key` is ours to write to.
        check(unsafe { RegOpenKeyExW(root, room.as_ptr(), 0, how, &raw mut key) })?;
        Ok(Key(key))
    }

    /// Gives `each` the name of every key in this one, until it says no.
    ///
    /// # Errors
    /// If they cannot be read. Some may have been given before that.
    pub fn keys(&self, room: &mut Room, mut each: impl FnMut(&str) -> bool) -> io::Result<()> {
        self.keys_changed(room, |name, _| each(name))
    }

    /// As [`Key::keys`], with when each of them was changed, in nanoseconds
    /// since 1970: when one of its values was, or which keys are in it.
    ///
    /// # Errors
    /// As [`Key::keys`].
    pub fn keys_changed(
        &self,
        room: &mut Room,
        mut each: impl FnMut(&str, i64) -> bool,
    ) -> io::Result<()> {
        for i in 0.. {
            let mut len = MAX_KEY_NAME as u32;
            let mut changed = FILETIME::default();
            debug_assert!(room.name.len() >= MAX_KEY_NAME);
            // SAFETY: `name` has room for `len` letters, `changed` is ours to
            // write to, and the rest may be left out.
            let read = check(unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    room.name.as_mut_ptr(),
                    &raw mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    &raw mut changed,
                )
            });
            match read {
                Err(e) if is(&e, ERROR_NO_MORE_ITEMS) => break,
                read => read?,
            }
            room.name_to_text(len);
            if !each(&room.text, since_1970(changed)) {
                break;
            }
        }
        Ok(())
    }

    /// When this key was changed, as in [`Key::keys_changed`].
    ///
    /// # Errors
    /// If Windows does not say.
    pub fn changed(&self) -> io::Result<i64> {
        let mut changed = FILETIME::default();
        // SAFETY: `changed` is ours to write to, and the rest may be left out.
        check(unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &raw mut changed,
            )
        })?;
        Ok(since_1970(changed))
    }

    /// The text in the value called `name`, if there is one.
    #[must_use]
    pub fn text(&self, room: &mut Room, name: &str) -> Option<String> {
        let data = self.value(room, name).ok()?;
        [REG_SZ, REG_EXPAND_SZ]
            .contains(&data.kind)
            .then(|| data.text())
    }

    /// The number in the value called `name`, if there is one.
    #[must_use]
    pub fn number(&self, room: &mut Room, name: &str) -> Option<u64> {
        let data = self.value(room, name).ok()?;
        match (data.kind, data.bytes) {
            (REG_DWORD, &[a, b, c, d]) => Some(u32::from_le_bytes([a, b, c, d]).into()),
            (REG_QWORD, bytes) => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
            _ => None,
        }
    }

    /// Gives `each` the name of every value in this key, and what is in it,
    /// until it says no. The one that has no name has an empty one.
    ///
    /// # Errors
    /// If they cannot be read. Some may have been given before that.
    pub fn values(
        &self,
        room: &mut Room,
        mut each: impl FnMut(&str, Data<'_>) -> bool,
    ) -> io::Result<()> {
        for i in 0.. {
            let (mut kind, mut len) = (0, 0);
            let read = room.read(|name, data, size| {
                len = MAX_NAME as u32;
                // SAFETY: `name` has room for `len` letters and `data` for
                // `size` bytes, or is null, and then it only says how many
                // there are. The rest is ours to write to.
                unsafe {
                    RegEnumValueW(
                        self.0,
                        i,
                        name,
                        &raw mut len,
                        null(),
                        &raw mut kind,
                        data,
                        size,
                    )
                }
            });
            let size = match read {
                Err(e) if is(&e, ERROR_NO_MORE_ITEMS) => break,
                read => read?,
            };
            room.name_to_text(len);
            if !each(&room.text, room.data(kind, size)) {
                break;
            }
        }
        room.data.truncate(KEEP_DATA);
        room.data.shrink_to(KEEP_DATA);
        Ok(())
    }

    /// What is in the value called `name`.
    ///
    /// # Errors
    /// If there is none, or it cannot be read.
    pub fn value<'a>(&self, room: &'a mut Room, name: &str) -> io::Result<Data<'a>> {
        let (mut path, mut kind) = (std::mem::take(&mut room.path), 0);
        let named = widen(name, &mut path);
        let size = named.and_then(|()| {
            room.read(|_, data, size| {
                // SAFETY: `path` has a 0 at its end, and `data` has room for
                // `size` bytes, or is null. The rest is ours to write to.
                unsafe {
                    RegQueryValueExW(self.0, path.as_ptr(), null(), &raw mut kind, data, size)
                }
            })
        });
        room.path = path;
        Ok(room.data(kind, size?))
    }
}

impl Room {
    /// As [`Key::open`], without room of its own for it.
    ///
    /// # Errors
    /// As [`Key::open`].
    pub fn open(&mut self, path: &str) -> io::Result<Key> {
        Key::open_in(&mut self.path, path)
    }

    fn name_to_text(&mut self, len: u32) {
        let name = self.name.get(..len as usize).unwrap_or_default();
        self.text.clear();
        let letters = char::decode_utf16(name.iter().copied());
        self.text
            .extend(letters.map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    }

    fn data(&self, kind: u32, size: usize) -> Data<'_> {
        Data {
            kind,
            bytes: self.data.get(..size).unwrap_or_default(),
            size,
        }
    }

    /// Has `call` write to `data`, and makes that larger if it has to be. Says
    /// how many bytes there are, which are more than fit if they are too many.
    fn read(
        &mut self,
        mut call: impl FnMut(*mut u16, *mut u8, *mut u32) -> WIN32_ERROR,
    ) -> io::Result<usize> {
        // Somebody may make it larger meanwhile, but not each time.
        for _ in 0..4 {
            let mut size = u32::try_from(self.data.len()).unwrap_or(0);
            let (name, data) = (self.name.as_mut_ptr(), self.data.as_mut_ptr());
            let read = check(call(name, data, &raw mut size));
            let size = size as usize;
            match read {
                Err(e) if is(&e, ERROR_MORE_DATA) && size > MAX_DATA => {
                    let mut size = 0;
                    check(call(name, null_mut(), &raw mut size))?;
                    return Ok(size as usize);
                }
                Err(e) if is(&e, ERROR_MORE_DATA) => {
                    self.data.resize(size.max(self.data.len() * 2), 0);
                }
                read => return read.map(|()| size),
            }
        }
        Err(io::Error::from_raw_os_error(ERROR_MORE_DATA.cast_signed()))
    }
}

fn is(e: &io::Error, code: WIN32_ERROR) -> bool {
    e.raw_os_error() == Some(code.cast_signed())
}

/// What is heard of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// Which keys are in it.
    Keys,
    /// That, and what is in its values.
    Values,
    /// The same of all keys below it too.
    Tree,
}

/// Says when something happens to one of some keys, in groups. Waiting costs
/// nothing.
///
/// Windows says it once: then the group is to be given anew. While a key of a
/// user is listened to, Windows cannot put away what is theirs when they sign
/// out, and complains, so those are better looked at now and then.
pub struct Bell {
    shared: Arc<Shared>,
}

struct Shared {
    /// Has the thread look at what it waits for, and whether it is to go on.
    poke: Owned,
    state: Mutex<State>,
}

struct State {
    groups: Vec<Group>,
    waiting: Option<Waker>,
    closing: bool,
    broken: Option<i32>,
}

struct Group {
    /// Another one each time the keys are. The one before is set when those
    /// are closed, and that says nothing.
    signal: Arc<Owned>,
    /// Open for as long as they are listened to.
    _keys: Vec<Key>,
    rung: bool,
}

fn signal() -> io::Result<Owned> {
    // SAFETY: a call with numbers and nothing else, which makes a new one. It
    // goes out by itself when somebody has seen it.
    let signal = unsafe { CreateEventW(null(), 0, 0, null()) };
    if signal.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Owned(signal))
}

impl Bell {
    /// For so many groups of keys, with none in them yet.
    ///
    /// # Errors
    /// If they are too many, or there is no thread for it.
    pub fn new(groups: usize) -> io::Result<Bell> {
        if groups > MAX_GROUPS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let group = |_| {
            Ok(Group {
                signal: Arc::new(signal()?),
                _keys: Vec::new(),
                rung: false,
            })
        };
        let shared = Arc::new(Shared {
            poke: signal()?,
            state: Mutex::new(State {
                groups: (0..groups).map(group).collect::<io::Result<_>>()?,
                waiting: None,
                closing: false,
                broken: None,
            }),
        });
        let its = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("wardeon-bell".into())
            .stack_size(128 * 1024)
            .spawn(move || its.listen())?;
        Ok(Bell { shared })
    }

    /// Has the group listen to `keys`, and to none that it had before. What
    /// happens from now on rings.
    ///
    /// # Errors
    /// If Windows refuses one of them, which may have been deleted just now.
    /// The group is then what it was.
    pub fn listen(&mut self, group: usize, keys: Vec<(Key, Heard)>) -> io::Result<()> {
        let signal = signal()?;
        for (key, heard) in &keys {
            let what = match heard {
                Heard::Keys => REG_NOTIFY_CHANGE_NAME,
                Heard::Values | Heard::Tree => REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
            };
            let tree = i32::from(*heard == Heard::Tree);
            // SAFETY: both are open. Windows keeps the signal for as long as
            // it may set it.
            check(unsafe {
                let what = what | REG_NOTIFY_THREAD_AGNOSTIC;
                RegNotifyChangeKeyValue(key.0, tree, what, signal.0, 1)
            })?;
        }
        let new = Group {
            signal: Arc::new(signal),
            _keys: keys.into_iter().map(|(key, _)| key).collect(),
            rung: false,
        };
        let mut state = self.shared.state();
        let group = state.groups.get_mut(group);
        let before = std::mem::replace(group.ok_or(io::ErrorKind::InvalidInput)?, new);
        drop(state);
        self.shared.poke();
        // Closes its keys, which sets its signal, and nobody cares any more.
        drop(before);
        Ok(())
    }

    /// Waits until something happened to a key of a group, and says which. A
    /// call whose future is dropped loses nothing.
    ///
    /// # Errors
    /// If Windows does not wait any more, which does not happen.
    pub async fn rung(&mut self) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut state = self.shared.state();
            if let Some(i) = state.groups.iter().position(|g| g.rung) {
                if let Some(g) = state.groups.get_mut(i) {
                    g.rung = false;
                }
                return Poll::Ready(Ok(i));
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
        .await
    }
}

impl Drop for Bell {
    fn drop(&mut self) {
        let mut state = self.shared.state();
        state.closing = true;
        state.groups.clear();
        drop(state);
        self.shared.poke();
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn poke(&self) {
        // SAFETY: it is open.
        unsafe { SetEvent(self.poke.0) };
    }

    /// Waits for the signals until the bell is gone.
    fn listen(&self) {
        let mut signals: Vec<Arc<Owned>> = Vec::new();
        loop {
            signals.clear();
            {
                let state = self.state();
                if state.closing {
                    return;
                }
                signals.extend(state.groups.iter().map(|g| Arc::clone(&g.signal)));
            }
            let mut handles: [HANDLE; MAX_GROUPS + 1] = [null_mut(); MAX_GROUPS + 1];
            let all = std::iter::once(&self.poke).chain(signals.iter().map(AsRef::as_ref));
            for (to, signal) in handles.iter_mut().zip(all) {
                *to = signal.0;
            }
            let number = u32::try_from(signals.len() + 1).unwrap_or(1);
            // SAFETY: the first `number` of these are open for as long as
            // `signals` has them.
            let woken = unsafe { WaitForMultipleObjects(number, handles.as_ptr(), 0, INFINITE) };
            let which = woken.wrapping_sub(WAIT_OBJECT_0);
            if which == 0 {
                continue;
            }
            let mut state = self.state();
            if which >= number {
                let error = io::Error::last_os_error();
                state.broken = Some(error.raw_os_error().unwrap_or_default());
            }
            let which = which as usize - 1;
            if let (Some(seen), Some(now)) = (signals.get(which), state.groups.get_mut(which))
                && Arc::ptr_eq(seen, &now.signal)
            {
                now.rung = true;
            }
            let over = state.broken.is_some();
            let waiting = state.waiting.take();
            drop(state);
            if let Some(w) = waiting {
                w.wake();
            }
            if over {
                return;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::pin::pin;
    use std::process::Command;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::task::{Context, Wake};
    use std::time::Duration;

    /// A key of this test's own, as `HKU\…`, and as `reg.exe` has it.
    struct Mine(String);

    impl Mine {
        fn new(name: &str) -> Mine {
            let key = format!(r"Software\wardeon-test-{name}-{}", std::process::id());
            let mine = Mine(key);
            mine.reg("add", "", &[]);
            mine
        }

        fn reg(&self, what: &str, below: &str, more: &[&str]) {
            let key = format!(r"HKU\.DEFAULT\{}{below}", self.0);
            let done = Command::new("reg")
                .args([what, &key])
                .args(more)
                .args(["/f"])
                .output()
                .unwrap();
            assert!(done.status.success(), "{done:?}");
        }

        fn open(&self, below: &str) -> io::Result<Key> {
            Key::open(&format!(r"HKU\.DEFAULT\{}{below}", self.0))
        }
    }

    impl Drop for Mine {
        fn drop(&mut self) {
            self.reg("delete", "", &[]);
        }
    }

    #[test]
    fn a_key_says_when_it_was_changed_and_what_is_in_it() {
        let (mine, mut room) = (Mine::new("changed"), Room::default());
        for name in ["a", "b"] {
            let below = format!(r"\{name}");
            mine.reg("add", &below, &["/v", "DisplayName", "/d", "Ä program"]);
        }
        let changed = |room: &mut Room| {
            let mut all = Vec::new();
            let key = mine.open("").unwrap();
            key.keys_changed(room, |name, at| {
                all.push((name.to_owned(), at));
                true
            })
            .unwrap();
            all
        };
        let before = changed(&mut room);
        assert_eq!(before.len(), 2);
        let now = std::time::SystemTime::now();
        let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
        let now = i64::try_from(now.as_nanos()).unwrap();
        for (_, at) in &before {
            assert!((now - at).abs() < 600_000_000_000, "{at} {now}");
        }
        assert_eq!(mine.open(r"\a").unwrap().changed().unwrap(), before[0].1);
        std::thread::sleep(Duration::from_millis(50));
        mine.reg("add", r"\b", &["/v", "N", "/t", "REG_DWORD", "/d", "7"]);
        mine.reg(
            "add",
            r"\b",
            &["/v", "Q", "/t", "REG_QWORD", "/d", "4294967297"],
        );
        let after = changed(&mut room);
        assert_eq!(after[0], before[0]);
        assert!(after[1].1 > before[1].1, "{after:?} {before:?}");
        let b = mine.open(r"\b").unwrap();
        let text = b.text(&mut room, "DisplayName");
        assert_eq!(text.as_deref(), Some("Ä program"));
        assert_eq!(b.number(&mut room, "N"), Some(7));
        assert_eq!(b.number(&mut room, "Q"), Some((1 << 32) + 1));
        assert_eq!(b.number(&mut room, "DisplayName"), None);
        assert_eq!(b.text(&mut room, "N"), None);
        assert_eq!(b.text(&mut room, "none"), None);
    }

    #[test]
    fn text_is_put_in_a_value_of_a_key_that_is_there() {
        let mine = Mine::new("text");
        let at = format!(r"HKU\.DEFAULT\{}", mine.0);
        mine.reg("add", "", &["/v", "number", "/t", "REG_DWORD", "/d", "7"]);
        for what in ["1.2.3", "é🦀", ""] {
            set_text(&at, "version", what).unwrap();
            assert_eq!(text(&at, "version").unwrap(), what);
        }
        assert!(is_gone(&text(&at, "other").unwrap_err()));
        assert!(text(&at, "number").is_err());
        assert!(set_text(&format!(r"{at}\none"), "version", "1").is_err());
        assert!(mine.open(r"\none").is_err());
    }

    #[test]
    fn what_is_in_a_key_is_read() {
        let mine = Mine::new("read");
        mine.reg("add", r"\one", &["/v", "a", "/d", "é🦀"]);
        mine.reg("add", r"\two", &["/v", "b", "/t", "REG_DWORD", "/d", "7"]);
        let mut room = Room::default();
        let mut keys = Vec::new();
        let key = mine.open("").unwrap();
        for stops in [false, true] {
            let each = |k: &str| {
                keys.push(k.to_owned());
                !stops
            };
            key.keys(&mut room, each).unwrap();
        }
        assert_eq!(keys, ["one", "two", "one"]);
        let mut values = Vec::new();
        let one = mine.open(r"\one").unwrap();
        let text: Vec<u8> = "é🦀\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        one.values(&mut room, |n, d| {
            values.push((n.to_owned(), d.kind, d.bytes.to_vec()));
            true
        })
        .unwrap();
        assert_eq!(values, [("a".to_owned(), 1, text)]);
        let two = mine.open(r"\two").unwrap();
        let seven = Data {
            kind: 4,
            bytes: &[7, 0, 0, 0],
            size: 4,
        };
        assert_eq!(two.value(&mut room, "B").unwrap(), seven);
        assert!(is_gone(&two.value(&mut room, "c").unwrap_err()));
        assert!(is_gone(&mine.open(r"\three").err().unwrap()));
        assert!(Key::open(r"HKCU\Software").is_err());
    }

    #[test]
    fn what_is_long_is_read_and_what_is_too_long_only_measured() {
        let mut room = Room::default();
        let long = |len: usize, room: &mut Room| {
            room.read(|_, data, size| {
                // SAFETY: as Windows does it: never more than there is room.
                unsafe {
                    let has = *size as usize;
                    *size = u32::try_from(len).unwrap();
                    if data.is_null() {
                        return ERROR_SUCCESS;
                    }
                    if has < len {
                        return ERROR_MORE_DATA;
                    }
                    data.write_bytes(7, len);
                }
                ERROR_SUCCESS
            })
        };
        for len in [0, 1, KEEP_DATA, KEEP_DATA + 1, MAX_DATA] {
            assert_eq!(long(len, &mut room).unwrap(), len);
            let data = room.data(3, len);
            assert!(data.bytes.len() == len && data.bytes.iter().all(|b| *b == 7));
        }
        assert_eq!(long(MAX_DATA + 1, &mut room).unwrap(), MAX_DATA + 1);
        assert!(room.data.len() <= 2 * MAX_DATA);
        let data = room.data(3, MAX_DATA * 3);
        assert_eq!((data.bytes, data.size), (&[][..], MAX_DATA * 3));
    }

    struct Call(Mutex<Sender<()>>);
    impl Wake for Call {
        fn wake(self: Arc<Self>) {
            let _ = self.0.lock().unwrap().send(());
        }
    }

    fn next(bell: &mut Bell, waker: &Waker, called: &Receiver<()>) -> Option<usize> {
        loop {
            let mut rung = pin!(bell.rung());
            match rung.as_mut().poll(&mut Context::from_waker(waker)) {
                Poll::Ready(i) => return Some(i.unwrap()),
                Poll::Pending => {}
            }
            called.recv_timeout(Duration::from_millis(400)).ok()?;
        }
    }

    #[test]
    fn a_bell_rings_for_what_its_keys_are_and_not_when_they_are_changed() {
        let mine = Mine::new("ring");
        mine.reg("add", r"\keys\in", &[]);
        mine.reg("add", r"\tree\in", &[]);
        let (call, called) = channel();
        let waker = Arc::new(Call(Mutex::new(call))).into();
        let mut bell = Bell::new(2).unwrap();
        let listen = |bell: &mut Bell| {
            let keys = vec![(mine.open(r"\keys").unwrap(), Heard::Keys)];
            bell.listen(0, keys).unwrap();
            let tree = vec![(mine.open(r"\tree").unwrap(), Heard::Tree)];
            bell.listen(1, tree).unwrap();
        };
        // To listen anew does not ring, however often.
        for _ in 0..20 {
            listen(&mut bell);
        }
        assert_eq!(next(&mut bell, &waker, &called), None);
        mine.reg("add", r"\tree\in", &["/v", "x", "/d", "1"]);
        assert_eq!(next(&mut bell, &waker, &called), Some(1));
        assert_eq!(next(&mut bell, &waker, &called), None);
        // Nobody asked what is in a value there, or further below.
        mine.reg("add", r"\keys", &["/v", "x", "/d", "1"]);
        mine.reg("add", r"\keys\in\deep", &[]);
        assert_eq!(next(&mut bell, &waker, &called), None);
        mine.reg("add", r"\keys\new", &[]);
        assert_eq!(next(&mut bell, &waker, &called), Some(0));
        // It said so once, and does not again until it is asked.
        mine.reg("add", r"\keys\more", &[]);
        assert_eq!(next(&mut bell, &waker, &called), None);
        listen(&mut bell);
        mine.reg("delete", r"\keys\more", &[]);
        assert_eq!(next(&mut bell, &waker, &called), Some(0));
        assert!(bell.listen(2, Vec::new()).is_err());
        assert!(Bell::new(MAX_GROUPS + 1).is_err());
    }

    #[test]
    fn a_bell_leaves_nothing_behind() {
        let mine = Mine::new("drop");
        let mut bell = Bell::new(1).unwrap();
        bell.listen(0, vec![(mine.open("").unwrap(), Heard::Values)])
            .unwrap();
        let shared = Arc::downgrade(&bell.shared);
        drop(bell);
        for _ in 0..500 {
            if shared.strong_count() > 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(shared.strong_count(), 0, "the thread is still there");
    }
}
