// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The event logs of Windows, read as they are written.
//!
//! Windows sets a signal when a log has something new, so nobody looks again
//! and again. Its service picks out what was asked for (a query), so an event
//! nobody wants never leaves it.

use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_QUERY_RESULT_STALE,
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND, HANDLE, WAIT_FAILED,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_QUERY_FLAGS, EVT_RENDER_FLAGS, EvtClose, EvtCreateBookmark, EvtNext, EvtQuery,
    EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender,
    EvtRenderBookmark, EvtRenderEventXml, EvtSeek, EvtSeekRelativeToBookmark, EvtSeekStrict,
    EvtSubscribe, EvtSubscribeStartAfterBookmark, EvtSubscribeStartAtOldestRecord,
    EvtSubscribeToFutureEvents, EvtUpdateBookmark,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

use crate::wide::wide;
use crate::{Owned, check};

/// Most events asked for at once. Windows has to have room for all of them.
const AT_ONCE: usize = 16;
/// The most of one event that is read, in UTF-16. An event is at most 64 KiB
/// before it becomes XML.
const MAX_EVENT: usize = 1024 * 1024;
/// How long the service of the event log may take for an answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// Most logs that can be waited for: what Windows waits for at once.
pub const MAX_LOGS: usize = 64;

/// Something of the event log's service that is closed when it is dropped.
struct Evt(EVT_HANDLE);

impl Evt {
    fn new(handle: EVT_HANDLE) -> io::Result<Evt> {
        if handle == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Evt(handle))
        }
    }
}

impl Drop for Evt {
    fn drop(&mut self) {
        // SAFETY: it is open and ours, and nobody uses it after this.
        unsafe { EvtClose(self.0) };
    }
}

/// Where to begin in a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From {
    /// With what is written from now on.
    Now,
    /// With the oldest there is.
    Oldest,
    /// After the event with this number.
    After(u64),
}

/// A log that is followed.
pub struct Log {
    is: Evt,
    /// Set by Windows when there is something new.
    signal: Owned,
    /// What was given and not read yet, the last one first.
    waiting: Vec<Evt>,
    /// The one that was read last.
    now: Option<Evt>,
    bookmark: Evt,
    text: Text,
}

/// Room for what Windows writes.
#[derive(Default)]
struct Text {
    wide: Vec<u16>,
    text: String,
}

impl Log {
    /// Follows what `query` asks for, a list of queries in XML.
    ///
    /// # Errors
    /// If there is no such log, or it is not for this user to read.
    pub fn open(name: &str, query: &str, from: From) -> io::Result<Log> {
        // Kept set until it is unset here, so that nothing is missed that is
        // written while the log is being read.
        // SAFETY: a call that needs nothing.
        let signal = unsafe { CreateEventW(null(), 1, 1, null()) };
        if signal.is_null() {
            return Err(io::Error::last_os_error());
        }
        let signal = Owned(signal);
        let query = wide(query)?;
        let bookmark = bookmark(name, if let From::After(n) = from { n } else { 0 })?;
        let (flags, after) = match from {
            From::Now => (EvtSubscribeToFutureEvents, 0),
            From::Oldest => (EvtSubscribeStartAtOldestRecord, 0),
            From::After(_) => (EvtSubscribeStartAfterBookmark, bookmark.0),
        };
        // SAFETY: the query has a 0 at its end, and the signal is there for
        // longer than what is opened here: see the order in `Log`.
        let is = Evt::new(unsafe {
            EvtSubscribe(
                0,
                signal.0,
                null(),
                query.as_ptr(),
                after,
                null(),
                None,
                flags,
            )
        })?;
        Ok(Log {
            is,
            signal,
            waiting: Vec::with_capacity(AT_ONCE),
            now: None,
            bookmark,
            text: Text::default(),
        })
    }

    /// The next event, in XML. `None` if there is none for now: [`wait`] says
    /// when to ask again. One that Windows cannot write in XML is an error of
    /// the kind `InvalidData`, and the one after it can be read.
    ///
    /// # Errors
    /// If the log cannot be read any more. It has to be opened again.
    pub fn next_event(&mut self) -> io::Result<Option<&str>> {
        if self.waiting.is_empty() && !self.fetch()? {
            self.now = None;
            return Ok(None);
        }
        let event = self.now.insert(match self.waiting.pop() {
            Some(e) => e,
            None => return Ok(None),
        });
        let bad = |e| io::Error::new(io::ErrorKind::InvalidData, e);
        self.text
            .of(event, EvtRenderEventXml)
            .map_err(bad)
            .map(Some)
    }

    /// Asks for more. Says whether there is any.
    fn fetch(&mut self) -> io::Result<bool> {
        // Before it is asked: what comes after the answer sets it again.
        // SAFETY: the signal is open.
        check(unsafe { ResetEvent(self.signal.0) })?;
        let mut given: [EVT_HANDLE; AT_ONCE] = [0; AT_ONCE];
        let mut number = 0;
        // SAFETY: there is room for as many as are asked for.
        let more = check(unsafe {
            EvtNext(
                self.is.0,
                u32::try_from(AT_ONCE).unwrap_or(1),
                given.as_mut_ptr(),
                millis(PATIENCE),
                0,
                &raw mut number,
            )
        });
        let number = usize::try_from(number).unwrap_or(0);
        match more {
            Ok(()) => {
                let given = given.into_iter().take(number).filter(|e| *e != 0);
                self.waiting.extend(given.map(Evt));
                self.waiting.reverse();
                Ok(!self.waiting.is_empty())
            }
            Err(e) if is(&e, ERROR_NO_MORE_ITEMS) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The number in this log of the event that was read last. An event that
    /// another host sent here has the number it has there in it.
    ///
    /// # Errors
    /// If there is none, or Windows does not say.
    pub fn record(&mut self) -> io::Result<u64> {
        let event = self.now.as_ref().ok_or(io::ErrorKind::NotFound)?;
        self.text.record(&self.bookmark, event)
    }

    /// Whether Windows has said that there is something new since it was read
    /// to its end.
    #[must_use]
    pub fn has_news(&self) -> bool {
        // SAFETY: the signal is open.
        unsafe { WaitForSingleObject(self.signal.0, 0) == WAIT_OBJECT_0 }
    }
}

impl Text {
    /// The number of `event` in its log. `bookmark` is of that log.
    fn record(&mut self, bookmark: &Evt, event: &Evt) -> io::Result<u64> {
        // SAFETY: both are open.
        check(unsafe { EvtUpdateBookmark(bookmark.0, event.0) })?;
        let text = self.of(bookmark, EvtRenderBookmark)?;
        let number = text.split_once("RecordId=").and_then(|(_, rest)| {
            let rest = rest.trim_start_matches(['\'', '"']);
            rest.split(|c: char| !c.is_ascii_digit()).next()
        });
        let number = number.and_then(|n| n.parse().ok());
        number.ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// What Windows writes of `it`.
    fn of(&mut self, it: &Evt, how: EVT_RENDER_FLAGS) -> io::Result<&str> {
        if self.wide.is_empty() {
            self.wide.resize(4096, 0);
        }
        let bytes = loop {
            let room = u32::try_from(size_of_val(self.wide.as_slice())).unwrap_or(u32::MAX);
            let (mut bytes, mut parts) = (0, 0);
            // SAFETY: there are `room` bytes at the address.
            let done = check(unsafe {
                EvtRender(
                    0,
                    it.0,
                    how,
                    room,
                    self.wide.as_mut_ptr().cast(),
                    &raw mut bytes,
                    &raw mut parts,
                )
            });
            let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
            match done {
                Ok(()) => break bytes,
                Err(e) if is(&e, ERROR_INSUFFICIENT_BUFFER) => {
                    let units = bytes.div_ceil(2);
                    if units <= self.wide.len() || units > MAX_EVENT {
                        return Err(e);
                    }
                    self.wide.resize(units.next_power_of_two(), 0);
                }
                Err(e) => return Err(e),
            }
        };
        let written = self.wide.get(..bytes / 2).unwrap_or(&self.wide);
        let written = written.split(|u| *u == 0).next().unwrap_or_default();
        self.text.clear();
        for c in char::decode_utf16(written.iter().copied()) {
            self.text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
        Ok(&self.text)
    }
}

/// The place after the event `number` in the log `name`, as Windows writes it.
fn bookmark(name: &str, number: u64) -> io::Result<Evt> {
    let mut text = String::from("<BookmarkList><Bookmark Channel=\"");
    for c in name.chars() {
        match c {
            '&' => text.push_str("&amp;"),
            '<' => text.push_str("&lt;"),
            '"' => text.push_str("&quot;"),
            c => text.push(c),
        }
    }
    let _ = write!(
        text,
        "\" RecordId=\"{number}\" IsCurrent=\"true\"/></BookmarkList>"
    );
    let text = wide(text)?;
    // SAFETY: the text has a 0 at its end.
    Evt::new(unsafe { EvtCreateBookmark(text.as_ptr()) })
}

/// The event `number` of the log `name`, in XML. `None` if there is none with
/// that number any more.
///
/// # Errors
/// If the log is not there or not for this user to read.
pub fn event(name: &str, number: u64) -> io::Result<Option<String>> {
    let (query, at) = (
        all_of(name, EvtQueryForwardDirection)?,
        bookmark(name, number)?,
    );
    let flags = EvtSeekRelativeToBookmark | EvtSeekStrict;
    // SAFETY: both are open.
    match check(unsafe { EvtSeek(query.0, 0, at.0, 0, flags) }) {
        Err(e) if is(&e, ERROR_NOT_FOUND) => return Ok(None),
        sought => sought?,
    }
    let Some(event) = first(&query)? else {
        return Ok(None);
    };
    let mut text = Text::default();
    text.of(&event, EvtRenderEventXml)?;
    Ok(Some(text.text))
}

/// The newest event of the log `name`, in XML, and its number there. `None`
/// if there is none.
///
/// # Errors
/// If the log is not there or not for this user to read.
pub fn newest(name: &str) -> io::Result<Option<(String, u64)>> {
    let Some(event) = first(&all_of(name, EvtQueryReverseDirection)?)? else {
        return Ok(None);
    };
    let (mut text, mut place) = (Text::default(), Text::default());
    text.of(&event, EvtRenderEventXml)?;
    let number = place.record(&bookmark(name, 0)?, &event)?;
    Ok(Some((text.text, number)))
}

/// All that is in the log `name`.
fn all_of(name: &str, direction: EVT_QUERY_FLAGS) -> io::Result<Evt> {
    let (path, all) = (wide(name)?, wide("*")?);
    let flags = EvtQueryChannelPath | direction;
    // SAFETY: both texts have a 0 at their end.
    Evt::new(unsafe { EvtQuery(0, path.as_ptr(), all.as_ptr(), flags) })
}

/// The next one of what was asked for.
fn first(query: &Evt) -> io::Result<Option<Evt>> {
    let (mut event, mut given) = (0, 0);
    // SAFETY: there is room for the one that is asked for.
    let next = check(unsafe {
        EvtNext(
            query.0,
            1,
            &raw mut event,
            millis(PATIENCE),
            0,
            &raw mut given,
        )
    });
    match next {
        Err(e) if is(&e, ERROR_NO_MORE_ITEMS) => return Ok(None),
        given => given?,
    }
    Evt::new(event).map(Some)
}

/// Waits until one of `logs` has something new, for `patience` at most. With
/// none, that is how long it waits.
///
/// # Errors
/// If Windows refuses.
pub fn wait<'a>(logs: impl Iterator<Item = &'a Log>, patience: Duration) -> io::Result<()> {
    let mut signals: [HANDLE; MAX_LOGS] = [null_mut(); MAX_LOGS];
    let mut number = 0u32;
    for (to, log) in signals.iter_mut().zip(logs) {
        *to = log.signal.0;
        number += 1;
    }
    if number == 0 {
        std::thread::sleep(patience);
        return Ok(());
    }
    // SAFETY: the first `number` of these are open, for as long as the logs
    // are borrowed.
    let woken = unsafe { WaitForMultipleObjects(number, signals.as_ptr(), 0, millis(patience)) };
    if woken == WAIT_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether `e` says that there is no such log on this host.
#[must_use]
pub fn is_missing(e: &io::Error) -> bool {
    is(e, ERROR_EVT_CHANNEL_NOT_FOUND)
}

/// Whether `e` says that the log was cleared, or what was to be read next is
/// not there any more. It can be opened again.
#[must_use]
pub fn is_cut_short(e: &io::Error) -> bool {
    is(e, ERROR_EVT_QUERY_RESULT_STALE)
}

/// Whether `e` says that this user may not read the log.
#[must_use]
pub fn is_forbidden(e: &io::Error) -> bool {
    is(e, ERROR_ACCESS_DENIED)
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error().and_then(|c| u32::try_from(c).ok()) == Some(code)
}

fn millis(time: Duration) -> u32 {
    // One less than what stands for no end at all.
    u32::try_from(time.as_millis()).map_or(u32::MAX - 1, |m| m.min(u32::MAX - 1))
}

/// Whether this is Wine, which has these functions and none that works.
#[must_use]
pub fn is_wine() -> bool {
    Path::new(r"C:\windows\system32\winecfg.exe").exists()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::process::Command;
    use std::time::Instant;

    use super::*;

    const ALL: &str = "<QueryList><Query Id=\"0\" Path=\"Application\">\
                       <Select Path=\"Application\">*</Select></Query></QueryList>";

    /// Writes to the log that every program may write to.
    fn write(text: &str) {
        let made = Command::new("eventcreate")
            .args([
                "/L",
                "APPLICATION",
                "/SO",
                "wardeon-test",
                "/T",
                "INFORMATION",
            ])
            .args(["/ID", "77", "/D", text])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    /// The first event with `text` in it, waited for.
    fn find(log: &mut Log, text: &str) -> (String, u64) {
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < Duration::from_secs(60), "no {text}");
            while let Some(xml) = log.next_event().unwrap() {
                if xml.contains(text) {
                    let xml = xml.to_owned();
                    return (xml, log.record().unwrap());
                }
            }
            wait([&*log].into_iter(), Duration::from_secs(1)).unwrap();
        }
    }

    #[test]
    fn a_log_is_followed_and_begun_again_where_it_was_left() {
        if is_wine() {
            return;
        }
        let id = std::process::id();
        let mut log = Log::open("Application", ALL, From::Now).unwrap();
        write(&format!("one <&> {id}"));
        let (xml, one) = find(&mut log, &format!("one &lt;&amp;&gt; {id}"));
        assert!(xml.contains(&format!("<EventRecordID>{one}</EventRecordID>")));
        assert_eq!(event("Application", one).unwrap().unwrap(), xml);
        assert!(newest("Application").unwrap().unwrap().1 >= one);
        assert_eq!(event("Application", u64::MAX / 4).unwrap(), None);
        drop(log);
        write(&format!("two {id}"));
        let mut log = Log::open("Application", ALL, From::After(one)).unwrap();
        while let Some(xml) = log.next_event().unwrap() {
            assert!(!xml.contains("one &lt;"), "it was read already");
            if xml.contains(&format!("two {id}")) {
                break;
            }
        }
        assert!(log.record().unwrap() > one);
        // Nothing is written now, and this returns.
        wait([&log].into_iter(), Duration::from_millis(50)).unwrap();
    }

    #[test]
    fn a_log_that_is_not_there_is_known_as_that() {
        if is_wine() {
            return;
        }
        let query = ALL.replace("Application", "Contoso-None/Operational");
        let e = Log::open("Contoso-None/Operational", &query, From::Now);
        let e = e.err().unwrap();
        assert!(is_missing(&e), "{e:?}");
    }
}
