// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Follows one log file as `tail -F` does, in a fixed buffer.
//!
//! Lines are handed out as slices of one buffer that is reused for the
//! life of the file, so reading allocates nothing. A line longer than the
//! buffer is handed out cut, once, and the rest of it is skipped up to its
//! newline: a writer cannot make the agent hold an unbounded line.
//!
//! Rotation by rename (logrotate's default) is followed: what is left of the
//! old file is read to its end before the new one is opened. Truncation in
//! place (`copytruncate`) starts the file again from its beginning.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::os::{self, Seen};

/// Where to begin a file the agent has no saved position for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// At its end: only lines written from now on, so a new agent does not
    /// ship years of history at once.
    End,
    /// At its beginning.
    Beginning,
}

/// A file's identity and how far into it the agent has read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    /// The device the file is on. With the inode, it tells the file apart
    /// from another one at the same path after a rotation.
    pub dev: u64,
    /// The file's inode on that device.
    pub ino: u64,
    /// Bytes from the start of the file to the first byte not yet handed out.
    pub offset: u64,
}

/// Bytes read from a file per poll at most, so one busy file cannot keep
/// the agent from the others.
const MAX_READ_PER_POLL: usize = 1024 * 1024;

/// Names looked through for a file that was rotated away, at most.
const MAX_SEARCHED: usize = 10_000;

/// What to do at the end of a file.
enum Next {
    /// There is another file, or this one starts again.
    Read,
    /// Nothing until it changes.
    Wait,
    /// Come back when there is room for its last line.
    NoRoom,
}

/// Follows one path.
pub struct Tail {
    path: PathBuf,
    file: Option<File>,
    pos: Position,
    start: Start,
    /// A saved position to resume from, used once, if it names this file.
    resume: Option<Position>,
    buf: Box<[u8]>,
    /// Bytes read but not yet handed out are `buf[head..tail]`.
    head: usize,
    tail: usize,
    /// Inside a line that was too long: skipping to its newline.
    skipping: bool,
}

impl Tail {
    /// Follows `path` with lines of at most `max_line` bytes.
    pub fn new(path: &Path, max_line: usize, start: Start, resume: Option<Position>) -> Tail {
        Tail {
            path: path.to_path_buf(),
            file: None,
            pos: Position::default(),
            start,
            resume,
            buf: vec![0; max_line.max(64)].into_boxed_slice(),
            head: 0,
            tail: 0,
            skipping: false,
        }
    }

    /// The path followed.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where the next line not yet handed out begins.
    pub fn position(&self) -> Position {
        let pending = (self.tail - self.head) as u64;
        Position {
            offset: self.pos.offset.saturating_sub(pending),
            ..self.pos
        }
    }

    /// Hands each complete new line to `emit`, with whether it was cut,
    /// until the file has nothing more or `emit` returns false (no room:
    /// the line is kept and handed out again next time). A missing file is
    /// not an error: it is waited for. Returns whether there is more to read
    /// for which there was no room, or no time on this turn.
    ///
    /// # Errors
    /// If the file exists and cannot be read.
    pub fn poll(&mut self, mut emit: impl FnMut(&[u8], bool) -> bool) -> io::Result<bool> {
        if self.file.is_none() && !self.open()? {
            // Not there yet: when it appears it is a new file, so all of it
            // is new.
            self.start = Start::Beginning;
            return Ok(false);
        }
        let mut budget = MAX_READ_PER_POLL;
        loop {
            if !self.drain(&mut emit) || budget == 0 {
                return Ok(true);
            }
            let n = self.fill()?;
            budget = budget.saturating_sub(n);
            if n == 0 {
                // At the end of what is there: has the file been replaced?
                match self.switch_if_rotated(&mut emit)? {
                    Next::Read => continue,
                    Next::Wait => return Ok(false),
                    Next::NoRoom => return Ok(true),
                }
            }
        }
    }

    /// Whether the file that is open is longer than what was read of it, or
    /// was emptied. Costs one system call, and does not say whether another
    /// one has taken its place.
    pub fn changed(&self) -> bool {
        let seen = self.file.as_ref().map(os::seen);
        seen.is_some_and(|s| s.is_ok_and(|s| s.len != self.pos.offset))
    }

    /// Opens the path. Returns false if it does not exist yet.
    fn open(&mut self) -> io::Result<bool> {
        let mut file = match os::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let mut seen = os::seen(&file)?;
        let resume = self.resume.take();
        // The file was rotated while the agent was stopped: first what it
        // had not read of the old one, if that is still in the folder.
        if let Some(p) = resume.filter(|p| !is(&seen, p))
            && let Some(old) = self.moved(&p)
        {
            seen = os::seen(&old)?;
            file = old;
        }
        let Seen { dev, ino, len } = seen;
        let offset = match resume {
            Some(p) if is(&seen, &p) && p.offset <= len => p.offset,
            // Another file, or one that was emptied: all of it is new.
            Some(_) => 0,
            None => match self.start {
                Start::End => len,
                Start::Beginning => 0,
            },
        };
        file.seek(SeekFrom::Start(offset))?;
        self.file = Some(file);
        self.pos = Position { dev, ino, offset };
        // Later files at this path are new, so read from their start.
        self.start = Start::Beginning;
        self.head = 0;
        self.tail = 0;
        self.skipping = false;
        Ok(true)
    }

    /// The file `p` is a position in, under another name in the same folder.
    fn moved(&self, p: &Position) -> Option<File> {
        os::find(self.path.parent()?, p.dev, p.ino, MAX_SEARCHED)
    }

    /// Reads more into the buffer. Returns the bytes read.
    fn fill(&mut self) -> io::Result<usize> {
        if self.head > 0 {
            self.buf.copy_within(self.head..self.tail, 0);
            self.tail -= self.head;
            self.head = 0;
        }
        let Some(file) = self.file.as_mut() else {
            return Ok(0);
        };
        let Some(space) = self.buf.get_mut(self.tail..) else {
            return Ok(0);
        };
        if space.is_empty() {
            return Ok(0);
        }
        let n = file.read(space)?;
        self.tail += n;
        self.pos.offset += n as u64;
        Ok(n)
    }

    /// Hands out complete lines. Returns false if `emit` had no room.
    fn drain(&mut self, emit: &mut impl FnMut(&[u8], bool) -> bool) -> bool {
        loop {
            let pending = self.buf.get(self.head..self.tail).unwrap_or_default();
            match pending.iter().position(|&b| b == b'\n') {
                Some(nl) => {
                    let line = pending.get(..nl).unwrap_or_default();
                    if self.skipping {
                        self.skipping = false;
                    } else if !emit(trim_cr(line), false) {
                        return false;
                    }
                    self.head += nl + 1;
                }
                None if pending.len() == self.buf.len() => {
                    // A full buffer with no newline: hand it out cut, once,
                    // then skip the rest of the line.
                    if !self.skipping && !emit(pending, true) {
                        return false;
                    }
                    self.skipping = true;
                    self.head = self.tail;
                }
                None => return true,
            }
        }
    }

    /// Switches to the file now at the path if it is another one, or starts
    /// again if this one was truncated.
    fn switch_if_rotated(
        &mut self,
        emit: &mut impl FnMut(&[u8], bool) -> bool,
    ) -> io::Result<Next> {
        let seen = match os::seen_at(&self.path) {
            Ok(s) => s,
            // Renamed away and not yet recreated: keep the old one open.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Next::Wait),
            Err(e) => return Err(e),
        };
        if !is(&seen, &self.pos) {
            // The old file has been read to its end; a partial last line in
            // it is handed out, since nothing will finish it now.
            let rest = self.buf.get(self.head..self.tail).unwrap_or_default();
            if !rest.is_empty() && !self.skipping && !emit(trim_cr(rest), false) {
                return Ok(Next::NoRoom);
            }
            self.file = None;
            return Ok(if self.open()? { Next::Read } else { Next::Wait });
        }
        if seen.len < self.pos.offset {
            if let Some(f) = self.file.as_mut() {
                f.seek(SeekFrom::Start(0))?;
            }
            self.pos.offset = 0;
            self.head = 0;
            self.tail = 0;
            self.skipping = false;
            return Ok(Next::Read);
        }
        Ok(Next::Wait)
    }
}

/// Whether `p` is a position in the file that was seen.
fn is(seen: &Seen, p: &Position) -> bool {
    (seen.dev, seen.ino) == (p.dev, p.ino)
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let p =
                std::env::temp_dir().join(format!("wardeon-tail-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            let _ = std::fs::create_dir_all(&p);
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
        if let Ok(mut f) = f {
            let _ = f.write_all(s.as_bytes());
        }
    }

    fn lines(t: &mut Tail) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        let _ = t.poll(|l, cut| {
            out.push((String::from_utf8_lossy(l).into_owned(), cut));
            true
        });
        out
    }

    fn plain(v: &[&str]) -> Vec<(String, bool)> {
        v.iter().map(|s| ((*s).to_owned(), false)).collect()
    }

    #[test]
    fn a_new_agent_starts_at_the_end_and_follows_new_lines() {
        let d = Dir::new("end");
        let p = d.0.join("auth.log");
        append(&p, "old 1\nold 2\n");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        assert!(lines(&mut t).is_empty());
        append(&p, "new 1\nnew 2\r\npartial");
        assert_eq!(lines(&mut t), plain(&["new 1", "new 2"]));
        append(&p, " line\n");
        assert_eq!(lines(&mut t), plain(&["partial line"]));
    }

    #[test]
    fn a_file_says_whether_there_is_more_to_read_without_reading_it() {
        let d = Dir::new("more");
        let p = d.0.join("app.log");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        assert!(lines(&mut t).is_empty());
        assert!(!t.changed(), "there is none");
        append(&p, "1\n");
        assert_eq!(lines(&mut t), plain(&["1"]));
        assert!(!t.changed());
        append(&p, "2");
        assert!(t.changed());
        assert!(lines(&mut t).is_empty());
        assert!(!t.changed(), "all of it was read");
        let _ = std::fs::write(&p, "");
        assert!(t.changed());
    }

    #[test]
    fn a_file_that_appears_later_is_read_from_its_start() {
        let d = Dir::new("later");
        let p = d.0.join("app.log");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        assert!(lines(&mut t).is_empty());
        append(&p, "first\n");
        assert_eq!(lines(&mut t), plain(&["first"]));
        append(&p, "second\n");
        assert_eq!(lines(&mut t), plain(&["second"]));
    }

    #[test]
    fn rotation_by_rename_reads_the_old_file_to_its_end_then_the_new_one() {
        let d = Dir::new("rotate");
        let p = d.0.join("syslog");
        append(&p, "");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        let _ = lines(&mut t);
        append(&p, "a\n");
        let _ = std::fs::rename(&p, d.0.join("syslog.1"));
        append(&d.0.join("syslog.1"), "b\nunfinished");
        append(&p, "c\n");
        assert_eq!(lines(&mut t), plain(&["a", "b", "unfinished", "c"]));
    }

    #[test]
    fn truncation_in_place_starts_again_from_the_beginning() {
        let d = Dir::new("trunc");
        let p = d.0.join("app.log");
        append(&p, "");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        append(&p, "one\ntwo\n");
        let _ = lines(&mut t);
        let _ = std::fs::write(&p, "");
        let _ = lines(&mut t);
        append(&p, "x\n");
        assert_eq!(lines(&mut t), plain(&["x"]));
    }

    #[test]
    fn an_overlong_line_is_cut_once_and_the_rest_skipped() {
        let d = Dir::new("long");
        let p = d.0.join("app.log");
        append(&p, "");
        let mut t = Tail::new(&p, 64, Start::End, None);
        let _ = lines(&mut t);
        append(&p, &format!("{}\nafter\n", "z".repeat(1000)));
        let got = lines(&mut t);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got.first(), Some(&("z".repeat(64), true)));
        assert_eq!(got.get(1), Some(&("after".to_owned(), false)));
    }

    #[test]
    fn a_full_sink_keeps_the_line_for_next_time() {
        let d = Dir::new("full");
        let p = d.0.join("app.log");
        append(&p, "");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        let _ = lines(&mut t);
        append(&p, "1\n2\n3\n");
        let mut got = Vec::new();
        let more = t.poll(|l, _| {
            if got.len() == 1 {
                return false;
            }
            got.push(l.to_vec());
            true
        });
        assert!(more.is_ok_and(|more| more), "2 and 3 are left");
        assert_eq!(got, vec![b"1".to_vec()]);
        assert_eq!(lines(&mut t), plain(&["2", "3"]));
    }

    #[test]
    fn a_saved_position_resumes_without_rereading_or_missing() {
        let d = Dir::new("resume");
        let p = d.0.join("app.log");
        append(&p, "");
        let mut t = Tail::new(&p, 1024, Start::End, None);
        let _ = lines(&mut t);
        append(&p, "1\n2\n");
        let mut first = true;
        let _ = t.poll(|_, _| std::mem::replace(&mut first, false));
        let saved = t.position();
        append(&p, "3\n");
        let mut again = Tail::new(&p, 1024, Start::End, Some(saved));
        assert_eq!(lines(&mut again), plain(&["2", "3"]));
    }

    #[test]
    fn a_file_rotated_while_the_agent_was_stopped_is_finished_first() {
        let d = Dir::new("resume-rotated");
        let p = d.0.join("app.log");
        append(&p, "1\n");
        let mut t = Tail::new(&p, 1024, Start::Beginning, None);
        assert_eq!(lines(&mut t), plain(&["1"]));
        let saved = t.position();
        append(&p, "2\n");
        let _ = std::fs::rename(&p, d.0.join("app.log.1"));
        append(&p, "3\n");
        let mut again = Tail::new(&p, 1024, Start::End, Some(saved));
        assert_eq!(lines(&mut again), plain(&["2", "3"]));
        append(&p, "4\n");
        assert_eq!(lines(&mut again), plain(&["4"]));
        drop((t, again));
        // Gone altogether: there is only the new one to read.
        let _ = std::fs::remove_file(d.0.join("app.log.1"));
        let mut again = Tail::new(&p, 1024, Start::End, Some(saved));
        assert_eq!(lines(&mut again), plain(&["3", "4"]));
    }
}
