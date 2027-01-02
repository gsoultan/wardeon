// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Small files of settings that people change in the console.
//!
//! Such a file begins with a line that says what it is. Then come blocks,
//! each of a line with a word and a number, and lines of a key and its value.
//! What this version cannot read of it is kept as it is, so that going back
//! to an earlier version and on again loses nothing.

use std::io;
use std::path::Path;

pub const MAX_FILE_BYTES: usize = 4 << 20;
const MAX_NAME_CHARS: usize = 100;

/// The lines of one thing in such a file.
pub struct Block<'a> {
    /// Its number, if it has one.
    pub id: Option<u64>,
    /// What follows the first line, as keys and values.
    pub lines: Vec<(&'a str, &'a str)>,
    /// All of it.
    pub raw: String,
}

impl<'a> Block<'a> {
    /// The value of the first line with this key.
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.lines.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }
}

/// What `parse` makes of the file `name` in `dir`, which begins with `head`.
/// No file is as good as an empty one.
///
/// # Errors
/// If it is there and cannot be read or is something else.
pub fn open<T: Default>(
    dir: &Path,
    name: &str,
    head: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> io::Result<T> {
    use std::io::Read as _;
    let path = dir.join(name);
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let mut text = String::new();
    match std::fs::File::open(&path) {
        Ok(f) => f
            .take(MAX_FILE_BYTES as u64)
            .read_to_string(&mut text)
            .map_err(named)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(named(e)),
    };
    parse(&text).ok_or_else(|| {
        let why = format!("does not begin with {head:?}");
        named(io::Error::new(io::ErrorKind::InvalidData, why))
    })
}

/// The blocks in `text`, each of which begins with `word`; `None` if it does
/// not begin with `head`.
pub fn blocks<'a>(text: &'a str, head: &str, word: &str) -> Option<Vec<Block<'a>>> {
    let mut lines = text.lines().peekable();
    lines.next().filter(|l| *l == head)?;
    let mut all = Vec::new();
    while let Some(first) = lines.next() {
        let mut block = Block {
            id: number(first, word).and_then(|n| n.parse().ok()),
            lines: Vec::new(),
            raw: format!("{first}\n"),
        };
        while let Some(l) = lines.next_if(|l| number(l, word).is_none()) {
            block.raw.push_str(l);
            block.raw.push('\n');
            block.lines.push(l.split_once(' ').unwrap_or((l, "")));
        }
        all.push(block);
    }
    Some(all)
}

/// What comes after `word` if `line` begins a block.
fn number<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    line.strip_prefix(word)?.strip_prefix(' ')
}

/// `text` without line breaks, which [`lines`] puts back.
pub fn one_line(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// What [`one_line`] was made of.
pub fn lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\\' => match chars.next() {
                Some('n') => '\n',
                Some('r') => '\r',
                Some(c) => c,
                None => '\\',
            },
            c => c,
        });
    }
    out
}

/// What a file says. What this version cannot read is written back as it is.
#[derive(Clone)]
pub struct Book<T> {
    pub all: Vec<T>,
    pub unread: Vec<String>,
}

impl<T> Default for Book<T> {
    fn default() -> Book<T> {
        Book {
            all: Vec::new(),
            unread: Vec::new(),
        }
    }
}

impl<T> Book<T> {
    /// The things in `text`, each of which begins with `word` and is what
    /// `read` makes of it; `None` if it does not begin with `head`.
    pub fn parse(
        text: &str,
        head: &str,
        word: &str,
        read: impl Fn(&Block<'_>) -> Option<T>,
    ) -> Option<Book<T>> {
        let mut book = Book::default();
        for block in blocks(text, head, word)? {
            match read(&block) {
                Some(x) => book.all.push(x),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    /// What to write to the file.
    ///
    /// # Errors
    /// If it is too much, in words for whoever asked.
    pub fn text(&self, head: &str, write: impl Fn(&T, &mut String)) -> Result<String, String> {
        let mut s = format!("{head}\n");
        self.all.iter().for_each(|x| write(x, &mut s));
        s.extend(self.unread.iter().map(String::as_str));
        if s.len() > MAX_FILE_BYTES {
            return Err("all of them together are too large; remove some first".to_owned());
        }
        Ok(s)
    }
}

/// A number no other of `all` has.
pub fn new_id(all: impl Iterator<Item = u64>, now: i64) -> u64 {
    let last = all.max().unwrap_or(0);
    u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1)
}

/// Whether a change that began with what was there at `seen` may be made to
/// what is there since `last`.
///
/// # Errors
/// If not, in words for whoever asked.
pub fn still(seen: i64, last: i64, by: &str) -> Result<(), String> {
    if seen == last {
        return Ok(());
    }
    Err(format!(
        "{by} changed it while you did; load it again, then make your change"
    ))
}

/// A name or a title, without spaces around it.
///
/// # Errors
/// If it is none, in words for whoever asked.
pub fn name(given: &str, of: &str) -> Result<String, String> {
    let name = given.trim();
    let ok =
        (1..=MAX_NAME_CHARS).contains(&name.chars().count()) && !name.chars().any(char::is_control);
    ok.then(|| name.to_owned())
        .ok_or_else(|| format!("{of} has a name of 1 to {MAX_NAME_CHARS} characters"))
}
