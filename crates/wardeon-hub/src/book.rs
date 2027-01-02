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
