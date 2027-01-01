// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What was in the registry when it was last looked at, on disk.
//!
//! A text file that is written whole each time and put in the place of the one
//! before. There is little of it and it seldom changes.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;

use super::scope::{Pattern, order};
use super::value::Value;
use crate::os;

/// The first line. Another version starts over.
const HEAD: &str = "wardeon-registry 1";
/// The last one, without which it is not all there.
const END: &str = "end";

/// What is known.
#[derive(Debug, Default)]
pub struct Known {
    /// What was checked when it was made.
    pub paths: Vec<Pattern>,
    /// The people whose keys have been seen.
    pub people: Vec<Person>,
    pub values: Values,
}

/// Somebody who uses this host.
#[derive(Debug)]
pub struct Person {
    /// The number that Windows gave them, which is the name of their key.
    pub id: String,
    /// The last looks that found them signed in, as it began and at its end.
    pub came: u32,
    pub stayed: u32,
    /// Whether one before those has.
    pub is_known: bool,
}

/// A value, and the last look that found it.
#[derive(Debug)]
pub struct Entry {
    pub name: String,
    pub value: Value,
    pub seen: u32,
}

/// The values by the key that they are in. Both are in order, and keep the
/// capitals that they had at first.
#[derive(Debug, Default)]
pub struct Values(Vec<Key>);

#[derive(Debug)]
struct Key {
    path: String,
    entries: Vec<Entry>,
}

impl Values {
    fn find(&self, key: &str) -> Result<usize, usize> {
        self.0.binary_search_by(|k| order(&k.path, key))
    }

    /// The values in `key`.
    pub fn of(&self, key: &str) -> &[Entry] {
        let key = self.find(key).ok().and_then(|i| self.0.get(i));
        key.map_or(&[], |k| &k.entries)
    }

    /// The same, to change what is known of them.
    pub fn of_mut(&mut self, key: &str) -> &mut [Entry] {
        let key = self.find(key).ok().and_then(|i| self.0.get_mut(i));
        key.map_or(&mut [], |k| &mut k.entries)
    }

    /// Puts `value` in place of the one that has that name, which it returns.
    pub fn put(&mut self, key: &str, name: &str, value: Value, seen: u32) -> Option<Value> {
        let at = self.find(key).unwrap_or_else(|at| {
            let (path, entries) = (key.to_owned(), Vec::new());
            self.0.insert(at, Key { path, entries });
            at
        });
        let entries = &mut self.0.get_mut(at)?.entries;
        match find(entries, name) {
            Ok(i) => {
                let entry = entries.get_mut(i)?;
                entry.seen = seen;
                Some(std::mem::replace(&mut entry.value, value))
            }
            Err(i) => {
                let name = name.to_owned();
                entries.insert(i, Entry { name, value, seen });
                None
            }
        }
    }

    /// Forgets each that `stays` does not say so of.
    pub fn retain(&mut self, mut stays: impl FnMut(&str, &Entry) -> bool) {
        self.0.retain_mut(|key| {
            let Key { path, entries } = key;
            entries.retain(|e| stays(path, e));
            !entries.is_empty()
        });
    }

    /// Each with the key that it is in.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Entry)> {
        let keys = self.0.iter();
        keys.flat_map(|k| k.entries.iter().map(|e| (k.path.as_str(), e)))
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.iter().map(|k| k.entries.len()).sum()
    }
}

/// Where the one called `name` is among `entries`, or would be.
pub fn find(entries: &[Entry], name: &str) -> Result<usize, usize> {
    entries.binary_search_by(|e| order(&e.name, name))
}

/// What was saved at `path`. Empty if there is nothing, or not all of it.
///
/// # Errors
/// If it cannot be read.
pub fn load(path: &Path) -> io::Result<Known> {
    let text = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Known::default()),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(Known::default()),
        text => text?,
    };
    Ok(parse(&text).unwrap_or_default())
}

fn parse(text: &str) -> Option<Known> {
    let mut lines = text.lines();
    if lines.next()? != HEAD {
        return None;
    }
    let mut known = Known::default();
    let mut key = None;
    for line in lines {
        let (what, rest) = line.split_once(' ').unwrap_or((line, ""));
        match what {
            "at" => known.paths.push(unescape(rest).parse().ok()?),
            "person" => {
                known.people.push(Person {
                    id: unescape(rest),
                    came: 0,
                    stayed: 0,
                    is_known: true,
                });
            }
            "key" => key = Some(unescape(rest)),
            "value" => {
                let mut parts = rest.splitn(4, ' ');
                let kind = parts.next()?.parse().ok()?;
                let hash = match parts.next()? {
                    "-" => None,
                    hex => Some(unhex(hex)?),
                };
                let (name, text) = (unescape(parts.next()?), unescape(parts.next()?));
                let value = Value { kind, text, hash };
                known.values.put(key.as_ref()?, &name, value, 0);
            }
            END => return Some(known),
            _ => return None,
        }
    }
    None
}

/// Writes `known` in place of what was saved at `path`.
///
/// # Errors
/// If it cannot be written. What was saved before is still there.
pub fn save(path: &Path, known: &Known) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let new = path.with_extension("new");
    let mut open = OpenOptions::new();
    let mut file = os::private(open.write(true).create(true).truncate(true)).open(&new)?;
    file.write_all(text(known).as_bytes())?;
    os::replace(file, &new, path)
}

fn text(known: &Known) -> String {
    let mut to = format!("{HEAD}\n");
    for p in &known.paths {
        let _ = writeln!(to, "at {}", escape(&p.to_string()));
    }
    for p in &known.people {
        let _ = writeln!(to, "person {}", escape(&p.id));
    }
    for key in &known.values.0 {
        let _ = writeln!(to, "key {}", escape(&key.path));
        for Entry { name, value, .. } in &key.entries {
            let _ = write!(to, "value {} ", value.kind);
            for b in value.hash.iter().flatten() {
                let _ = write!(to, "{b:02x}");
            }
            let none = if value.hash.is_none() { "-" } else { "" };
            let _ = writeln!(to, "{none} {} {}", escape(name), escape(&value.text));
        }
    }
    to.push_str(END);
    to.push('\n');
    to
}

/// `text` with what would end a word or a line written as `%20` and so on.
fn escape(text: &str) -> String {
    let mut to = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, ' ' | '%' | '\n' | '\r') {
            let _ = write!(to, "%{:02x}", u32::from(c));
        } else {
            to.push(c);
        }
    }
    to
}

fn unescape(text: &str) -> String {
    let mut parts = text.split('%');
    let mut to = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let code = part.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok());
        to.push(code.map_or('%', char::from));
        to.push_str(part.get(2..).unwrap_or_default());
    }
    to
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut to = [0; 32];
    if text.len() != 2 * to.len() {
        return None;
    }
    for (i, b) in to.iter_mut().enumerate() {
        *b = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(to)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn known() -> Known {
        let value = |text: &str, hash| Value {
            kind: 1,
            text: text.into(),
            hash,
        };
        let mut values = Values::default();
        let run = r"HKLM\A B\Run";
        values.put(run, "x y", value("", Some([0xa5; 32])), 1);
        values.put(run, "", value("a  b%20\r\n", None), 2);
        values.put(r"HKLM\A B\é", "é", value("é", None), 3);
        let person = |id: &str| Person {
            id: id.into(),
            came: 1,
            stayed: 2,
            is_known: false,
        };
        Known {
            paths: vec![r"HKLM\A B\Run:x y|%".parse().unwrap()],
            people: vec![person("S-1-5-21-1")],
            values,
        }
    }

    #[test]
    fn what_was_saved_is_what_is_read() {
        let dir = std::env::temp_dir().join(format!("wardeon-reg-{}", std::process::id()));
        let path = dir.join("registry");
        let nothing = text(&Known::default());
        assert_eq!(text(&load(&path).unwrap()), nothing);
        for _ in 0..2 {
            save(&path, &known()).unwrap();
            let again = load(&path).unwrap();
            assert_eq!(text(&again), text(&known()));
            assert_eq!(again.values.len(), 3);
            assert!(again.people.iter().all(|p| p.is_known));
        }
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert_eq!(text(&load(&path).unwrap()), nothing);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_name_is_the_same_in_capitals() {
        let value = |text: &str| Value {
            kind: 1,
            text: text.into(),
            hash: None,
        };
        let mut values = Values::default();
        for (key, name, text) in [
            (r"HKLM\b", "One", "1"),
            (r"HKLM\a", "x", "2"),
            (r"hklm\B", "ONE", "3"),
            (r"HKLM\B", "Two", "4"),
            (r"HKLM\A_", "x", "5"),
        ] {
            let was = values.put(key, name, value(text), 7);
            let first = (text == "3").then(|| value("1"));
            assert_eq!(was, first, "{text}");
        }
        let all = values.iter().map(|(k, e)| (k, &*e.name, &*e.value.text));
        let want = [
            (r"HKLM\a", "x", "2"),
            (r"HKLM\A_", "x", "5"),
            (r"HKLM\b", "One", "3"),
            (r"HKLM\b", "Two", "4"),
        ];
        assert_eq!(all.collect::<Vec<_>>(), want);
        assert_eq!(values.of(r"hklm\b").len(), 2);
        values.put(r"HKLM\b", "one", value("3"), 8);
        let seen: Vec<_> = values.iter().map(|(_, e)| e.seen).collect();
        assert_eq!(seen, [7, 7, 8, 7]);
        assert!(values.of(r"HKLM\").is_empty());
        values.retain(|k, e| k != r"HKLM\a" && e.name != "One");
        assert_eq!((values.len(), values.0.len()), (2, 2));
        assert!(values.of(r"HKLM\a").is_empty());
    }

    #[test]
    fn what_was_cut_short_or_is_no_such_file_is_not_believed() {
        let whole = text(&known());
        assert!(parse(&whole).is_some());
        for (end, _) in whole.char_indices().filter(|(i, _)| *i < whole.len() - 1) {
            assert!(parse(&whole[..end]).is_none(), "{end}");
        }
        for wrong in [
            "",
            "other 1\nend\n",
            "wardeon-registry 1\nvalue 1 - a b\nend",
        ] {
            assert!(parse(wrong).is_none(), "{wrong}");
        }
    }
}
