// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which lists there are, and how each is known to be right.

use std::fmt;

use wardeon_update::signing::Key;
use wardeon_update::{File, Keys, hex, unhex};

/// What it is called.
pub const INDEX: &str = "wardeon-vulnerabilities.txt";
/// The list that says what each vulnerability is.
pub const ABOUT: &str = "about";

/// The most bytes of an index: it has about 60 lists.
pub const MAX_INDEX_BYTES: usize = 64 * 1024;
/// The most bytes of a list. The largest has 5 MB.
pub const MAX_LIST_BYTES: u64 = 64 << 20;
const HEAD: &str = "wardeon-vulnerabilities 1";
/// What the last line begins with. The signature is in the same file, so that
/// nobody gets one of today and the other of yesterday.
const SIGNED: &str = "\nsigned ";

/// The lists that were made together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    /// When, in seconds from 1970.
    pub made: u64,
    /// Each with the name of its system, or [`ABOUT`]. A file is called by
    /// what is in it, so that one which changes is another file, and who
    /// reads an index that was just replaced still finds all it names.
    pub lists: Vec<(String, File)>,
}

impl Index {
    /// Reads `text` if the signature in its last line shows that one of `keys`
    /// signed it.
    ///
    /// # Errors
    /// If none did, or this version cannot read it.
    pub fn verify(text: &[u8], keys: &Keys) -> Result<Index, String> {
        let at = text
            .windows(SIGNED.len())
            .rposition(|w| w == SIGNED.as_bytes());
        let (text, signature) = text.split_at(at.map_or(text.len(), |at| at + 1));
        let signature = signature.get(SIGNED.len() - 1..).unwrap_or_default();
        keys.verify(text, signature)?;
        Index::parse(text)
    }

    /// As it is published, signed with `key`.
    #[must_use]
    pub fn signed(&self, key: &Key) -> String {
        let text = self.to_string();
        let signature = key.sign(text.as_bytes());
        format!("{text}{}{signature}", SIGNED.trim_start())
    }

    /// Reads what its `Display` writes, whoever did.
    ///
    /// # Errors
    /// If it is none, or one this version cannot read.
    pub fn parse(text: &[u8]) -> Result<Index, String> {
        if text.len() > MAX_INDEX_BYTES {
            return Err(format!("it is over {MAX_INDEX_BYTES} bytes"));
        }
        let text = std::str::from_utf8(text).map_err(|_| "it is not text")?;
        let mut lines = text.lines();
        if lines.next() != Some(HEAD) {
            return Err("it is of a kind this version cannot read".into());
        }
        let (mut made, mut lists) = (None, Vec::new());
        for line in lines {
            let bad = || format!("{line:?} makes no sense");
            let mut words = line.split(' ');
            match (words.next(), words.next(), words.next(), words.next()) {
                (Some("made"), Some(at), None, _) if made.is_none() => {
                    made = Some(at.parse().map_err(|_| bad())?);
                }
                (Some("list"), Some(name), Some(size), Some(hash)) => {
                    lists.push(list(name, size, hash).ok_or_else(bad)?);
                }
                (Some("made" | "list"), ..) => return Err(bad()),
                // For later versions.
                _ => {}
            }
        }
        Ok(Index {
            made: made.ok_or("it does not say when it was made")?,
            lists,
        })
    }

    /// Adds the list `name`, which has `bytes`.
    pub fn add(&mut self, name: &str, bytes: &[u8]) -> &File {
        let mut file = File::of("", bytes);
        file.name = called(name, &file.hash);
        let at = self.lists.partition_point(|(n, _)| n.as_str() < name);
        self.lists.insert(at, (name.to_owned(), file));
        self.lists.get(at).map_or(&NONE, |(_, f)| f)
    }

    /// The list `name`, if there is one.
    #[must_use]
    pub fn list(&self, name: &str) -> Option<&File> {
        let mut all = self.lists.iter();
        all.find(|(n, _)| n == name).map(|(_, f)| f)
    }
}

static NONE: File = File {
    name: String::new(),
    size: 0,
    hash: [0; 32],
};

impl fmt::Display for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{HEAD}\nmade {}", self.made)?;
        for (name, file) in &self.lists {
            writeln!(f, "list {name} {} {}", file.size, hex(&file.hash))?;
        }
        Ok(())
    }
}

fn called(name: &str, hash: &[u8; 32]) -> String {
    let (short, _) = hash.split_at(8);
    format!("{name}-{}.list", hex(short))
}

fn list(name: &str, size: &str, hash: &str) -> Option<(String, File)> {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.';
    let starts = name.starts_with(|c: char| c.is_ascii_lowercase());
    if !starts || name.len() > 64 || !name.bytes().all(ok) {
        return None;
    }
    let hash = unhex(hash)?;
    let file = File {
        name: called(name, &hash),
        size: size.parse().ok().filter(|s| *s <= MAX_LIST_BYTES)?,
        hash,
    };
    Some((name.to_owned(), file))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wardeon_update::testing::Dir;

    #[test]
    fn it_reads_as_it_was_written() {
        let mut index = Index {
            made: 1_798_772_400,
            ..Index::default()
        };
        index.add("debian-13", b"thirteen");
        let name = index.add(ABOUT, b"all").name.clone();
        index.add("ubuntu-24.04", b"");
        assert!(
            name.starts_with("about-") && name.ends_with(".list"),
            "{name}"
        );
        let text = index.to_string();
        assert_eq!(Index::parse(text.as_bytes()), Ok(index.clone()));
        let more = format!("{text}more of it\n");
        assert_eq!(Index::parse(more.as_bytes()), Ok(index.clone()));
        assert!(index.list("debian-13").unwrap().is(b"thirteen"));
        assert_eq!(index.list("debian-1"), None);
        // One that changes is another file.
        assert_ne!(index.add("debian-13", b"more").name, name);
    }

    #[test]
    fn it_is_believed_for_its_signature() {
        let dir = Dir::new();
        let key = |name: &str| Key::new(&dir.path().join(name)).unwrap();
        let (ours, theirs) = (key("ours"), key("theirs"));
        let keys = Keys::parse(&ours.public());
        let mut index = Index::default();
        index.add(ABOUT, b"all");
        let text = index.signed(&ours);
        assert_eq!(Index::verify(text.as_bytes(), &keys), Ok(index.clone()));
        // Who takes it from a folder of their own need not sign it.
        assert_eq!(Index::parse(text.as_bytes()), Ok(index.clone()));
        let later = text.replace("made 0", "made 1");
        let more = format!("list x 1 {}\n{text}", "ab".repeat(32));
        let twice = format!("{text}{}", index.signed(&theirs));
        let unsigned = index.to_string();
        for bad in [
            index.signed(&theirs),
            later,
            more,
            twice,
            unsigned.clone(),
            format!("{unsigned}signed \n"),
            format!("{text}list"),
            String::new(),
        ] {
            assert!(Index::verify(bad.as_bytes(), &keys).is_err(), "{bad}");
        }
        assert!(Index::verify(text.as_bytes(), &Keys::default()).is_err());
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        let hash = "ab".repeat(32);
        let of = |lines: &str| Index::parse(format!("{HEAD}\n{lines}").as_bytes());
        assert!(of("made 1\n").is_ok());
        let long = "a".repeat(65);
        for lines in [
            String::new(),
            "made\n".into(),
            "made x\n".into(),
            "made 1\nmade 2\n".into(),
            "made 1\nlist a 1\n".into(),
            "made 1\nlist a 1 ab\n".into(),
            format!("made 1\nlist ../a 1 {hash}\n"),
            format!("made 1\nlist . 1 {hash}\n"),
            format!("made 1\nlist {long} 1 {hash}\n"),
            format!("made 1\nlist a 67108865 {hash}\n"),
            format!("made 1\nlist a -1 {hash}\n"),
        ] {
            assert!(of(&lines).is_err(), "{lines}");
        }
        assert!(Index::parse(b"wardeon-vulnerabilities 2\nmade 1\n").is_err());
        assert!(Index::parse(&[0xff; 10]).is_err());
        assert!(Index::parse(&vec![b'a'; MAX_INDEX_BYTES + 1]).is_err());
    }
}
