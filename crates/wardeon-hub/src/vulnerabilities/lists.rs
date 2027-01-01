// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The lists of known vulnerabilities: where they are from, and those the hub
//! has in its folder.
//!
//! It gets the lists of the systems there are and no others, which also is all
//! that whoever publishes them learns. What comes back is believed for its
//! signature alone, so a mirror may be on plain HTTP. What is in a folder on
//! this host is believed as it is: whoever can write there can do anything.

use std::collections::BTreeSet;
use std::fs::File as Opened;
use std::io::{self, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use wardeon_update::{File, Keys};
use wardeon_vuln::{ABOUT, INDEX, Index, MAX_INDEX_BYTES, Table};

use crate::accounts::{replace, replace_by};
use crate::outside;

/// How long one file may take.
const SMALL: Duration = Duration::from_secs(20);
const LARGE: Duration = Duration::from_secs(300);
/// The name of a file that is not of an older version of the hub.
const END: &str = ".list";

/// Where the lists are from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The hub does not look for vulnerabilities.
    Off,
    /// The address they are below.
    Web(String),
    /// A folder on this host, for one that can reach nobody.
    Folder(PathBuf),
}

/// Why there is no newer list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// It could not be had, or kept.
    Away(String),
    /// Something was there that is not one.
    False(String),
}

impl Problem {
    /// The same in words.
    pub fn words(&self) -> String {
        match self {
            Problem::Away(why) => why.clone(),
            Problem::False(why) => {
                format!("what is published is no list of Wardeon's: {why}")
            }
        }
    }
}

fn disk(dir: &Path) -> impl Fn(io::Error) -> Problem + '_ {
    |e| Problem::Away(format!("{}: {e}", dir.display()))
}

fn none(at: &str) -> Problem {
    Problem::Away(format!(
        "{at}: there is no such file; are the lists published yet?"
    ))
}

/// The file `name` in `dir`, and its path.
fn opened(dir: &Path, name: &str) -> Result<(PathBuf, Opened), Problem> {
    let path = dir.join(name);
    match Opened::open(&path) {
        Ok(f) => Ok((path, f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(none(&path.display().to_string())),
        Err(e) => Err(disk(&path)(e)),
    }
}

impl Source {
    /// Where that is, in words.
    pub fn name(&self) -> String {
        match self {
            Source::Off => String::new(),
            Source::Web(url) => url.clone(),
            Source::Folder(dir) => dir.display().to_string(),
        }
    }

    /// At most `most` bytes of the file `name`. Waits for the network.
    fn get(&self, name: &str, most: usize, timeout: Duration) -> Result<Vec<u8>, Problem> {
        match self {
            Source::Off => Err(Problem::Away("looking for them is off".into())),
            Source::Web(url) => {
                let url = format!("{url}/{name}");
                let asked = outside::on_a_runtime(async {
                    let client = outside::client(timeout, most.max(1))?;
                    outside::get(&client, &url).await
                });
                let found = asked.unwrap_or_else(|e| Err(format!("cannot call anybody: {e}")));
                found.map_err(Problem::Away)?.ok_or_else(|| none(&url))
            }
            Source::Folder(dir) => {
                let (path, file) = opened(dir, name)?;
                let mut bytes = Vec::new();
                let most = u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1);
                file.take(most)
                    .read_to_end(&mut bytes)
                    .map_err(disk(&path))?;
                Ok(bytes)
            }
        }
    }

    /// Which lists there are now, as text and read.
    fn index(&self, keys: &Keys) -> Result<(Vec<u8>, Index), Problem> {
        let text = self.get(INDEX, MAX_INDEX_BYTES, SMALL)?;
        let index = match self {
            Source::Folder(_) => Index::parse(&text),
            Source::Web(_) | Source::Off => Index::verify(&text, keys),
        };
        Ok((text, index.map_err(Problem::False)?))
    }

    /// Puts the list `file` into the folder `to`.
    fn bring(&self, file: &File, to: &Path) -> Result<(), Problem> {
        let changed = || Problem::False(format!("{} was changed", file.name));
        if let Source::Folder(dir) = self {
            let (_, from) = opened(dir, &file.name)?;
            let mut whole = true;
            let kept = replace_by(to, &file.name, |f| {
                whole = file.copy(from, f)?;
                let other = || io::Error::from(io::ErrorKind::InvalidData);
                whole.then_some(()).ok_or_else(other)
            });
            return if whole {
                kept.map_err(disk(to))
            } else {
                Err(changed())
            };
        }
        let most = usize::try_from(file.size).unwrap_or(usize::MAX);
        let bytes = self.get(&file.name, most, LARGE)?;
        if !file.is(&bytes) {
            return Err(changed());
        }
        replace(to, &file.name, &bytes).map_err(disk(to))
    }
}

/// The hub's folder of lists.
#[derive(Clone, Debug)]
pub struct Folder(PathBuf);

impl Folder {
    /// The one at `dir`, which is made if need be.
    ///
    /// # Errors
    /// If it cannot be.
    pub fn open(dir: PathBuf) -> io::Result<Folder> {
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
        std::fs::create_dir_all(&dir).map_err(named)?;
        Ok(Folder(dir))
    }

    /// Which lists the hub got last. It checked that then.
    pub fn index(&self) -> Option<Index> {
        let text = std::fs::read(self.0.join(INDEX)).ok()?;
        // A later version of the hub may have left another kind.
        Index::parse(&text).ok()
    }

    fn has(&self, file: &File) -> bool {
        let found = std::fs::metadata(self.0.join(&file.name));
        found.is_ok_and(|m| m.len() == file.size)
    }

    /// The list `file`, or none if it is not here.
    ///
    /// # Errors
    /// If it cannot be read or is none.
    pub fn list(&self, file: &File) -> io::Result<Option<Table<BufReader<Opened>>>> {
        match Opened::open(self.0.join(&file.name)) {
            Ok(f) => Table::open(BufReader::new(f)).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Gets what `from` has for `systems`, if that is not here yet. Gives
    /// which lists there are now.
    ///
    /// # Errors
    /// If it cannot be had. Then there is what there was.
    pub fn refresh(
        &self,
        from: &Source,
        keys: &Keys,
        systems: &BTreeSet<String>,
    ) -> Result<Index, Problem> {
        let (text, new) = from.index(keys)?;
        let old = self.index();
        // Somebody in between could show one of last year, which knows
        // nothing of what came since.
        if matches!(from, Source::Web(_)) && old.as_ref().is_some_and(|o| o.made > new.made) {
            return Err(Problem::Away(format!(
                "{} has lists that are older than those the hub has",
                from.name()
            )));
        }
        for name in systems.iter().map(String::as_str).chain([ABOUT]) {
            let Some(file) = new.list(name).filter(|f| !self.has(f)) else {
                continue;
            };
            from.bring(file, &self.0)?;
        }
        // Last, so that it never names one that did not come.
        if old.as_ref() != Some(&new) {
            replace(&self.0, INDEX, &text).map_err(disk(&self.0))?;
        }
        self.tidy(&new).map_err(disk(&self.0))?;
        Ok(new)
    }

    /// Deletes those of `index` that are not as they were when they came, as
    /// after a disk failed. Says whether there were any.
    ///
    /// # Errors
    /// If one cannot be read or deleted.
    pub fn mend(&self, index: &Index) -> io::Result<bool> {
        let mut any = false;
        for (_, file) in &index.lists {
            let path = self.0.join(&file.name);
            let kept = match Opened::open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if !file.copy(kept, io::sink())? {
                std::fs::remove_file(&path)?;
                any = true;
            }
        }
        Ok(any)
    }

    /// Deletes the lists that `index` does not name.
    fn tidy(&self, index: &Index) -> io::Result<()> {
        for file in std::fs::read_dir(&self.0)? {
            let file = file?;
            let name = file.file_name();
            let name = name.to_string_lossy();
            let named = index.lists.iter().any(|(_, f)| f.name == name);
            let list = name.ends_with(END) || name.ends_with(".new");
            if list && !named {
                std::fs::remove_file(file.path())?;
            }
        }
        Ok(())
    }
}
