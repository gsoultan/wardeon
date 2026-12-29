// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where each source had got to when the hub last took a batch, saved so a
//! restart neither skips nor re-reads.
//!
//! One small text file, replaced whole through a rename so a crash leaves
//! either the old positions or the new ones, never half of each. Written
//! through one reused buffer, about once a second while lines are shipped.

use std::io::Write;
use std::path::{Path, PathBuf};

use wardeon_agent::tail::Position;
use wardeon_agent::{os, say};

pub struct State {
    path: Option<PathBuf>,
    files: Vec<(PathBuf, Position)>,
    cursor: Option<String>,
    buf: String,
    warned: bool,
}

impl State {
    /// Reads saved positions from `path`. A missing or unreadable file
    /// starts fresh: the agent still runs, only from the configured start.
    pub fn load(path: Option<&Path>) -> State {
        let mut s = State {
            path: path.map(Path::to_path_buf),
            files: Vec::new(),
            cursor: None,
            buf: String::new(),
            warned: false,
        };
        let Some(text) = path.and_then(|p| std::fs::read_to_string(p).ok()) else {
            return s;
        };
        for line in text.lines() {
            let mut parts = line.splitn(5, ' ');
            match parts.next() {
                Some("file") => {
                    let nums: Vec<u64> = parts
                        .by_ref()
                        .take(3)
                        .filter_map(|n| n.parse().ok())
                        .collect();
                    if let ([dev, ino, offset], Some(path)) = (nums.as_slice(), parts.next()) {
                        s.files.push((
                            PathBuf::from(path),
                            Position {
                                dev: *dev,
                                ino: *ino,
                                offset: *offset,
                            },
                        ));
                    }
                }
                Some("journal") => s.cursor = line.strip_prefix("journal ").map(str::to_owned),
                _ => {}
            }
        }
        s
    }

    /// The saved position for `path`, if any.
    pub fn file(&self, path: &Path) -> Option<Position> {
        self.files
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, pos)| *pos)
    }

    /// The saved journal cursor, if any.
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref().filter(|c| !c.is_empty())
    }

    /// The hub has taken a batch that ended at these positions, for
    /// [`save`](Self::save). Positions a batch did not cover keep their
    /// earlier value.
    pub fn took(&mut self, paths: &[PathBuf], files: &[Option<Position>], cursor: &str) {
        for (path, pos) in paths.iter().zip(files) {
            let Some(pos) = *pos else { continue };
            match self.files.iter_mut().find(|(p, _)| p == path) {
                Some((_, saved)) => *saved = pos,
                None => self.files.push((path.clone(), pos)),
            }
        }
        if !cursor.is_empty() {
            let c = self.cursor.get_or_insert_with(String::new);
            c.clear();
            c.push_str(cursor);
        }
    }

    /// Writes the positions of what the hub has taken. Says whether that is
    /// done, or to be tried again.
    pub fn save(&mut self) -> bool {
        let Some(path) = self.path.as_deref() else {
            return true;
        };
        use std::fmt::Write as _;
        self.buf.clear();
        for (p, pos) in &self.files {
            let _ = writeln!(
                self.buf,
                "file {} {} {} {}",
                pos.dev,
                pos.ino,
                pos.offset,
                p.display()
            );
        }
        if let Some(c) = self.cursor.as_deref().filter(|c| !c.is_empty()) {
            let _ = writeln!(self.buf, "journal {c}");
        }
        let tmp = path.with_extension("tmp");
        let written = std::fs::File::create(&tmp).and_then(|mut f| {
            f.write_all(self.buf.as_bytes())?;
            os::replace(f, &tmp, path)
        });
        let Err(e) = written else {
            return true;
        };
        if !self.warned {
            say!(
                "cannot save positions to {}: {e}; a restart will begin from WARDEON_AGENT_START",
                path.display()
            );
            self.warned = true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("wardeon-state-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("positions");
        let log = PathBuf::from("/var/log/with space.log");
        let pos = Position {
            dev: 1,
            ino: 2,
            offset: 3,
        };
        let mut s = State::load(Some(&file));
        s.took(std::slice::from_ref(&log), &[Some(pos)], "s=abc;i=9");
        assert_eq!(State::load(Some(&file)).file(&log), None, "not saved yet");
        assert!(s.save());
        let again = State::load(Some(&file));
        assert_eq!(again.file(&log), Some(pos));
        assert_eq!(again.cursor(), Some("s=abc;i=9"));
        let mut nowhere = State::load(Some(&dir.join("none").join("positions")));
        assert!(!nowhere.save(), "there is no such folder");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
