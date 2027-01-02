// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What somebody decided to live with: a check that is left out of the score
//! of a host, or of all, with the reason for it.

use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard};

use crate::accounts::{Failed, replace};
use crate::book::{self, Block, lines, one_line};
use crate::proto::wardeon::v1::AcceptedRisk;

const FILE: &str = "accepted-risks";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-accepted-risks 1";
/// The most there are.
pub const MAX_ACCEPTED: usize = 2_000;
const MAX_REASON_CHARS: usize = 500;

#[derive(Clone, Default)]
struct Book {
    all: Vec<AcceptedRisk>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

fn read(block: &Block<'_>) -> Option<AcceptedRisk> {
    Some(AcceptedRisk {
        id: block.id?,
        check_id: block.get("check")?.to_owned(),
        host: block.get("host")?.to_owned(),
        reason: lines(block.get("reason")?),
        by: block.get("by")?.to_owned(),
        created_unix_nanos: block.get("made")?.parse().ok()?,
    })
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "risk")? {
            match read(&block) {
                Some(r) => book.all.push(r),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        for r in &self.all {
            let _ = writeln!(
                s,
                "risk {}\ncheck {}\nhost {}\nby {}\nmade {}\nreason {}",
                r.id,
                r.check_id,
                r.host,
                r.by,
                r.created_unix_nanos,
                one_line(&r.reason)
            );
        }
        s.extend(self.unread.iter().map(String::as_str));
        s
    }
}

/// All of them.
pub struct Accepted {
    data: PathBuf,
    live: RwLock<Book>,
    /// Held while the file is written, which nobody else has to wait for.
    changing: Mutex<()>,
}

impl Accepted {
    pub fn open(data: &Path) -> io::Result<Accepted> {
        let book = book::open(data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            eprintln!(
                "wardeon-hub: {} accepted risk(s) are not used: this version cannot read them",
                book.unread.len()
            );
        }
        Ok(Accepted {
            data: data.to_owned(),
            live: RwLock::new(book),
            changing: Mutex::default(),
        })
    }

    fn live(&self) -> RwLockReadGuard<'_, Book> {
        self.live.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The decision about `check` for `host`, if there is one. One for this
    /// host alone says more than one for all.
    pub fn of(&self, check: &str, host: &str) -> Option<AcceptedRisk> {
        let live = self.live();
        let of = |h: &str| live.all.iter().find(|r| r.check_id == check && r.host == h);
        of(host).or_else(|| of("")).cloned()
    }

    /// Those about `check`, the latest first.
    pub fn about(&self, check: &str) -> Vec<AcceptedRisk> {
        let live = self.live();
        let all = live.all.iter().rev();
        all.filter(|r| r.check_id == check).cloned().collect()
    }

    fn change<T>(&self, change: impl FnOnce(&mut Book) -> Result<T, String>) -> Result<T, Failed> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book = self.live().clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &book.text()).map_err(Failed::File)?;
        *self.live.write().unwrap_or_else(PoisonError::into_inner) = book;
        Ok(done)
    }

    /// Adds one, which `by` decided. Whether there is such a check and host
    /// the caller knows.
    pub fn add(&self, given: &AcceptedRisk, by: &str, now: i64) -> Result<AcceptedRisk, Failed> {
        self.change(|book| {
            let reason = given.reason.trim();
            if !(1..=MAX_REASON_CHARS).contains(&reason.chars().count()) {
                return Err(format!("say why, in 1 to {MAX_REASON_CHARS} characters"));
            }
            let same = |r: &AcceptedRisk| r.check_id == given.check_id && r.host == given.host;
            if book.all.iter().any(same) {
                return Err("this risk is accepted already".into());
            }
            if book.all.len() + book.unread.len() >= MAX_ACCEPTED {
                return Err(format!("there are {MAX_ACCEPTED} accepted risks, the most"));
            }
            let last = book.all.iter().map(|r| r.id).max().unwrap_or(0);
            let new = AcceptedRisk {
                id: u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1),
                check_id: given.check_id.clone(),
                host: given.host.clone(),
                reason: reason.to_owned(),
                by: by.to_owned(),
                created_unix_nanos: now,
            };
            book.all.push(new.clone());
            Ok(new)
        })
    }

    pub fn remove(&self, id: u64) -> Result<AcceptedRisk, Failed> {
        self.change(|book| {
            let at = book.all.iter().position(|r| r.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this risk is not accepted any more".to_owned())
        })
    }

    /// Forgets those of `host`, so that another one that gets its name later
    /// does not begin with them.
    pub fn forget(&self, host: &str) -> io::Result<()> {
        if !self.live().all.iter().any(|r| r.host == host) {
            return Ok(());
        }
        let done = self.change(|book| {
            book.all.retain(|r| r.host != host);
            Ok(())
        });
        match done {
            Err(Failed::File(e)) => Err(e),
            _ => Ok(()),
        }
    }
}
