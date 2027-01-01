// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Puts together what all the records say.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};

use wardeon_vuln::{About, Cve, Kind, Level, compare};

use crate::osv::{Parser, Record};
use crate::words;
use crate::zip::Zip;

/// How many records wait to be put together.
const QUEUE: usize = 1024;
/// How many of one source may be broken, before all of it is.
const MAX_BROKEN: usize = 100;
/// A system with fewer rows is one that its publisher no longer looks after,
/// and a list for it would say that nothing is wrong.
const MIN_ROWS: usize = 500;

/// Texts that come often, each once, with a number.
#[derive(Default)]
struct Texts {
    all: Vec<String>,
    numbers: HashMap<String, u32>,
}

impl Texts {
    fn number(&mut self, text: String) -> u32 {
        *self.numbers.entry(text).or_insert_with_key(|t| {
            self.all.push(t.clone());
            self.all.len() as u32 - 1
        })
    }

    fn text(&self, number: u32) -> &str {
        self.all.get(number as usize).map_or("", String::as_str)
    }
}

/// That a package has a vulnerability.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Row {
    package: u32,
    cve: Cve,
    fixed: Option<u32>,
    module: u32,
    paid: bool,
}

/// A version in which something is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixed {
    pub version: String,
    pub module: String,
    pub paid: bool,
}

/// What a system has: of each package the vulnerabilities, each with what it
/// is gone in.
pub type Listed = BTreeMap<String, Vec<(Cve, Option<Fixed>)>>;

/// What is said of a vulnerability, each by whoever says it best: the one
/// with the lowest rank and then the first name.
#[derive(Default)]
struct Facts {
    score: Option<(bool, Rank, u8)>,
    level: Option<(Rank, Level)>,
    published: Option<(bool, u16)>,
    text: Option<(Rank, String)>,
}

type Rank = (u8, String);

fn least<T: Ord>(have: &mut Option<T>, new: Option<T>) {
    if let Some(new) = new
        && have.as_ref().is_none_or(|h| new < *h)
    {
        *have = Some(new);
    }
}

/// All of it.
#[derive(Default)]
pub struct Gathered {
    texts: Texts,
    /// Of each system, and whether what it has is from records of one
    /// vulnerability each.
    systems: BTreeMap<String, [Vec<Row>; 2]>,
    facts: HashMap<Cve, Facts>,
}

impl Gathered {
    /// Reads the zip `path`, on as many threads as there are processors.
    /// Gives how many records it took and how many it could not read.
    pub fn zip(&mut self, path: &Path) -> io::Result<(usize, usize)> {
        let zip = Zip::open(path)?;
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        let next = AtomicUsize::new(0);
        let (mut read, mut broken) = (0, 0);
        std::thread::scope(|scope| {
            let (to, from) = sync_channel(QUEUE);
            for _ in 0..threads {
                let (to, zip, next) = (to.clone(), &zip, &next);
                scope.spawn(move || {
                    if let Err(e) = records(zip, next, &to) {
                        let _ = to.send(Err(e));
                    }
                });
            }
            drop(to);
            for record in from {
                match record? {
                    Ok(r) => {
                        self.add(r);
                        read += 1;
                    }
                    Err(why) => {
                        eprintln!("{}: {why}", path.display());
                        broken += 1;
                    }
                }
                if broken > MAX_BROKEN {
                    return Err(io::Error::other("too many of its records are broken"));
                }
            }
            Ok((read, broken))
        })
    }

    /// Adds what `r` says.
    pub fn add(&mut self, r: Record) {
        let own = usize::from(r.own);
        for row in r.rows {
            let package = self.texts.number(row.package);
            let fixed = row.fixed.map(|f| self.texts.number(f));
            let module = self.texts.number(row.module);
            if !self.systems.contains_key(&row.system) {
                self.systems.insert(row.system.clone(), Default::default());
            }
            let rows = self.systems.get_mut(&row.system);
            let Some(rows) = rows.and_then(|r| r.get_mut(own)) else {
                continue;
            };
            rows.extend(r.cves.iter().map(|cve| Row {
                package,
                cve: *cve,
                fixed,
                module,
                paid: row.paid,
            }));
        }
        let rank = match r.id.split(['-', ':']).next() {
            Some("DEBIAN") => 0,
            Some("UBUNTU") => 1,
            Some("RHSA") => 2,
            _ => 3,
        };
        let rank = (rank, r.id);
        for cve in &r.cves {
            let f = self.facts.entry(*cve).or_default();
            least(&mut f.score, r.score.map(|(v4, s)| (v4, rank.clone(), s)));
            // An advisory says it of the worst, so the least that one says
            // comes closest.
            let level = r.level.map(|l| match r.own {
                true => ((0, String::new()), l),
                false => ((1, String::new()), l),
            });
            least(&mut f.level, level);
            least(&mut f.published, r.published.map(|d| (!r.own, d)));
        }
        if r.own {
            let text = words::sentence(&r.text);
            if let (false, [cve]) = (text.is_empty(), r.cves.as_slice()) {
                let f = self.facts.entry(*cve).or_default();
                least(&mut f.text, Some((rank, text)));
            }
            return;
        }
        for (name, what) in words::lines(&r.text) {
            let Some(cve) = name.parse::<Cve>().ok().filter(|c| r.cves.contains(c)) else {
                continue;
            };
            let text = Some(words::sentence(what)).filter(|t| !t.is_empty());
            let f = self.facts.entry(cve).or_default();
            least(&mut f.text, text.map(|t| (rank.clone(), t)));
        }
    }

    /// The systems it is enough for to make a list, in the order of their
    /// names.
    pub fn systems(&self) -> Vec<String> {
        let enough = |r: &[Vec<Row>; 2]| self.rows(r).len() >= MIN_ROWS;
        let all = self.systems.iter().filter(|(_, r)| enough(r));
        all.map(|(name, _)| name.clone()).collect()
    }

    /// What is known of each vulnerability of a system says more than what was
    /// fixed in it, so news count only where there is no more.
    fn rows<'r>(&self, rows: &'r [Vec<Row>; 2]) -> &'r [Row] {
        let [news, own] = rows;
        if own.is_empty() { news } else { own }
    }

    /// What `system` has, which is one that numbers its packages as `kind`.
    pub fn listed(&self, system: &str, kind: Kind) -> Listed {
        let mut rows = self
            .systems
            .get(system)
            .map_or(Vec::new(), |r| self.rows(r).to_vec());
        rows.sort_unstable();
        rows.dedup();
        let mut all = Listed::new();
        for of in rows.chunk_by(|a, b| a.package == b.package) {
            let Some(first) = of.first() else { continue };
            let mut listed = Vec::new();
            for same in of.chunk_by(|a, b| a.cve == b.cve) {
                self.fates(kind, same, &mut listed);
            }
            all.insert(self.texts.text(first.package).to_owned(), listed);
        }
        all
    }

    /// What `same`, all of one package and one vulnerability, comes to.
    fn fates(&self, kind: Kind, same: &[Row], to: &mut Vec<(Cve, Option<Fixed>)>) {
        let fixed = |r: &Row| {
            Some(Fixed {
                version: self.texts.text(r.fixed?).to_owned(),
                module: self.texts.text(r.module).to_owned(),
                paid: r.paid,
            })
        };
        let Some(cve) = same.first().map(|r| r.cve) else {
            return;
        };
        let mut all: Vec<Fixed> = same.iter().filter_map(fixed).collect();
        // What costs nothing first, and of it the last: those before it
        // turned out not to be enough.
        all.sort_by(|a, b| {
            let later = || compare(kind, &b.version, &a.version);
            a.paid.cmp(&b.paid).then_with(later)
        });
        match kind {
            Kind::Deb => all.truncate(1),
            // There are several releases and modules side by side.
            Kind::Rpm => {
                let mut seen = Vec::new();
                all.retain(|f| {
                    let of = (f.version.clone(), f.module.clone());
                    let new = !seen.contains(&of);
                    seen.push(of);
                    new
                });
            }
        }
        if all.is_empty() {
            to.push((cve, None));
        }
        to.extend(all.into_iter().map(|f| (cve, Some(f))));
    }

    /// What is known of `cve`.
    pub fn about(&self, cve: Cve) -> About {
        let Some(f) = self.facts.get(&cve) else {
            return About::default();
        };
        let score = f.score.as_ref().map_or(0, |(_, _, s)| *s);
        let said = f.level.as_ref().map_or(Level::Unknown, |(_, l)| *l);
        About {
            score,
            level: match score {
                0 => said,
                score => Level::of_score(score),
            },
            published: f.published.map_or(0, |(_, day)| day),
            text: f.text.as_ref().map_or_else(String::new, |(_, t)| t.clone()),
            ..About::default()
        }
    }
}

type Read = io::Result<Result<Record, String>>;

/// Reads the records of `zip` that no other thread reads, and sends them on.
fn records(zip: &Zip, next: &AtomicUsize, to: &SyncSender<Read>) -> io::Result<()> {
    let (mut reader, mut parser) = (zip.reader()?, Parser::default());
    while let Some(entry) = zip.entries.get(next.fetch_add(1, Ordering::Relaxed)) {
        // News of Ubuntu say again what it says of each vulnerability.
        let skip = ["USN-", "LSN-"].iter().any(|s| entry.name.starts_with(s));
        if skip || !entry.name.ends_with(".json") {
            continue;
        }
        let bytes = reader.read(entry)?;
        let text = std::str::from_utf8(bytes).map_err(|_| "it is not text".to_owned());
        let broken = |b: wardeon_detect::json::Broken| format!("{} at byte {}", b.what, b.at);
        let record = match text.and_then(|t| parser.read(t).map_err(broken)) {
            Ok(None) => continue,
            Ok(Some(record)) => Ok(record),
            Err(why) => Err(format!("{}: {why}", entry.name)),
        };
        if to.send(Ok(record)).is_err() {
            break;
        }
    }
    Ok(())
}
