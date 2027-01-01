// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What somebody at the console asks for, read from the hosts' files.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader};
use std::time::Instant;

use wardeon_vuln::{ABOUT, About, Cve, Known, Level};

use super::Vulnerabilities;
use super::found::{Fix, Found, Row};
use crate::inventory::within;

/// The most packages that are named for one vulnerability on all hosts.
const MAX_NAMED: usize = 5;

/// What is looked for.
pub struct Ask<'a> {
    /// The hosts to look on.
    pub hosts: &'a [String],
    /// Words that must all be there. At most eight.
    pub words: &'a [&'a str],
    pub min_level: Level,
    pub exploited: bool,
    pub fixable: bool,
    pub skip: usize,
    pub most: usize,
    /// When to stop looking.
    pub until: Instant,
}

/// A vulnerability, and how much of it there is.
pub struct Sum {
    pub cve: Cve,
    pub about: About,
    pub hosts: usize,
    /// On how many of them an update or a restart removes it.
    pub fixable: usize,
    /// When it was first found on any, in seconds since 1970.
    pub since: u32,
    pub packages: Vec<String>,
}

/// A page of them.
#[derive(Default)]
pub struct Page {
    pub all: Vec<Sum>,
    pub total: usize,
    /// Whether there was no time to look at every host.
    pub partial: bool,
}

/// What of a host has a vulnerability.
pub struct On {
    pub host: String,
    /// What it was built from, and the version of that.
    pub name: String,
    pub version: String,
    pub installed: Vec<String>,
    pub fix: Fix,
    pub fixed: String,
    /// In seconds since 1970.
    pub since: u32,
}

/// What is counted of a vulnerability while the hosts are read.
struct Count {
    /// The worst that can be said of it, which orders the page.
    row: Row,
    /// The last host it was counted for, and whether it was fixable there.
    host: usize,
    here: bool,
    hosts: usize,
    fixable: usize,
    since: u32,
    /// The first of what has it.
    names: [u32; MAX_NAMED],
}

/// The names of packages, each once, and a number for each.
#[derive(Default)]
struct Names {
    numbers: HashMap<String, u32>,
    all: Vec<String>,
}

/// The number of none.
const NONE: u32 = u32::MAX;

impl Names {
    fn of(&mut self, name: &str) -> u32 {
        if let Some(n) = self.numbers.get(name) {
            return *n;
        }
        let n = u32::try_from(self.all.len()).unwrap_or(NONE);
        self.numbers.insert(name.to_owned(), n);
        self.all.push(name.to_owned());
        n
    }

    fn get(&self, n: u32) -> Option<String> {
        self.all.get(usize::try_from(n).ok()?).cloned()
    }
}

/// Which of the words are in something, a bit for each.
type Words = u8;

fn has<'t>(words: &[&str], texts: impl IntoIterator<Item = &'t str>) -> Words {
    let mut found = 0;
    for text in texts {
        for (i, w) in words.iter().enumerate().take(8) {
            if found & (1 << i) == 0 && within(text, w) {
                found |= 1 << i;
            }
        }
    }
    found
}

/// Whether `word` can be part of the number of a vulnerability.
fn may_be_number(word: &str) -> bool {
    { word.bytes() }.all(|b| {
        matches!(
            b,
            b'0'..=b'9' | b'-' | b'c' | b'v' | b'e' | b'C' | b'V' | b'E'
        )
    })
}

impl Vulnerabilities {
    fn about(&self) -> io::Result<Option<Known<BufReader<File>>>> {
        let index = self.live().index.clone();
        match index.list(ABOUT) {
            Some(file) => Ok(self.folder.list(file)?.map(Known::new)),
            None => Ok(None),
        }
    }

    /// What is asked for, the worst first. Waits for the disk.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn list(&self, ask: &Ask<'_>) -> io::Result<Page> {
        let mut about = self.about()?;
        let all = (1_u16 << ask.words.len().min(8)) - 1;
        let all = Words::try_from(all).unwrap_or(Words::MAX);
        // Those of which a word is in the description.
        let mut told: HashMap<Cve, Words> = HashMap::new();
        if let Some(known) = about.as_mut().filter(|_| all != 0) {
            known.texts(|cve, text| {
                let found = has(ask.words, [text]);
                if found != 0 {
                    told.insert(cve, found);
                }
            })?;
        }
        let by_number = ask.words.iter().any(|w| may_be_number(w));
        let (mut counts, mut names) = (HashMap::new(), Names::default());
        let mut page = Page::default();
        for (i, host) in ask.hosts.iter().enumerate() {
            if Instant::now() >= ask.until {
                page.partial = true;
                break;
            }
            let Some(found) = Found::read(&self.path(host))? else {
                continue;
            };
            let on_host = has(ask.words, [host.as_str()]);
            let of = found.groups.iter().map(|g| {
                let names = g.packages.iter().chain([&g.name]).map(String::as_str);
                has(ask.words, names) | on_host
            });
            let of: Vec<Words> = of.collect();
            let called: Vec<u32> = found.groups.iter().map(|g| names.of(&g.name)).collect();
            for r in &found.rows {
                let wanted = r.level >= ask.min_level
                    && (r.exploited || !ask.exploited)
                    && (r.is_fixable() || !ask.fixable);
                if !wanted {
                    continue;
                }
                let mut words = of.get(usize::from(r.group)).copied().unwrap_or(0);
                if words != all {
                    words |= told.get(&r.cve).copied().unwrap_or(0);
                }
                if words != all && by_number {
                    words |= has(ask.words, [r.cve.to_string().as_str()]);
                }
                if words == all {
                    let name = called.get(usize::from(r.group));
                    count(&mut counts, i, r, name.copied().unwrap_or(NONE));
                }
            }
        }
        page.total = counts.len();
        let mut counts: Vec<Count> = counts.into_values().collect();
        counts.sort_unstable_by_key(|c| std::cmp::Reverse(c.row.rank()));
        let counts = counts.into_iter().skip(ask.skip).take(ask.most);
        page.all = counts.map(|c| Sum::of(c, &names)).collect();
        describe(&mut page.all, about.as_mut())?;
        Ok(page)
    }

    /// What is known of `cve`, and what has it on `hosts`: at most `most`, and
    /// how much there is. Waits for the disk.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn one(
        &self,
        cve: Cve,
        hosts: &[String],
        most: usize,
    ) -> io::Result<(Option<Sum>, Vec<On>, usize)> {
        let (mut all, mut total) = (Vec::new(), 0);
        let (mut counts, mut names) = (HashMap::new(), Names::default());
        for (i, host) in hosts.iter().enumerate() {
            let Some(found) = Found::read(&self.path(host))? else {
                continue;
            };
            for r in found.rows.iter().filter(|r| r.cve == cve) {
                count(&mut counts, i, r, names.of(&found.of(r).0.name));
                total += 1;
                if all.len() < most {
                    all.push(On::of(host, &found, r));
                }
            }
        }
        let mut sum: Vec<Sum> = { counts.into_values() }
            .map(|c| Sum::of(c, &names))
            .collect();
        describe(&mut sum, self.about()?.as_mut())?;
        Ok((sum.pop(), all, total))
    }

    /// What has each of `cves` on `host`. Waits for the disk.
    ///
    /// # Errors
    /// If the file cannot be read.
    pub fn of_host(&self, host: &str, cves: &[Cve]) -> io::Result<HashMap<Cve, Vec<On>>> {
        let mut all: HashMap<Cve, Vec<On>> = cves.iter().map(|c| (*c, Vec::new())).collect();
        if let Some(found) = Found::read(&self.path(host))? {
            for r in &found.rows {
                if let Some(to) = all.get_mut(&r.cve) {
                    to.push(On::of(host, &found, r));
                }
            }
        }
        Ok(all)
    }
}

impl On {
    fn of(host: &str, found: &Found, r: &Row) -> On {
        let (group, fixed) = found.of(r);
        On {
            host: host.to_owned(),
            name: group.name.clone(),
            version: group.version.clone(),
            installed: group.packages.clone(),
            fix: r.fix,
            fixed: fixed.to_owned(),
            since: r.since,
        }
    }
}

impl Sum {
    fn of(c: Count, names: &Names) -> Sum {
        Sum {
            cve: c.row.cve,
            about: About {
                score: c.row.score,
                level: c.row.level,
                exploited: c.row.exploited,
                ransom: c.row.ransom,
                likely: c.row.likely,
                ..About::default()
            },
            hosts: c.hosts,
            fixable: c.fixable,
            since: c.since,
            packages: c.names.iter().filter_map(|n| names.get(*n)).collect(),
        }
    }
}

/// Fills in what each of `all` is.
fn describe(all: &mut [Sum], about: Option<&mut Known<BufReader<File>>>) -> io::Result<()> {
    let Some(known) = about else {
        return Ok(());
    };
    // In the order of the table, which then is read once.
    let mut all: Vec<&mut Sum> = all.iter_mut().collect();
    all.sort_by_key(|s| s.cve);
    for s in &mut all {
        if let Some(about) = known.rated(s.cve)? {
            s.about = about;
        }
    }
    for s in all {
        if let Some(text) = known.text(s.cve)? {
            text.clone_into(&mut s.about.text);
        }
    }
    Ok(())
}

/// Counts `r`, which is on the host `i` in what has the number `name`.
fn count(counts: &mut HashMap<Cve, Count>, i: usize, r: &Row, name: u32) {
    let new = || Count {
        row: *r,
        host: usize::MAX,
        here: false,
        hosts: 0,
        fixable: 0,
        since: r.since,
        names: [NONE; MAX_NAMED],
    };
    let c = counts.entry(r.cve).or_insert_with(new);
    if c.host != i {
        (c.host, c.here) = (i, false);
        c.hosts += 1;
    }
    if r.is_fixable() && !c.here {
        c.here = true;
        c.fixable += 1;
    }
    c.since = c.since.min(r.since);
    if let Some(n) = { c.names.iter_mut() }.find(|n| **n == NONE || **n == name) {
        *n = name;
    }
    if r.rank() > c.row.rank() {
        c.row = *r;
    }
}
