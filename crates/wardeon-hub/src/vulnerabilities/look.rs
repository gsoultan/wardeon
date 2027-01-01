// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Comparing one host with the lists, and telling what is new.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufReader};

use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits, Severity, ecs, source};
use wardeon_vuln::{ABOUT, About, Affected, Cve, Index, Installed, Level, System, Table, find};

use super::found::{Fix, Found, Group, Head, Row, best};
use super::lists::Folder;
use crate::accounts::HUB;
use crate::inventory::Inventories;
use crate::proto::wardeon::v1::{InventoryPart, Package};

/// The most events about one host at once, and the most the first time, when
/// all that was there before Wardeon came is new to it.
const MAX_TOLD: usize = 500;
const MAX_FIRST: usize = 100;
/// The most packages that are named where one is told of.
const MAX_NAMED: usize = 3;
const SEC: i64 = 1_000_000_000;

/// What came of it.
pub enum Look {
    /// The agent has not told all that it takes.
    Untold,
    /// There is no list of this host's system.
    NotListed,
    /// There is one, and the hub does not have it yet.
    Away,
    /// What was found, to be kept once the events about it are stored.
    Done(Box<(Found, Batch)>),
}

/// What it takes.
pub struct Looking<'a> {
    pub inventory: &'a Inventories,
    pub folder: &'a Folder,
    pub index: &'a Index,
    pub host: &'a str,
    /// What was found before.
    pub old: Option<Found>,
    pub now: i64,
}

impl Looking<'_> {
    /// Compares the host.
    ///
    /// # Errors
    /// If a file cannot be read.
    pub fn look(self) -> io::Result<Look> {
        let all = self.inventory;
        // Before they are read: what is written in between is looked at again.
        let (system, packages) = self.stamps()?;
        let told = (
            all.system(self.host)?,
            all.packages(self.host)?,
            system != 0 && packages != 0,
        );
        let (Some(host), Some(list), true) = told else {
            return Ok(Look::Untold);
        };
        let of = System::of(&host.os_id, &host.os_version);
        let Some((of, file)) = of.and_then(|s| {
            let file = self.index.list(&s.name)?;
            Some((s, file))
        }) else {
            return Ok(Look::NotListed);
        };
        let about = self.index.list(ABOUT);
        let about = about.map(|f| Ok::<_, io::Error>((f, self.folder.list(f)?)));
        let Some((about_file, Some(mut about))) = about.transpose()? else {
            return Ok(Look::Away);
        };
        let Some(mut known) = self.folder.list(file)? else {
            return Ok(Look::Away);
        };
        let installed: Vec<Installed<'_>> = list.iter().filter_map(installed).collect();
        let affected = find(&of, &host.kernel, &installed, &mut known)?;
        let mut found = Found {
            head: Head {
                list: file.name.clone(),
                about: about_file.name.clone(),
                system,
                packages,
                at: self.now,
                ..Head::default()
            },
            ..Found::default()
        };
        self.fill(&mut found, affected, &mut about)?;
        let events = events(self.host, self.old.as_ref(), &found, self.now);
        Ok(Look::Done(Box::new((found, events))))
    }

    fn stamps(&self) -> io::Result<(i64, i64)> {
        let of = |part| self.inventory.written(self.host, part);
        Ok((of(InventoryPart::System)?, of(InventoryPart::Packages)?))
    }

    /// Puts what `affected` has into `found`, with what is known of each.
    fn fill(
        &self,
        found: &mut Found,
        affected: Affected,
        about: &mut Table<BufReader<File>>,
    ) -> io::Result<()> {
        // In the order of the table, which then is read once.
        let mut known: BTreeMap<Cve, About> = BTreeMap::new();
        for m in &affected.matches {
            known.entry(m.cve).or_default();
        }
        for (cve, to) in &mut known {
            let value = about.get(&About::key(*cve))?;
            *to = value.and_then(About::decode).unwrap_or_default();
        }
        let before = self.old.as_ref().map(|o| best(&o.rows));
        let before = before.unwrap_or_default();
        let now = u32::try_from(self.now / SEC).unwrap_or(u32::MAX);
        let mut left_out = affected.left_out;
        for m in &affected.matches {
            let group = affected.groups.get(m.group);
            let fixed = m.fix.map(u16::try_from).transpose();
            let (Some(group_of), Ok(group), Ok(fixed)) = (group, u16::try_from(m.group), fixed)
            else {
                left_out += 1;
                continue;
            };
            let paid = m.fix.and_then(|f| group_of.fixes.get(f));
            let fix = match paid {
                None => Fix::None,
                Some(_) if m.restart => Fix::Restart,
                Some(f) if f.paid => Fix::Paid,
                Some(_) => Fix::Update,
            };
            let a = known.get(&m.cve).cloned().unwrap_or_default();
            found.rows.push(Row {
                cve: m.cve,
                since: before.get(&m.cve).map_or(now, |r| r.since),
                group,
                fixed,
                fix,
                level: a.level,
                score: a.score,
                likely: a.likely,
                exploited: a.exploited,
                ransom: a.ransom,
            });
        }
        let groups = affected.groups.into_iter().map(|g| Group {
            name: g.name,
            version: g.version,
            packages: g.packages,
            fixes: g.fixes.into_iter().map(|f| f.version).collect(),
        });
        found.groups = groups.collect();
        found.head.left_out = crate::api::count(left_out);
        found.count();
        Ok(())
    }
}

/// `p` as it is looked up. None if it is of no kind there are lists for.
fn installed(p: &Package) -> Option<Installed<'_>> {
    let ok = matches!(p.format.as_str(), "deb" | "rpm");
    ok.then_some(Installed {
        name: &p.name,
        version: &p.version,
        source: &p.source,
        source_version: &p.source_version,
        module: &p.module,
    })
}

/// What is told of a row.
#[derive(Clone, Copy, PartialEq, Eq)]
enum News {
    Found,
    /// It was there, and attackers use it now.
    Exploited,
    /// It was there, and there is an update now that removes it.
    Fixable,
    Gone,
}

struct Tell<'a> {
    host: &'a str,
    now: i64,
    batch: Batch,
    event: Event,
}

/// The events about what is in `new` and not in `old`, and the other way
/// around.
fn events(host: &str, old: Option<&Found>, new: &Found, now: i64) -> Batch {
    let mut tell = Tell {
        host,
        now,
        batch: Batch::new(),
        event: Event::new(now, source::VULNERABILITY, Limits::DEFAULT),
    };
    tell.batch.clear(HUB);
    let now_has = best(&new.rows);
    let Some(old) = old else {
        tell.first(new, &now_has);
        return tell.batch;
    };
    let had = best(&old.rows);
    // One that did not fit then may have been there all the time, and one
    // that does not now may be there still.
    let sure = (old.head.left_out == 0, new.head.left_out == 0);
    let mut all: Vec<(News, &Found, &Row)> = Vec::new();
    for (cve, r) in &now_has {
        match had.get(cve) {
            None if sure.0 => all.push((News::Found, new, r)),
            Some(was) if r.exploited && !was.exploited => all.push((News::Exploited, new, r)),
            Some(was) if r.fix == Fix::Update && !was.is_fixable() => {
                all.push((News::Fixable, new, r));
            }
            _ => {}
        }
    }
    if sure.1 {
        let gone = had.iter().filter(|(cve, _)| !now_has.contains_key(cve));
        all.extend(gone.map(|(_, r)| (News::Gone, old, *r)));
    }
    tell.all(all, MAX_TOLD);
    tell.batch
}

impl Tell<'_> {
    fn begin(&mut self, severity: Severity, action: &str, text: &str) {
        self.event.reset(self.now, source::VULNERABILITY);
        self.event.set_severity(severity);
        self.event.set_message(text);
        self.event.push_field(ecs::EVENT_CATEGORY, "vulnerability");
        self.event.push_field(ecs::EVENT_ACTION, action);
        self.event.push_field(ecs::HOST_NAME, self.host);
    }

    fn end(&mut self, fields: &[(&str, &str)]) {
        for (name, value) in fields.iter().filter(|(_, v)| !v.is_empty()) {
            self.event.push_field(name, value);
        }
        self.batch.push(&self.event);
    }

    /// Tells how much there is, and of each only what somebody should do
    /// something about now.
    fn first(&mut self, new: &Found, all: &HashMap<Cve, &Row>) {
        let h = &new.head;
        let host = self.host;
        let text = format!(
            "{host} was compared with the list of known vulnerabilities for the first time: it \
             has {}, of which {} can be fixed, and attackers use {}",
            h.total,
            h.fixable,
            match h.exploited {
                0 => "none".to_owned(),
                n => n.to_string(),
            }
        );
        self.begin(Severity::Info, "host-compared", &text);
        let count = h.total.to_string();
        self.end(&[("event.count", &count)]);
        let bad = |r: &&&Row| r.exploited || (r.is_fixable() && r.level == Level::Critical);
        let all = all.values().filter(bad);
        self.all(all.map(|r| (News::Found, new, *r)).collect(), MAX_FIRST);
    }

    /// Tells `all`, the worst first, and of at most `most`.
    fn all(&mut self, mut all: Vec<(News, &Found, &Row)>, most: usize) {
        // What came is worth more than what is gone.
        all.sort_by_key(|(n, _, r)| std::cmp::Reverse((*n != News::Gone, r.rank())));
        let more = all.len().saturating_sub(most);
        for (news, of, row) in all.into_iter().take(most) {
            self.one(news, of, row);
        }
        if more > 0 {
            let host = self.host;
            let text = format!("{more} more changes of what is known of {host} are not told of");
            self.begin(Severity::Info, "changes-left-out", &text);
            let count = more.to_string();
            self.end(&[("event.count", &count)]);
        }
    }

    fn one(&mut self, news: News, of: &Found, row: &Row) {
        let (group, fixed) = of.of(row);
        let (host, cve) = (self.host, row.cve.to_string());
        let what = format!("{} {}", named(group), group.version);
        let used = if row.exploited {
            ", which attackers use,"
        } else {
            ""
        };
        let then = match row.fix {
            Fix::None => "; there is no fix yet".to_owned(),
            Fix::Paid => format!("; {fixed} fixes it, for those who pay for longer support"),
            Fix::Restart => format!("; {fixed} fixes it and is installed, so restart the host"),
            Fix::Update => format!("; {fixed} fixes it"),
        };
        let (severity, action, text) = match news {
            News::Found => (
                severity(row),
                "vulnerability-found",
                format!("{host} has {cve}{used} in {what}{then}"),
            ),
            News::Exploited => (
                severity(row),
                "vulnerability-exploited",
                format!("Attackers now use {cve}, which {host} has in {what}{then}"),
            ),
            News::Fixable => (
                severity(row),
                "vulnerability-fixable",
                format!("{cve}{used} can be fixed on {host} now: {fixed} fixes it in {what}"),
            ),
            News::Gone => (
                Severity::Info,
                "vulnerability-gone",
                format!("{host} no longer has {cve}, which was in {what}"),
            ),
        };
        self.begin(severity, action, &text);
        let score = tenths(row.score);
        let yes = |is: bool| if is { "yes" } else { "no" };
        let gone = news == News::Gone;
        self.end(&[
            ("vulnerability.id", &cve),
            ("vulnerability.severity", row.level.name()),
            ("vulnerability.score.base", &score),
            ("vulnerability.exploited", yes(row.exploited)),
            ("vulnerability.fix", if gone { "" } else { word(row.fix) }),
            ("package.name", &group.name),
            ("package.version", &group.version),
            ("package.fixed_version", if gone { "" } else { fixed }),
        ]);
    }
}

fn severity(row: &Row) -> Severity {
    match row.level {
        _ if row.exploited => Severity::Critical,
        Level::Critical => Severity::Critical,
        Level::High => Severity::High,
        Level::Medium => Severity::Medium,
        Level::Low | Level::Unknown => Severity::Low,
    }
}

fn word(fix: Fix) -> &'static str {
    match fix {
        Fix::None => "none",
        Fix::Paid => "paid",
        Fix::Restart => "restart",
        Fix::Update => "update",
    }
}

/// `score` with its point, or nothing if it has none.
fn tenths(score: u8) -> String {
    if score == 0 {
        return String::new();
    }
    format!("{}.{}", score / 10, score % 10)
}

/// What the packages of `group` are called.
fn named(group: &Group) -> String {
    let all = &group.packages;
    let first: Vec<&str> = all.iter().take(MAX_NAMED).map(String::as_str).collect();
    let more = all.len().saturating_sub(first.len());
    match (first.as_slice(), more) {
        ([], _) => group.name.clone(),
        (_, 0) => first.join(", "),
        _ => format!("{} and {more} more", first.join(", ")),
    }
}
