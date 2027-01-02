// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Following the logs that AWS puts into a bucket, each file once.
//!
//! AWS has a folder for each account, log, region and day:
//! `AWSLogs/111122223333/CloudTrail/eu-west-1/2027/01/02/`. A file comes every
//! few minutes, and files do not come in the order of their names. So what is
//! remembered of a folder is when the newest file in it came, and which came in
//! the hour before that. Everything older was read.
//!
//! Where the hub is stopped between storing a file and writing that down, it
//! reads the file again: something may be stored twice, but nothing is lost.

use std::collections::HashMap;
use std::fmt::Write as _;

use kinetio_http::client::Client;
use kinetio_http::compress::gunzip;
use wardeon_core::json;
use wardeon_core::time::Civil;
use wardeon_detect::decode::{CLOUDTRAIL, GUARDDUTY};

use super::aws::{Bucket, File, No};
use crate::secret::digest;

const HEAD: &str = "wardeon-trail 1";
const ROOT: &str = "AWSLogs/";
const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;
/// How much later than another a file may come and still have been on its way
/// before it.
const LATE: i64 = HOUR;
/// How often new accounts and regions are looked for.
const LOOK: i64 = HOUR;
/// How far back a hub reads that was away. AWS keeps them longer.
const MAX_DAYS: i64 = 90;
/// The most folders: thirty regions of a hundred accounts, and both logs.
const MAX_PLACES: usize = 6000;
/// The largest file, before and after it is unpacked. AWS begins another at
/// 50 MB.
pub const MAX_PACKED: usize = 16 << 20;
const MAX_TEXT: usize = 64 << 20;
/// How many files are read before what was read is written down.
const OFTEN: u32 = 200;

/// A log AWS keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Log {
    Trail,
    Guard,
}

impl Log {
    /// Its folder, which is what people call it, too.
    pub const fn folder(self) -> &'static str {
        match self {
            Log::Trail => "CloudTrail",
            Log::Guard => "GuardDuty",
        }
    }

    fn named(folder: &str) -> Option<Log> {
        let all = [Log::Trail, Log::Guard];
        all.into_iter().find(|l| l.folder() == folder)
    }

    /// The source of its events.
    pub const fn source(self) -> &'static str {
        match self {
            Log::Trail => CLOUDTRAIL,
            Log::Guard => GUARDDUTY,
        }
    }

    /// The entries in the text of one of its files.
    pub fn entries(self, text: &str) -> Entries<'_> {
        match self {
            Log::Trail => {
                let mut list = "";
                // Of a file that is cut off, what there is counts.
                let _ = json::object(text, true, &mut json::Spare::default(), |name, v| {
                    if let (true, json::Value::Raw(all)) = (name == "Records", v) {
                        list = all;
                    }
                });
                Entries(list)
            }
            Log::Guard => Entries(text),
        }
    }
}

/// Objects one after another, or in a list.
pub struct Entries<'t>(&'t str);

impl<'t> Iterator for Entries<'t> {
    type Item = &'t str;

    fn next(&mut self) -> Option<&'t str> {
        let between = |c: char| c.is_whitespace() || matches!(c, '[' | ',');
        let (one, rest) = json::value(self.0.trim_start_matches(between)).ok()?;
        self.0 = rest;
        one.starts_with('{').then_some(one)
    }
}

/// How far a folder was read.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    /// Its name, up to the region: `AWSLogs/1/CloudTrail/eu-west-1/`.
    folder: String,
    log: Log,
    /// The first day of which there may be something new, since 1970.
    day: i64,
    /// Files that came before this were read or are not to be.
    since: i64,
    /// Of those that came after, the ones that were read, and when they came.
    read: HashMap<u64, i64>,
}

/// How far a bucket was read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct At {
    /// When folders were last looked for; before the first time, from when on
    /// files are read.
    looked: i64,
    places: Vec<Place>,
}

/// What came of reading.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub files: u32,
    /// Files nobody can read, and the last of them.
    pub left_out: u32,
    pub bad: String,
}

impl At {
    /// Files are read that come after `secs`, since 1970.
    pub fn from(secs: i64) -> At {
        At {
            looked: secs,
            places: Vec::new(),
        }
    }

    /// Reads what [`At::text`] writes.
    pub fn parse(text: &str) -> Option<At> {
        let mut lines = text.lines();
        lines.next().filter(|l| *l == HEAD)?;
        let mut at = At::from(lines.next()?.strip_prefix("looked ")?.parse().ok()?);
        for l in lines {
            let (word, rest) = l.split_once(' ')?;
            if word == "place" {
                let mut of = rest.splitn(4, ' ');
                let mut number = || of.next()?.parse().ok();
                let (day, since) = (number()?, number()?);
                let log = Log::named(of.next()?)?;
                at.places.push(Place {
                    folder: of.next()?.to_owned(),
                    log,
                    day,
                    since,
                    read: HashMap::new(),
                });
            } else {
                let name = u64::from_str_radix(word, 16).ok()?;
                at.places.last_mut()?.read.insert(name, rest.parse().ok()?);
            }
        }
        Some(at)
    }

    pub fn text(&self) -> String {
        let mut s = format!("{HEAD}\nlooked {}\n", self.looked);
        for p in &self.places {
            let log = p.log.folder();
            let _ = writeln!(s, "place {} {} {log} {}", p.day, p.since, p.folder);
            for (name, came) in &p.read {
                let _ = writeln!(s, "{name:x} {came}");
            }
        }
        s
    }
}

/// Reads what is new in a bucket.
pub struct Walk<'a, T, K> {
    pub bucket: &'a Bucket,
    /// What is before `AWSLogs/`.
    pub prefix: &'a str,
    pub logs: &'a [Log],
    pub client: &'a Client,
    /// Stores the entries in a text.
    pub take: T,
    /// Writes down how far it is.
    pub keep: K,
}

impl<T, K> Walk<'_, T, K>
where
    T: AsyncFnMut(Log, &str) -> Result<(), String>,
    K: FnMut(&At) -> Result<(), String>,
{
    /// Reads everything after `at` that there is at `now`, and moves that on.
    ///
    /// # Errors
    /// If the bucket cannot be read or an event not be stored. What was done
    /// until then is in `at`.
    pub async fn run(&mut self, at: &mut At, now: i64, tally: &mut Tally) -> Result<(), String> {
        let none = |l: &Log| at.places.iter().all(|p| p.log != *l);
        if self.logs.iter().any(none) || now - at.looked >= LOOK {
            self.look(at, now).await?;
        }
        for i in 0..at.places.len() {
            let Some(place) = at.places.get(i) else {
                break;
            };
            if !self.logs.contains(&place.log) {
                continue;
            }
            let today = now.div_euclid(DAY);
            for day in place.day.max(today - MAX_DAYS)..=today {
                self.day(at, i, day, tally).await?;
            }
            let Some(p) = at.places.get_mut(i) else {
                break;
            };
            // A file that came last may have overtaken others.
            let newest = p.read.values().max().copied().unwrap_or(p.since);
            p.since = p.since.max(newest - LATE);
            let since = p.since;
            p.read.retain(|_, came| *came >= since);
            p.day = (now - LATE).div_euclid(DAY);
        }
        (self.keep)(at)
    }

    /// Looks for accounts and regions that are new.
    async fn look(&self, at: &mut At, now: i64) -> Result<(), String> {
        let root = format!("{}{ROOT}", self.prefix);
        let mut accounts = Vec::new();
        for a in self.folders(&root).await? {
            // An organization has a folder, and its accounts are in there.
            let name = a.strip_prefix(&root).unwrap_or(&a);
            if name.starts_with("o-") {
                accounts.extend(self.folders(&a).await?);
            } else {
                accounts.push(a);
            }
        }
        let since = at.looked - LATE;
        for a in &accounts {
            for log in self.logs {
                for folder in self.folders(&format!("{a}{}/", log.folder())).await? {
                    let known = at.places.iter().any(|p| p.folder == folder);
                    // A line break would be more than a name in our file.
                    if known || folder.contains(['\n', '\r']) {
                        continue;
                    }
                    if at.places.len() >= MAX_PLACES {
                        return Err(format!("the bucket has more than {MAX_PLACES} folders"));
                    }
                    at.places.push(Place {
                        folder,
                        log: *log,
                        day: since.div_euclid(DAY),
                        since,
                        read: HashMap::new(),
                    });
                }
            }
        }
        if at.places.is_empty() {
            return Err(format!(
                "there is nothing to read under {root} in the bucket {} yet; AWS writes the first \
                 file some 15 minutes after the log was turned on",
                self.bucket.name
            ));
        }
        at.looked = now;
        Ok(())
    }

    /// The folders in `folder`.
    async fn folders(&self, folder: &str) -> Result<Vec<String>, String> {
        let (mut all, mut next) = (Vec::new(), None);
        loop {
            let asked = self
                .bucket
                .list(self.client, folder, "", true, next.as_deref());
            let page = asked.await.map_err(words)?;
            all.extend(page.folders);
            next = page.next;
            if next.is_none() || all.len() > MAX_PLACES {
                return Ok(all);
            }
        }
    }

    /// Reads the files of a day that were not read.
    async fn day(
        &mut self,
        at: &mut At,
        i: usize,
        day: i64,
        tally: &mut Tally,
    ) -> Result<(), String> {
        let Some(place) = at.places.get(i) else {
            return Ok(());
        };
        let (log, since) = (place.log, place.since);
        let c = Civil::of(day.saturating_mul(DAY).saturating_mul(1_000_000_000));
        let folder = format!("{}{:04}/{:02}/{:02}/", place.folder, c.year, c.month, c.day);
        let after = match log {
            Log::Trail => after(&folder, since),
            Log::Guard => String::new(),
        };
        let mut next = None;
        loop {
            let asked = self
                .bucket
                .list(self.client, &folder, &after, false, next.as_deref());
            let mut page = asked.await.map_err(words)?;
            page.files.sort_unstable_by_key(|f| f.came);
            for f in page.files {
                let name = short(&f.name);
                let p = at.places.get(i);
                if f.came < since || p.is_some_and(|p| p.read.contains_key(&name)) {
                    continue;
                }
                match self.file(log, &f).await? {
                    None => tally.files += 1,
                    Some(why) => {
                        tally.left_out += 1;
                        tally.bad = format!("{}: {why}", f.name);
                    }
                }
                if let Some(p) = at.places.get_mut(i) {
                    p.read.insert(name, f.came);
                }
                if (tally.files + tally.left_out).is_multiple_of(OFTEN) {
                    (self.keep)(at)?;
                }
            }
            next = page.next;
            if next.is_none() {
                return Ok(());
            }
        }
    }

    /// Reads a file, or says why nobody can.
    async fn file(&mut self, log: Log, f: &File) -> Result<Option<String>, String> {
        if f.size > MAX_PACKED as u64 {
            return Ok(Some(format!("it is larger than {} MiB", MAX_PACKED >> 20)));
        }
        let bytes = match self.bucket.get(self.client, &f.name).await {
            Ok(b) => b,
            // It was deleted since.
            Err(No::Gone) => return Ok(None),
            Err(no) => return Err(words(no)),
        };
        let text = if bytes.starts_with(&[0x1f, 0x8b]) {
            // Its end says how long it is, so that it need not be copied as it
            // grows. Where that is a lie, nothing but an address is taken.
            let said = bytes.last_chunk::<4>().copied();
            let said = u32::from_le_bytes(said.unwrap_or_default()) as usize;
            let mut out = Vec::with_capacity(said.min(MAX_TEXT));
            if gunzip(&bytes, &mut out, MAX_TEXT).is_err() {
                let most = MAX_TEXT >> 20;
                return Ok(Some(format!(
                    "it is broken, or more than {most} MiB once it is unpacked"
                )));
            }
            drop(bytes);
            out
        } else {
            bytes
        };
        (self.take)(log, &String::from_utf8_lossy(&text)).await?;
        Ok(None)
    }
}

/// The name of the last file that CloudTrail cannot have finished after
/// `since` in the folder of a day:
/// `111122223333_CloudTrail_eu-west-1_20270102T0810Z_RANDOM.json.gz`.
fn after(folder: &str, since: i64) -> String {
    let mut parts = folder.trim_end_matches('/').rsplit('/').skip(3);
    let (region, log, account) = (parts.next(), parts.next(), parts.next());
    let (Some(region), Some(log), Some(account)) = (region, log, account) else {
        return String::new();
    };
    // It is stored a little after the time it is named for.
    let c = Civil::of((since - LATE).saturating_mul(1_000_000_000));
    format!(
        "{folder}{account}_{log}_{region}_{:04}{:02}{:02}T{:02}{:02}Z",
        c.year, c.month, c.day, c.hour, c.minute
    )
}

/// As much of a name as tells it from others.
fn short(name: &str) -> u64 {
    let first = digest(name).first_chunk::<8>().copied();
    u64::from_le_bytes(first.unwrap_or_default())
}

fn words(no: No) -> String {
    match no {
        No::Gone => "the bucket says that a list is no file".into(),
        No::Other(why) => why,
    }
}

/// The start of the day `date`, for tests of others.
#[cfg(test)]
pub fn day_of(date: &str) -> i64 {
    wardeon_core::time::parse(date).unwrap_or(0) / 1_000_000_000
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn how_far_it_is_is_read_as_it_was_written() {
        let at = At {
            looked: 1_798_877_730,
            places: vec![
                Place {
                    folder: "my logs/AWSLogs/1/CloudTrail/eu-west-1/".into(),
                    log: Log::Trail,
                    day: 20_820,
                    since: 1_798_870_000,
                    read: [(u64::MAX, 1_798_877_000), (7, 1_798_877_001)].into(),
                },
                Place {
                    folder: "AWSLogs/1/GuardDuty/eu-west-1/".into(),
                    log: Log::Guard,
                    day: 20_820,
                    since: 0,
                    read: HashMap::new(),
                },
            ],
        };
        assert_eq!(At::parse(&at.text()), Some(at.clone()));
        assert_eq!(At::parse(&At::from(5).text()), Some(At::from(5)));
        for bad in [
            "",
            "other 1\nlooked 1\n",
            "wardeon-trail 1\nlooked 1\nff 1\n",
        ] {
            assert_eq!(At::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_entries_of_a_file_are_told_apart() {
        let of = |log: Log, text| log.entries(text).collect::<Vec<_>>();
        let want = [r#"{"a":"}"}"#, r#"{"b":{"c":1}}"#];
        let trail = r#"{"x":1,"Records":[{"a":"}"}, {"b":{"c":1}}]}"#;
        assert_eq!(of(Log::Trail, trail), want);
        assert_eq!(of(Log::Guard, "{\"a\":\"}\"}\n{\"b\":{\"c\":1}}\n"), want);
        for none in ["", "{}", r#"{"Records":[]}"#, r#"{"Records":7}"#, "<html>"] {
            assert!(of(Log::Trail, none).is_empty(), "{none}");
        }
    }

    #[test]
    fn a_list_begins_at_what_may_be_new() {
        let folder = "x/AWSLogs/o-1/1111/CloudTrail/eu-west-1/2027/01/02/";
        let since = day_of("2027-01-02T09:10:30Z");
        assert_eq!(
            after(folder, since),
            format!("{folder}1111_CloudTrail_eu-west-1_20270102T0810Z")
        );
    }
}
