// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Events in TalusDB: how one becomes a row, and how rows are found again.

use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use talus::{
    Durability, Options, Query, RealEnv, Row, Talus, TextQuery, Value, WalOptions, WriteBatch,
    field, parse_query_at,
};
use wardeon_core::{Event, Severity, ecs};
use wardeon_detect::correlate::EventRef;

use crate::habits::FIRST;
use crate::proto::wardeon::v1 as pb;

/// The hub's number for an event, a field only the hub sets.
const ID: &str = "wardeon.id";
/// Parts of the event that were cut, likewise.
const LOST: &str = "wardeon.lost";
/// The time the sender gave, in nanoseconds since 1970, when it could not be
/// right.
const TIME: &str = "wardeon.time";
/// Fields only the hub sets start with this.
const OWN: &str = "wardeon.";

/// The longest search text taken.
pub const MAX_QUERY_BYTES: usize = 4096;
/// Events with one timestamp that are listed past the end of a page, so
/// that the next page can start at the timestamp before.
const MAX_TIED: usize = 1000;
/// How far back a search looks first. It then looks twice as far each time,
/// so a search for something recent reads little, and between looks it can
/// stop when it is out of time.
const FIRST_LOOK: u64 = 3600 * 1_000_000_000;

/// Opens the store in `dir`, which holds at most `disk_bytes` and deletes
/// what is older than `keep`.
///
/// # Errors
/// If the folder cannot be used; the message says which and why.
pub fn open(dir: &Path, disk_bytes: u64, keep: Duration) -> io::Result<Talus> {
    open_with(
        dir,
        Options {
            // One log and one buffer: one thread writes.
            shards: 1,
            buffer_bytes: 8 << 20,
            buffer_rows: 64 << 10,
            durability: Durability::Written,
            wal: WalOptions {
                segment_size: 8 << 20,
                recycle: 1,
                buffer_capacity: 256 << 10,
            },
            retention: Some(keep),
            max_disk_bytes: Some(disk_bytes),
            // Files small enough that deleting the oldest gives back a
            // small part of what is kept, and that merging them takes little
            // memory: it holds the words of the whole new file.
            compaction_target_bytes: (disk_bytes / 32).clamp(4 << 20, 64 << 20),
            // What an investigation starts from.
            id_fields: &[ecs::SOURCE_IP, ecs::USER_NAME, "trace.id"],
            // Compaction holds a block of every file it merges too.
            block_rows: 4 << 10,
            compaction_max_small_files: 8,
            max_open_files: 64,
            ..Options::default()
        },
    )
}

/// Opens a TalusDB store, naming the folder when it cannot be used.
pub fn open_with(dir: &Path, options: Options) -> io::Result<Talus> {
    let named = |e: &dyn std::fmt::Display, kind| {
        let advice = "WARDEON_HUB_DATA names the folder, and the hub must own it";
        io::Error::new(
            kind,
            format!("cannot store in {}: {e}; {advice}", dir.display()),
        )
    };
    std::fs::create_dir_all(dir).map_err(|e| named(&e, e.kind()))?;
    Talus::open_with(RealEnv, dir, options).map_err(|e| {
        let kind = match e {
            talus::Error::Io(k) => k,
            _ => io::ErrorKind::Other,
        };
        named(&e, kind)
    })
}

/// Appends `e` to `rows` as the hub's event number `id`, sent by `sender`.
/// `given` is the time the sender gave, if `e` has another.
///
/// # Errors
/// If the row does not fit; [`wardeon_core::Limits`] keep every event well
/// under what TalusDB takes.
pub fn put(
    rows: &mut WriteBatch,
    e: &Event,
    id: u64,
    sender: &str,
    given: Option<i64>,
    text: &mut String,
) -> talus::Result<()> {
    let time = u64::try_from(e.time_unix_nanos()).unwrap_or(0);
    let severity = u8::try_from(e.severity().number()).unwrap_or(1);
    rows.push(
        time,
        e.source().as_bytes(),
        severity,
        e.message().as_bytes(),
    )?;
    for (name, value) in e.fields() {
        // Set below, and by nobody else: a sender cannot speak for another.
        // What is new is what the hub found, whoever gave it was not heard.
        let own = name.starts_with(OWN) && name != FIRST;
        if name != ecs::AGENT_NAME && !own {
            rows.field(name, typed(value, text))?;
        }
    }
    rows.field(ID, i64::try_from(id).unwrap_or(i64::MAX))?;
    rows.field(ecs::AGENT_NAME, sender)?;
    if e.lost() > 0 {
        rows.field(LOST, i64::from(e.lost()))?;
    }
    if let Some(t) = given {
        rows.field(TIME, t)?;
    }
    Ok(())
}

/// A value as a search reads it when it is typed without quotes: a number
/// or a true or false where it is exactly one, so `status >= 500` compares
/// numbers. Only values that print back as they came are changed, so
/// nothing is lost: `007` and `1.10` stay text.
fn typed<'v>(value: &'v str, text: &mut String) -> Value<'v> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    match value {
        "true" => return Value::Bool(true),
        "false" => return Value::Bool(false),
        _ if value.len() > 20 || !digits.starts_with(|c: char| c.is_ascii_digit()) => {
            return Value::Str(value.as_bytes());
        }
        _ => {}
    }
    text.clear();
    let typed = if let Ok(n) = value.parse::<i64>() {
        let _ = write!(text, "{n}");
        Value::Int(n)
    } else if digits.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && let Ok(n) = value.parse::<f64>()
    {
        let _ = write!(text, "{n}");
        Value::Float(n)
    } else {
        return Value::Str(value.as_bytes());
    };
    if text == value {
        typed
    } else {
        Value::Str(value.as_bytes())
    }
}

/// A row as the console reads it, its fields by name.
pub fn event(row: &Row<'_>) -> pb::Event {
    let mut e = pb::Event {
        time_unix_nanos: i64::try_from(row.ts).unwrap_or(i64::MAX),
        source: String::from_utf8_lossy(row.source).into_owned(),
        severity: severity(Severity::from_number(u64::from(row.severity))),
        message: String::from_utf8_lossy(row.body).into_owned(),
        ..pb::Event::default()
    };
    for (name, value) in row.fields.iter() {
        let name = String::from_utf8_lossy(name);
        match (name.as_ref(), value) {
            (ID, Value::Int(n)) => e.id = u64::try_from(n).unwrap_or(0),
            (LOST, Value::Int(n)) => e.lost = u32::try_from(n).unwrap_or(u32::MAX),
            (_, value) => e.fields.push(pb::Field {
                name: name.into_owned(),
                value: match value {
                    Value::Int(n) => n.to_string(),
                    Value::Float(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Str(s) => String::from_utf8_lossy(s).into_owned(),
                },
            }),
        }
    }
    e.fields.sort_by(|a, b| a.name.cmp(&b.name));
    e
}

/// The number of the event in `row`.
pub fn number_of(row: &Row<'_>) -> u64 {
    match row.fields.get(ID) {
        Some(Value::Int(n)) => u64::try_from(n).unwrap_or(0),
        _ => 0,
    }
}

/// Makes `e` the event in `row` again, as the rules saw it.
pub fn refill(e: &mut Event, row: &Row<'_>) {
    let text = String::from_utf8_lossy;
    let time = i64::try_from(row.ts).unwrap_or(i64::MAX);
    e.reset(time, &text(row.source));
    e.set_severity(Severity::from_number(u64::from(row.severity)));
    e.set_message(&text(row.body));
    for (name, value) in row.fields.iter() {
        let name = text(name);
        if name.starts_with(OWN) && name != FIRST {
            continue;
        }
        match value {
            Value::Int(n) => e.push_field(&name, &n.to_string()),
            Value::Float(n) => e.push_field(&name, &n.to_string()),
            Value::Bool(b) => e.push_field(&name, &b.to_string()),
            Value::Str(s) => e.push_field(&name, &text(s)),
        };
    }
}

/// A severity in the API's type.
pub fn severity(s: Severity) -> pb::Severity {
    match s {
        Severity::Info => pb::Severity::Info,
        Severity::Low => pb::Severity::Low,
        Severity::Medium => pb::Severity::Medium,
        Severity::High => pb::Severity::High,
        Severity::Critical => pb::Severity::Critical,
    }
}

/// Why a search did not run.
#[derive(Debug)]
pub enum SearchError {
    /// The text is not a search: what is wrong with it.
    Text(String),
    /// The store could not be read.
    Store(talus::Error),
}

/// What to look for, and how much of it.
pub struct Search<'a> {
    /// The text, as typed.
    pub text: &'a str,
    /// The most events returned, those of one last timestamp aside.
    pub limit: usize,
    /// Only events before this time; 0 for all.
    pub before: u64,
    /// Only events at or after this time.
    pub after: u64,
    /// The time now.
    pub now: u64,
    /// When to stop and return what was found.
    pub deadline: Instant,
}

/// Reads the text of a search.
///
/// # Errors
/// If it cannot be understood, in words for whoever typed it.
pub fn parse(text: &str, now: u64) -> Result<TextQuery, SearchError> {
    let text = levels(text);
    let q = parse_query_at(&text, now).map_err(|e| {
        SearchError::Text(format!("{} at character {}", e.message, chars(&text, e.at)))
    })?;
    if q.aggregate.is_some() || !q.fields.is_empty() || !q.body {
        return Err(SearchError::Text(
            "a search lists events, so nothing but a limit may follow |".to_owned(),
        ));
    }
    Ok(q)
}

/// Finds events, newest first.
///
/// # Errors
/// If the text cannot be understood or the store cannot be read.
pub fn search(db: &Talus, s: &Search<'_>) -> Result<pb::SearchEventsResponse, SearchError> {
    let q = parse(s.text, s.now)?;
    let limit = usize::try_from(q.limit).unwrap_or(usize::MAX).min(s.limit);
    let mut out = pb::SearchEventsResponse::default();
    if limit == 0 {
        return Ok(out);
    }
    // Nothing is stored later than a few minutes from now (see
    // `ingest::MAX_AHEAD`); a day leaves room for a clock set back.
    let mut end = q.end.min(s.now.saturating_add(24 * FIRST_LOOK));
    if s.before > 0 {
        end = end.min(s.before);
    }
    let mut scanner = db.scanner();
    // The further back a page starts, the further it looks at once, so a
    // search that goes on after running out of time gets as far again.
    let mut look = FIRST_LOOK.saturating_add(end.abs_diff(s.now));
    // The time of the last event listed, and how many past the limit share
    // it. Kept from one look to the next.
    let (mut last, mut tied) = (0, 0);
    let first = q.start.max(s.after);
    while end > first {
        let start = first.max(end.saturating_sub(look));
        let mut query = Query::range(start, end).newest_first();
        if let Some(source) = &q.source {
            query = query.source(source);
        }
        if let Some(filter) = &q.filter {
            query = query.filter(filter);
        }
        let mut more = false;
        let stats = db
            .scan(&query, &mut scanner, |row| {
                if out.events.len() >= limit {
                    tied += 1;
                    if row.ts != last || tied > MAX_TIED {
                        more = true;
                        return false;
                    }
                }
                last = row.ts;
                out.events.push(event(&row));
                true
            })
            .map_err(SearchError::Store)?;
        out.damaged_blocks += stats.damaged_blocks;
        if more {
            out.next_before_unix_nanos = i64::try_from(last).unwrap_or(i64::MAX);
            return Ok(out);
        }
        end = start;
        look = look.saturating_mul(2);
        if end > first && Instant::now() >= s.deadline {
            out.next_before_unix_nanos = i64::try_from(end).unwrap_or(i64::MAX);
            out.out_of_time = true;
            return Ok(out);
        }
    }
    Ok(out)
}

/// The event `at` refers to, if it is still stored.
///
/// # Errors
/// If the store cannot be read.
pub fn find(db: &Talus, at: EventRef) -> talus::Result<Option<pb::Event>> {
    let time = u64::try_from(at.time).unwrap_or(0);
    let id = field(ID).eq(i64::try_from(at.id).unwrap_or(i64::MAX));
    let query = Query::range(time, time.saturating_add(1))
        .filter(&id)
        .limit(1);
    let mut found = None;
    db.scan(&query, &mut db.scanner(), |row| {
        found = Some(event(&row));
        false
    })?;
    Ok(found)
}

/// The number of the character at byte `at` of `text`, from 1.
fn chars(text: &str, at: usize) -> usize {
    text.char_indices().take_while(|(i, _)| *i < at).count() + 1
}

/// `text` with the names of Wardeon's severities as the numbers TalusDB
/// stores, where they stand after `level` or `severity`. TalusDB's own names
/// for them are other levels. A name is replaced by its number and spaces,
/// so an error points at the same place in what was typed.
fn levels(text: &str) -> String {
    enum At {
        Start,
        /// Past `level`.
        Key,
        /// Past `level >=`, before its one value.
        Value,
        /// Inside `level in (`.
        List,
    }
    let mut out = String::with_capacity(text.len());
    let mut at = At::Start;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let in_value = matches!(at, At::Value | At::List);
        let is_quote = matches!(c, '"' | '\'');
        let len = if is_quote {
            quoted(rest, c)
        } else if word(c) {
            rest.find(|c| !word(c)).unwrap_or(rest.len())
        } else {
            c.len_utf8()
        };
        let (token, tail) = rest.split_at_checked(len).unwrap_or((rest, ""));
        rest = tail;
        if in_value && (word(c) || is_quote) {
            let from = out.len();
            match token.split_once("..") {
                Some((low, high)) => {
                    number(low, &mut out);
                    out.push_str("..");
                    number(high, &mut out);
                }
                None => number(token, &mut out),
            }
            for _ in out.len() - from..token.len() {
                out.push(' ');
            }
            if matches!(at, At::Value) {
                at = At::Start;
            }
            continue;
        }
        out.push_str(token);
        at = match (at, token) {
            (At::Start, "level" | "severity") => At::Key,
            (At::Key, "in") => At::List,
            (At::Key, "=" | "!" | "<" | ">" | ":") => At::Value,
            (At::List, ")") => At::Start,
            (at, _) if c.is_whitespace() || in_value => at,
            _ => At::Start,
        };
    }
    out
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '-')
}

/// How long the text in `quote`s at the start of `s` is, quotes included.
fn quoted(s: &str, quote: char) -> usize {
    let mut escaped = false;
    for (i, c) in s.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            _ if c == quote => return i + 1,
            _ => {}
        }
    }
    s.len()
}

/// Appends the number of the severity `name`, or `name` if it is none.
fn number(name: &str, out: &mut String) {
    match Severity::parse(name.trim_matches(['"', '\''])) {
        Some(s) => {
            let _ = write!(out, "{}", s.number());
        }
        None => out.push_str(name),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;
    use wardeon_core::Limits;

    const DAY: Duration = Duration::from_secs(86_400);
    const NOW: u64 = 1_800_000_000_000_000_000;
    const HOUR: u64 = 3600 * 1_000_000_000;

    fn store(dir: &Dir) -> Talus {
        // Long enough that the rows' made-up times never expire.
        open(dir.path(), 64 << 20, DAY * 36_500).unwrap()
    }

    fn save(db: &Talus, time: u64, id: u64, fill: impl FnOnce(&mut Event)) {
        let mut e = Event::new(i64::try_from(time).unwrap(), "sshd", Limits::DEFAULT);
        fill(&mut e);
        let mut rows = WriteBatch::new();
        put(&mut rows, &e, id, "web-1", None, &mut String::new()).unwrap();
        db.write(&rows).unwrap();
    }

    fn page(db: &Talus, text: &str, limit: usize, before: u64) -> pb::SearchEventsResponse {
        search(
            db,
            &Search {
                text,
                limit,
                before,
                after: 0,
                now: NOW,
                deadline: Instant::now() + Duration::from_secs(60),
            },
        )
        .unwrap()
    }

    fn ids(db: &Talus, text: &str) -> Vec<u64> {
        page(db, text, 500, 0).events.iter().map(|e| e.id).collect()
    }

    #[test]
    fn an_event_comes_back_as_it_went_in() {
        let dir = Dir::new();
        let db = store(&dir);
        let values = [
            ("a", "007"),
            ("b", "7"),
            ("c", "-7"),
            ("d", "1.10"),
            ("e", "1.5"),
            ("f", "true"),
            ("g", "TRUE"),
            ("h", ""),
            ("i", "10.0.0.1"),
            ("j", "99999999999999999999"),
            ("k", "-0"),
            ("l", "1e5"),
            ("m", "héllo"),
            ("n", "."),
            ("o", "5."),
            ("p", "+5"),
        ];
        save(&db, NOW, 9, |e| {
            e.set_message("Failed password for root");
            e.set_severity(Severity::High);
            e.add_lost(3);
            for (n, v) in values {
                e.push_field(n, v);
            }
        });
        for flushed in [false, true] {
            if flushed {
                db.flush().unwrap();
            }
            let e = page(&db, "", 10, 0).events.remove(0);
            assert_eq!((e.id, e.lost, e.severity), (9, 3, pb::Severity::High));
            assert_eq!(e.time_unix_nanos, NOW as i64);
            assert_eq!(
                (e.source.as_str(), e.message.as_str()),
                ("sshd", "Failed password for root")
            );
            let mut got: Vec<_> = e
                .fields
                .iter()
                .map(|f| (f.name.as_str(), f.value.as_str()))
                .collect();
            got.retain(|(n, _)| *n != "agent.name");
            assert_eq!(got, values);
        }
    }

    #[test]
    fn a_sender_cannot_speak_for_another_or_for_the_hub() {
        let dir = Dir::new();
        let db = store(&dir);
        for forged in ["db-1", "5"] {
            save(&db, NOW, 7, |e| {
                e.push_field("agent.name", forged);
                e.push_field("wardeon.id", forged);
                e.push_field("wardeon.lost", forged);
            });
        }
        for e in page(&db, "", 10, 0).events {
            assert_eq!((e.id, e.lost, e.fields.len()), (7, 0, 1));
            assert_eq!(e.fields.first().unwrap().value, "web-1");
        }
        assert_eq!(ids(&db, "agent.name = web-1").len(), 2);
    }

    #[test]
    fn searches_find_by_text_field_number_and_level() {
        let dir = Dir::new();
        let db = store(&dir);
        save(&db, NOW, 1, |e| {
            e.set_message("Failed password for root");
            e.set_severity(Severity::Medium);
            e.push_field("source.ip", "203.0.113.7");
            e.push_field("http.response.status_code", "404");
        });
        save(&db, NOW + 1, 2, |e| {
            e.set_message("Accepted publickey");
            e.set_severity(Severity::Critical);
            e.push_field("source.ip", "198.51.100.4");
            e.push_field("http.response.status_code", "200");
        });
        for (text, want) in [
            ("", vec![2, 1]),
            ("password", vec![1]),
            ("\"Failed password\"", vec![1]),
            ("\"failed password\"", vec![]),
            ("source.ip = 203.0.113.7", vec![1]),
            ("http.response.status_code >= 400", vec![1]),
            ("not http.response.status_code >= 400", vec![2]),
            ("level = critical", vec![2]),
            ("level >= medium", vec![2, 1]),
            ("severity>medium", vec![2]),
            ("level in (medium, low)", vec![1]),
            ("level in low..high", vec![1]),
            ("level != \"critical\"", vec![1]),
            ("source = sshd and agent.name = web-1", vec![2, 1]),
            ("source = cron", vec![]),
            ("password or publickey | limit 1", vec![2]),
        ] {
            assert_eq!(ids(&db, text), want, "{text}");
        }
    }

    #[test]
    fn a_search_that_makes_no_sense_says_where() {
        let dir = Dir::new();
        let db = store(&dir);
        for (text, part) in [
            ("a = (", "at character"),
            ("level = loud", "level"),
            ("* | count", "nothing but a limit"),
            ("* | fields a", "nothing but a limit"),
            ("\"", "at character"),
        ] {
            let s = Search {
                text,
                limit: 1,
                before: 0,
                after: 0,
                now: NOW,
                deadline: Instant::now(),
            };
            match search(&db, &s) {
                Err(SearchError::Text(why)) => assert!(why.contains(part), "{text}: {why}"),
                other => assert!(matches!(other, Err(SearchError::Text(_))), "{text}"),
            }
        }
    }

    #[test]
    fn level_names_become_numbers_only_where_levels_stand() {
        for (text, want) in [
            ("level=high", "level=4   "),
            ("level >= critical x", "level >= 5        x"),
            ("level in (low,high) high", "level in (2  ,4   ) high"),
            ("level in low..high x", "level in 2..4      x"),
            ("level in 2..high x", "level in 2..4    x"),
            ("\"level=high\" high", "\"level=high\" high"),
            ("'level=high' level='high'", "'level=high' level=4     "),
            ("log.level = high", "log.level = high"),
            ("level high", "level high"),
            ("user.name = high", "user.name = high"),
            ("level = 3 high", "level = 3 high"),
            ("\"a\\\"level=high", "\"a\\\"level=high"),
            ("é level=low é", "é level=2   é"),
        ] {
            assert_eq!(levels(text), want);
        }
    }

    #[test]
    fn pages_join_without_a_gap_or_an_overlap() {
        let dir = Dir::new();
        let db = store(&dir);
        // Some share a time, and they reach back a month.
        for i in 0..60u64 {
            save(&db, NOW - (i / 3) * 40 * HOUR, 100 - i, |_| {});
        }
        for limit in [1, 2, 7, 60] {
            let (mut all, mut before) = (Vec::new(), 0);
            for _ in 0..100 {
                let p = page(&db, "", limit, before);
                all.extend(p.events.iter().map(|e| e.id));
                before = u64::try_from(p.next_before_unix_nanos).unwrap();
                if before == 0 {
                    break;
                }
            }
            all.sort_unstable();
            assert_eq!(all, (41..=100).collect::<Vec<_>>(), "pages of {limit}");
        }
    }

    #[test]
    fn a_search_out_of_time_says_how_far_it_came_and_can_go_on() {
        let dir = Dir::new();
        let db = store(&dir);
        save(&db, NOW - 100 * HOUR, 1, |_| {});
        let mut before = 0;
        for turn in 0..20 {
            let p = search(
                &db,
                &Search {
                    text: "",
                    limit: 10,
                    before,
                    after: 0,
                    now: NOW,
                    deadline: Instant::now(),
                },
            )
            .unwrap();
            if !p.events.is_empty() {
                assert!(turn > 0, "one look reached back 100 hours");
                return;
            }
            assert!(p.out_of_time);
            let next = u64::try_from(p.next_before_unix_nanos).unwrap();
            assert!(before == 0 || next < before);
            before = next;
        }
        assert_eq!(before, 0, "never found it");
    }

    #[test]
    fn an_event_is_found_by_its_reference() {
        let dir = Dir::new();
        let db = store(&dir);
        for id in 1..=3 {
            save(&db, NOW, id, |_| {});
        }
        let at = |id| EventRef {
            time: NOW as i64,
            id,
        };
        assert_eq!(find(&db, at(2)).unwrap().map(|e| e.id), Some(2));
        assert!(find(&db, at(4)).unwrap().is_none());
    }

    #[test]
    fn a_folder_that_cannot_be_used_is_named() {
        let dir = Dir::new();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let e = open(&file.join("x"), 64 << 20, DAY).err().unwrap();
        assert!(
            e.to_string().contains("file/x") && e.to_string().contains("WARDEON_HUB_DATA"),
            "{e}"
        );
    }
}
