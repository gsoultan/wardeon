// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The logs of clouds, which the hub gets itself (ADR 0038).
//!
//! An administrator says which accounts there are and with what the hub signs
//! in to them. One task reads one account after another, so that however much
//! there is to read, no more than one file is in memory. What was read is
//! remembered in a file for each account.

mod aws;
mod getter;
mod trail;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;

pub use getter::Getter;

use crate::accounts::{Failed, HUB, check_name, replace};
use crate::book::{self, Block};
use crate::proto::wardeon::v1::{AwsLogs, CloudAccount, CloudAccountStatus};
use aws::{Bucket, Key};
use trail::{At, Log};

/// Which accounts there are. How far each was read is in a folder.
const FILE: &str = "clouds";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-clouds 1";
const FOLDER: &str = "cloud";
const END: &str = ".at";

pub const MAX_ACCOUNTS: usize = 20;
/// The longest thing that is part of an address or a key.
const MAX_TEXT: usize = 512;
const MAX_KEY: usize = 128;
/// How often an account is read. AWS writes a file every five minutes.
const EVERY: Duration = Duration::from_secs(300);
/// How far back the first time goes.
const FIRST: i64 = 3600;
/// How long an account may be out of reach until that is told.
const PATIENCE: i64 = 3600 * 1_000_000_000;

/// An account as an administrator set it up.
#[derive(Clone, PartialEq, Eq)]
struct Entry {
    id: u64,
    /// What its events have as their host.
    name: String,
    on: bool,
    aws: Aws,
    by: String,
    changed: i64,
}

/// The bucket an account of AWS has its logs in.
#[derive(Clone, PartialEq, Eq)]
struct Aws {
    key: Key,
    bucket: String,
    region: String,
    /// What is in front of `AWSLogs/`: nothing, or a path that ends with `/`.
    prefix: String,
    logs: Vec<Log>,
}

/// Never its secret.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cloud account {} ({})", self.id, self.name)
    }
}

fn plain(text: &str, most: usize, more: &[u8]) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || more.contains(&b);
    (1..=most).contains(&text.len()) && text.bytes().all(ok)
}

impl Aws {
    fn new(given: &AwsLogs, old: Option<&Aws>) -> Result<Aws, String> {
        let bucket = given.bucket.trim();
        let small = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-';
        if !(3..=63).contains(&bucket.len()) || !bucket.bytes().all(small) {
            return Err(
                "the name of a bucket is 3 to 63 small letters, digits, dots and dashes".into(),
            );
        }
        let region = given.region.trim();
        if !region.contains('-') || !plain(region, 32, b"-") {
            return Err("the region is the one the bucket is in, such as eu-west-1".into());
        }
        let id = given.access_key_id.trim();
        if !plain(id, MAX_KEY, b"_") {
            return Err("the ID of an access key is letters and digits, such as AKIA...".into());
        }
        let secret = match (given.secret_access_key.trim(), old) {
            // That of another key would be refused, and nobody could see why.
            ("", Some(old)) if old.key.id == id => old.key.secret.clone(),
            (s, _) => s.to_owned(),
        };
        if !plain(&secret, MAX_KEY, b"+/=") {
            return Err(
                "give the secret of the access key, which AWS shows once when the key is made"
                    .into(),
            );
        }
        let prefix = given.prefix.trim().trim_matches('/');
        // People copy it from a path with that in it.
        let prefix = prefix.strip_suffix("AWSLogs").unwrap_or(prefix);
        let prefix = prefix.trim_end_matches('/');
        if prefix.len() > MAX_TEXT || prefix.chars().any(char::is_control) {
            return Err(format!("a folder has at most {MAX_TEXT} characters"));
        }
        let wanted = [
            (given.cloudtrail, Log::Trail),
            (given.guardduty, Log::Guard),
        ];
        let logs: Vec<_> = wanted.iter().filter(|(on, _)| *on).map(|w| w.1).collect();
        if logs.is_empty() {
            return Err("say which logs to read".into());
        }
        Ok(Aws {
            key: Key {
                id: id.to_owned(),
                secret,
            },
            bucket: bucket.to_owned(),
            region: region.to_owned(),
            prefix: match prefix {
                "" => String::new(),
                p => format!("{p}/"),
            },
            logs,
        })
    }

    /// Where it is, which is another place if this is different.
    fn place(&self) -> (&str, &str, &str) {
        (&self.region, &self.bucket, &self.prefix)
    }

    fn tell(&self) -> AwsLogs {
        AwsLogs {
            access_key_id: self.key.id.clone(),
            secret_access_key: String::new(),
            bucket: self.bucket.clone(),
            region: self.region.clone(),
            prefix: self.prefix.trim_end_matches('/').to_owned(),
            cloudtrail: self.logs.contains(&Log::Trail),
            guardduty: self.logs.contains(&Log::Guard),
        }
    }
}

impl Entry {
    fn new(given: &CloudAccount, old: Option<&Entry>) -> Result<Entry, String> {
        let name = given.name.trim();
        check_name(name)?;
        if name == HUB {
            return Err(format!("{HUB} is the hub's own name"));
        }
        let aws = given.aws.as_ref().ok_or("say which cloud it is")?;
        Ok(Entry {
            id: given.id,
            name: name.to_owned(),
            on: given.enabled,
            aws: Aws::new(aws, old.map(|o| &o.aws))?,
            by: String::new(),
            changed: 0,
        })
    }

    fn write(&self, out: &mut String) {
        let word = |is| if is { "yes" } else { "no" };
        let (id, name, by, on) = (self.id, &self.name, &self.by, word(self.on));
        let _ = writeln!(out, "aws {id}\nname {name}\non {on}\nby {by}");
        let a = self.aws.tell();
        let _ = writeln!(out, "changed {}\nkey {}", self.changed, a.access_key_id);
        let _ = writeln!(out, "secret {}", self.aws.key.secret);
        let _ = writeln!(out, "bucket {}\nregion {}", a.bucket, a.region);
        let _ = writeln!(out, "prefix {}", a.prefix);
        let (trail, guard) = (word(a.cloudtrail), word(a.guardduty));
        let _ = writeln!(out, "cloudtrail {trail}\nguardduty {guard}");
    }

    fn read(block: &Block<'_>) -> Option<Entry> {
        const KEYS: [&str; 11] = [
            "name",
            "on",
            "by",
            "changed",
            "key",
            "secret",
            "bucket",
            "region",
            "prefix",
            "cloudtrail",
            "guardduty",
        ];
        if !block.lines.iter().all(|(k, _)| KEYS.contains(k)) {
            return None;
        }
        let text = |key| block.get(key).unwrap_or_default().to_owned();
        let yes = |key| block.get(key) == Some("yes");
        let given = CloudAccount {
            id: block.id?,
            name: text("name"),
            enabled: yes("on"),
            aws: Some(AwsLogs {
                access_key_id: text("key"),
                secret_access_key: text("secret"),
                bucket: text("bucket"),
                region: text("region"),
                prefix: text("prefix"),
                cloudtrail: yes("cloudtrail"),
                guardduty: yes("guardduty"),
            }),
        };
        let mut e = Entry::new(&given, None).ok()?;
        e.by = text("by");
        e.changed = block.get("changed")?.parse().ok()?;
        Some(e)
    }

    fn file(&self) -> String {
        format!("{}{END}", self.id)
    }

    fn bucket(&self, s3: Option<&str>) -> Bucket {
        Bucket {
            at: s3.map_or_else(|| aws::s3(&self.aws.region), str::to_owned),
            region: self.aws.region.clone(),
            name: self.aws.bucket.clone(),
            key: self.aws.key.clone(),
        }
    }
}

/// What the file says.
#[derive(Clone, Default)]
struct Book {
    all: Vec<Arc<Entry>>,
    /// Those this version cannot read. They are written back as they are.
    unread: Vec<String>,
}

impl Book {
    fn parse(text: &str) -> Option<Book> {
        let mut book = Book::default();
        for block in book::blocks(text, HEAD, "aws")? {
            match Entry::read(&block) {
                Some(e) => book.all.push(Arc::new(e)),
                None => book.unread.push(block.raw),
            }
        }
        Some(book)
    }

    fn text(&self) -> String {
        let mut s = format!("{HEAD}\n");
        self.all.iter().for_each(|e| e.write(&mut s));
        s.extend(self.unread.iter().map(String::as_str));
        s
    }
}

/// Whether an account is called `name`, for who is not the hub.
///
/// # Errors
/// If the file cannot be read.
pub fn is_account(data: &Path, name: &str) -> io::Result<bool> {
    let book = book::open(data, FILE, HEAD, Book::parse)?;
    Ok(book.all.iter().any(|e| e.name == name))
}

/// How the hub is doing with an account.
#[derive(Clone, Debug, Default)]
struct Now {
    /// When it was last read to its end.
    read: i64,
    /// Entries since the hub started, and when the last of them happened.
    entries: u64,
    last: i64,
    /// Files nobody can read since then, and the last of them.
    left_out: u32,
    bad: String,
    /// Why it cannot be read, and since when.
    problem: String,
    failing: i64,
    told: bool,
    next: Option<Instant>,
    reading: bool,
}

#[derive(Default)]
struct Live {
    book: Book,
    of: HashMap<u64, Now>,
}

/// What an administrator changed.
pub struct Change {
    pub before: Option<String>,
    pub name: String,
    pub id: u64,
    pub on: bool,
    /// What is read, in words.
    pub what: String,
}

/// Something to tell about an account: whether it can be read.
#[derive(Debug, PartialEq, Eq)]
pub struct Word {
    pub name: String,
    /// Why not.
    pub fails: Option<String>,
}

/// The accounts, for the API and the task.
pub struct Clouds {
    data: PathBuf,
    folder: PathBuf,
    /// Where S3 is, if not at Amazon.
    s3: Option<String>,
    live: Mutex<Live>,
    /// Held while files are written.
    changing: Mutex<()>,
    wake: mpsc::Sender<()>,
}

impl Clouds {
    /// Those in the hub's folder, and the end of the task's queue.
    ///
    /// # Errors
    /// If they cannot be read.
    pub fn open(data: &Path, s3: Option<String>) -> io::Result<(Arc<Clouds>, mpsc::Receiver<()>)> {
        let book = book::open(data, FILE, HEAD, Book::parse)?;
        if !book.unread.is_empty() {
            let n = book.unread.len();
            eprintln!(
                "wardeon-hub: {n} cloud account(s) are not read: this version does not know them"
            );
        }
        let folder = data.join(FOLDER);
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", folder.display()));
        std::fs::create_dir_all(&folder).map_err(named)?;
        let (wake, woken) = mpsc::channel(1);
        let all = Clouds {
            data: data.to_owned(),
            folder,
            s3,
            live: Mutex::new(Live {
                book,
                of: HashMap::new(),
            }),
            changing: Mutex::default(),
            wake,
        };
        Ok((Arc::new(all), woken))
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn one(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether an account is called `name`.
    pub fn is_account(&self, name: &str) -> bool {
        self.live().book.all.iter().any(|e| e.name == name)
    }

    /// All of them by name, and how many more there are that cannot be read.
    pub fn all(&self) -> (Vec<CloudAccountStatus>, usize) {
        let live = self.live();
        let tell = |e: &Arc<Entry>| {
            let now = live.of.get(&e.id).cloned().unwrap_or_default();
            CloudAccountStatus {
                account: Some(CloudAccount {
                    id: e.id,
                    name: e.name.clone(),
                    enabled: e.on,
                    aws: Some(e.aws.tell()),
                }),
                by: e.by.clone(),
                changed_unix_nanos: e.changed,
                read_unix_nanos: now.read,
                entries: now.entries,
                last_unix_nanos: now.last,
                left_out: now.left_out,
                left_out_last: now.bad,
                problem: now.problem,
                is_reading: now.reading || now.next.is_some_and(|n| n <= Instant::now()),
            }
        };
        let mut all: Vec<_> = live.book.all.iter().map(tell).collect();
        all.sort_by_cached_key(|s| s.account.as_ref().map(|a| a.name.to_lowercase()));
        (all, live.book.unread.len())
    }

    fn find(&self, id: u64) -> Result<Arc<Entry>, String> {
        let found = self.live().book.all.iter().find(|e| e.id == id).cloned();
        found.ok_or_else(|| "this account is gone".to_owned())
    }

    /// Changes the book, in its file first.
    fn change<T>(&self, change: impl FnOnce(&mut Book) -> Result<T, String>) -> Result<T, Failed> {
        let mut book = self.live().book.clone();
        let done = change(&mut book).map_err(Failed::Asked)?;
        replace(&self.data, FILE, &book.text()).map_err(Failed::File)?;
        self.live().book = book;
        Ok(done)
    }

    /// Adds an account, or changes the one with the same number, as `by`
    /// asks. Waits for the disk.
    ///
    /// # Errors
    /// If it makes no sense, or a file cannot be written.
    pub fn set(&self, given: &CloudAccount, by: &str, now: i64) -> Result<Change, Failed> {
        let _one = self.one();
        let old = match given.id {
            0 => None,
            id => Some(self.find(id).map_err(Failed::Asked)?),
        };
        let mut new = Entry::new(given, old.as_deref()).map_err(Failed::Asked)?;
        new.by = by.to_owned();
        new.changed = now;
        {
            let live = self.live();
            let all = &live.book.all;
            let name = new.name.to_lowercase();
            let same = |e: &Arc<Entry>| e.id != given.id && e.name.to_lowercase() == name;
            if all.iter().any(same) {
                let why = format!("there is a cloud account called {} already", new.name);
                return Err(Failed::Asked(why));
            }
            // Everything in it would be stored twice.
            let twice = |e: &&Arc<Entry>| e.id != given.id && e.aws.place() == new.aws.place();
            if let Some(e) = all.iter().find(twice) {
                let why = format!("{} reads this bucket already", e.name);
                return Err(Failed::Asked(why));
            }
            if old.is_none() {
                if all.len() + live.book.unread.len() >= MAX_ACCOUNTS {
                    let why = format!("there are {MAX_ACCOUNTS} accounts, the most");
                    return Err(Failed::Asked(why));
                }
                let last = all.iter().map(|e| e.id).max().unwrap_or(0);
                new.id = u64::try_from(now / 1_000_000).unwrap_or(0).max(last + 1);
            }
        }
        let moved = old
            .as_ref()
            .is_none_or(|o| o.aws.place() != new.aws.place());
        // What came while it was off was not wanted.
        if new.on && (moved || old.as_ref().is_some_and(|o| !o.on)) {
            let at = At::from(now / 1_000_000_000 - FIRST);
            replace(&self.folder, &new.file(), &at.text()).map_err(Failed::File)?;
        }
        let logs: Vec<_> = new.aws.logs.iter().map(|l| l.folder()).collect();
        let change = Change {
            before: old.as_ref().map(|o| o.name.clone()),
            name: new.name.clone(),
            id: new.id,
            on: new.on,
            what: format!("{} in the bucket {}", logs.join(" and "), new.aws.bucket),
        };
        let (id, on) = (new.id, new.on);
        self.change(|book| {
            let new = Arc::new(new);
            match book.all.iter_mut().find(|e| e.id == id) {
                Some(e) => *e = new,
                None => book.all.push(new),
            }
            Ok(())
        })?;
        {
            let mut live = self.live();
            let now = live.of.entry(id).or_default();
            (now.failing, now.told) = (0, false);
            now.problem.clear();
            now.next = on.then(Instant::now);
        }
        self.wake();
        Ok(change)
    }

    /// Removes the account `id` and gives its name. Waits for the disk.
    ///
    /// # Errors
    /// If there is none, or the files cannot be changed.
    pub fn remove(&self, id: u64) -> Result<String, Failed> {
        let _one = self.one();
        let gone = self.change(|book| {
            let at = book.all.iter().position(|e| e.id == id);
            at.map(|at| book.all.remove(at))
                .ok_or_else(|| "this account is gone already".to_owned())
        })?;
        self.live().of.remove(&id);
        // It is named nowhere any more, so what is left of it does nothing.
        match std::fs::remove_file(self.folder.join(gone.file())) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                eprintln!("wardeon-hub: {}: {e}", gone.file());
            }
            _ => {}
        }
        Ok(gone.name.clone())
    }

    fn wake(&self) {
        // If it is full, the task is about to look.
        let _ = self.wake.try_send(());
    }

    /// Has the account `id` read now.
    ///
    /// # Errors
    /// If it is off, or the hub is at it already.
    pub fn refresh(&self, id: u64) -> Result<(), String> {
        if !self.find(id)?.on {
            return Err("this account is off".into());
        }
        {
            let mut live = self.live();
            let now = live.of.entry(id).or_default();
            let soon = Instant::now();
            if now.reading || now.next.is_some_and(|n| n <= soon) {
                return Err("the hub is at it already".into());
            }
            now.next = Some(soon);
        }
        self.wake();
        Ok(())
    }

    /// Has all that are on read from now on.
    fn begin(&self) {
        let mut live = self.live();
        let on: Vec<_> = live
            .book
            .all
            .iter()
            .filter(|e| e.on)
            .map(|e| e.id)
            .collect();
        for id in on {
            live.of.entry(id).or_default().next = Some(Instant::now());
        }
    }

    /// The account that is to be read now, or how long until there is one.
    /// It counts as being read from then on.
    fn due(&self) -> (Option<Arc<Entry>>, Option<Duration>) {
        let mut live = self.live();
        let clock = Instant::now();
        let all = live.book.all.iter();
        let all = all.filter_map(|e| Some((live.of.get(&e.id)?.next?, e)));
        let Some((next, e)) = all.min_by_key(|(next, _)| *next) else {
            return (None, None);
        };
        if next > clock {
            return (None, Some(next - clock));
        }
        let e = Arc::clone(e);
        let now = live.of.entry(e.id).or_default();
        now.next = None;
        now.reading = true;
        (Some(e), None)
    }

    /// Whether `e` is still what an administrator wants.
    fn is_wanted(&self, e: &Arc<Entry>) -> bool {
        self.find(e.id).is_ok_and(|now| Arc::ptr_eq(&now, e))
    }

    /// How far `e` was read. Waits for the disk.
    fn at(&self, e: &Entry, now: i64) -> Result<At, String> {
        use std::io::Read as _;
        // Each file of the last hour takes some thirty bytes.
        const MAX_FILE: u64 = 64 << 20;
        let path = self.folder.join(e.file());
        let mut text = String::new();
        match std::fs::File::open(&path).and_then(|f| f.take(MAX_FILE).read_to_string(&mut text)) {
            Ok(_) => At::parse(&text).ok_or_else(|| {
                format!(
                    "{} does not say how far the account was read; turn it off and on to begin \
                     anew",
                    path.display()
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Ok(At::from(now / 1_000_000_000 - FIRST))
            }
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Writes down how far `e` was read, unless it was changed meanwhile.
    fn keep(&self, e: &Arc<Entry>, at: &At) -> Result<(), String> {
        let _one = self.one();
        if !self.is_wanted(e) {
            return Err("this account was changed".into());
        }
        replace(&self.folder, &e.file(), &at.text())
            .map_err(|e| format!("how far it was read cannot be written down: {e}"))
    }

    /// Counts `n` entries of `e`, of which the last happened at `last`.
    fn count(&self, e: &Entry, n: u64, last: i64) {
        if let Some(now) = self.live().of.get_mut(&e.id) {
            now.entries += n;
            now.last = now.last.max(last);
        }
    }

    /// Takes what came of reading `e`, and gives what there is to tell of it.
    fn done(
        &self,
        e: &Arc<Entry>,
        done: Result<(), String>,
        t: &trail::Tally,
        clock: i64,
    ) -> Option<Word> {
        let wanted = self.is_wanted(e);
        let mut live = self.live();
        let now = live.of.get_mut(&e.id)?;
        now.reading = false;
        if !wanted {
            // It is another by now, and that one's turn comes.
            return None;
        }
        now.next.get_or_insert(Instant::now() + EVERY);
        now.left_out += t.left_out;
        if t.left_out > 0 {
            now.bad.clone_from(&t.bad);
            eprintln!(
                "wardeon-hub: the cloud account {}: left out {}",
                e.name, t.bad
            );
        }
        let word = |fails| {
            Some(Word {
                name: e.name.clone(),
                fails,
            })
        };
        match done {
            Ok(()) => {
                now.read = clock;
                now.failing = 0;
                now.problem.clear();
                return if now.told { word(None) } else { None };
            }
            Err(why) => {
                if now.problem != why {
                    eprintln!(
                        "wardeon-hub: cannot read the cloud account {}: {why}",
                        e.name
                    );
                }
                if now.failing == 0 {
                    now.failing = clock;
                }
                now.problem = why;
            }
        }
        if now.told || clock - now.failing < PATIENCE {
            return None;
        }
        word(Some(now.problem.clone()))
    }

    /// `w` was told.
    fn told(&self, e: &Entry, w: &Word) {
        if let Some(now) = self.live().of.get_mut(&e.id) {
            now.told = w.fails.is_some();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    const MINUTE: i64 = 60 * 1_000_000_000;
    const START: i64 = 1_800_000_000 * 1_000_000_000;

    fn given(name: &str, bucket: &str) -> CloudAccount {
        CloudAccount {
            id: 0,
            name: name.into(),
            enabled: true,
            aws: Some(AwsLogs {
                access_key_id: "AKIAEXAMPLE".into(),
                secret_access_key: "a+b/c=".into(),
                bucket: bucket.into(),
                region: "eu-west-1".into(),
                prefix: "/logs/all of them/AWSLogs/".into(),
                cloudtrail: true,
                guardduty: false,
            }),
        }
    }

    #[test]
    fn what_was_set_up_is_there_after_a_start() {
        let dir = Dir::new();
        let (all, _task) = Clouds::open(dir.path(), None).unwrap();
        let id = all.set(&given("acme-aws", "acme-trail"), "gembit", START);
        let id = id.map_err(|_| ()).unwrap().id;
        let before = all.all();
        // One of a later hub is kept as it is.
        let path = dir.path().join(FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let later = "aws 7\nname later\nlake yes\n";
        std::fs::write(&path, format!("{text}{later}")).unwrap();

        let (all, _task) = Clouds::open(dir.path(), None).unwrap();
        let (one, unread) = all.all();
        let of = |all: &[CloudAccountStatus]| all.iter().map(|s| s.account.clone()).collect();
        let (one, before): (Vec<_>, Vec<_>) = (of(&one), of(&before.0));
        assert_eq!((&one, unread), (&before, 1));
        let aws = one.first().cloned().flatten().and_then(|a| a.aws).unwrap();
        assert_eq!(aws.prefix, "logs/all of them");
        assert_eq!(all.find(id).unwrap().aws.key.secret, "a+b/c=");
        assert!(is_account(dir.path(), "acme-aws").unwrap());
        assert!(!is_account(dir.path(), "acme").unwrap());
        assert!(!is_account(Dir::new().path(), "acme-aws").unwrap());
        all.set(&given("more", "other-trail"), "gembit", START)
            .map_err(|_| ())
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with(later), "{text}");
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        let dir = Dir::new();
        let (all, _task) = Clouds::open(dir.path(), None).unwrap();
        let no = |change: fn(&mut AwsLogs)| {
            let mut g = given("acme", "acme-trail");
            g.aws.as_mut().map(change);
            match all.set(&g, "gembit", START) {
                Err(Failed::Asked(why)) => why,
                Err(Failed::File(e)) => e.to_string(),
                Ok(_) => String::new(),
            }
        };
        assert!(no(|a| a.bucket = "a/../b".into()).contains("name of a bucket"));
        assert!(no(|a| a.region = "eu.evil.example/-".into()).contains("the region"));
        assert!(no(|a| a.access_key_id = "A\nsecret x".into()).contains("the ID"));
        assert!(no(|a| a.secret_access_key = "a b".into()).contains("the secret"));
        assert!(no(|a| a.prefix = "a\nsecret x".into()).contains("a folder"));
        assert!(no(|a| a.cloudtrail = false).contains("which logs"));
        assert!(all.all().0.is_empty());
        assert_eq!(no(|_| ()), "");
    }

    #[test]
    fn an_account_out_of_reach_is_told_after_an_hour_and_once() {
        let dir = Dir::new();
        let (all, _task) = Clouds::open(dir.path(), None).unwrap();
        let id = all.set(&given("acme", "acme-trail"), "gembit", START);
        let e = all.find(id.map_err(|_| ()).unwrap().id).unwrap();
        let t = trail::Tally::default();
        let fails = |minutes: i64| {
            let w = all.done(&e, Err("no".into()), &t, START + minutes * MINUTE);
            if let Some(w) = &w {
                all.told(&e, w);
            }
            w.map(|w| w.fails.unwrap_or_default())
        };
        assert_eq!([fails(0), fails(59)], [None, None]);
        assert_eq!([fails(60), fails(65)], [Some("no".into()), None]);
        let works = || all.done(&e, Ok(()), &t, START + 70 * MINUTE);
        let w = works().unwrap();
        assert_eq!(w.fails, None);
        // It is told again where that could not be stored.
        assert_eq!(
            works(),
            Some(Word {
                name: "acme".into(),
                fails: None
            })
        );
        all.told(&e, &w);
        assert_eq!(works(), None);
        // It counts anew.
        assert_eq!(
            [fails(80), fails(139), fails(140)],
            [None, None, Some("no".into())]
        );
    }

    #[test]
    fn what_was_read_for_an_account_that_changed_since_does_not_count() {
        let dir = Dir::new();
        let (all, _task) = Clouds::open(dir.path(), None).unwrap();
        let mut g = given("acme", "acme-trail");
        g.id = all.set(&g, "gembit", START).map_err(|_| ()).unwrap().id;
        let (before, _) = all.due();
        let before = before.unwrap();
        assert!(all.due().0.is_none(), "it is being read");
        let mut at = all.at(&before, START).unwrap();
        g.aws = given("acme", "another-trail").aws;
        all.set(&g, "gembit", START).map_err(|_| ()).unwrap();
        assert!(all.keep(&before, &at).is_err());
        assert_eq!(
            all.done(&before, Ok(()), &trail::Tally::default(), START),
            None
        );
        assert_eq!(all.all().0.first().map(|s| s.read_unix_nanos), Some(0));
        let (after, _) = all.due();
        at = all.at(&after.unwrap(), START).unwrap();
        assert_eq!(at, At::from(START / 1_000_000_000 - FIRST));
    }
}
