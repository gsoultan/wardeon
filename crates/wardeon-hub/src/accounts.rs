// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may use the hub: the accounts that sign in to the console, and the
//! agents that send events.
//!
//! They are in one small text file in the hub's folder, which only its
//! owner can read. The hub and `wardeon-hub account` and `agent` on the
//! command line both change it, one at a time behind a lock, and each
//! change replaces the file whole, so a crash leaves the old one or the new
//! one. It holds what [`secret`](crate::secret) keeps, so reading it gives
//! nobody a password or a key. It does give the secrets of the second
//! [factors](crate::factor), which are of no use without a password.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::factor::{Factor, Secret};
use crate::secret::{Digest, Password, hex, unhex};

const FILE: &str = "access";
const LOCK: &str = "access.lock";
/// The first line, so an older hub refuses a file it would misread.
const HEAD: &str = "wardeon-access 1";

/// Ceilings, so the file and what is read from it stay small.
const MAX_ACCOUNTS: usize = 200;
const MAX_AGENTS: usize = 10_000;
/// More than the ceilings above can fill.
const MAX_FILE_BYTES: u64 = 4 << 20;
/// The longest name of an account or an agent.
pub const MAX_NAME_BYTES: usize = 128;

/// The sender of what the hub says about itself. No agent may have it.
pub const HUB: &str = "wardeon-hub";

/// What an account may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// See everything.
    Viewer,
    /// See everything, and work on alerts.
    Analyst,
    /// See everything, and change it.
    Admin,
}

impl Role {
    /// The word for it in the file and on the command line.
    pub fn word(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }

    /// The role with this word.
    pub fn parse(word: &str) -> Option<Role> {
        [Role::Viewer, Role::Analyst, Role::Admin]
            .into_iter()
            .find(|r| r.word() == word)
    }
}

/// Someone who signs in to the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub role: Role,
    pub password: Password,
    /// When it was added, in seconds since 1970.
    pub added: i64,
    /// `None` until it sets one up, which is the first thing it must do.
    pub factor: Option<Factor>,
}

/// Something that sends events: an agent, or a gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agent {
    pub name: String,
    pub key: Digest,
    /// When it was added, in seconds since 1970.
    pub added: i64,
}

/// What the file says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Book {
    pub accounts: Vec<Account>,
    pub agents: Vec<Agent>,
}

/// Which version of the file was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    changed: Option<SystemTime>,
    len: u64,
    inode: u64,
}

/// Whether `name` can be an account's or an agent's: nothing that would
/// need quoting in a shell, a header or the file.
///
/// # Errors
/// If not, with what a name may be.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"._-@:+".contains(&b);
    if name.is_empty() || name.len() > MAX_NAME_BYTES || !name.bytes().all(ok) {
        return Err(format!(
            "a name is 1 to {MAX_NAME_BYTES} letters, digits and . _ - @ : +"
        ));
    }
    Ok(())
}

impl Book {
    /// The account called `name`.
    pub fn account(&self, name: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.name == name)
    }

    /// Adds an account.
    ///
    /// # Errors
    /// If the name is taken or cannot be one, or there are too many.
    pub fn add_account(&mut self, a: Account) -> Result<(), String> {
        check_name(&a.name)?;
        if self.account(&a.name).is_some() {
            return Err(format!("there is an account called {} already", a.name));
        }
        if self.accounts.len() >= MAX_ACCOUNTS {
            return Err(format!("there are {MAX_ACCOUNTS} accounts, the most"));
        }
        self.accounts.push(a);
        Ok(())
    }

    fn account_mut(&mut self, name: &str) -> Result<&mut Account, String> {
        let a = self.accounts.iter_mut().find(|a| a.name == name);
        a.ok_or_else(|| format!("there is no account called {name}"))
    }

    /// Gives an account another password.
    ///
    /// # Errors
    /// If there is no such account.
    pub fn set_password(&mut self, name: &str, password: Password) -> Result<(), String> {
        self.account_mut(name)?.password = password;
        Ok(())
    }

    /// Lets an account do something else than before, from now on.
    ///
    /// # Errors
    /// If there is no such account.
    pub fn set_role(&mut self, name: &str, role: Role) -> Result<(), String> {
        self.account_mut(name)?.role = role;
        Ok(())
    }

    /// Gives an account another second factor. `now` is the secret of the
    /// one it must have at this moment: of two that are set at once, one is
    /// refused.
    ///
    /// # Errors
    /// If there is no such account, or it has another one.
    pub fn set_factor(
        &mut self,
        name: &str,
        now: Option<Secret>,
        factor: Factor,
    ) -> Result<(), String> {
        let a = self.account_mut(name)?;
        if a.factor.as_ref().map(|f| f.secret) != now {
            return Err("the second factor was changed at the same time; sign in again".into());
        }
        a.factor = Some(factor);
        Ok(())
    }

    /// Takes the second factor of an account away, so that it must set up
    /// another.
    ///
    /// # Errors
    /// If there is no such account, or it has none.
    pub fn forget_factor(&mut self, name: &str) -> Result<(), String> {
        let gone = self.account_mut(name)?.factor.take();
        gone.map(drop)
            .ok_or_else(|| format!("{name} has no second factor, and sets one up when signing in"))
    }

    /// Takes away one of an account's recovery codes, which is how it is
    /// used.
    ///
    /// # Errors
    /// If the account has no such code any more.
    pub fn use_recovery(&mut self, name: &str, code: &Digest) -> Result<(), String> {
        let codes = self.account_mut(name)?.factor.as_mut();
        let codes = codes.map(|f| &mut f.recovery);
        let at = codes
            .as_ref()
            .and_then(|c| c.iter().position(|c| c == code));
        match (codes, at) {
            (Some(codes), Some(at)) => {
                codes.remove(at);
                Ok(())
            }
            _ => Err("this recovery code was used already".into()),
        }
    }

    /// Removes an account.
    ///
    /// # Errors
    /// If there is no such account.
    pub fn remove_account(&mut self, name: &str) -> Result<(), String> {
        let before = self.accounts.len();
        self.accounts.retain(|a| a.name != name);
        if self.accounts.len() == before {
            return Err(format!("there is no account called {name}"));
        }
        Ok(())
    }

    /// Adds an agent.
    ///
    /// # Errors
    /// If the name is taken or cannot be one, or there are too many.
    pub fn add_agent(&mut self, a: Agent) -> Result<(), String> {
        check_name(&a.name)?;
        if a.name == HUB {
            return Err(format!("{HUB} is the hub's own name"));
        }
        if self.agents.iter().any(|b| b.name == a.name) {
            return Err(format!("there is an agent called {} already", a.name));
        }
        if self.agents.len() >= MAX_AGENTS {
            return Err(format!("there are {MAX_AGENTS} agents, the most"));
        }
        self.agents.push(a);
        Ok(())
    }

    /// Gives an agent another key; the old one no longer works.
    ///
    /// # Errors
    /// If there is no such agent.
    pub fn set_key(&mut self, name: &str, key: Digest) -> Result<(), String> {
        let a = self.agents.iter_mut().find(|a| a.name == name);
        a.ok_or_else(|| format!("there is no agent called {name}"))?
            .key = key;
        Ok(())
    }

    /// Removes an agent, and with it what its key was good for.
    ///
    /// # Errors
    /// If there is no such agent.
    pub fn remove_agent(&mut self, name: &str) -> Result<(), String> {
        let before = self.agents.len();
        self.agents.retain(|a| a.name != name);
        if self.agents.len() == before {
            return Err(format!("there is no agent called {name}"));
        }
        Ok(())
    }

    fn parse(text: &str) -> Result<Book, String> {
        let mut lines = text.lines().zip(1u32..);
        if lines.next().map(|(l, _)| l) != Some(HEAD) {
            return Err(format!("does not begin with {HEAD:?}"));
        }
        let mut book = Book::default();
        for (line, n) in lines.filter(|(l, _)| !l.is_empty()) {
            let mut w = line.split(' ');
            let mut read = || {
                let kind = w.next()?;
                let (name, added) = (w.next()?.to_owned(), w.next()?.parse().ok()?);
                match kind {
                    "account" => {
                        let (role, password) = (w.next()?, w.next()?);
                        let factor = match w.next() {
                            Some(text) => Some(Factor::parse(text)?),
                            None => None,
                        };
                        book.accounts.push(Account {
                            name,
                            role: Role::parse(role)?,
                            password: Password::parse(password)?,
                            added,
                            factor,
                        });
                    }
                    "agent" => {
                        let key = unhex(w.next()?)?;
                        book.agents.push(Agent { name, key, added });
                    }
                    _ => return None,
                }
                w.next().is_none().then_some(())
            };
            // The line itself is not repeated: it may hold a hash.
            read().ok_or_else(|| format!("line {n} cannot be read"))?;
        }
        let mut names = HashSet::new();
        let agents = book.agents.iter().map(|a| ("agent", &a.name));
        let accounts = book.accounts.iter().map(|a| ("account", &a.name));
        for named in agents.chain(accounts) {
            if check_name(named.1).is_err() || !names.insert(named) {
                return Err("a name is there twice, or is not one".into());
            }
        }
        Ok(book)
    }

    fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut s = format!("{HEAD}\n");
        for a in &self.accounts {
            let (name, role) = (&a.name, a.role.word());
            let _ = write!(s, "account {name} {} {role} {}", a.added, a.password);
            if let Some(f) = &a.factor {
                let _ = write!(s, " {f}");
            }
            s.push('\n');
        }
        for a in &self.agents {
            let _ = writeln!(s, "agent {} {} {}", a.name, a.added, hex(&a.key));
        }
        s
    }
}

/// Where the file is.
#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
}

/// Why a change was not made.
#[derive(Debug)]
pub enum Failed {
    /// It makes no sense, in words for whoever asked.
    Asked(String),
    /// The file could not be read or written.
    File(io::Error),
}

impl From<io::Error> for Failed {
    fn from(e: io::Error) -> Failed {
        Failed::File(e)
    }
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failed::Asked(why) => f.write_str(why),
            Failed::File(e) => e.fmt(f),
        }
    }
}

impl Store {
    /// The store in the hub's folder.
    pub fn new(dir: &Path) -> Store {
        Store {
            dir: dir.to_owned(),
        }
    }

    /// The file.
    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// Which version of the file is there now; `None` for no file.
    ///
    /// # Errors
    /// If the system does not say.
    pub fn stamp(&self) -> io::Result<Option<Stamp>> {
        match std::fs::metadata(self.path()) {
            Ok(m) => Ok(Some(Stamp {
                changed: m.modified().ok(),
                len: m.len(),
                inode: inode(&m),
            })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(self.named(&e)),
        }
    }

    /// Reads the file; no file is an empty book.
    ///
    /// # Errors
    /// If it is there and cannot be read or makes no sense. A damaged file
    /// must not look like one that lets nobody in, or everybody.
    pub fn read(&self) -> io::Result<Book> {
        use std::io::Read as _;
        let mut text = String::new();
        let file = match File::open(self.path()) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Book::default()),
            Err(e) => return Err(self.named(&e)),
        };
        file.take(MAX_FILE_BYTES)
            .read_to_string(&mut text)
            .map_err(|e| self.named(&e))?;
        Book::parse(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, self.message(&e)))
    }

    /// Reads the file, lets `change` change it and writes it back, with
    /// nobody else changing it meanwhile.
    ///
    /// # Errors
    /// If `change` refuses, or the file cannot be read or written. Then it
    /// is as it was.
    pub fn change<T>(
        &self,
        change: impl FnOnce(&mut Book) -> Result<T, String>,
    ) -> Result<T, Failed> {
        std::fs::create_dir_all(&self.dir).map_err(|e| self.named(&e))?;
        let lock = private(&self.dir.join(LOCK), &self.dir).map_err(|e| self.named(&e))?;
        // Held until it is dropped, or this process ends however it does.
        lock.lock().map_err(|e| self.named(&e))?;
        let mut book = self.read()?;
        let done = change(&mut book).map_err(Failed::Asked)?;
        replace(&self.dir, FILE, &book.text()).map_err(|e| self.named(&e))?;
        Ok(done)
    }

    fn named(&self, e: &io::Error) -> io::Error {
        io::Error::new(e.kind(), self.message(e))
    }

    fn message(&self, e: &dyn std::fmt::Display) -> String {
        format!("{}: {e}", self.path().display())
    }
}

/// Replaces the file `name` in `dir` by one with `content`, whole or not
/// at all. Only the owner of `dir` can read it.
///
/// # Errors
/// If it cannot be written. Then it is as it was.
pub fn replace(dir: &Path, name: &str, content: &(impl AsRef<[u8]> + ?Sized)) -> io::Result<()> {
    replace_by(dir, name, |f| f.write_all(content.as_ref()))
}

/// The same with what `write` writes, unless that is an error.
pub fn replace_by(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let new = dir.join(format!("{name}.new"));
    // What a crash left would keep its owner and mode.
    let _ = std::fs::remove_file(&new);
    let mut f = private(&new, dir)?;
    if let Err(e) = write(&mut f) {
        let _ = std::fs::remove_file(&new);
        return Err(e);
    }
    f.sync_all()?;
    std::fs::rename(&new, dir.join(name))?;
    // So that the new name survives a power cut too.
    File::open(dir)?.sync_all()
}

#[cfg(unix)]
fn inode(m: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(m)
}

#[cfg(not(unix))]
fn inode(_: &std::fs::Metadata) -> u64 {
    0
}

/// Opens a file only its owner can read, made if need be. It belongs to
/// whoever `folder` belongs to: an administrator runs the command line as
/// root, and the hub, which does not run as root, must still read it.
#[cfg(unix)]
fn private(path: &Path, folder: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, fchown};
    let folder = std::fs::metadata(folder)?;
    let mut o = OpenOptions::new();
    let f = o.create(true).truncate(false).write(true);
    let f = f.mode(0o600).open(path)?;
    let m = f.metadata()?;
    if (m.uid(), m.gid()) != (folder.uid(), folder.gid()) {
        fchown(&f, Some(folder.uid()), Some(folder.gid()))?;
    }
    Ok(f)
}

#[cfg(not(unix))]
fn private(path: &Path, _: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).truncate(false).write(true).open(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::secret::digest;
    use crate::testing::Dir;

    fn account(name: &str, role: Role) -> Account {
        Account {
            name: name.into(),
            role,
            password: Password::none(),
            added: 1_798_000_000,
            factor: None,
        }
    }

    fn agent(name: &str) -> Agent {
        Agent {
            name: name.into(),
            key: digest(name),
            added: 1_798_000_000,
        }
    }

    #[test]
    fn what_is_added_is_there_for_the_next_reader() {
        let dir = Dir::new();
        let store = Store::new(dir.path());
        assert_eq!(store.read().unwrap(), Book::default());
        assert_eq!(store.stamp().unwrap(), None);
        store
            .change(|b| {
                b.add_account(account("gembit", Role::Admin))?;
                b.add_account(account("audit@example.com", Role::Viewer))?;
                b.add_agent(agent("gateon@edge-1"))
            })
            .unwrap();
        let first = store.stamp().unwrap();
        let book = store.read().unwrap();
        assert_eq!(book.account("gembit").map(|a| a.role), Some(Role::Admin));
        assert_eq!(book.accounts.len(), 2);
        assert_eq!(book.agents, [agent("gateon@edge-1")]);
        store.change(|b| b.remove_agent("gateon@edge-1")).unwrap();
        assert_ne!(store.stamp().unwrap(), first);
        assert_eq!(store.read().unwrap().agents, []);
    }

    #[test]
    fn a_second_factor_is_kept_and_its_recovery_codes_used_up() {
        let dir = Dir::new();
        let store = Store::new(dir.path());
        let (one, _) = Factor::new([1; 20]).unwrap();
        let (two, _) = Factor::new([2; 20]).unwrap();
        let mut left = one.clone();
        let used = left.recovery.remove(3);
        store
            .change(|b| {
                b.add_account(account("eve", Role::Viewer))?;
                b.add_account(account("gembit", Role::Admin))?;
                b.set_factor("gembit", None, one.clone())
            })
            .unwrap();
        let of = |name| store.read().unwrap().account(name).unwrap().factor.clone();
        assert_eq!((of("gembit"), of("eve")), (Some(one), None));
        let take = || store.change(|b| b.use_recovery("gembit", &used));
        take().unwrap();
        assert_eq!(of("gembit"), Some(left));
        assert!(take().is_err_and(|e| e.to_string().contains("used already")));
        // Of two that are set at once, the second comes too late.
        let set = |now, new: &Factor| store.change(|b| b.set_factor("gembit", now, new.clone()));
        assert!(set(None, &two).is_err_and(|e| e.to_string().contains("same time")));
        set(Some([1; 20]), &two).unwrap();
        assert_eq!(of("gembit"), Some(two));
    }

    #[test]
    fn a_change_that_makes_no_sense_changes_nothing() {
        let dir = Dir::new();
        let store = Store::new(dir.path());
        store.change(|b| b.add_agent(agent("web-1"))).unwrap();
        let before = store.stamp().unwrap();
        type Change = fn(&mut Book) -> Result<(), String>;
        let bad: [(&str, Change); 9] = [
            ("already", |b| b.add_agent(agent("web-1"))),
            ("own name", |b| b.add_agent(agent(HUB))),
            ("a name is", |b| b.add_agent(agent("web 1"))),
            ("a name is", |b| b.add_agent(agent("web\nagent x"))),
            ("a name is", |b| b.add_agent(agent(""))),
            ("a name is", |b| b.add_agent(agent(&"x".repeat(129)))),
            ("no agent", |b| b.remove_agent("web-2")),
            ("no agent", |b| b.set_key("web-2", [0; 32])),
            ("no account", |b| b.set_password("x", Password::none())),
        ];
        for (why, change) in bad {
            let e = store.change(change).err().map(|e| e.to_string());
            assert!(e.as_ref().is_some_and(|e| e.contains(why)), "{why}: {e:?}");
        }
        assert_eq!(store.stamp().unwrap(), before);
    }

    #[test]
    fn a_damaged_file_is_an_error_that_shows_no_hash() {
        let dir = Dir::new();
        let store = Store::new(dir.path());
        let key = hex(&digest("k"));
        for bad in [
            String::new(),
            "wardeon-access 2\n".into(),
            format!("{HEAD}\nagent web-1 1 {key}0\n"),
            format!("{HEAD}\nagent web-1 1 {key} more\n"),
            format!("{HEAD}\nagent web-1 1 {key}\nagent web-1 1 {key}\n"),
            format!("{HEAD}\naccount x 1 owner {}\n", Password::none()),
            format!("{HEAD}\naccount x 1 admin {} totp:00:\n", Password::none()),
            format!("{HEAD}\nsomething else 1\n"),
        ] {
            std::fs::write(store.path(), &bad).unwrap();
            let e = store.read().err().map(|e| e.to_string());
            assert!(e.as_ref().is_some_and(|e| !e.contains(&key)), "{e:?}");
            // And it is not written over.
            assert!(store.change(|_| Ok(())).is_err());
            assert_eq!(std::fs::read_to_string(store.path()).unwrap(), bad);
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_the_file() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = Dir::new();
        let store = Store::new(dir.path());
        store.change(|b| b.add_agent(agent("web-1"))).unwrap();
        for f in [FILE, LOCK] {
            let m = std::fs::metadata(dir.path().join(f)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "{f}");
        }
        // Run as root over a folder that is somebody else's, as an
        // administrator would.
        if std::os::unix::fs::chown(dir.path(), Some(12_345), Some(12_345)).is_ok() {
            store.change(|b| b.add_agent(agent("web-2"))).unwrap();
            let m = std::fs::metadata(store.path()).unwrap();
            assert_eq!((m.uid(), m.gid()), (12_345, 12_345));
        }
    }

    #[test]
    fn changes_at_the_same_time_are_all_kept() {
        let dir = Dir::new();
        let store = Store::new(dir.path());
        std::thread::scope(|s| {
            for t in 0..4 {
                let store = &store;
                s.spawn(move || {
                    for i in 0..10 {
                        let name = format!("agent-{t}-{i}");
                        store.change(|b| b.add_agent(agent(&name))).unwrap();
                    }
                });
            }
        });
        assert_eq!(store.read().unwrap().agents.len(), 40);
    }
}
