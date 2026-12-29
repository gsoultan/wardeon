// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who is asking: checks the session of a person and the key of an agent
//! on every call.
//!
//! [`Guard`] stands in front of every service, and [`need`] says what each
//! method asks for. A method nobody listed there needs an administrator, so
//! forgetting one closes it rather than opens it.
//!
//! Sessions are in memory only: a hub that restarts asks everybody to sign
//! in again. Accounts and keys are read again when their file changes, at
//! most once a second, so what the command line changes counts at once.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kinetio::sync::mpsc;
use kinetio_http::Request;
use kinetio_http::grpc::{Call, GrpcService, Status};

use crate::accounts::{Account, Agent, Book, Failed, Role, Stamp, Store};
use crate::secret::{Digest, Password, digest, token};
use crate::silence::Seen;

/// The cookie a session is in.
const COOKIE: &str = "wardeon_session";
/// What an agent's key begins with.
pub const KEY_PREFIX: &str = "wardeon_agent_";

/// How long a session lasts, used or not, and how long it lasts unused.
pub const SESSION_AGE: Duration = Duration::from_secs(12 * 3600);
const SESSION_IDLE: Duration = Duration::from_secs(2 * 3600);
/// Sessions at once: of one account, and of all.
const MAX_SESSIONS_EACH: usize = 20;
const MAX_SESSIONS: usize = 1000;

/// How often the file is asked whether it has changed.
const LOOK: Duration = Duration::from_secs(1);

/// Failed sign-ins an address may make before it has to wait, and the waits
/// after that: twice as long each time.
const FREE_TRIES: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(300);
/// An address is forgotten after this long without a failure.
const FORGET: Duration = Duration::from_secs(3600);
/// Addresses remembered.
const MAX_ADDRESSES: usize = 1024;
/// Passwords being checked or waiting to be. One is checked at a time, for
/// about 70 ms, so a flood of sign-ins costs at most one core and those who
/// wait are not kept long.
const MAX_CHECKS: usize = 16;

/// The largest message read from somebody who is not known yet. A name and a
/// password fit many times over.
pub const MAX_STRANGERS_BYTES: usize = 4 * 1024;

/// The longest name of a client kept, such as `wardeon-agent/0.0.1`.
const MAX_CLIENT_BYTES: usize = 64;

/// What a method asks of who calls it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Nothing: signing in, and asking whether one is.
    Nothing,
    /// Someone signed in, who may do this.
    Role(Role),
    /// An agent's key. Checked by the method, which knows the sender.
    Key,
}

/// What `method` of `service` asks for.
pub fn need(service: &str, method: &str) -> Need {
    match (service, method) {
        ("wardeon.v1.AccessService", "GetSession" | "SignIn") => Need::Nothing,
        ("wardeon.v1.IngestService", "Push") => Need::Key,
        ("wardeon.v1.AccessService", "SignOut" | "ChangePassword")
        | ("wardeon.v1.HubService", "GetStatus" | "SearchEvents")
        | ("wardeon.v1.DetectionService", "ListAlerts" | "GetAlert" | "ListRules")
        | ("wardeon.v1.AgentService", "ListAgents") => Need::Role(Role::Viewer),
        _ => Need::Role(Role::Admin),
    }
}

/// A service behind a check of who calls it.
#[derive(Clone)]
pub struct Guard<S> {
    inner: S,
    access: Arc<Access>,
}

impl<S> Guard<S> {
    /// `inner`, for those `access` lets through.
    pub fn new(inner: S, access: &Arc<Access>) -> Guard<S> {
        Guard {
            inner,
            access: Arc::clone(access),
        }
    }
}

impl<S: GrpcService> GrpcService for Guard<S> {
    const NAME: &'static str = S::NAME;

    async fn call(&self, method: &str, mut call: Call<'_>) -> Result<(), Status> {
        match need(S::NAME, method) {
            Need::Role(role) => {
                self.access.who(&call.request(), role)?;
            }
            Need::Nothing => call = call.max_message_size(MAX_STRANGERS_BYTES),
            // Checked before it is read.
            Need::Key => {}
        }
        self.inner.call(method, call).await
    }
}

/// Someone signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    pub name: String,
    pub role: Role,
}

struct Session {
    account: String,
    /// The account's password when it signed in. With another one now, the
    /// session is over: that is what changing it is for.
    password: Password,
    began: Instant,
    used: Instant,
}

/// An address that failed to sign in.
struct Tries {
    failed: u32,
    last: Instant,
    until: Instant,
}

struct Live {
    looked: Option<Instant>,
    stamp: Option<Stamp>,
    book: Book,
    /// Which agent each key is of.
    keys: HashMap<Digest, usize>,
    sessions: HashMap<Digest, Session>,
    tries: HashMap<IpAddr, Tries>,
    seen: HashMap<String, Seen>,
    /// Wakes whoever looks after what is seen.
    tell: Option<mpsc::Sender<()>>,
    /// The address that last called with a key nobody has.
    stranger: Option<IpAddr>,
    /// The file could not be read when it last changed, which is said once.
    unreadable: bool,
}

/// Who may use the hub, and who is using it.
pub struct Access {
    store: Store,
    live: Mutex<Live>,
    /// Held while a password is checked.
    checking: Mutex<()>,
    checks: AtomicUsize,
    /// Calls with a key nobody has, or none.
    strangers: AtomicU64,
}

/// A sign-in that may go on to check a password.
pub struct Attempt {
    access: Arc<Access>,
    from: Option<IpAddr>,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.access.checks.fetch_sub(1, Relaxed);
    }
}

impl Access {
    /// Reads who may use the hub from its folder.
    ///
    /// # Errors
    /// If the file is there and cannot be read.
    pub fn open(dir: &Path) -> io::Result<Access> {
        let access = Access {
            store: Store::new(dir),
            live: Mutex::new(Live {
                looked: None,
                stamp: None,
                book: Book::default(),
                keys: HashMap::new(),
                sessions: HashMap::new(),
                tries: HashMap::new(),
                seen: HashMap::new(),
                tell: None,
                stranger: None,
                unreadable: false,
            }),
            checking: Mutex::new(()),
            checks: AtomicUsize::new(0),
            strangers: AtomicU64::new(0),
        };
        let stamp = access.store.stamp()?;
        let book = access.store.read()?;
        access.raw().take(book, stamp);
        Ok(access)
    }

    fn raw(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is known, with the file read again if it has changed.
    fn live(&self) -> MutexGuard<'_, Live> {
        let mut live = self.raw();
        if live.looked.is_none_or(|t| t.elapsed() >= LOOK) {
            self.look(&mut live);
        }
        live
    }

    /// Reads the file again if it has changed. One that cannot be read
    /// leaves what was known: a damaged file must not lock everybody out of
    /// the console that would show it, or drop every agent.
    fn look(&self, live: &mut Live) {
        live.looked = Some(Instant::now());
        let new = self.store.stamp().and_then(|stamp| {
            Ok(if stamp == live.stamp {
                None
            } else {
                Some((self.store.read()?, stamp))
            })
        });
        match new {
            Ok(new) => {
                if let Some((book, stamp)) = new {
                    live.take(book, stamp);
                }
                live.unreadable = false;
            }
            Err(e) => {
                if !std::mem::replace(&mut live.unreadable, true) {
                    eprintln!("wardeon-hub: {e}; going on with what was there before");
                }
            }
        }
    }

    /// Changes the file, and counts what changed at once. Waits for the
    /// disk, so not for a thread that serves requests.
    ///
    /// # Errors
    /// See [`Store::change`].
    pub fn change<T>(
        &self,
        change: impl FnOnce(&mut Book) -> Result<T, String>,
    ) -> Result<T, Failed> {
        let done = self.store.change(change)?;
        self.look(&mut self.raw());
        Ok(done)
    }

    /// Whether anybody can sign in.
    pub fn has_accounts(&self) -> bool {
        !self.live().book.accounts.is_empty()
    }

    /// Whether there is an account called `name`.
    pub fn is_account(&self, name: &str) -> bool {
        self.live().book.account(name).is_some()
    }

    /// Who is signed in with this request, if they may do what `role` may.
    ///
    /// # Errors
    /// If nobody is, or they may not.
    pub fn who(&self, req: &Request<'_>, role: Role) -> Result<Who, Status> {
        let who = self
            .session(req)
            .ok_or_else(|| Status::unauthenticated("sign in first"))?;
        if who.role < role {
            return Err(Status::permission_denied(format!(
                "only an account with the role {} can do this",
                role.word()
            )));
        }
        Ok(who)
    }

    /// Who is signed in with this request.
    pub fn session(&self, req: &Request<'_>) -> Option<Who> {
        self.whose(cookie(req)?)
    }

    /// Who has the session with this secret, unless it is over.
    fn whose(&self, secret: &str) -> Option<Who> {
        let id = digest(secret);
        let mut live = self.live();
        let Live { sessions, book, .. } = &mut *live;
        let s = sessions.get_mut(&id)?;
        let account = book
            .account(&s.account)
            .filter(|a| a.password == s.password)
            .filter(|_| s.began.elapsed() < SESSION_AGE && s.used.elapsed() < SESSION_IDLE);
        let Some(a) = account else {
            sessions.remove(&id);
            return None;
        };
        s.used = Instant::now();
        Some(Who {
            name: a.name.clone(),
            role: a.role,
        })
    }

    /// Lets the address of `req` try to sign in. The try counts as failed
    /// until [`sign_in`](Self::sign_in) says otherwise, so many at once
    /// count as many.
    ///
    /// # Errors
    /// If it has to wait, with for how long.
    pub fn attempt(self: &Arc<Self>, req: &Request<'_>) -> Result<Attempt, Status> {
        self.admit(address(req))
    }

    fn admit(self: &Arc<Self>, from: Option<IpAddr>) -> Result<Attempt, Status> {
        self.raw().count_try(from, Instant::now())?;
        let attempt = Attempt {
            access: Arc::clone(self),
            from,
        };
        if self.checks.fetch_add(1, Relaxed) >= MAX_CHECKS {
            return Err(Status::resource_exhausted(
                "too many people are signing in at once; try again in a moment",
            ));
        }
        Ok(attempt)
    }

    /// Checks a name and a password. Takes about 70 ms, one at a time.
    /// Gives the new session's secret, or `None` if they do not fit.
    ///
    /// # Errors
    /// If the system gives no random numbers.
    pub fn sign_in(
        &self,
        attempt: &Attempt,
        name: &str,
        password: &str,
    ) -> io::Result<Option<(Who, String)>> {
        let account = self.live().book.account(name).cloned();
        let kept = account
            .as_ref()
            .map_or_else(Password::none, |a| a.password.clone());
        let fits = {
            let _one = self.checking.lock().unwrap_or_else(PoisonError::into_inner);
            kept.is(password)
        };
        let Some(a) = account.filter(|_| fits) else {
            return Ok(None);
        };
        let who = Who {
            name: a.name.clone(),
            role: a.role,
        };
        let secret = self.begin(a)?;
        if let Some(from) = attempt.from {
            self.raw().tries.remove(&subnet(from));
        }
        Ok(Some((who, secret)))
    }

    /// Begins a session of `account` and gives its secret.
    fn begin(&self, account: Account) -> io::Result<String> {
        let secret = token("")?;
        let now = Instant::now();
        let mut live = self.raw();
        live.make_room(&account.name);
        live.sessions.insert(
            digest(&secret),
            Session {
                account: account.name,
                password: account.password,
                began: now,
                used: now,
            },
        );
        Ok(secret)
    }

    /// The cookie of a new session of `account`, for tests about something
    /// else than signing in.
    #[cfg(test)]
    pub fn let_in(&self, account: &str) -> String {
        format!("cookie: {COOKIE}={}\r\n", self.secret_of(account))
    }

    #[cfg(test)]
    fn secret_of(&self, account: &str) -> String {
        let a = self.live().book.account(account).cloned();
        a.and_then(|a| self.begin(a).ok()).unwrap_or_default()
    }

    /// Makes it look as if `agent` had not called for so long that it will be
    /// missed after `left`, and wakes whoever misses it.
    #[cfg(test)]
    pub fn miss(&self, agent: &str, left: Duration) {
        let live = &mut *self.live();
        if let Some(s) = live.seen.get_mut(agent) {
            s.age(left);
        }
        if let Some(t) = &live.tell {
            let _ = t.try_send(());
        }
    }

    /// Whether `password` is that of the account `name`. Takes about 70 ms.
    pub fn is_password(&self, _: &Attempt, name: &str, password: &str) -> bool {
        let kept = self.live().book.account(name).map(|a| a.password.clone());
        let _one = self.checking.lock().unwrap_or_else(PoisonError::into_inner);
        kept.is_some_and(|k| k.is(password))
    }

    /// Gives the account `name` another password. All its sessions end but
    /// that of `secret`, which is who changed it. Waits for the disk.
    ///
    /// # Errors
    /// See [`Store::change`].
    pub fn set_password(
        &self,
        attempt: &Attempt,
        secret: &str,
        name: &str,
        password: Password,
    ) -> Result<(), Failed> {
        self.store
            .change(|b| b.set_password(name, password.clone()))?;
        // Before the file is read again, which ends every session that has
        // the old one. A call in between may do that first, and then who
        // changed it signs in once more.
        let mut live = self.raw();
        if let Some(s) = live.sessions.get_mut(&digest(secret)) {
            s.password = password;
        }
        if let Some(from) = attempt.from {
            live.tries.remove(&subnet(from));
        }
        self.look(&mut live);
        Ok(())
    }

    /// Ends the session of this request.
    pub fn sign_out(&self, req: &Request<'_>) {
        if let Some(secret) = cookie(req) {
            self.raw().sessions.remove(&digest(secret));
        }
    }

    /// Checks that a call has some agent's key, before what it sends is
    /// read.
    ///
    /// # Errors
    /// If it has none, or one nobody has.
    pub fn agent(&self, req: &Request<'_>) -> Result<(), Status> {
        let key = bearer(req).map(digest);
        let mut live = self.live();
        if key.is_none_or(|k| !live.keys.contains_key(&k)) {
            live.stranger = address(req).or(live.stranger);
            self.strangers.fetch_add(1, Relaxed);
            return Err(Status::unauthenticated(if key.is_some() {
                "the hub does not know this key; add the agent on the console's Agents page and \
                 set WARDEON_AGENT_KEY to the key it gives"
            } else {
                "no key; add the agent on the console's Agents page and set WARDEON_AGENT_KEY to \
                 the key it gives"
            }));
        }
        Ok(())
    }

    /// Checks that what came with a call's key is from the agent the key is
    /// of, and records that the agent called.
    ///
    /// # Errors
    /// If it is somebody else's, or was replaced this moment.
    pub fn sender(&self, req: &Request<'_>, sender: &str) -> Result<(), Status> {
        let key = bearer(req).map(digest);
        let mut live = self.live();
        let Live {
            keys,
            book,
            seen,
            tell,
            ..
        } = &mut *live;
        let agent = key
            .and_then(|k| keys.get(&k))
            .and_then(|i| book.agents.get(*i))
            .ok_or_else(|| Status::unauthenticated("the hub does not know this key"))?;
        if agent.name != sender {
            return Err(Status::permission_denied(format!(
                "this key is of {}, not of {}; set WARDEON_AGENT_NAME to {0}, or add an agent \
                 with the other name",
                agent.name,
                sender.escape_debug()
            )));
        }
        // Allocates the first time an agent calls, and never again.
        if !seen.contains_key(sender) {
            seen.insert(sender.to_owned(), Seen::default());
        }
        if let Some(s) = seen.get_mut(sender) {
            let client = cut(
                req.header("user-agent").unwrap_or_default(),
                MAX_CLIENT_BYTES,
            );
            if s.called(client, crate::state::now(), Instant::now())
                && let Some(t) = tell
            {
                // Full means it is about to look.
                let _ = t.try_send(());
            }
        }
        Ok(())
    }

    /// Lets `tell` know when there is something new in what is
    /// [`seen`](Self::seen).
    pub fn tell(&self, tell: mpsc::Sender<()>) {
        self.raw().tell = Some(tell);
    }

    /// Looks at the agents there are, and at what is seen of those that
    /// called.
    pub fn seen<T>(&self, look: impl FnOnce(&[Agent], &mut HashMap<String, Seen>) -> T) -> T {
        let live = &mut *self.live();
        look(&live.book.agents, &mut live.seen)
    }

    /// `agent` sent this many events, and they are stored.
    pub fn took(&self, agent: &str, events: u64) {
        if let Some(s) = self.raw().seen.get_mut(agent) {
            s.events += events;
        }
    }

    /// Every agent by name, when it was added, and what it has done since
    /// the hub started.
    pub fn agents(&self) -> Vec<(String, i64, Seen)> {
        let live = self.live();
        let seen = |n: &str| live.seen.get(n).cloned().unwrap_or_default();
        let mut all: Vec<_> = live
            .book
            .agents
            .iter()
            .map(|a| (a.name.clone(), a.added, seen(&a.name)))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }

    /// How many calls came with a key nobody has or with none since the hub
    /// started, and where the last came from.
    pub fn strangers(&self) -> (u64, Option<IpAddr>) {
        (self.strangers.load(Relaxed), self.raw().stranger)
    }
}

impl Live {
    fn take(&mut self, book: Book, stamp: Option<Stamp>) {
        self.keys = (0..).zip(&book.agents).map(|(i, a)| (a.key, i)).collect();
        let agents: HashSet<&str> = book.agents.iter().map(|a| a.name.as_str()).collect();
        self.seen.retain(|n, _| agents.contains(n.as_str()));
        self.sessions.retain(|_, s| {
            book.account(&s.account)
                .is_some_and(|a| a.password == s.password)
        });
        (self.book, self.stamp) = (book, stamp);
    }

    /// Counts a try to sign in from `from`, unless it has to wait.
    fn count_try(&mut self, from: Option<IpAddr>, now: Instant) -> Result<(), Status> {
        let Some(from) = from.map(subnet) else {
            return Ok(());
        };
        if self.tries.len() >= MAX_ADDRESSES && !self.tries.contains_key(&from) {
            self.tries
                .retain(|_, t| now.saturating_duration_since(t.last) < FORGET);
            if self.tries.len() >= MAX_ADDRESSES {
                let oldest = self.tries.iter().min_by_key(|(_, t)| t.last);
                if let Some(a) = oldest.map(|(a, _)| *a) {
                    self.tries.remove(&a);
                }
            }
        }
        let t = self.tries.entry(from).or_insert(Tries {
            failed: 0,
            last: now,
            until: now,
        });
        if now.saturating_duration_since(t.last) >= FORGET {
            t.failed = 0;
        }
        let wait = t.until.saturating_duration_since(now);
        if !wait.is_zero() {
            return Err(Status::resource_exhausted(format!(
                "too many failed sign-ins from your address; try again in {} seconds",
                wait.as_millis().div_ceil(1000)
            )));
        }
        (t.failed, t.last) = (t.failed.saturating_add(1), now);
        if let Some(over) = t.failed.checked_sub(FREE_TRIES) {
            let wait = FIRST_WAIT.saturating_mul(1 << over.min(10));
            t.until = now + wait.min(LONGEST_WAIT);
        }
        Ok(())
    }

    /// Ends the sessions used longest ago where there are too many.
    fn make_room(&mut self, account: &str) {
        let over =
            |s: &Session| s.began.elapsed() >= SESSION_AGE || s.used.elapsed() >= SESSION_IDLE;
        self.sessions.retain(|_, s| !over(s));
        let of = |s: &Session| s.account == account;
        for (most, mine) in [(MAX_SESSIONS_EACH, true), (MAX_SESSIONS, false)] {
            let those = || self.sessions.iter().filter(|(_, s)| !mine || of(s));
            if those().count() >= most
                && let Some(id) = those().min_by_key(|(_, s)| s.used).map(|(id, _)| *id)
            {
                self.sessions.remove(&id);
            }
        }
    }
}

/// Every value of the header `name`, in the order they came.
fn values<'a>(req: &Request<'a>, name: &str) -> impl DoubleEndedIterator<Item = &'a str> {
    let all: Vec<_> = req
        .headers()
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .collect();
    all.into_iter()
}

/// The secret of the session in the request's cookies. Over HTTP/2 a
/// browser sends each cookie in a header of its own.
pub fn cookie<'a>(req: &Request<'a>) -> Option<&'a str> {
    values(req, "cookie")
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            let (name, value) = c.split_once('=')?;
            (name.trim() == COOKIE).then_some(value.trim())
        })
}

/// The header that gives the browser a session, or with no `secret` takes
/// it away. No script can read it and no other site can send it.
pub fn set_cookie(req: &Request<'_>, tls: bool, secret: Option<&str>) -> String {
    // A proxy in front that speaks TLS says so. A client that says it by
    // itself only keeps its own cookie from being sent in the clear.
    let secure = tls || req.header("x-forwarded-proto") == Some("https");
    format!(
        "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        secret.unwrap_or_default(),
        secret.map_or(0, |_| SESSION_AGE.as_secs()),
        if secure { "; Secure" } else { "" }
    )
}

/// The key in the request's `Authorization: Bearer` header.
fn bearer<'a>(req: &Request<'a>) -> Option<&'a str> {
    let (scheme, key) = req.header("authorization")?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(key.trim())
}

/// Where the request came from.
pub fn address(req: &Request<'_>) -> Option<IpAddr> {
    let peer = req.peer()?.ip();
    Some(behind(peer, values(req, "x-forwarded-for")))
}

/// Who `peer` speaks for, by the values of its `X-Forwarded-For` headers. A
/// proxy on this host is believed about that: the last address is the one it
/// saw itself. One on another host is not, because the hub cannot tell it
/// from anybody else there.
fn behind<'a>(peer: IpAddr, mut forwarded: impl DoubleEndedIterator<Item = &'a str>) -> IpAddr {
    let peer = peer.to_canonical();
    if peer.is_loopback()
        && let Some(last) = forwarded.next_back()
        && let Some(a) = last.rsplit(',').next()
        && let Ok(a) = a.trim().parse::<IpAddr>()
    {
        return a.to_canonical();
    }
    peer
}

/// What one person can hold many addresses of: in IPv6 a /64.
pub fn subnet(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V4(_) => a,
        IpAddr::V6(a) => Ipv6Addr::from_bits(a.to_bits() & (u128::MAX << 64)).into(),
    }
}

fn cut(s: &str, most: usize) -> &str {
    let mut end = s.len().min(most);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::{Dir, PASSWORD, key, people};

    fn ip(n: u32) -> Option<IpAddr> {
        Some(IpAddr::from(n.to_be_bytes()))
    }

    fn live() -> (Dir, Access) {
        let dir = Dir::new();
        people(dir.path());
        let access = Access::open(dir.path()).unwrap();
        (dir, access)
    }

    #[test]
    fn who_keeps_failing_waits_longer_each_time_and_nobody_else_does() {
        let (_dir, access) = live();
        let mut l = access.raw();
        let start = Instant::now();
        let mut now = start;
        for _ in 0..FREE_TRIES {
            l.count_try(ip(1), now).unwrap();
        }
        let mut waits = Vec::new();
        for _ in 0..9 {
            let e = l.count_try(ip(1), now).unwrap_err();
            let mut words = e.message().split(' ').filter_map(|w| w.parse::<u64>().ok());
            let wait = words.next_back().unwrap();
            waits.push(wait);
            // A moment before is too early, and asking again early does not
            // make it longer.
            now += Duration::from_secs(wait) - Duration::from_millis(1);
            assert!(l.count_try(ip(1), now).is_err());
            now += Duration::from_millis(1);
            l.count_try(ip(1), now).unwrap();
        }
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        l.count_try(ip(2), now).unwrap();
        // No address to go by, as over a Unix socket: nothing to slow down.
        l.count_try(None, now).unwrap();
        now += FORGET;
        for _ in 0..FREE_TRIES {
            l.count_try(ip(1), now).unwrap();
        }
        assert!(l.count_try(ip(1), now).is_err());
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let (_dir, access) = live();
        let mut l = access.raw();
        let now = Instant::now();
        let at = |s: &str| Some(s.parse().unwrap());
        for i in 0..FREE_TRIES {
            l.count_try(at(&format!("2001:db8::{i:x}")), now).unwrap();
        }
        assert!(l.count_try(at("2001:db8::ffff:1"), now).is_err());
        assert!(l.count_try(at("2001:db8:0:1::1"), now).is_ok());
    }

    #[test]
    fn a_flood_of_addresses_takes_no_more_room_and_forgets_the_oldest() {
        let (_dir, access) = live();
        let mut l = access.raw();
        let start = Instant::now();
        for i in 0..5_000 {
            let now = start + Duration::from_millis(u64::from(i));
            l.count_try(ip(i), now).unwrap();
        }
        assert_eq!(l.tries.len(), MAX_ADDRESSES);
        assert!(l.tries.contains_key(&ip(4_999).unwrap()));
        assert!(!l.tries.contains_key(&ip(0).unwrap()));
    }

    #[test]
    fn an_account_has_so_many_sessions_and_the_newest_are_kept() {
        let (_dir, access) = live();
        let first = access.let_in("eve");
        for _ in 0..MAX_SESSIONS_EACH + 5 {
            access.let_in("gembit");
        }
        let l = access.raw();
        let of = |n: &str| l.sessions.values().filter(|s| s.account == n).count();
        assert_eq!((of("gembit"), of("eve")), (MAX_SESSIONS_EACH, 1));
        let secret = first.trim().split('=').nth(1).unwrap();
        assert!(l.sessions.contains_key(&digest(secret)));
    }

    #[test]
    fn a_session_ends_with_age_and_with_the_account() {
        let (dir, access) = live();
        access.let_in("gembit");
        access.let_in("eve");
        // `Instant` cannot be set back, so the limits are checked on a
        // session made to look old.
        if let Some(s) = access.raw().sessions.values_mut().next() {
            s.used = s.used.checked_sub(SESSION_IDLE).unwrap();
        }
        access.raw().make_room("nobody");
        assert_eq!(access.raw().sessions.len(), 1);
        access.let_in("eve");
        // By another process, as the command line does.
        Store::new(dir.path())
            .change(|b| b.remove_account("eve"))
            .unwrap();
        access.look(&mut access.raw());
        let l = access.raw();
        assert!(l.sessions.values().all(|s| s.account == "gembit"));
    }

    #[test]
    fn only_a_proxy_on_this_host_is_believed_about_who_it_speaks_for() {
        for (peer, headers, from) in [
            ("127.0.0.1", &["203.0.113.9"][..], "203.0.113.9"),
            ("::1", &["2001:db8::1"], "2001:db8::1"),
            ("::ffff:127.0.0.1", &["::ffff:203.0.113.9"], "203.0.113.9"),
            // What came before the last is the client's own word.
            ("127.0.0.1", &["192.0.2.1, 203.0.113.9"], "203.0.113.9"),
            ("127.0.0.1", &["192.0.2.1", "203.0.113.9"], "203.0.113.9"),
            ("127.0.0.1", &["192.0.2.1", "nonsense"], "127.0.0.1"),
            ("127.0.0.1", &[], "127.0.0.1"),
            // Anybody can say anything.
            ("198.51.100.7", &["203.0.113.9"], "198.51.100.7"),
            ("::ffff:198.51.100.7", &["127.0.0.1"], "198.51.100.7"),
        ] {
            let got = behind(peer.parse().unwrap(), headers.iter().copied());
            assert_eq!(got, from.parse::<IpAddr>().unwrap(), "{peer} {headers:?}");
        }
    }

    #[test]
    fn a_session_that_is_over_lets_nobody_in() {
        let (_dir, access) = live();
        let old = |change: fn(&mut Session)| {
            let secret = access.secret_of("eve");
            assert_eq!(access.whose(&secret).unwrap().name, "eve");
            change(access.raw().sessions.get_mut(&digest(&secret)).unwrap());
            access.whose(&secret).is_none() && access.raw().sessions.is_empty()
        };
        assert!(old(|s| s.used = s.used.checked_sub(SESSION_IDLE).unwrap()));
        assert!(old(|s| s.began = s.began.checked_sub(SESSION_AGE).unwrap()));

        // The password was changed while somebody signed in with the old one.
        let eve = access.live().book.account("eve").cloned().unwrap();
        let new = Password::new("quite another password").unwrap();
        access.change(|b| b.set_password("eve", new)).unwrap();
        let secret = access.begin(eve).unwrap();
        assert_eq!(access.whose(&secret), None);
    }

    #[test]
    fn who_gets_the_password_right_starts_afresh() {
        let (_dir, access) = live();
        let access = Arc::new(access);
        for _ in 0..3 {
            for _ in 1..FREE_TRIES {
                access.admit(ip(1)).unwrap();
            }
            let last = access.admit(ip(1)).unwrap();
            assert!(access.sign_in(&last, "eve", PASSWORD).unwrap().is_some());
        }
    }

    #[test]
    fn an_agent_that_was_removed_leaves_nothing_behind() {
        let (_dir, access) = live();
        let seen = |n: &str| {
            access.raw().seen.insert(n.to_owned(), Seen::default());
        };
        seen("web-01");
        seen("web-02");
        access.change(|b| b.remove_agent("web-01")).unwrap();
        let left: Vec<_> = access.raw().seen.keys().cloned().collect();
        assert_eq!(left, ["web-02"]);
    }

    #[test]
    fn a_damaged_file_leaves_everybody_what_they_had() {
        let (dir, access) = live();
        let path = Store::new(dir.path()).path();
        std::fs::write(&path, "wardeon-access 1\nnonsense\n").unwrap();
        access.look(&mut access.raw());
        assert!(access.raw().unreadable);
        assert_eq!(access.agents().len(), 3);
        assert!(access.raw().keys.contains_key(&digest(&key("web-01"))));
        // But a hub does not start on one: it would not know anybody.
        assert!(Access::open(dir.path()).is_err());
        std::fs::remove_file(&path).unwrap();
        access.look(&mut access.raw());
        assert_eq!((access.agents().len(), access.raw().unreadable), (0, false));
    }

    #[test]
    fn only_so_many_passwords_wait_to_be_checked() {
        let (_dir, access) = live();
        let access = Arc::new(access);
        let mut waiting: Vec<_> = (0..MAX_CHECKS)
            .map(|_| access.admit(None).unwrap())
            .collect();
        assert!(
            access
                .admit(None)
                .is_err_and(|e| e.message().contains("at once"))
        );
        // One that is refused does not take a place, and one that is done
        // gives its place back.
        let a = waiting.pop().unwrap();
        drop(waiting);
        for _ in 0..MAX_CHECKS {
            access.admit(None).unwrap();
        }
        assert!(access.sign_in(&a, "eve", PASSWORD).unwrap().is_some());
        assert!(
            access
                .sign_in(&a, "eve", "something else")
                .unwrap()
                .is_none()
        );
        assert!(access.sign_in(&a, "nobody", PASSWORD).unwrap().is_none());
        assert_eq!(access.checks.load(Relaxed), 1);
    }
}
