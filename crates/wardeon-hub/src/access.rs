// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who is asking: checks the session of a person and the key of an agent
//! on every call.
//!
//! [`Guard`] stands in front of every service, and [`need`] says what each
//! method asks for. A method nobody listed there needs an administrator, so
//! forgetting one closes it rather than opens it.
//!
//! A session takes a password and a second factor; what comes between the two
//! is in [`confirm`].
//!
//! Sessions are in memory only: a hub that restarts asks everybody to sign
//! in again. Accounts and keys are read again when their file changes, at
//! most once a second, so what the command line changes counts at once.

mod confirm;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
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
use crate::factor::Secret;
use crate::secret::{Digest, Password, digest, token, unbase64};
use crate::silence::Seen;

use confirm::Half;
pub use confirm::{Again, Begun, HALF_AGE, Next, No};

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
/// Addresses remembered of one session. A browser takes turns between its
/// IPv4 and its IPv6 address, and a laptop moves to another network.
const MAX_PLACES: usize = 4;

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
    /// Someone who has given their password: the steps after that.
    Begun,
    /// Someone signed in, who may do this.
    Role(Role),
    /// An agent's key. Checked by the method, which knows the sender.
    Key,
}

/// What `method` of `service` asks for.
pub fn need(service: &str, method: &str) -> Need {
    match (service, method) {
        ("wardeon.v1.AccessService", "GetSession" | "SignIn") => Need::Nothing,
        (
            "wardeon.v1.AccessService",
            "ConfirmSignIn" | "NewSecondFactor" | "SetSecondFactor" | "SignOut",
        ) => Need::Begun,
        ("wardeon.v1.IngestService", "Push")
        | ("wardeon.v1.InventoryService", "ReportInventory")
        | ("wardeon.v1.ResponseService", "TakeActions")
        | ("wardeon.v1.PackageService", "GetOffer" | "ReadPackage") => Need::Key,
        ("wardeon.v1.AccessService", "ChangePassword" | "NewRecoveryCodes")
        | ("wardeon.v1.HubService", "GetStatus" | "SearchEvents")
        | (
            "wardeon.v1.DetectionService",
            "ListAlerts" | "GetAlert" | "ListIncidents" | "GetIncident" | "ListRules"
            | "GetCoverage",
        )
        | (
            "wardeon.v1.DashboardService",
            "Count" | "ListDashboards" | "GetDashboard" | "ListSearches",
        )
        | ("wardeon.v1.ExceptionService", "ListExceptions")
        | ("wardeon.v1.ConfigurationService", "ListChecks" | "GetCheck" | "ListCheckedHosts")
        | ("wardeon.v1.CloudService", "ListCloudAccounts")
        | ("wardeon.v1.ComplianceService", "ListFrameworks" | "GetFramework")
        | ("wardeon.v1.DeviceService", "ListDevices")
        | ("wardeon.v1.InventoryService", "ListHosts" | "GetHost" | "SearchInventory")
        | ("wardeon.v1.PlaybookService", "ListPlaybooks")
        | ("wardeon.v1.ResponseService", "ListActions" | "ListResponders")
        | ("wardeon.v1.RiskService", "ListRisks" | "GetRisk")
        | ("wardeon.v1.RuleService", "GetRule")
        | ("wardeon.v1.ThreatService", "ListThreatLists")
        | ("wardeon.v1.UpdateService", "GetUpdates")
        | (
            "wardeon.v1.VulnerabilityService",
            "GetVulnerabilityStatus"
            | "ListVulnerabilities"
            | "GetVulnerability"
            | "ListVulnerableHosts",
        )
        | ("wardeon.v1.AgentService", "ListAgents") => Need::Role(Role::Viewer),
        ("wardeon.v1.DetectionService", "WorkOnAlerts" | "MoveAlerts" | "ListOwners")
        | (
            "wardeon.v1.DashboardService",
            "SaveDashboard" | "RemoveDashboard" | "SaveSearch" | "RemoveSearch",
        )
        | ("wardeon.v1.InventoryService", "RefreshHost")
        | ("wardeon.v1.ResponseService", "StartAction" | "EndAction")
        | ("wardeon.v1.VulnerabilityService", "CheckVulnerabilities") => Need::Role(Role::Analyst),
        _ => Need::Role(Role::Admin),
    }
}

/// Why [`Access::program`] does not know who sends a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unknown {
    NoKey,
    /// It has a key that nobody has.
    Key,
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
            Need::Begun => {
                if self.access.begun(&call.request()).is_none() {
                    return Err(sign_in_first());
                }
                call = call.max_message_size(MAX_STRANGERS_BYTES);
            }
            // Checked before it is read.
            Need::Key => {}
        }
        self.inner.call(method, call).await
    }
}

/// What somebody is told whom the hub does not know.
pub fn sign_in_first() -> Status {
    Status::unauthenticated("sign in first")
}

/// Someone signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    pub name: String,
    pub role: Role,
    /// How many they have left.
    pub recovery_codes: usize,
}

struct Session {
    account: String,
    /// The account's password and second factor when it signed in. With
    /// another one now, the session is over: that is what changing it is for.
    password: Password,
    factor: Secret,
    began: Instant,
    used: Instant,
    /// Where requests with it came from and when the last from there did, the
    /// latest first.
    at: [Option<(IpAddr, Instant)>; MAX_PLACES],
}

impl Session {
    /// Whether nothing it was begun with has changed.
    fn stands(&self, a: Option<&Account>) -> bool {
        a.is_some_and(|a| {
            a.password == self.password
                && a.factor.as_ref().is_some_and(|f| f.secret == self.factor)
        })
    }

    /// A request came from `address`.
    fn came_from(&mut self, address: IpAddr, now: Instant) {
        let is = |p: &Option<(IpAddr, Instant)>| p.is_none_or(|(a, _)| a == address);
        let place = self.at.iter().position(is).unwrap_or(MAX_PLACES - 1);
        if let Some(until) = self.at.get_mut(..=place) {
            until.rotate_right(1);
        }
        if let Some(first) = self.at.first_mut() {
            *first = Some((address, now));
        }
    }

    /// Whether one came from `address` of late.
    fn is_at(&self, address: IpAddr) -> bool {
        let mut all = self.at.iter().flatten();
        all.any(|(a, when)| *a == address && when.elapsed() < SESSION_IDLE)
    }
}

/// Those of an address that failed to sign in, or of an account that was
/// given wrong codes.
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
    /// Sign-ins that still need the second factor. Never looked in for a
    /// session.
    halves: HashMap<Digest, Half>,
    tries: HashMap<IpAddr, Tries>,
    /// By account.
    wrong: HashMap<String, Tries>,
    /// The step of the last code each account used, of which none is good
    /// twice.
    used: HashMap<String, i64>,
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
                halves: HashMap::new(),
                tries: HashMap::new(),
                wrong: HashMap::new(),
                used: HashMap::new(),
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
        let who = self.session(req).ok_or_else(sign_in_first)?;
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
        let secret = cookie(req)?;
        let who = self.whose(secret)?;
        if let Some(s) = self.live().sessions.get_mut(&digest(secret))
            && let Some(from) = address(req)
        {
            s.came_from(from, Instant::now());
        }
        Some(who)
    }

    /// Whether somebody who is signed in came from `address` of late.
    pub fn comes_from(&self, address: IpAddr) -> bool {
        let live = self.live();
        let of = |s: &Session| {
            s.is_at(address)
                && s.used.elapsed() < SESSION_IDLE
                && s.began.elapsed() < SESSION_AGE
                && s.stands(live.book.account(&s.account))
        };
        live.sessions.values().any(of)
    }

    /// Who has the session with this secret, unless it is over.
    fn whose(&self, secret: &str) -> Option<Who> {
        let id = digest(secret);
        let mut live = self.live();
        let Live { sessions, book, .. } = &mut *live;
        let s = sessions.get_mut(&id)?;
        let account = book
            .account(&s.account)
            .filter(|a| s.stands(Some(a)))
            .filter(|_| s.began.elapsed() < SESSION_AGE && s.used.elapsed() < SESSION_IDLE);
        let Some(a) = account else {
            sessions.remove(&id);
            return None;
        };
        s.used = Instant::now();
        Some(Who::of(a))
    }

    /// Lets the address of `req` try to sign in. The try counts as failed
    /// until somebody is in, so many at once count as many, and so does a
    /// right password that nothing follows.
    ///
    /// # Errors
    /// If it has to wait, with for how long.
    pub fn attempt(self: &Arc<Self>, req: &Request<'_>) -> Result<Attempt, Status> {
        self.admit(address(req))
    }

    fn admit(self: &Arc<Self>, from: Option<IpAddr>) -> Result<Attempt, Status> {
        self.raw()
            .count_try(from, Instant::now())
            .map_err(|left| too_many("failed sign-ins from your address", left))?;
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
    /// Gives what comes next and the secret for that, or `None` if they do
    /// not fit.
    ///
    /// # Errors
    /// If the system gives no random numbers.
    pub fn sign_in(
        &self,
        _: &Attempt,
        name: &str,
        password: &str,
    ) -> io::Result<Option<(Next, String)>> {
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
        let next = a.factor.as_ref().map_or(Next::SetUp, |_| Next::Code);
        Ok(Some((next, self.begin_half(&a)?)))
    }

    /// Begins a session of `account`, which has a second factor, and gives
    /// its secret.
    fn begin(&self, account: &Account) -> io::Result<String> {
        let factor = account.factor.as_ref().map(|f| f.secret);
        let factor = factor.ok_or_else(|| io::Error::other("an account has no second factor"))?;
        let secret = token("")?;
        let now = Instant::now();
        let mut live = self.raw();
        live.make_room(&account.name);
        live.sessions.insert(
            digest(&secret),
            Session {
                account: account.name.clone(),
                password: account.password.clone(),
                factor,
                began: now,
                used: now,
                at: [None; MAX_PLACES],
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
        a.and_then(|a| self.begin(&a).ok()).unwrap_or_default()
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
        live.well_done(attempt.from);
        self.look(&mut live);
        Ok(())
    }

    /// Ends the session of this request, or the half of a sign-in.
    pub fn sign_out(&self, req: &Request<'_>) {
        if let Some(id) = cookie(req).map(digest) {
            let mut live = self.raw();
            live.sessions.remove(&id);
            live.halves.remove(&id);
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
            self.strange(&mut live, req);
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

    /// Who sends this request, which is no call but what a program sends by
    /// itself, by its key; and records that it did.
    ///
    /// # Errors
    /// If it has no key, or one nobody has.
    pub fn program(&self, req: &Request<'_>) -> Result<String, Unknown> {
        let key = any_key(req).map(|k| digest(&k));
        let mut live = self.live();
        let name = key
            .and_then(|k| live.keys.get(&k))
            .and_then(|i| live.book.agents.get(*i))
            .map(|a| a.name.clone());
        let Some(name) = name else {
            self.strange(&mut live, req);
            return Err(if key.is_some() {
                Unknown::Key
            } else {
                Unknown::NoKey
            });
        };
        live.called(&name, req);
        Ok(name)
    }

    /// Counts a request with a key nobody has, or none.
    fn strange(&self, live: &mut Live, req: &Request<'_>) {
        live.stranger = address(req).or(live.stranger);
        self.strangers.fetch_add(1, Relaxed);
    }

    /// Checks that what came with a call's key is from the agent the key is
    /// of, and records that the agent called.
    ///
    /// # Errors
    /// If it is somebody else's, or was replaced this moment.
    pub fn sender(&self, req: &Request<'_>, sender: &str) -> Result<(), Status> {
        let key = bearer(req).map(digest);
        let mut live = self.live();
        let agent = key
            .and_then(|k| live.keys.get(&k))
            .and_then(|i| live.book.agents.get(*i))
            .ok_or_else(|| Status::unauthenticated("the hub does not know this key"))?;
        if agent.name != sender {
            return Err(Status::permission_denied(format!(
                "this key is of {}, not of {}; set WARDEON_AGENT_NAME to {0}, or add an agent \
                 with the other name",
                agent.name,
                sender.escape_debug()
            )));
        }
        live.called(sender, req);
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

    /// Whether there is an agent called `name`.
    pub fn is_agent(&self, name: &str) -> bool {
        self.live().book.agents.iter().any(|a| a.name == name)
    }

    /// The accounts that may work on alerts, by name.
    pub fn analysts(&self) -> Vec<String> {
        let live = self.live();
        let all = live.book.accounts.iter();
        let may = all.filter(|a| a.role >= Role::Analyst);
        let mut names: Vec<_> = may.map(|a| a.name.clone()).collect();
        names.sort();
        names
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
        self.sessions
            .retain(|_, s| s.stands(book.account(&s.account)));
        self.halves.retain(|_, h| h.stands(&book));
        // Another password shuts out whoever gave the wrong codes, so its
        // owner need not wait because of them.
        let of = |b: &Book, n: &str| b.account(n).map(|a| a.password.clone());
        self.wrong.retain(|n, _| {
            let now = of(&book, n);
            now.is_some() && now == of(&self.book, n)
        });
        self.used.retain(|n, _| book.account(n).is_some());
        (self.book, self.stamp) = (book, stamp);
    }

    /// Records that `agent` called with `req`.
    fn called(&mut self, agent: &str, req: &Request<'_>) {
        // Allocates the first time an agent calls, and never again.
        if !self.seen.contains_key(agent) {
            self.seen.insert(agent.to_owned(), Seen::default());
        }
        if let Some(s) = self.seen.get_mut(agent) {
            let client = cut(
                req.header("user-agent").unwrap_or_default(),
                MAX_CLIENT_BYTES,
            );
            if s.called(client, crate::state::now(), Instant::now())
                && let Some(t) = &self.tell
            {
                // Full means it is about to look.
                let _ = t.try_send(());
            }
        }
    }

    /// Counts a try to sign in from `from`.
    ///
    /// # Errors
    /// If it has to wait, with for how long.
    fn count_try(&mut self, from: Option<IpAddr>, now: Instant) -> Result<(), Duration> {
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
        count_try(&mut self.tries, from, now)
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

/// Counts a try of `who`. After so many it has to wait, twice as long each
/// time.
///
/// # Errors
/// If it has to wait still, with for how long. Then it does not count.
fn count_try<K: Eq + Hash>(
    tries: &mut HashMap<K, Tries>,
    who: K,
    now: Instant,
) -> Result<(), Duration> {
    let t = tries.entry(who).or_insert(Tries {
        failed: 0,
        last: now,
        until: now,
    });
    if now.saturating_duration_since(t.last) >= FORGET {
        t.failed = 0;
    }
    let left = t.until.saturating_duration_since(now);
    if !left.is_zero() {
        return Err(left);
    }
    (t.failed, t.last) = (t.failed.saturating_add(1), now);
    if let Some(over) = t.failed.checked_sub(FREE_TRIES) {
        let wait = FIRST_WAIT.saturating_mul(1 << over.min(10));
        t.until = now + wait.min(LONGEST_WAIT);
    }
    Ok(())
}

/// What somebody is told who has to wait `left`, because of too many `what`.
pub fn too_many(what: &str, left: Duration) -> Status {
    Status::resource_exhausted(format!(
        "too many {what}; try again in {} seconds",
        left.as_millis().div_ceil(1000)
    ))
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

/// The header that gives the browser a secret for so long, or with none takes
/// it away. No script can read it and no other site can send it.
pub fn set_cookie(req: &Request<'_>, tls: bool, secret: Option<(&str, Duration)>) -> String {
    // A proxy in front that speaks TLS says so. A client that says it by
    // itself only keeps its own cookie from being sent in the clear.
    let secure = tls || req.header("x-forwarded-proto") == Some("https");
    let (secret, age) = secret.unwrap_or_default();
    format!(
        "{COOKIE}={secret}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        age.as_secs(),
        if secure { "; Secure" } else { "" }
    )
}

/// The key in the request's `Authorization: Bearer` header.
fn bearer<'a>(req: &Request<'a>) -> Option<&'a str> {
    let (scheme, key) = req.header("authorization")?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(key.trim())
}

/// The same where a program sends it that was not made for this hub: as a
/// bearer token, as Splunk's collector takes one, or as a password.
fn any_key<'a>(req: &Request<'a>) -> Option<Cow<'a, str>> {
    let (scheme, key) = req.header("authorization")?.split_once(' ')?;
    let (is, key) = (|s| scheme.eq_ignore_ascii_case(s), key.trim());
    if is("basic") {
        let text = String::from_utf8(unbase64(key)?).ok()?;
        return Some(Cow::Owned(text.split_once(':')?.1.to_owned()));
    }
    (is("bearer") || is("splunk")).then_some(Cow::Borrowed(key))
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
    fn a_session_is_at_each_address_it_came_from_of_late() {
        let mut s = Session {
            account: String::new(),
            password: Password::new(PASSWORD).unwrap(),
            factor: crate::factor::new_secret().unwrap(),
            began: Instant::now(),
            used: Instant::now(),
            at: [None; MAX_PLACES],
        };
        let at = |n| ip(n).unwrap();
        let now = Instant::now();
        // Two that take turns push nobody out.
        for n in [9, 1, 2, 1, 2, 1] {
            s.came_from(at(n), now);
        }
        assert!([1, 2, 9].iter().all(|n| s.is_at(at(*n))));
        assert!(!s.is_at(at(3)));
        for n in [3, 4] {
            s.came_from(at(n), now);
        }
        assert!([1, 2, 3, 4].iter().all(|n| s.is_at(at(*n))));
        assert!(!s.is_at(at(9)), "more than there is room for");
        let past = now.checked_sub(SESSION_IDLE).unwrap();
        s.came_from(at(2), past);
        assert!(!s.is_at(at(2)), "it is long gone");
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
            let wait = l.count_try(ip(1), now).unwrap_err();
            waits.push(wait.as_secs());
            // A moment before is too early, and asking again early does not
            // make it longer.
            now += wait.checked_sub(Duration::from_millis(1)).unwrap();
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
        let secret = access.begin(&eve).unwrap();
        assert_eq!(access.whose(&secret), None);
        // Or the second factor.
        let mut eve = access.live().book.account("eve").cloned().unwrap();
        eve.factor.as_mut().unwrap().secret = [9; 20];
        let secret = access.begin(&eve).unwrap();
        assert_eq!(access.whose(&secret), None);
        eve.factor = None;
        assert!(access.begin(&eve).is_err());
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
