// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Taking events in: `wardeon.v1.IngestService` and the thread behind it.
//!
//! One thread takes every batch. It names the fields, holds them against the
//! lists of what is known to be bad, matches the rules, stores the events and
//! follows what matched, in that order, so an alert never points at an event
//! that was not stored. With one thread there is one set of buffers, one
//! regular expression cache, one order of events for the rules that count,
//! and no lock between any of them; the threads that serve requests never
//! wait for a disk. Batches that arrive while it works are taken together and
//! share one write.
//!
//! The queue before it is short. When it is full, senders wait, and TCP
//! holds back what they have not sent.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use kinetio::sync::{mpsc, oneshot};
use kinetio_http::Shutdown;
use kinetio_http::grpc::{Call, GrpcService, Status};
use talus::{Durability, WriteBatch};
use wardeon_core::wire::{Batch, decode_event};
use wardeon_core::{Event, Limits, ecs, source};
use wardeon_detect::correlate::EventRef;
use wardeon_detect::decode::{Spare, decode};
use wardeon_detect::engine::Scratch;
use wardeon_detect::ruleset::{Memory, Ruleset};

use crate::access::Access;
use crate::accounts::{Failed, HUB, MAX_NAME_BYTES};
use crate::alerts::{self, Raise, Versions, next_id};
use crate::clouds::{self, Clouds};
use crate::compliance::Compliance;
use crate::configuration::Configuration;
use crate::countries::{Countries, Keeper as Mapper, Table};
use crate::door::Door;
use crate::events;
use crate::habits::{self, Habits};
use crate::incidents;
use crate::inventory::Inventories;
use crate::notify::{Notices, Teller};
use crate::playbooks::{Follower, Playbooks, Seen};
use crate::proto::wardeon::v1::PushResponse;
use crate::reports::{Reports, Sender};
use crate::silence::Watch;
use crate::state::{Shared, now};
use crate::threats::{Getter, Known, Threats};
use crate::update::rollout::Told;
use crate::update::{Keeper, Updates, of_agent};
#[cfg(test)]
use crate::vulnerabilities::Source;
use crate::vulnerabilities::{Keeper as Finder, Vulnerabilities};
use wardeon_update::Keys;

/// How long an event of the hub's own may take to store.
const NOTE: Duration = Duration::from_secs(2);
/// How long the thread may take until it goes by other rules.
const ADOPT: Duration = Duration::from_secs(30);
/// Batches waiting for the thread. Each is at most a message.
const QUEUE: usize = 16;
/// Batches taken together.
const MAX_TOGETHER: usize = 8;
/// Events in one batch. A message could hold half a million empty ones.
const MAX_EVENTS: u32 = 16 * 1024;
/// Matches followed for the batches taken together; the rest are counted
/// and dropped.
const MAX_HITS: usize = 64 * 1024;
/// Bytes of rows written at a time: well under TalusDB's buffer.
const ROWS_BYTES: usize = 2 << 20;
/// Buffers of rows kept between batches.
const KEEP_ROWS: usize = 4;
/// How far ahead of the hub's clock an event may be. Past it the sender's
/// clock is wrong or lies, and an event from next year would outlive every
/// other: it is filed under the time it came, with the time it gave kept
/// beside it.
const MAX_AHEAD: i64 = 5 * 60 * 1_000_000_000;
/// How often open alerts are looked at for having gone quiet. With none
/// open the thread sleeps until something comes.
const LOOK: Duration = Duration::from_secs(30);

/// A batch that was given to the thread and what came of it.
pub type Back = (Batch, Result<PushResponse, Refused>);

/// A batch and where to answer.
struct Job {
    batch: Batch,
    reply: oneshot::Sender<Back>,
}

enum Msg {
    Take(Job),
    /// Goes on with these rules, and says when it does.
    Rules(Arc<Ruleset>, oneshot::Sender<()>),
    Stop,
}

/// Why a batch was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It will never be taken.
    Bad(&'static str),
    /// It could be taken later.
    Later,
}

/// The service: one per core that serves, all in front of one thread.
#[derive(Clone)]
pub struct Ingest {
    queue: mpsc::Sender<Msg>,
    pub(crate) shared: Arc<Shared>,
    access: Arc<Access>,
    pub(crate) updates: Arc<Updates>,
    pub(crate) notices: Arc<Notices>,
    pub(crate) reports: Arc<Reports>,
    pub(crate) playbooks: Arc<Playbooks>,
    pub(crate) threats: Arc<Threats>,
    pub(crate) clouds: Arc<Clouds>,
    pub(crate) countries: Arc<Countries>,
    pub(crate) inventory: Arc<Inventories>,
    pub(crate) vulnerabilities: Arc<Vulnerabilities>,
    pub(crate) configuration: Arc<Configuration>,
    pub(crate) compliance: Arc<Compliance>,
    pub(crate) habits: Arc<Habits>,
}

/// Whose signatures the hub believes.
pub struct Trusted {
    /// On a release of Wardeon.
    pub releases: Keys,
    /// On the lists of known vulnerabilities.
    pub lists: Keys,
}

impl Trusted {
    /// Those this was built for.
    pub fn built_in() -> Trusted {
        Trusted {
            releases: Keys::built_in(),
            lists: Keys::of_lists(),
        }
    }
}

/// The thread that takes events.
pub struct Taker {
    queue: mpsc::Sender<Msg>,
    thread: std::thread::JoinHandle<()>,
}

/// Starts the thread, which also looks after the agents that should call,
/// tells whom `door` refused, sends new alerts to where they are told and
/// reports when they are due, keeps the hub up to date and compares hosts with
/// what is known to be wrong. If the store breaks it triggers `shutdown`:
/// opening the store again is what repairs it.
///
/// # Errors
/// If the thread cannot be started, or where alerts are told cannot be read.
pub fn start(
    shared: Arc<Shared>,
    access: Arc<Access>,
    door: Door,
    trusted: Trusted,
    shutdown: Shutdown,
) -> std::io::Result<(Ingest, Taker)> {
    let (queue, rx) = mpsc::channel(QUEUE);
    let (notices, woken) = Notices::open(&shared.settings)?;
    let (reports, changes) = Reports::open(&shared.settings.data)?;
    let (playbooks, seen) = Playbooks::open(&shared.settings.data, &shared.rules.now())?;
    let (threats, lists) = Threats::open(&shared.settings.data)?;
    let (clouds, accounts) = Clouds::open(&shared.settings.data, shared.settings.s3.clone())?;
    let from = shared.settings.countries.clone();
    let countries = Countries::open(&shared.settings.data, from)?;
    let (told, followed) = (Arc::clone(&notices), Arc::clone(&playbooks));
    let (habits, learned) = Habits::open(&shared.settings.data)?;
    let held = (
        Arc::clone(&threats),
        Arc::clone(&countries),
        Arc::clone(&habits),
    );
    let taker = Work::new(Arc::clone(&shared), told, followed, held, shutdown);
    let (updates, asked) = Updates::new(&shared.settings, trusted.releases);
    let inventory = Inventories::open(&shared.settings.data, |n| access.is_agent(n))?;
    let inventory = Arc::new(inventory);
    let (vulnerabilities, changed) = Vulnerabilities::open(
        &shared.settings.data,
        shared.settings.vulnerabilities.clone(),
        trusted.lists,
        Arc::clone(&inventory),
    )?;
    let (data, checks) = (&shared.settings.data, shared.settings.checks.as_deref());
    let configuration = Arc::new(Configuration::open(data, checks, Arc::clone(&inventory))?);
    let own = shared.settings.compliance.as_deref();
    let compliance = Compliance::open(own, &|name| configuration.stands(name))?;
    let ingest = Ingest {
        inventory,
        configuration,
        compliance: Arc::new(compliance),
        vulnerabilities: Arc::clone(&vulnerabilities),
        queue: queue.clone(),
        shared,
        access,
        updates: Arc::clone(&updates),
        notices,
        reports,
        playbooks,
        threats: Arc::clone(&threats),
        clouds: Arc::clone(&clouds),
        countries: Arc::clone(&countries),
        habits: Arc::clone(&habits),
    };
    let learner = habits::Keeper {
        habits,
        woken: learned,
        data: ingest.shared.settings.data.clone(),
    };
    let getter = Getter::new(threats, lists);
    let reader = clouds::Getter::new(clouds, accounts, ingest.clone());
    let follower = Follower::new(seen, ingest.clone());
    let teller = Teller::new(woken, ingest.clone());
    let sender = Sender::new(changes, ingest.clone());
    let finder = Finder::new(vulnerabilities, changed, ingest.clone());
    let keeper = Keeper::new(updates, asked, ingest.clone());
    let data = &ingest.shared.settings.data;
    let watch = Watch::new(data, Arc::clone(&ingest.access), ingest.clone());
    let tell = ingest.clone();
    // No spinning: an idle hub uses no CPU.
    let runtime = kinetio::Builder::new().spin(Duration::ZERO).workers(1);
    let thread = std::thread::Builder::new()
        .name("wardeon-take".into())
        .spawn(move || match runtime.build() {
            Ok(rt) => rt.block_on(async {
                // They end with the runtime, once the last batch is taken.
                drop(kinetio::spawn(watch.run()));
                drop(kinetio::spawn(door.run(tell)));
                drop(kinetio::spawn(keeper.run()));
                drop(kinetio::spawn(teller.run()));
                drop(kinetio::spawn(sender.run()));
                drop(kinetio::spawn(finder.run()));
                drop(kinetio::spawn(follower.run()));
                drop(kinetio::spawn(getter.run()));
                drop(kinetio::spawn(reader.run()));
                drop(kinetio::spawn(learner.run()));
                drop(kinetio::spawn(Mapper(countries).run()));
                taker.run(rx).await;
            }),
            Err(e) => eprintln!("wardeon-hub: cannot take events: {e}"),
        })?;
    Ok((ingest, Taker { queue, thread }))
}

impl Taker {
    /// Finishes what is queued, stores the open alerts and ends the thread.
    pub fn stop(self) {
        kinetio::block_on(async {
            let _ = self.queue.send(Msg::Stop).await;
        });
        let _ = self.thread.join();
    }
}

impl Ingest {
    /// One that takes nothing.
    #[cfg(test)]
    pub fn closed(access: &Arc<Access>, dir: &std::path::Path) -> Ingest {
        Ingest::held(access, dir).0
    }

    /// One of which the test does what the thread would.
    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub fn held(access: &Arc<Access>, dir: &std::path::Path) -> (Ingest, Held) {
        let dir = dir.display().to_string();
        let settings =
            crate::Settings::read(|n| (n == "WARDEON_HUB_DATA").then(|| dir.clone())).unwrap();
        let (queue, held) = mpsc::channel(QUEUE);
        let inventory = Arc::new(Inventories::open(&settings.data, |_| true).unwrap());
        let (data, known) = (&settings.data, Arc::clone(&inventory));
        let weak = Vulnerabilities::open(data, Source::Off, Keys::default(), known).unwrap();
        let checks = Configuration::open(data, None, Arc::clone(&inventory)).unwrap();
        let shared = Arc::new(Shared::open(settings.clone(), now()).unwrap());
        let ingest = Ingest {
            compliance: Arc::new(Compliance::open(None, &|n| checks.stands(n)).unwrap()),
            configuration: Arc::new(checks),
            vulnerabilities: weak.0,
            inventory,
            queue,
            updates: Updates::new(&settings, Keys::default()).0,
            notices: Notices::open(&settings).unwrap().0,
            reports: Reports::open(data).unwrap().0,
            playbooks: Playbooks::open(data, &shared.rules.now()).unwrap().0,
            threats: Threats::open(data).unwrap().0,
            clouds: Clouds::open(data, None).unwrap().0,
            countries: Countries::open(data, settings.countries.clone()).unwrap(),
            habits: Habits::open(data).unwrap().0,
            shared,
            access: Arc::clone(access),
        };
        (ingest, Held(held))
    }

    /// Gives `batch` to the thread, and says where it comes back once it is
    /// stored or refused. `None` if the hub is stopping.
    pub async fn give(&self, batch: Batch) -> Option<oneshot::Receiver<Back>> {
        let (reply, answer) = oneshot::channel();
        let sent = self.queue.send(Msg::Take(Job { batch, reply })).await;
        sent.ok().map(|()| answer)
    }

    /// Gives `batch` to the thread and waits until it is stored.
    pub(crate) async fn push(&self, batch: Batch) -> Result<PushResponse, Status> {
        let gone = || Status::unavailable("the hub is stopping; send again later");
        let answer = self.give(batch).await.ok_or_else(gone)?;
        match answer.await.map_err(|_| gone())?.1 {
            Ok(res) => Ok(res),
            Err(Refused::Bad(what)) => Err(Status::invalid_argument(what)),
            Err(Refused::Later) => Err(Status::unavailable(self.shared.problem().map_or_else(
                || "the hub cannot store events now; send again later".to_owned(),
                |p| format!("{p}; send again later"),
            ))),
        }
    }

    /// Has the thread go on with `rules`, and waits until it does. Not for
    /// one that serves.
    ///
    /// # Errors
    /// If the hub is stopping, or the thread is held up.
    pub fn adopt(&self, rules: Arc<Ruleset>) -> Result<(), Failed> {
        let (done, adopted) = oneshot::channel();
        let all = async {
            self.queue.send(Msg::Rules(rules, done)).await.ok()?;
            adopted.await.ok()
        };
        let done = kinetio::block_on(async { kinetio::time::timeout(ADOPT, all).await });
        done.ok().flatten().ok_or_else(|| {
            let why = "the hub is stopping or held up; this holds once it runs again";
            Failed::File(std::io::Error::other(why))
        })
    }

    /// Takes an event of the hub's own. Waits for it to be stored, but not
    /// for long: whoever caused it is waiting for an answer. Says whether it
    /// was.
    pub async fn note(&self, event: &Event) -> bool {
        let mut batch = Batch::new();
        batch.clear(HUB);
        batch.push(event);
        let stored = kinetio::time::timeout(NOTE, self.push(batch)).await;
        let why = match stored {
            Ok(Ok(_)) => return true,
            Ok(Err(e)) => e.message().to_owned(),
            Err(_) => "the store is slow".to_owned(),
        };
        eprintln!("wardeon-hub: not stored ({why}): {}", event.message());
        false
    }

    /// Whether somebody who is signed in to the console comes from `address`.
    pub fn comes_from(&self, address: std::net::IpAddr) -> bool {
        self.access.comes_from(address)
    }

    /// Records which agents were updated and which could not be.
    pub async fn tell(&self, of: &[Told]) {
        for t in of {
            self.note(&of_agent(t, self.updates.own())).await;
        }
    }

    /// Whether the agent that sent `batch` is to update itself.
    async fn asks(&self, batch: &Batch, client: &str) -> bool {
        let (update, told) = self.updates.called(batch.sender(), client);
        self.tell(&told).await;
        update
    }
}

/// What was given to an [`Ingest`] of a test.
#[cfg(test)]
pub struct Held(mpsc::Receiver<Msg>);

#[cfg(test)]
impl Held {
    /// The next batch and where its answer goes, if one comes within five
    /// seconds.
    pub async fn next(&mut self) -> Option<(Batch, oneshot::Sender<Back>)> {
        let soon = Duration::from_secs(5);
        match kinetio::time::timeout(soon, self.0.recv()).await {
            Ok(Some(Msg::Take(j))) => Some((j.batch, j.reply)),
            _ => None,
        }
    }
}

impl GrpcService for Ingest {
    const NAME: &'static str = "wardeon.v1.IngestService";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "Push" => {
                let req = call.request();
                self.access.agent(&req)?;
                call.unary(async |batch: Batch| {
                    self.access.sender(&req, batch.sender())?;
                    let client = req.header("user-agent").unwrap_or_default();
                    let update = self.asks(&batch, client).await;
                    let inventory = self.inventory.wants(batch.sender());
                    // Sent every minute by an agent with nothing to say.
                    if batch.is_empty() {
                        let (accepted, trimmed) = (0, 0);
                        return Ok(PushResponse {
                            accepted,
                            trimmed,
                            update,
                            inventory,
                        });
                    }
                    let sender = batch.sender().to_owned();
                    let taken = self.push(batch).await?;
                    self.access.took(&sender, u64::from(taken.accepted));
                    Ok(PushResponse {
                        update,
                        inventory,
                        ..taken
                    })
                })
                .await
            }
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}

/// How one of the batches taken together fared.
struct Read {
    /// The number of its first event.
    first_id: u64,
    /// When it was read.
    now: i64,
    result: Result<PushResponse, Refused>,
}

/// A rule matched an event of the batches taken together.
#[derive(Clone, Copy)]
struct Hit {
    job: u32,
    event: u32,
    rule: u32,
}

/// Everything the thread works with. Buffers are kept between batches, so
/// an event costs no allocation once they have grown.
struct Work {
    shared: Arc<Shared>,
    notices: Arc<Notices>,
    playbooks: Arc<Playbooks>,
    threats: Arc<Threats>,
    countries: Arc<Countries>,
    habits: Arc<Habits>,
    /// What is on the lists, and where addresses are, for the batches taken
    /// together.
    known: Arc<Known>,
    places: Arc<Table>,
    shutdown: Shutdown,
    event: Event,
    spare: Spare,
    text: String,
    scratch: Scratch,
    rules: Arc<Ruleset>,
    memory: Memory,
    jobs: Vec<Job>,
    reads: Vec<Read>,
    hits: Vec<Hit>,
    /// Rows to write, of which the first `used` are of these batches.
    rows: Vec<WriteBatch>,
    used: usize,
    versions: Versions,
    /// Whether alerts are open that could not be stored.
    unsaved: bool,
    last_id: u64,
    looked: Instant,
}

impl Work {
    fn new(
        shared: Arc<Shared>,
        notices: Arc<Notices>,
        playbooks: Arc<Playbooks>,
        (threats, countries, habits): (Arc<Threats>, Arc<Countries>, Arc<Habits>),
        shutdown: Shutdown,
    ) -> Work {
        Work {
            known: threats.known(),
            places: countries.table(),
            threats,
            countries,
            habits,
            memory: shared.rules.now().memory(),
            rules: shared.rules.now(),
            shared,
            notices,
            playbooks,
            shutdown,
            event: Event::new(0, "", Limits::DEFAULT),
            spare: Spare::default(),
            text: String::new(),
            scratch: Scratch::new(),
            jobs: Vec::with_capacity(MAX_TOGETHER),
            reads: Vec::with_capacity(MAX_TOGETHER),
            hits: Vec::new(),
            rows: Vec::new(),
            used: 0,
            versions: Versions::default(),
            unsaved: false,
            last_id: 0,
            looked: Instant::now(),
        }
    }

    async fn run(mut self, mut queue: mpsc::Receiver<Msg>) {
        let mut stopping = false;
        while !stopping {
            let open = self.shared.counts.open.load(Relaxed) > 0;
            let next = if open {
                kinetio::time::timeout(LOOK, queue.recv()).await.ok()
            } else {
                Some(queue.recv().await)
            };
            let mut next = match next {
                Some(Some(m)) => Some(m),
                Some(None) => break,
                None => None,
            };
            while let Some(m) = next.take() {
                match m {
                    Msg::Take(job) => self.jobs.push(job),
                    Msg::Rules(rules, done) => {
                        // What came before is for the rules before.
                        self.take(now());
                        self.adopt(rules);
                        let _ = done.send(());
                    }
                    Msg::Stop => stopping = true,
                }
                if self.jobs.len() < MAX_TOGETHER && !stopping {
                    next = queue.try_recv().ok().flatten();
                }
            }
            self.take(now());
            if open && self.looked.elapsed() >= LOOK {
                self.looked = Instant::now();
                self.close_quiet(now());
            }
        }
        self.finish();
    }

    /// Goes on with `rules`. What correlations counted stays, if they are the
    /// same, and so do the open alerts.
    fn adopt(&mut self, rules: Arc<Ruleset>) {
        let none = Ruleset::default().memory();
        let counted = std::mem::replace(&mut self.memory, none);
        self.memory = self.rules.carry(counted, &rules);
        self.scratch = Scratch::new();
        let shared = Arc::clone(&self.shared);
        shared.exceptions.adopt(&rules);
        self.playbooks.adopt(&rules);
        let mut open = alerts::lock(&shared.open);
        let result = open.adopt(&rules, &mut self.versions);
        shared.counts.open.store(open.len(), Relaxed);
        drop(open);
        if let Err(e) = result {
            eprintln!("wardeon-hub: an alert could not be stored: {e}");
        }
        shared.rules.adopt(&rules);
        self.rules = rules;
        self.write_alerts();
    }

    /// Takes the batches in `jobs` and answers each.
    fn take(&mut self, now: i64) {
        self.reads.clear();
        self.hits.clear();
        self.used = 0;
        // The same for all of this, as what matched is read a second time.
        self.known = self.threats.known();
        self.places = self.countries.table();
        self.habits.begin();
        let jobs = std::mem::take(&mut self.jobs);
        for (job, j) in (0u32..).zip(&jobs) {
            let (rows, hits) = (self.used, self.hits.len());
            let first_id = next_id(self.last_id, now, 1);
            self.last_id = first_id.saturating_add(u64::from(j.batch.len()));
            let result = self.read(job, &j.batch, first_id, now);
            if result.is_err() {
                // A batch is taken whole or not at all.
                self.used = rows;
                self.habits.undo(first_id);
                self.hits.truncate(hits);
            }
            self.reads.push(Read {
                first_id,
                now,
                result,
            });
        }
        if self.write() {
            self.follow(&jobs);
        } else {
            self.habits.undo(0);
            for r in self.reads.iter_mut().filter(|r| r.result.is_ok()) {
                r.result = Err(Refused::Later);
            }
        }
        let counts = &self.shared.counts;
        self.jobs = jobs;
        for (job, read) in self.jobs.drain(..).zip(self.reads.drain(..)) {
            match &read.result {
                Ok(r) => {
                    counts.batches.fetch_add(1, Relaxed);
                    counts.events.fetch_add(u64::from(r.accepted), Relaxed);
                    counts.trimmed.fetch_add(u64::from(r.trimmed), Relaxed);
                }
                Err(Refused::Bad(_)) => {
                    counts.refused.fetch_add(1, Relaxed);
                }
                Err(Refused::Later) => {
                    counts.delayed.fetch_add(1, Relaxed);
                }
            }
            // A sender that has gone sends again; it has no other way to
            // know.
            let _ = job.reply.send((job.batch, read.result));
        }
        // What an unusually large batch needed is given back.
        self.rows.truncate(KEEP_ROWS);
        if self.hits.capacity() > MAX_HITS / 8 {
            self.hits = Vec::new();
        }
    }

    /// Reads one batch into rows and hits.
    fn read(
        &mut self,
        job: u32,
        batch: &Batch,
        first_id: u64,
        now: i64,
    ) -> Result<PushResponse, Refused> {
        if batch.len() > MAX_EVENTS {
            return Err(Refused::Bad(
                "more than 16384 events in one batch; split it",
            ));
        }
        let sender = sender(batch);
        if sender.is_empty() {
            return Err(Refused::Bad("the batch does not name its sender"));
        }
        let mut trimmed = 0;
        let mut fresh = true;
        for (n, raw) in (0u32..).zip(batch.events()) {
            let raw = raw.map_err(|_| Refused::Bad("malformed batch"))?;
            let known = (&*self.known, &*self.places, &mut self.text);
            let ready = prepare(raw, &mut self.event, &mut self.spare, known, sender, now)?;
            trimmed += u32::from(ready.cut > 0);
            if let Some(list) = ready.list {
                self.known.count(list, now);
            }
            let id = first_id + u64::from(n);
            self.habits.mark(&mut self.event, id, now);
            if fresh || self.rows_full() {
                fresh = false;
                self.start_rows();
            }
            let at = self.used - 1;
            if let Some(rows) = self.rows.get_mut(at) {
                events::put(rows, &self.event, id, sender, ready.given, &mut self.text)
                    .map_err(|_| Refused::Bad("an event is too large to store"))?;
            }
            let rules = &self.rules;
            for &rule in rules.matches(&self.event, &mut self.scratch) {
                if !rules.matters(rule) {
                    continue;
                }
                if self.hits.len() >= MAX_HITS {
                    self.shared.counts.dropped.fetch_add(1, Relaxed);
                    continue;
                }
                self.hits.push(Hit {
                    job,
                    event: n,
                    rule,
                });
            }
        }
        Ok(PushResponse {
            accepted: batch.len(),
            trimmed,
            ..PushResponse::default()
        })
    }

    fn rows_full(&self) -> bool {
        self.rows
            .get(self.used.wrapping_sub(1))
            .is_none_or(|r| r.size() >= ROWS_BYTES)
    }

    fn start_rows(&mut self) {
        if let Some(r) = self.rows.get_mut(self.used) {
            r.clear();
        } else {
            self.rows.push(WriteBatch::new());
        }
        self.used += 1;
    }

    /// Writes the rows, and says whether they are stored. All but the last
    /// go to the log's buffer, and the last takes them with it to the file,
    /// so batches taken together cost one write.
    fn write(&mut self) -> bool {
        let mut result = Ok(());
        for (i, r) in self.rows.iter().take(self.used).enumerate() {
            let durability = if i + 1 == self.used {
                Durability::Written
            } else {
                Durability::Buffered
            };
            result = self.shared.events.write_with(r, durability);
            if result.is_err() {
                break;
            }
        }
        match result {
            Ok(()) => {
                if self.used > 0 {
                    self.shared.set_problem(None);
                }
                true
            }
            Err(e) => {
                self.broken(&e, "events");
                false
            }
        }
    }

    /// Records that a store could not be written. A full disk is waited
    /// out; after anything else the store takes nothing until it is opened
    /// again, so the hub stops with an error for its supervisor to start it
    /// again. Senders keep what was not taken either way.
    fn broken(&self, e: &talus::Error, what: &str) {
        if e.is_disk_full() {
            self.shared
                .set_problem(Some(format!("the hub's disk is full; {what} wait")));
        } else {
            self.shared
                .set_problem(Some(format!("the store of {what} failed: {e}")));
            self.shared.counts.broken.store(true, Relaxed);
            self.shutdown.shutdown();
        }
    }

    /// Follows what matched, now that the events are stored.
    fn follow(&mut self, jobs: &[Job]) {
        if self.hits.is_empty() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let mut open = alerts::lock(&shared.open);
        let mut hits = self.hits.iter().copied().peekable();
        let mut failed = None;
        for (job, (j, read)) in (0u32..).zip(jobs.iter().zip(&self.reads)) {
            let sender = sender(&j.batch);
            for (n, raw) in (0u32..).zip(j.batch.events()) {
                let Some(hit) = hits.peek() else { break };
                if hit.job != job {
                    break;
                }
                if hit.event != n {
                    continue;
                }
                // Read again rather than kept: most events match nothing,
                // and a copy of each would cost more than this.
                let ready = raw.ok().and_then(|r| {
                    let known = (&*self.known, &*self.places, &mut self.text);
                    prepare(r, &mut self.event, &mut self.spare, known, sender, read.now).ok()
                });
                self.habits
                    .mark_again(&mut self.event, read.first_id + u64::from(n));
                let shown = ready.is_some() && !shared.exceptions.cover_all(&self.event, read.now);
                let at = EventRef {
                    time: self.event.time_unix_nanos(),
                    id: read.first_id + u64::from(n),
                };
                while let Some(hit) = hits.next_if(|h| h.job == job && h.event == n) {
                    if !shown {
                        continue;
                    }
                    let raise = Raise {
                        rules: &self.rules,
                        event: &self.event,
                        sender,
                        now: read.now,
                    };
                    let (scratch, versions) = (&mut self.scratch, &mut self.versions);
                    self.rules
                        .follow(hit.rule, &self.event, at, &mut self.memory, |m| {
                            if self.rules.raises(m.rule)
                                && !shared.exceptions.cover(m.rule, raise.event, read.now)
                                && let Err(e) = open.raise(&raise, &m, scratch, versions)
                            {
                                failed = Some(e);
                            }
                        });
                }
            }
        }
        shared.counts.open.store(open.len(), Relaxed);
        drop(open);
        if let Some(e) = failed {
            eprintln!("wardeon-hub: an alert could not be stored: {e}");
        }
        self.write_alerts();
    }

    fn write_alerts(&mut self) {
        let shared = Arc::clone(&self.shared);
        // Whoever is told of alerts goes on after the last one stored, so one
        // that was not is stored no later than the next.
        if self.unsaved
            && let Err(e) = alerts::lock(&shared.open).save_all(&mut self.versions)
        {
            eprintln!("wardeon-hub: an alert could not be stored: {e}");
        }
        let result = self.versions.write(&shared.alerts);
        self.unsaved = result.is_err();
        let mut open = alerts::lock(&shared.open);
        match result {
            Ok(()) => {
                self.notices.opened(open.opened(), open.last_id());
                let mut incidents = incidents::lock(&shared.incidents);
                open.met(|a, sender| {
                    incidents.see(a);
                    if self.playbooks.wants(&a.rule_id) {
                        self.playbooks.see(Seen::new(a, sender));
                    }
                });
            }
            Err(e) => {
                open.unsaved();
                self.broken(&e, "alerts");
                return;
            }
        }
        drop(open);
        // What is not stored now is once the next alert opens, or after a
        // restart, which looks at the alerts again.
        if let Err(e) = incidents::lock(&shared.incidents).write(&shared.alerts) {
            self.broken(&e, "alerts");
        }
    }

    fn close_quiet(&mut self, now: i64) {
        let mut open = alerts::lock(&self.shared.open);
        let result = open.close_quiet(now, &mut self.versions);
        self.shared.counts.open.store(open.len(), Relaxed);
        drop(open);
        if let Err(e) = result {
            eprintln!("wardeon-hub: an alert could not be stored: {e}");
        }
        self.write_alerts();
    }

    /// Stores what is only in memory. The events' log is already written;
    /// this makes it survive a power cut as well.
    fn finish(&mut self) {
        let result = alerts::lock(&self.shared.open).save_all(&mut self.versions);
        if let Err(e) = result {
            eprintln!("wardeon-hub: an alert could not be stored: {e}");
        }
        self.write_alerts();
        if let Err(e) = self.habits.save(&self.shared.settings.data) {
            eprintln!("wardeon-hub: what is usual cannot be written down: {e}");
        }
        for db in [&self.shared.events, &self.shared.alerts] {
            if let Err(e) = db.sync() {
                eprintln!("wardeon-hub: the last writes may not survive a power cut: {e}");
            }
        }
    }
}

/// Who sent `batch`.
fn sender(batch: &Batch) -> &str {
    let s = batch.sender();
    let mut end = s.len().min(MAX_NAME_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// What became of an event that was read.
struct Ready {
    /// How much of it was cut.
    cut: u32,
    /// The time the sender gave, if it was not believed.
    given: Option<i64>,
    /// The list that something in it is on.
    list: Option<u8>,
}

/// Reads one event, names what is in it, and says in which country its
/// addresses are and if something is on a list of `known`.
fn prepare(
    raw: &[u8],
    event: &mut Event,
    spare: &mut Spare,
    (known, places, value): (&Known, &Table, &mut String),
    sender: &str,
    now: i64,
) -> Result<Ready, Refused> {
    let cut = decode_event(raw, event).map_err(|_| Refused::Bad("malformed event"))?;
    let ours = source::is_ours(event.source());
    decode(event, spare);
    // Nobody else says what is on the hub's lists, or new. Most have no such
    // field, and are only looked through.
    for name in [
        ecs::THREAT_LIST,
        ecs::THREAT_FIELD,
        ecs::THREAT_VALUE,
        habits::FIRST,
    ] {
        event.remove_field(name);
    }
    // A log line may say in its header that it is from the hub or from an
    // agent's own checks. Whoever can write to the log wrote that.
    let from = event.source();
    let of_hosts = [source::INTEGRITY, source::INVENTORY, source::DOCKER].contains(&from);
    if source::is_ours(from) && (!ours || (!of_hosts && sender != HUB)) {
        event.set_source(source::FORGED);
    }
    if event.field(ecs::HOST_NAME).is_none() {
        event.push_field(ecs::HOST_NAME, sender);
    }
    places.mark(event);
    let list = known.mark(event, value);
    let time = event.time_unix_nanos();
    let given = (time <= 0 || time > now.saturating_add(MAX_AHEAD)).then_some(time);
    if given.is_some() {
        event.set_time_unix_nanos(now);
    }
    Ok(Ready { cut, given, list })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::proto::wardeon::v1::Severity;
    use crate::testing::Dir;
    use std::io::ErrorKind;

    fn work(dir: &Dir) -> Work {
        let settings =
            Settings::read(|n| (n == "WARDEON_HUB_DATA").then(|| dir.path().display().to_string()));
        let shared = Shared::open(settings.unwrap(), now()).unwrap();
        let (notices, _) = Notices::open(&shared.settings).unwrap();
        let (playbooks, _) = Playbooks::open(&shared.settings.data, &shared.rules.now()).unwrap();
        let (threats, _) = Threats::open(&shared.settings.data).unwrap();
        let countries =
            Countries::open(&shared.settings.data, crate::countries::Source::Off).unwrap();
        let (habits, _) = Habits::open(&shared.settings.data).unwrap();
        Work::new(
            Arc::new(shared),
            notices,
            playbooks,
            (threats, countries, habits),
            Shutdown::new(),
        )
    }

    fn job(events: u32) -> (Job, oneshot::Receiver<Back>) {
        let mut batch = Batch::new();
        batch.clear("web-1");
        for _ in 0..events {
            batch.push(&Event::new(now(), "app", Limits::DEFAULT));
        }
        let (reply, answer) = oneshot::channel();
        (Job { batch, reply }, answer)
    }

    #[test]
    fn a_full_disk_is_waited_out_and_anything_else_ends_the_hub() {
        let dir = Dir::new();
        let mut w = work(&dir);
        w.broken(&talus::Error::Io(ErrorKind::StorageFull), "events");
        assert!(w.shared.problem().unwrap().contains("disk is full"));
        assert!(!w.shutdown.is_shutdown());
        // The next batch that is stored says the trouble is over.
        let (j, answer) = job(3);
        w.jobs.push(j);
        w.take(now());
        assert_eq!(
            kinetio::block_on(answer).unwrap().1.map(|r| r.accepted),
            Ok(3)
        );
        assert_eq!(w.shared.problem(), None);
        w.broken(&talus::Error::Io(ErrorKind::Other), "events");
        assert!(w.shutdown.is_shutdown());
        assert!(w.shared.counts.broken.load(Relaxed));
    }

    #[test]
    fn an_alert_that_was_not_stored_is_stored_with_the_next() {
        let dir = Dir::new();
        let mut w = work(&dir);
        let mut guess = |ip: &str, unsaved: bool| {
            let mut batch = Batch::new();
            batch.clear("web-1");
            for _ in 0..12 {
                let mut e = Event::new(now(), "sshd", Limits::DEFAULT);
                e.set_message(&format!(
                    "Failed password for root from {ip} port 52222 ssh2"
                ));
                batch.push(&e);
            }
            let (reply, _answer) = oneshot::channel();
            w.jobs.push(Job { batch, reply });
            if unsaved {
                // As after a write that failed.
                w.unsaved = true;
                alerts::lock(&w.shared.open).unsaved();
            }
            w.take(now());
            assert!(!w.unsaved);
            let (any, pick) = (Severity::Info, alerts::Pick::First(9));
            let stored = alerts::since(&w.shared.alerts, 0, any, now(), pick).unwrap();
            let counts = stored.alerts.iter().map(|a| a.count);
            counts.collect::<Vec<_>>()
        };
        // An alert is stored when it opens, and again once its count has
        // doubled or it could not be.
        assert_eq!(guess("203.0.113.1", false), [10]);
        assert_eq!(guess("203.0.113.2", false), [10, 10]);
        assert_eq!(guess("203.0.113.3", true), [12, 12, 12]);
    }

    #[test]
    fn a_batch_the_store_did_not_take_is_given_back() {
        let dir = Dir::new();
        let mut w = work(&dir);
        // Ann is known for three weeks, and so is every host, but not that
        // she signs in on them.
        let day = 24 * 3_600 * 1_000_000_000;
        let login = |user: &str, n: usize| {
            let mut e = Event::new(now(), "sshd", Limits::DEFAULT);
            e.push_field(ecs::EVENT_ACTION, "ssh-login");
            e.push_field(ecs::EVENT_OUTCOME, "success");
            e.push_field(ecs::USER_NAME, user);
            e.push_field(ecs::HOST_NAME, &format!("h{n}"));
            e
        };
        for ago in (1..=21).rev() {
            let at = now() - ago * day;
            w.habits.mark(&mut login("ann", 1_000), 1, at);
            for n in 0..500 {
                w.habits.mark(&mut login("bob", n), 1, at);
            }
        }
        // The disk goes away. The hub notices when it needs a new file.
        std::fs::remove_dir_all(dir.path()).unwrap();
        let mut taken = 0;
        let later = (0..500).find_map(|n| {
            let (mut good, answer) = job(1);
            good.batch.push(&login("ann", n));
            let mut e = Event::new(now(), "app", Limits::DEFAULT);
            e.set_message(&"m".repeat(16 << 10));
            for _ in 0..50 {
                good.batch.push(&e);
            }
            let (bad, refused) = job(0);
            w.jobs.push(good);
            w.jobs.push(Job {
                batch: Batch::new(),
                ..bad
            });
            w.take(now());
            // What is wrong with a batch is wrong with it whatever the
            // store.
            let refused = kinetio::block_on(refused).unwrap().1;
            assert!(matches!(refused, Err(Refused::Bad(_))), "{refused:?}");
            match kinetio::block_on(answer).unwrap() {
                (_, Ok(r)) => {
                    taken += u64::from(r.accepted);
                    None
                }
                (back, Err(e)) => {
                    // What was new in it is new when it comes again.
                    let mut again = login("ann", n);
                    w.habits.mark(&mut again, u64::MAX, now());
                    assert_eq!(again.field(habits::FIRST), Some("host"));
                    Some((back.len(), e))
                }
            }
        });
        assert_eq!(later, Some((52, Refused::Later)), "as it was given");
        assert_eq!(w.shared.counts.delayed.load(Relaxed), 1);
        assert_eq!(w.shared.counts.events.load(Relaxed), taken);
        assert!(w.shutdown.is_shutdown());
        assert!(w.shared.problem().is_some());
    }

    #[test]
    fn batches_taken_together_are_told_apart() {
        let dir = Dir::new();
        let mut w = work(&dir);
        let (mut answers, mut want) = (Vec::new(), Vec::new());
        for n in [3, 0, 5] {
            let (j, a) = job(n);
            w.jobs.push(j);
            answers.push(a);
            want.push(Ok(n));
        }
        w.take(now());
        let got: Vec<_> = answers
            .into_iter()
            .map(|a| kinetio::block_on(a).unwrap().1.map(|r| r.accepted))
            .collect();
        assert_eq!(got, want);
        let s = w.shared.events.stats();
        assert_eq!(s.memory_rows + s.file_rows, 8);
    }
}
