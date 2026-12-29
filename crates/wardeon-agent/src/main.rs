// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The Wardeon agent.
//!
//! Follows log files and the systemd journal and ships their lines to the
//! hub in batches. It runs on one kinetio core and allocates nothing per
//! line once warm: lines are read into fixed buffers, built into one reused
//! event and appended to one of two reused batches, one filling while the
//! other is in flight.
//!
//! Nothing is lost while the hub is away: a batch the hub has not taken is
//! sent again, sources stop reading when the next batch is full, and file
//! positions and the journal cursor are saved only once the hub has taken
//! what came before them. A restart resumes from there. Positions are saved
//! about once a second, so after a crash the lines of the last second may be
//! sent twice, but none is ever skipped.

#![forbid(unsafe_code)]

mod config;
mod files;
mod journald;
mod state;

use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use kinetio::signal::{self, Signal, Signals};
use kinetio::sync::mpsc::{self, Receiver, Sender};
use kinetio_http::grpc::Channel;
use kinetio_http::protobuf::Message;
use kinetio_http::tls::ClientConfig;
use wardeon_core::service::{self, BAD_SETTINGS};
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

use config::Config;
use state::State;
use wardeon_agent::tail::{Position, Tail};
use wardeon_agent::update::{self, AGENT, Updates};
use wardeon_agent::watch::{LOOK_EVERY, Watch};
use wardeon_update::{Keys, Version, arch, command};

/// Files the system cannot watch (no more watches to be had on this host) are
/// looked at instead: again at once after any activity, then less and less
/// often from [`IDLE_MIN`] to [`IDLE_MAX`] while things stay quiet.
const IDLE_MIN: Duration = Duration::from_millis(1);
const IDLE_MAX: Duration = Duration::from_millis(100);

/// The least time from one batch to the next while lines keep coming one by
/// one. The first line after a quiet moment goes at once; those that follow
/// within this time travel together, or a busy log would cost a call and
/// several wakes for each line.
const GATHER: Duration = Duration::from_millis(10);

/// Positions are saved this long after the hub took a batch, once for all
/// batches in between, and when the agent stops.
const SAVE_AFTER: Duration = Duration::from_secs(1);

/// How long an agent that stops waits for the changes to files that the hub
/// has taken to be saved, or they are told again when it starts.
const LAST_SAVE: Duration = Duration::from_secs(1);

/// A batch never grows past this, well under the hub's 1 MiB limit; sources
/// wait while the next batch is full.
pub(crate) const MAX_BATCH_BYTES: usize = 768 * 1024;

/// An agent with nothing to send says that it is there this often. The hub
/// calls one silent that has not for three times as long.
const BEAT: Duration = Duration::from_secs(60);

/// Waits between retries when the hub does not take a batch.
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// The hub's answer to a push.
#[derive(Message, Default)]
struct PushResponse {
    #[proto(1)]
    accepted: u32,
    /// Whether the hub has a new version for this agent.
    #[proto(3)]
    update: bool,
}

/// What sources have read and the hub has not yet been sent.
pub(crate) struct Pending {
    pub(crate) batch: Batch,
    /// Each file's position after the last line in `batch`.
    files: Vec<Option<Position>>,
    /// The journal cursor after the last entry in `batch`.
    pub(crate) cursor: String,
    /// How many integrity events there have been, with those in `batch`.
    pub(crate) integrity: u64,
}

/// Shared between the shipping loop and the journal thread.
pub(crate) struct Shared {
    pub(crate) pending: Mutex<Pending>,
    /// Signalled when a batch is taken for sending, so a source waiting for
    /// room can go on.
    pub(crate) room: Condvar,
    pub(crate) stop: AtomicBool,
    /// How many integrity events the hub has taken.
    pub(crate) integrity_taken: AtomicU64,
    /// Says that it has taken more.
    taken: Sender<()>,
    /// Whether there is a change to files that is not saved yet.
    pub(crate) integrity_unsaved: AtomicBool,
    /// Wakes the shipping loop: there is something in `pending`, or it is
    /// time to stop. One unread wake is enough, so a full channel is fine.
    pub(crate) wake: Sender<()>,
}

pub(crate) fn lock(m: &Mutex<Pending>) -> MutexGuard<'_, Pending> {
    // A thread that panicked while holding the lock aborts the process in
    // release builds; in tests, carry on with what is there.
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => {}
        ["--version"] => {
            println!("wardeon-agent {}", wardeon_core::VERSION);
            return ExitCode::SUCCESS;
        }
        ["update", "--undo"] => return said(command::apply(AGENT, None)),
        // Run by the service that installs what the agent fetched.
        ["apply-update"] => {
            let dir = std::env::var_os(command::FOLDER).unwrap_or_default();
            return said(command::apply(AGENT, Some(Path::new(&dir))));
        }
        _ => {
            eprint!("{HELP}");
            return ExitCode::from(BAD_SETTINGS);
        }
    }
    let ready = Config::from_env().and_then(|c| Ok((connect(&c)?, c)));
    let (ended, code) = match ready {
        Ok((channel, config)) => (start(channel, config), ExitCode::FAILURE),
        Err(e) => (Err(e), ExitCode::from(BAD_SETTINGS)),
    };
    match ended {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wardeon-agent: {e}");
            code
        }
    }
}

const HELP: &str = "\
wardeon-agent                 ships this host's logs, set up by WARDEON_AGENT_* variables
wardeon-agent update --undo   as root: puts back the version before the last update
wardeon-agent --version
";

/// Tells whoever ran a command what came of it.
fn said(what: io::Result<String>) -> ExitCode {
    match what {
        Ok(done) => {
            println!("{done}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("wardeon-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

/// How this agent updates itself, if it can.
fn updates(config: &Config) -> Option<update::Settings> {
    let keys = Keys::built_in();
    Some(update::Settings {
        name: config.name.clone(),
        own: Version::parse(wardeon_core::VERSION).filter(|_| !keys.is_empty())?,
        dir: config.updates.clone()?,
        report: config.report.clone(),
        keys,
    })
}

/// Runs the agent until a signal stops it.
fn start(channel: Channel, config: Config) -> io::Result<()> {
    // Blocked before any other thread starts, so a stop signal reaches the
    // listener and not a thread that ignores it.
    signal::block(&[Signal::Interrupt, Signal::Terminate])?;
    let (wake, woken) = mpsc::channel(1);
    let (taken, taking) = mpsc::channel(1);
    let shared = Arc::new(Shared {
        pending: Mutex::new(Pending {
            batch: Batch::new(),
            files: vec![None; config.files.len()],
            cursor: String::new(),
            integrity: 0,
        }),
        room: Condvar::new(),
        stop: AtomicBool::new(false),
        integrity_taken: AtomicU64::new(0),
        taken,
        integrity_unsaved: AtomicBool::new(false),
        wake,
    });
    let stop = Arc::clone(&shared);
    std::thread::Builder::new()
        .name("wardeon-signals".into())
        .spawn(move || {
            let got = kinetio::try_block_on(async {
                Signals::new(&[Signal::Interrupt, Signal::Terminate])?
                    .recv()
                    .await
            });
            eprintln!("wardeon-agent stopping on {got:?}");
            stop.stop.store(true, Ordering::Release);
            stop.room.notify_all();
            let _ = stop.wake.try_send(());
        })?;
    let state = State::load(config.state.as_deref());
    eprintln!(
        "wardeon-agent {} shipping {} file(s){}{} to {} as {}",
        wardeon_core::VERSION,
        config.files.len(),
        if config.journald {
            " and the journal"
        } else {
            ""
        },
        if config.integrity.is_some() {
            " and changes to files that matter"
        } else {
            ""
        },
        config.hub,
        config.name
    );
    if config.journald {
        journald::spawn(Arc::clone(&shared), &config, state.cursor())?;
    }
    if let Some(scope) = &config.integrity {
        files::spawn(Arc::clone(&shared), &config, scope.clone(), taking)?;
    }
    // The hub may be away: the agent is up all the same, and waits for it.
    if let Err(e) = service::ready() {
        eprintln!("wardeon-agent: cannot tell systemd that the agent is up: {e}");
    }
    kinetio::try_block_on(run(channel, shared, woken, config, state))?
}

/// The way to the hub, not yet open.
fn connect(config: &Config) -> io::Result<Channel> {
    let named = |e: &dyn std::fmt::Display, what: &str| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{what}: {e}"))
    };
    let tls = match &config.ca {
        _ if config.hub.starts_with("http://") => None,
        Some(path) => {
            let file = path.display().to_string();
            let pem = std::fs::read_to_string(path).map_err(|e| named(&e, &file))?;
            Some(ClientConfig::with_roots_pem(&pem).map_err(|e| named(&e, &file))?)
        }
        None => Some(ClientConfig::system().map_err(|e| {
            named(
                &e,
                "no certificates to check the hub's with; set WARDEON_AGENT_CA",
            )
        })?),
    };
    // The hub reads from this whether to offer a new version.
    let kind = updates(config).map_or("", |_| " deb");
    let agent = format!(
        "wardeon-agent/{} (linux {}{kind})",
        wardeon_core::VERSION,
        arch()
    );
    Channel::lazy(&config.hub, tls)
        .with_timeout(Duration::from_secs(10))
        .max_message_size(1024 * 1024)
        .with_metadata("user-agent", &agent)
        .and_then(|c| c.with_metadata("authorization", &format!("Bearer {}", config.key)))
        .map_err(|e| named(&e.message(), "WARDEON_AGENT_KEY"))
}

/// Reads sources and ships batches until stopped.
async fn run(
    channel: Channel,
    shared: Arc<Shared>,
    mut woken: Receiver<()>,
    config: Config,
    mut state: State,
) -> io::Result<()> {
    let mut files: Vec<Followed> = config
        .files
        .iter()
        .map(|p| Followed {
            tail: Tail::new(p, config.max_line, config.start, state.file(p)),
            label: p.to_string_lossy().into_owned(),
            failing: None,
        })
        .collect();
    let mut watch = Watch::new(&config.files);
    if let Some(why) = watch.refused().filter(|_| !files.is_empty()) {
        eprintln!(
            "wardeon-agent: this host cannot say when files change ({why}); looking at them \
             every {} ms instead. If it has too many watches, raise fs.inotify.max_user_watches \
             and fs.inotify.max_user_instances",
            IDLE_MAX.as_millis()
        );
    }
    let updates = updates(&config).map(|u| Updates::new(channel.clone(), u));
    let mut look_at = Instant::now() + LOOK_EVERY;
    let mut idle = IDLE_MIN;
    let mut event = Event::new(0, "", Limits::DEFAULT);
    let mut inflight = Batch::new();
    inflight.clear(&config.name);
    // At once the first time, so a wrong key is known at the start and not
    // when something happens.
    let mut beat_at = Instant::now();
    let mut inflight_files: Vec<Option<Position>> = vec![None; files.len()];
    let mut inflight_cursor = String::new();
    let mut inflight_integrity = 0;
    let mut retry_at: Option<Instant> = None;
    let mut backoff = RETRY_MIN;
    let mut save_at: Option<Instant> = None;
    let mut sent_at: Option<Instant> = None;
    loop {
        if save_at.is_some_and(|t| Instant::now() >= t) {
            state.save();
            save_at = None;
        }
        let stopping = shared.stop.load(Ordering::Acquire);
        if stopping {
            watch.mark_all();
        }
        let mut busy = read_files(&shared, &config, &mut watch, &mut files, &mut event);
        // Send what is pending as soon as nothing is in flight. Lines that
        // arrive during a send gather into the next batch, so batches grow
        // with load and a quiet host sends each line at once.
        if inflight.is_empty() {
            let mut p = lock(&shared.pending);
            if !p.batch.is_empty() {
                busy = true;
                std::mem::swap(&mut p.batch, &mut inflight);
                p.batch.clear(&config.name);
                inflight_files.clone_from(&p.files);
                inflight_cursor.clone_from(&p.cursor);
                inflight_integrity = p.integrity;
                drop(p);
                shared.room.notify_all();
            }
        }
        let now = Instant::now();
        let due = !inflight.is_empty() || (now >= beat_at && !stopping);
        if due && retry_at.is_none_or(|t| now >= t) {
            sent_at = Some(Instant::now());
            match channel
                .unary::<Batch, PushResponse>("/wardeon.v1.IngestService/Push", &inflight)
                .await
            {
                Ok(res) if res.accepted == inflight.len() => {
                    if let Some(u) = updates.as_ref().filter(|_| res.update) {
                        u.begin();
                    }
                    if retry_at.take().is_some() {
                        eprintln!("wardeon-agent: the hub takes events again");
                    }
                    backoff = RETRY_MIN;
                    beat_at = Instant::now() + BEAT;
                    if inflight.is_empty() {
                        sent_at = None;
                    } else {
                        state.took(&config.files, &inflight_files, &inflight_cursor);
                        let before = shared
                            .integrity_taken
                            .swap(inflight_integrity, Ordering::Release);
                        if before != inflight_integrity {
                            let _ = shared.taken.try_send(());
                        }
                        save_at.get_or_insert(Instant::now() + SAVE_AFTER);
                        inflight.clear(&config.name);
                        continue;
                    }
                }
                Ok(res) => {
                    eprintln!(
                        "wardeon-agent: the hub took {} of {} events; sending again",
                        res.accepted,
                        inflight.len()
                    );
                    retry_at = Some(Instant::now() + backoff);
                    backoff = (backoff * 2).min(RETRY_MAX);
                }
                Err(status) => {
                    if retry_at.is_none() {
                        eprintln!(
                            "wardeon-agent: {} takes no events: {}; trying again",
                            config.hub,
                            status.message()
                        );
                    }
                    retry_at = Some(Instant::now() + backoff);
                    backoff = (backoff * 2).min(RETRY_MAX);
                }
            }
        }
        if stopping {
            // One attempt was made above; what was not taken is read again
            // from the saved positions next time.
            if save_at.is_some() {
                state.save();
            }
            // Only what the hub has taken is saved.
            let sent = lock(&shared.pending).integrity;
            let taken = shared.integrity_taken.load(Ordering::Acquire) == sent;
            let until = Instant::now() + LAST_SAVE;
            while taken
                && shared.integrity_unsaved.load(Ordering::Acquire)
                && Instant::now() < until
            {
                kinetio::time::sleep(Duration::from_millis(5)).await;
            }
            return Ok(());
        }
        if busy {
            idle = IDLE_MIN;
        }
        // More to read, and room for it: go on.
        if watch.any() && lock(&shared.pending).batch.encoded_len() < MAX_BATCH_BYTES {
            continue;
        }
        // Lines that come right after a batch gather for the next one. Nobody
        // listens for them meanwhile: the kernel keeps one note for them all.
        if let Some(t) = sent_at.take() {
            kinetio::time::sleep_until(t + GATHER).await;
        }
        let mut until = look_at.min(save_at.unwrap_or(look_at));
        if watch.refused().is_some() {
            until = until.min(Instant::now() + idle);
            idle = (idle * 2).min(IDLE_MAX);
        }
        until = until.min(retry_at.unwrap_or(beat_at));
        // With no room, a change is no reason to wake: only the hub is.
        let full = watch.any();
        let changed = async {
            if full {
                std::future::pending::<()>().await;
            }
            watch.changed().await;
        };
        kinetio::select! {
            () = changed => {},
            _ = woken.recv() => {},
            () = kinetio::time::sleep_until(until) => {},
        }
        let now = Instant::now();
        if now >= look_at {
            watch.look();
            look_at = now + LOOK_EVERY;
        } else if watch.refused().is_some() {
            watch.mark_all();
        }
    }
}

/// A file being followed.
struct Followed {
    tail: Tail,
    /// Its path, as events carry it.
    label: String,
    /// Why it could not be read the last time, so that it is said once.
    failing: Option<io::ErrorKind>,
}

/// Reads the files that have something new into the pending batch, until it
/// is full.
fn read_files(
    shared: &Shared,
    config: &Config,
    watch: &mut Watch,
    followed: &mut [Followed],
    event: &mut Event,
) -> bool {
    let mut read_any = false;
    let mut p = lock(&shared.pending);
    if p.batch.is_empty() {
        p.batch.clear(&config.name);
    }
    for (i, f) in followed.iter_mut().enumerate() {
        if !watch.take(i) {
            continue;
        }
        let Pending { batch, files, .. } = &mut *p;
        let label = &f.label;
        let result = f.tail.poll(|line, cut| {
            if batch.encoded_len() >= MAX_BATCH_BYTES {
                return false;
            }
            wardeon_agent::line::build(event, &config.name, label, line, cut);
            batch.push(event);
            read_any = true;
            true
        });
        let failing = result.as_ref().err().map(io::Error::kind);
        match result {
            Ok(true) => watch.mark(i),
            Ok(false) => {}
            Err(e) if f.failing != failing => {
                eprintln!("wardeon-agent: cannot read {label}: {e}; trying again");
            }
            Err(_) => {}
        }
        f.failing = failing;
        if let Some(slot) = files.get_mut(i) {
            *slot = Some(f.tail.position());
        }
    }
    read_any
}
