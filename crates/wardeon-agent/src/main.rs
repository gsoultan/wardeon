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
//! what came before them. A restart resumes from there, so a line can be
//! sent twice after a crash but is never skipped.

#![forbid(unsafe_code)]

mod config;
mod journald;
mod state;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use kinetio::signal::{self, Signal, Signals};
use kinetio_http::grpc::Channel;
use kinetio_http::protobuf::Message;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};

use config::Config;
use state::State;
use wardeon_agent::tail::{Position, Tail};

/// How long the agent waits between looks at its files when nothing is
/// happening: it starts again at once after any activity, and backs off
/// from [`IDLE_MIN`] to [`IDLE_MAX`] while things stay quiet. A look at an
/// idle file is one `read` that returns nothing and one `stat`, so the
/// slowest pace costs a few system calls a second, and a line written after
/// a quiet spell waits at most `IDLE_MAX` to be read.
const IDLE_MIN: Duration = Duration::from_millis(1);
const IDLE_MAX: Duration = Duration::from_millis(100);

/// A batch never grows past this, well under the hub's 1 MiB limit; sources
/// wait while the next batch is full.
pub(crate) const MAX_BATCH_BYTES: usize = 768 * 1024;

/// Waits between retries when the hub does not take a batch.
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// The hub's answer to a push.
#[derive(Message, Default)]
struct PushResponse {
    #[proto(1)]
    accepted: u32,
}

/// What sources have read and the hub has not yet been sent.
pub(crate) struct Pending {
    pub(crate) batch: Batch,
    /// Each file's position after the last line in `batch`.
    files: Vec<Option<Position>>,
    /// The journal cursor after the last entry in `batch`.
    pub(crate) cursor: String,
}

/// Shared between the shipping loop and the journal thread.
pub(crate) struct Shared {
    pub(crate) pending: Mutex<Pending>,
    /// Signalled when a batch is taken for sending, so a source waiting for
    /// room can go on.
    pub(crate) room: Condvar,
    pub(crate) stop: AtomicBool,
}

pub(crate) fn lock(m: &Mutex<Pending>) -> MutexGuard<'_, Pending> {
    // A thread that panicked while holding the lock aborts the process in
    // release builds; in tests, carry on with what is there.
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn main() -> io::Result<()> {
    if std::env::args().any(|a| a == "--version") {
        println!("wardeon-agent {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let config = Config::from_env()?;
    // Blocked before any other thread starts, so a stop signal reaches the
    // listener and not a thread that ignores it.
    signal::block(&[Signal::Interrupt, Signal::Terminate])?;
    let shared = Arc::new(Shared {
        pending: Mutex::new(Pending {
            batch: Batch::new(),
            files: vec![None; config.files.len()],
            cursor: String::new(),
        }),
        room: Condvar::new(),
        stop: AtomicBool::new(false),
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
        })?;
    let state = State::load(config.state.as_deref());
    eprintln!(
        "wardeon-agent {} shipping {} file(s){} to {} as {}",
        env!("CARGO_PKG_VERSION"),
        config.files.len(),
        if config.journald {
            " and the journal"
        } else {
            ""
        },
        config.hub,
        config.name
    );
    if config.journald {
        journald::spawn(Arc::clone(&shared), &config, state.cursor())?;
    }
    kinetio::try_block_on(run(shared, config, state))?
}

/// Reads sources and ships batches until stopped.
async fn run(shared: Arc<Shared>, config: Config, mut state: State) -> io::Result<()> {
    let channel = Channel::lazy(&config.hub, None)
        .with_timeout(Duration::from_secs(10))
        .max_message_size(1024 * 1024);
    let mut tails: Vec<Tail> = config
        .files
        .iter()
        .map(|p| Tail::new(p, config.max_line, config.start, state.file(p)))
        .collect();
    let labels: Vec<String> = config
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let mut idle = IDLE_MIN;
    let mut event = Event::new(0, "", Limits::DEFAULT);
    let mut inflight = Batch::new();
    let mut inflight_files: Vec<Option<Position>> = vec![None; tails.len()];
    let mut inflight_cursor = String::new();
    let mut retry_at: Option<Instant> = None;
    let mut backoff = RETRY_MIN;
    loop {
        let stopping = shared.stop.load(Ordering::Acquire);
        let mut busy = read_files(&shared, &config, &labels, &mut tails, &mut event);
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
                drop(p);
                shared.room.notify_all();
            }
        }
        let may_send = retry_at.is_none_or(|t| Instant::now() >= t);
        if !inflight.is_empty() && may_send {
            match channel
                .unary::<Batch, PushResponse>("/wardeon.v1.IngestService/Push", &inflight)
                .await
            {
                Ok(res) if res.accepted == inflight.len() => {
                    state.save(&tails, &inflight_files, &inflight_cursor);
                    inflight.clear(&config.name);
                    retry_at = None;
                    backoff = RETRY_MIN;
                    continue;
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
                            "wardeon-agent: the hub did not take a batch ({}); retrying",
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
            return Ok(());
        }
        if busy {
            idle = IDLE_MIN;
            continue;
        }
        kinetio::time::sleep(idle).await;
        idle = (idle * 2).min(IDLE_MAX);
    }
}

/// Reads every file into the pending batch, until it is full.
fn read_files(
    shared: &Shared,
    config: &Config,
    labels: &[String],
    tails: &mut [Tail],
    event: &mut Event,
) -> bool {
    let mut read_any = false;
    let mut p = lock(&shared.pending);
    if p.batch.is_empty() {
        p.batch.clear(&config.name);
    }
    for (i, (t, path)) in tails.iter_mut().zip(labels).enumerate() {
        let Pending { batch, files, .. } = &mut *p;
        let result = t.poll(|line, cut| {
            if batch.encoded_len() >= MAX_BATCH_BYTES {
                return false;
            }
            wardeon_agent::line::build(event, &config.name, path, line, cut);
            batch.push(event);
            read_any = true;
            true
        });
        if let Err(e) = result {
            eprintln!("wardeon-agent: cannot read {}: {e}", t.path().display());
        }
        if let Some(slot) = files.get_mut(i) {
            *slot = Some(t.position());
        }
    }
    read_any
}
