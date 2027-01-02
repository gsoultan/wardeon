// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that reads the logs of clouds, one account after another.

use std::sync::Arc;
use std::time::Duration;

use kinetio::sync::mpsc;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits, Severity, ecs, source};
use wardeon_detect::decode::{Spare, cloud};

use super::trail::{Log, MAX_PACKED, Tally, Walk};
use super::{Clouds, Entry, Word};
use crate::ingest::Ingest;
use crate::outside;
use crate::state::now;

/// How long one answer may take.
const TIMEOUT: Duration = Duration::from_secs(60);
/// What goes to the thread that stores at once. One event more may come on
/// top of it, which is at most about 300 KiB.
const MAX_BATCH: usize = 256 * 1024;
const MAX_EVENTS: u32 = 8 * 1024;

/// The task.
pub struct Getter {
    all: Arc<Clouds>,
    woken: mpsc::Receiver<()>,
    ingest: Ingest,
}

impl Getter {
    pub fn new(all: Arc<Clouds>, woken: mpsc::Receiver<()>, ingest: Ingest) -> Getter {
        Getter { all, woken, ingest }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        self.all.begin();
        loop {
            let (due, wait) = self.all.due();
            if let Some(e) = due {
                let (all, ingest, one) =
                    (Arc::clone(&self.all), self.ingest.clone(), Arc::clone(&e));
                let (done, tally) =
                    kinetio::spawn_blocking(move || read(&all, &ingest, &one)).await;
                if let Some(w) = self.all.done(&e, done, &tally, now())
                    && self.ingest.note(&event(&w)).await
                {
                    self.all.told(&e, &w);
                }
                continue;
            }
            // Without any to read, it sleeps until there is one.
            let woken = match wait {
                Some(w) => kinetio::time::timeout(w, self.woken.recv())
                    .await
                    .unwrap_or(Some(())),
                None => self.woken.recv().await,
            };
            if woken.is_none() {
                return;
            }
        }
    }
}

/// Reads what is new of `e`. Waits for the network and the disk.
fn read(all: &Clouds, ingest: &Ingest, e: &Arc<Entry>) -> (Result<(), String>, Tally) {
    let mut tally = Tally::default();
    let clock = now();
    let done = outside::on_a_runtime(async {
        let client = outside::client(TIMEOUT, MAX_PACKED)?;
        let mut at = all.at(e, clock)?;
        let mut store = Store {
            ingest,
            spare: Spare::default(),
            event: Event::new(0, "", Limits::DEFAULT),
            batch: Batch::new(),
        };
        let bucket = e.bucket(all.s3.as_deref());
        let mut walk = Walk {
            bucket: &bucket,
            prefix: &e.aws.prefix,
            logs: &e.aws.logs,
            client: &client,
            take: async |log, text: &str| {
                let (n, last) = store.take(&e.name, log, text).await?;
                all.count(e, n, last);
                Ok(())
            },
            keep: |at: &_| all.keep(e, at),
        };
        let done = walk.run(&mut at, clock / 1_000_000_000, &mut tally).await;
        if done.is_err() {
            // What was stored is not to be stored again.
            let _ = all.keep(e, &at);
        }
        done
    });
    let done = done.unwrap_or_else(|e| Err(format!("cannot call anybody: {e}")));
    (done, tally)
}

/// Makes events of entries and has them stored.
struct Store<'a> {
    ingest: &'a Ingest,
    spare: Spare,
    event: Event,
    batch: Batch,
}

impl Store<'_> {
    /// Stores the entries in the text of a file of `log`, and says how many
    /// they were and when the last of them happened.
    async fn take(&mut self, name: &str, log: Log, text: &str) -> Result<(u64, i64), String> {
        let (mut n, mut last) = (0, 0);
        self.batch.clear(name);
        for entry in log.entries(text) {
            self.event.reset(now(), log.source());
            // It was read to its end before, so what it says is whole.
            let _ = cloud::read(entry, &mut self.event, &mut self.spare);
            n += 1;
            last = last.max(self.event.time_unix_nanos());
            self.batch.push(&self.event);
            if self.batch.encoded_len() >= MAX_BATCH || self.batch.len() >= MAX_EVENTS {
                self.give(name).await?;
            }
        }
        if !self.batch.is_empty() {
            self.give(name).await?;
        }
        Ok((n, last))
    }

    async fn give(&mut self, name: &str) -> Result<(), String> {
        let gone = "the hub is stopping";
        let batch = std::mem::take(&mut self.batch);
        let answer = self.ingest.give(batch).await.ok_or(gone)?;
        let (batch, stored) = answer.await.map_err(|_| gone)?;
        self.batch = batch;
        self.batch.clear(name);
        stored
            .map(|_| ())
            .map_err(|_| "the hub cannot store events now".to_owned())
    }
}

fn event(w: &Word) -> Event {
    let name = &w.name;
    let (severity, action, text) = match &w.fails {
        Some(why) => (
            Severity::High,
            "cloud-failing",
            format!("The logs of the cloud account {name} could not be read for an hour: {why}"),
        ),
        None => (
            Severity::Info,
            "cloud-working",
            format!("The logs of the cloud account {name} are read again"),
        ),
    };
    let mut e = Event::new(now(), source::HUB, Limits::DEFAULT);
    e.set_severity(severity);
    e.set_message(&text);
    e.push_field(ecs::EVENT_CATEGORY, "configuration");
    e.push_field(ecs::EVENT_ACTION, action);
    e.push_field(ecs::HOST_NAME, name);
    e
}
