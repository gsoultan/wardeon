// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that gets the lists that others publish, one after another and
//! each as often as it says.

use std::sync::Arc;
use std::time::Duration;

use kinetio::sync::mpsc;

use super::Threats;
use super::read::{Read, published};
use crate::{outside, secret};

/// How long one list may take, and how large it may be.
const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_BYTES: usize = 32 << 20;
/// How long after the start the first is got: not the same for every hub.
const SPREAD_SECS: u64 = 60;

/// The task.
pub struct Getter {
    all: Arc<Threats>,
    woken: mpsc::Receiver<()>,
}

impl Getter {
    pub fn new(all: Arc<Threats>, woken: mpsc::Receiver<()>) -> Getter {
        Getter { all, woken }
    }

    /// Works until the hub stops.
    pub async fn run(mut self) {
        // Without a random number, it is just the same for all.
        let n = secret::random::<8>().map_or(0, u64::from_le_bytes);
        self.all.begin(Duration::from_secs(n % SPREAD_SECS));
        loop {
            let (due, wait) = self.all.due();
            if let Some((id, url)) = due {
                let all = Arc::clone(&self.all);
                kinetio::spawn_blocking(move || {
                    let got = get(&url, super::MAX_ENTRIES);
                    all.got(id, &url, got);
                })
                .await;
                continue;
            }
            // Without any to get, it sleeps until there is one.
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

/// What is published at `url`, of at most `most` entries. Waits for the
/// network.
fn get(url: &str, most: usize) -> Result<Read, String> {
    let asked = outside::on_a_runtime(async {
        let client = outside::client(TIMEOUT, MAX_BYTES)?;
        outside::get(&client, url).await
    });
    let found = asked.unwrap_or_else(|e| Err(format!("cannot call anybody: {e}")))?;
    published(&found.ok_or("there is nothing at this address")?, most)
}
