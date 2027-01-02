// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that writes down what is usual.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kinetio::sync::mpsc;

use super::Habits;

/// How long after something changed: whatever changes until then is written
/// with it. A hub that stops writes what is left.
const AFTER: Duration = Duration::from_secs(10 * 60);

/// The task. It sleeps until something changes.
pub struct Keeper {
    pub habits: Arc<Habits>,
    pub woken: mpsc::Receiver<()>,
    pub data: PathBuf,
}

impl Keeper {
    /// Works until the hub stops.
    pub async fn run(mut self) {
        let mut failing = false;
        // What could not be written is tried again, whether or not more comes.
        while failing || self.woken.recv().await.is_some() {
            kinetio::time::sleep(AFTER).await;
            let (habits, data) = (Arc::clone(&self.habits), self.data.clone());
            let done = kinetio::spawn_blocking(move || habits.save(&data)).await;
            // Said once.
            if let Err(e) = &done
                && !failing
            {
                eprintln!("wardeon-hub: what is usual cannot be written down: {e}");
            }
            failing = done.is_err();
        }
    }
}
