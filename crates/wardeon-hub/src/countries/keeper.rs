// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The task that gets the list of countries when there is a newer one.

use std::sync::Arc;
use std::time::Duration;

use super::{Countries, Source};
use crate::{secret, state};

/// How often it is looked whether there is a newer list, and how soon if it
/// could not be had.
const EVERY: Duration = Duration::from_secs(24 * 3600);
const AGAIN: Duration = Duration::from_secs(3 * 3600);
/// How soon after the start: not the same for every hub.
const SOON: Duration = Duration::from_secs(20);
const SPREAD_SECS: u64 = 60;
/// How long getting it may take.
pub(super) const TIMEOUT: Duration = Duration::from_secs(300);

/// The task.
pub struct Keeper(pub Arc<Countries>);

impl Keeper {
    /// Works until the hub stops.
    pub async fn run(self) {
        let Keeper(all) = self;
        let mut wait = match all.from {
            Source::Off => return,
            Source::File(_) => Duration::ZERO,
            Source::Web(_) => first(),
        };
        loop {
            kinetio::time::sleep(wait).await;
            let now = state::now();
            // Nobody is called to hear that there is nothing new.
            if all.is_new(now) {
                wait = EVERY;
                continue;
            }
            all.live().getting = true;
            let one = Arc::clone(&all);
            let got = kinetio::spawn_blocking(move || one.refresh(now)).await;
            wait = if got.is_ok() { EVERY } else { AGAIN };
            let mut live = all.live();
            live.getting = false;
            live.problem = got.err().unwrap_or_default();
            if !live.problem.is_empty() {
                eprintln!("wardeon-hub: no newer list of countries: {}", live.problem);
            }
        }
    }
}

fn first() -> Duration {
    // Without a random number, it is just the same for all.
    let n = secret::random::<8>().map_or(0, u64::from_le_bytes);
    SOON + Duration::from_secs(n % SPREAD_SECS)
}
