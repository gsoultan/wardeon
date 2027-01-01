// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Getting a release from where they are published.
//!
//! It sends its version and nothing more. What comes back is believed for its
//! signature alone, so a mirror may be on plain HTTP.

use std::time::Duration;

use kinetio_http::client::Client;
use wardeon_update::{File, Keys, MAX_RELEASE_BYTES, RELEASE, SIGNATURE, Signed};

use crate::outside;

/// How long one file may take.
const SMALL: Duration = Duration::from_secs(20);
const LARGE: Duration = Duration::from_secs(300);

/// Why there is no release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// It could not be had.
    Away(String),
    /// Something was there that is not one.
    False(String),
}

impl Problem {
    /// The same in words.
    pub fn words(&self) -> String {
        match self {
            Problem::Away(why) => why.clone(),
            Problem::False(why) => format!("what is published is no release of Wardeon: {why}"),
        }
    }
}

/// The release that is out now at `from`. Waits for the network, so not for
/// a thread that serves requests.
pub fn latest(from: &str, keys: &Keys) -> Result<Signed, Problem> {
    let (text, signature) = on_a_runtime(async {
        let client = client(SMALL, MAX_RELEASE_BYTES)?;
        let text = get(&client, &format!("{from}/{RELEASE}")).await?;
        Ok((text, get(&client, &format!("{from}/{SIGNATURE}")).await?))
    })?;
    Signed::new(text, signature, keys).map_err(Problem::False)
}

/// The file `file` of the release that is out at `from`.
pub fn file(from: &str, file: &File) -> Result<Vec<u8>, Problem> {
    let most = usize::try_from(file.size).unwrap_or(usize::MAX);
    let bytes = on_a_runtime(async {
        let client = client(LARGE, most.max(1))?;
        get(&client, &format!("{from}/{}", file.name)).await
    })?;
    if !file.is(&bytes) {
        return Err(Problem::False(format!("{} was changed", file.name)));
    }
    Ok(bytes)
}

fn on_a_runtime<T>(what: impl Future<Output = Result<T, Problem>>) -> Result<T, Problem> {
    let no = |e| Err(Problem::Away(format!("cannot call anybody: {e}")));
    outside::on_a_runtime(what).unwrap_or_else(no)
}

fn client(timeout: Duration, most: usize) -> Result<Client, Problem> {
    outside::client(timeout, most).map_err(Problem::Away)
}

async fn get(client: &Client, url: &str) -> Result<Vec<u8>, Problem> {
    let found = outside::get(client, url).await.map_err(Problem::Away)?;
    found.ok_or_else(|| {
        let what = outside::short(url);
        Problem::Away(format!(
            "{what}: there is no such file; is there a release yet?"
        ))
    })
}
