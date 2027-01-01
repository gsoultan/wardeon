// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Getting a release from where they are published.
//!
//! This is the one time the hub calls somebody else than those who call it.
//! It sends its version and nothing more. What comes back is believed for its
//! signature alone, so a mirror may be on plain HTTP.
//!
//! It happens once a day at most, so it has a runtime and a client of its own
//! that are gone afterwards, with the memory that the certificates to check a
//! server with take.

use std::time::Duration;

use kinetio_http::client::{Client, Proxies};
use wardeon_update::{File, Keys, MAX_RELEASE_BYTES, RELEASE, SIGNATURE, Signed};

/// How long one file may take.
const SMALL: Duration = Duration::from_secs(20);
const LARGE: Duration = Duration::from_secs(300);
/// GitHub sends on once.
const MAX_REDIRECTS: usize = 5;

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
    let runtime = kinetio::Builder::new().spin(Duration::ZERO).workers(1);
    match runtime.build() {
        Ok(rt) => rt.block_on(what),
        Err(e) => Err(Problem::Away(format!("cannot call anybody: {e}"))),
    }
}

fn client(timeout: Duration, most: usize) -> Result<Client, Problem> {
    let odd = |e| Problem::Away(format!("the proxy in the environment: {e}"));
    Ok(Client::builder()
        .timeout(timeout)
        .max_response_size(most)
        .proxies(Proxies::from_env().map_err(odd)?)
        .build())
}

async fn get(client: &Client, url: &str) -> Result<Vec<u8>, Problem> {
    let mut url = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let away = |why: &dyn std::fmt::Display| Problem::Away(format!("{}: {why}", short(&url)));
        let agent = format!("wardeon-hub/{}", wardeon_core::VERSION);
        let asked = client.get(&url).header("user-agent", &agent).send();
        let res = asked.await.map_err(|e| away(&e))?;
        match res.status().as_u16() {
            200 => return Ok(res.into_body()),
            301 | 302 | 303 | 307 | 308 => {
                let to = res.header("location").and_then(|l| target(&url, l));
                url = to.ok_or_else(|| away(&"it sends on to nowhere"))?;
            }
            404 => return Err(away(&"there is no such file; is there a release yet?")),
            other => return Err(away(&format_args!("it answered with status {other}"))),
        }
    }
    Err(Problem::Away(format!(
        "{}: it sends on for ever",
        short(&url)
    )))
}

/// Where `location` is, seen from `url`. Never from HTTPS to something else.
fn target(url: &str, location: &str) -> Option<String> {
    if location.starts_with("https://") {
        return Some(location.to_owned());
    }
    if location.starts_with("http://") {
        return url.starts_with("http://").then(|| location.to_owned());
    }
    let host = url.find("://").map(|i| i + 3)?;
    let end = url.get(host..)?.find('/').map_or(url.len(), |i| host + i);
    let path = location.starts_with('/') && !location.starts_with("//");
    path.then(|| format!("{}{location}", url.get(..end).unwrap_or_default()))
}

/// `url` without what follows a `?`: GitHub puts half a page there.
fn short(url: &str) -> &str {
    url.split('?').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_sent_on_within_a_host_and_to_https_and_never_away_from_it() {
        let to = |url, l| target(url, l);
        let (s, p) = ("https://a.example/x/y?z", "http://a.example:81/x");
        assert_eq!(
            to(s, "https://b.example/f"),
            Some("https://b.example/f".into())
        );
        assert_eq!(to(s, "/f?g"), Some("https://a.example/f?g".into()));
        assert_eq!(to(s, "http://b.example/f"), None);
        assert_eq!(
            to(p, "http://b.example/f"),
            Some("http://b.example/f".into())
        );
        assert_eq!(to(p, "/f"), Some("http://a.example:81/f".into()));
        for odd in [
            "",
            "f",
            "//b.example/f",
            "ftp://b.example/f",
            "file:///etc/passwd",
        ] {
            assert_eq!(to(s, odd), None, "{odd}");
        }
    }
}
