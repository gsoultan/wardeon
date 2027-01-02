// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What it takes to call somebody else: where releases are published, and
//! where alerts are told.
//!
//! Both are rare, so each has a runtime and a client of its own that are gone
//! afterwards, with the memory that the certificates to check a server with
//! take. And both wait for the network, so they are for a thread that may.

use std::io;
use std::time::Duration;

use kinetio_http::client::{Client, Proxies};

/// GitHub sends on once.
const MAX_REDIRECTS: usize = 5;

/// Does `what` and waits for it.
///
/// # Errors
/// If the system gives no runtime to do it on.
pub fn on_a_runtime<T>(what: impl Future<Output = T>) -> io::Result<T> {
    let runtime = kinetio::Builder::new().spin(Duration::ZERO).workers(1);
    Ok(runtime.build()?.block_on(what))
}

/// A client that waits at most `timeout` for an answer, of at most `most`
/// bytes. It goes through the proxy the environment names, if any.
///
/// # Errors
/// If that proxy makes no sense.
pub fn client(timeout: Duration, most: usize) -> Result<Client, String> {
    let proxies = Proxies::from_env().map_err(|e| format!("the proxy in the environment: {e}"))?;
    Ok(Client::builder()
        .timeout(timeout)
        .max_response_size(most)
        .proxies(proxies)
        .build())
}

/// What the hub calls itself.
pub fn agent() -> String {
    format!("wardeon-hub/{}", wardeon_core::VERSION)
}

/// What is at `url`, wherever that sends on to. Nothing if there is no such
/// file.
///
/// # Errors
/// If it cannot be had. The message says from where.
pub async fn get(client: &Client, url: &str) -> Result<Option<Vec<u8>>, String> {
    let mut url = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let away = |why: &dyn std::fmt::Display| format!("{}: {why}", short(&url));
        let agent = agent();
        let asked = client.get(&url).header("user-agent", &agent).send();
        let res = asked.await.map_err(|e| away(&e))?;
        match res.status().as_u16() {
            200 => return Ok(Some(res.into_body())),
            301 | 302 | 303 | 307 | 308 => {
                let to = res.header("location").and_then(|l| target(&url, l));
                url = to.ok_or_else(|| away(&"it sends on to nowhere"))?;
            }
            404 => return Ok(None),
            other => return Err(away(&format_args!("it answered with status {other}"))),
        }
    }
    Err(format!("{}: it sends on for ever", short(&url)))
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
pub fn short(url: &str) -> &str {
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
