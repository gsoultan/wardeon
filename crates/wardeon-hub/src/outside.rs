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
