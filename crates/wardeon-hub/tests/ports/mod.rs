// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where a hub in a test listens.

use std::collections::HashSet;
use std::net::TcpListener;
use std::sync::{Mutex, PoisonError};

/// A loopback address nobody listens on, and never the same one twice.
///
/// The system gives a port again as soon as it is free, and it is free until
/// the hub it is for listens. Another test that asks in between could get the
/// same one, and hubs of one user can share a port: each would then get some
/// of the calls meant for the other.
pub fn free_address() -> String {
    static GIVEN: Mutex<Option<HashSet<u16>>> = Mutex::new(None);
    let mut given = GIVEN.lock().unwrap_or_else(PoisonError::into_inner);
    let given = given.get_or_insert_default();
    loop {
        let addr = TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr());
        let addr = addr.unwrap();
        if given.insert(addr.port()) {
            return addr.to_string();
        }
    }
}
