// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The registry of this host, for [`Source`].

use std::io;

use wardeon_windows::registry::{Data, Room, is_gone};

use super::{EachKey, EachValue, Source};

/// Reads the registry.
#[derive(Default)]
pub struct ThisHost(Room);

impl Source for ThisHost {
    fn keys(&mut self, key: &str, each: &mut EachKey<'_>) -> io::Result<()> {
        let key = self.0.open(key).map_err(plain)?;
        key.keys(&mut self.0, each).map_err(plain)
    }

    fn values(&mut self, key: &str, names: &[String], each: &mut EachValue<'_>) -> io::Result<()> {
        let key = self.0.open(key).map_err(plain)?;
        if names.is_empty() {
            let each = |name: &str, d: Data<'_>| each(name, d.kind, d.bytes, d.size);
            return key.values(&mut self.0, each).map_err(plain);
        }
        for name in names {
            match key.value(&mut self.0, name) {
                Ok(d) if each(name, d.kind, d.bytes, d.size) => {}
                Ok(_) => break,
                Err(e) if is_gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// `e`, as the checker knows it.
fn plain(e: io::Error) -> io::Error {
    if is_gone(&e) {
        io::ErrorKind::NotFound.into()
    } else {
        e
    }
}
