// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The private half of a key: for the tools of whoever publishes Wardeon, and
//! in no program that they publish.

use std::io::{self, Write as _};
use std::path::Path;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

use crate::release::{hex, unhex};

/// A key that signs.
pub struct Key(Ed25519KeyPair);

fn wrong(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

impl Key {
    /// Makes one and puts it in `file`, which must not be there yet.
    ///
    /// # Errors
    /// If it is, or cannot be written.
    pub fn new(file: &Path) -> io::Result<Key> {
        let mut seed = [0; 32];
        aws_lc_rs::rand::fill(&mut seed)
            .map_err(|_| wrong("the system gives no random numbers".into()))?;
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| wrong("no key comes of it".into()))?;
        let mut open = std::fs::OpenOptions::new();
        // Never over another one: it may be the only copy of the key that
        // every hub believes.
        open.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", file.display()));
        let mut f = open.open(file).map_err(named)?;
        writeln!(f, "{}", hex(&seed)).map_err(named)?;
        f.sync_all().map_err(named)?;
        Ok(Key(pair))
    }

    /// The one in the environment variable `name`.
    ///
    /// # Errors
    /// If there is none.
    pub fn from_env(name: &str) -> io::Result<Key> {
        let text = std::env::var(name).unwrap_or_default();
        // Not repeated if it is wrong: it may be most of a key.
        let seed = unhex::<32>(text.trim());
        seed.and_then(|s| Ed25519KeyPair::from_seed_unchecked(&s).ok())
            .map(Key)
            .ok_or_else(|| wrong(format!("{name} is not what `new-key` wrote")))
    }

    /// Its public half in hex, as a list of keys has it.
    #[must_use]
    pub fn public(&self) -> String {
        hex(self.0.public_key().as_ref())
    }

    /// The signature of `text`, as a file has it.
    #[must_use]
    pub fn sign(&self, text: &[u8]) -> String {
        format!("{}\n", hex(self.0.sign(text).as_ref()))
    }
}
