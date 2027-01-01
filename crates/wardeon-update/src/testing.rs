// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What tests share: here, in the hub and in the agent.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

use crate::release::{ENDING, File, Keys, Release, Version, hex, unhex};

/// Somebody who signs releases.
pub struct Signer(Ed25519KeyPair);

impl Signer {
    /// One of 256.
    pub fn new(seed: u8) -> Signer {
        Signer(Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
    }

    /// The one with the key that `wardeon-release new-key` wrote to a file.
    pub fn of(key: &str) -> Signer {
        let seed = unhex::<32>(key.trim()).unwrap();
        Signer(Ed25519KeyPair::from_seed_unchecked(&seed).unwrap())
    }

    /// The key that `release-keys.txt` would list.
    pub fn public(&self) -> String {
        hex(self.0.public_key().as_ref())
    }

    /// The same, to believe.
    pub fn keys(&self) -> Keys {
        Keys::parse(&self.public())
    }

    /// The signature of `text`.
    pub fn sign(&self, text: &str) -> String {
        hex(self.0.sign(text.as_bytes()).as_ref())
    }
}

/// A release with these packages: of what, for which processor, and what is
/// in them.
pub fn release(version: &str, packages: &[(&str, &str, &[u8])]) -> Release {
    let of = |(part, arch, bytes): &(&str, &str, &[u8])| {
        File::of(&format!("{part}_{version}_{arch}{ENDING}"), bytes)
    };
    Release {
        version: Version::parse(version).unwrap(),
        needs: None,
        files: packages.iter().map(of).collect(),
    }
}

/// An empty folder of the test's own, deleted with it.
pub struct Dir(PathBuf);

impl Default for Dir {
    fn default() -> Dir {
        Dir::new()
    }
}

impl Dir {
    /// A new one.
    pub fn new() -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("wardeon-update-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
