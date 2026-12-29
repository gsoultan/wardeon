// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Puts the public keys of releases into the program: those in
//! `release-keys.txt`, or in the file `WARDEON_RELEASE_KEYS` names, from the
//! workspace's folder, for a build that somebody else signs releases for.

use std::error::Error;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=WARDEON_RELEASE_KEYS");
    println!("cargo:rerun-if-changed=release-keys.txt");
    let named = std::env::var_os("WARDEON_RELEASE_KEYS").filter(|f| !f.is_empty());
    let from = named.map_or_else(
        || PathBuf::from("release-keys.txt"),
        |f| Path::new("../..").join(f),
    );
    println!("cargo:rerun-if-changed={}", from.display());
    let text = std::fs::read_to_string(&from).map_err(|e| format!("{}: {e}", from.display()))?;
    // A key with a typo would only be noticed when nothing updates.
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line.len() != 64 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{}: {line:?} is not 64 hex digits", from.display()).into());
        }
    }
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    std::fs::write(out.join("release-keys.txt"), text)?;
    Ok(())
}
