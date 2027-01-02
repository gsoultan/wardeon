// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Puts the public keys into the program: those of releases, which are in
//! `release-keys.txt`, and those of lists of vulnerabilities, in
//! `list-keys.txt`. Or those in the files `WARDEON_RELEASE_KEYS` and
//! `WARDEON_LIST_KEYS` name, from the workspace's folder, for a build that
//! somebody else signs for.

use std::error::Error;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    keys("WARDEON_RELEASE_KEYS", "release-keys.txt")?;
    keys("WARDEON_LIST_KEYS", "list-keys.txt")
}

fn keys(variable: &str, file: &str) -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed={variable}");
    println!("cargo:rerun-if-changed={file}");
    let named = std::env::var_os(variable).filter(|f| !f.is_empty());
    let from = named.map_or_else(|| PathBuf::from(file), |f| Path::new("../..").join(f));
    println!("cargo:rerun-if-changed={}", from.display());
    let text = std::fs::read_to_string(&from).map_err(|e| format!("{}: {e}", from.display()))?;
    // A key with a typo would only be noticed when nothing is believed.
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line.len() != 64 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{}: {line:?} is not 64 hex digits", from.display()).into());
        }
    }
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    std::fs::write(out.join(file), text)?;
    Ok(())
}
