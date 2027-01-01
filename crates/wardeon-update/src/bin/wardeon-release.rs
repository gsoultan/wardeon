// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Makes the key releases are signed with, and signs one. It is a tool of
//! whoever publishes Wardeon, and no part of what they publish.

#![forbid(unsafe_code)]

use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use wardeon_update::{File, Keys, Release, Signed, Version, hex, unhex};

const HELP: &str = "\
wardeon-release new-key FILE              make a key, put it in FILE and print its public half
wardeon-release sign DIR VERSION [NEEDS]  sign the packages of VERSION in DIR, which hubs of
                                          version NEEDS and later can go to; the key is in the
                                          environment variable WARDEON_RELEASE_KEY
wardeon-release check DIR                 check what is in DIR as a hub built from here would
";
const KEY: &str = "WARDEON_RELEASE_KEY";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["new-key", file] => new_key(Path::new(file)),
        ["sign", dir, version] => sign(Path::new(dir), version, None),
        ["sign", dir, version, needs] => sign(Path::new(dir), version, Some(needs)),
        ["check", dir] => check(Path::new(dir)),
        _ => Err(wrong(HELP)),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wardeon-release: {e}");
            ExitCode::FAILURE
        }
    }
}

fn wrong(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.into())
}

fn new_key(file: &Path) -> io::Result<()> {
    let mut seed = [0; 32];
    aws_lc_rs::rand::fill(&mut seed).map_err(|_| wrong("the system gives no random numbers"))?;
    let pair =
        Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| wrong("no key comes of it"))?;
    let mut open = std::fs::OpenOptions::new();
    // Never over another one: it may be the only copy of the key that every
    // hub believes.
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", file.display()));
    let mut f = open.open(file).map_err(named)?;
    writeln!(f, "{}", hex(&seed)).map_err(named)?;
    f.sync_all().map_err(named)?;
    eprintln!(
        "The key is in {}. Its content is the secret {KEY} of the repository; keep the file \
         somewhere safe and out of the repository.\n\
         This is its public half, a line for crates/wardeon-update/release-keys.txt:",
        file.display()
    );
    println!("{}", hex(pair.public_key().as_ref()));
    Ok(())
}

fn key() -> io::Result<Ed25519KeyPair> {
    let text = std::env::var(KEY).unwrap_or_default();
    // Not repeated if it is wrong: it may be most of a key.
    let seed = unhex::<32>(text.trim());
    seed.and_then(|s| Ed25519KeyPair::from_seed_unchecked(&s).ok())
        .ok_or_else(|| wrong(format!("{KEY} is not what `wardeon-release new-key` wrote")))
}

fn sign(dir: &Path, version: &str, needs: Option<&str>) -> io::Result<()> {
    let parse = |v: &str| Version::parse(v).ok_or_else(|| wrong(format!("{v:?} is not a version")));
    let mut release = Release {
        version: parse(version)?,
        needs: needs.map(parse).transpose()?,
        files: Vec::new(),
    };
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        // Also the installer for Windows: people check it before they run it.
        if [".deb", ".exe", ".msi"].iter().any(|e| name.ends_with(e)) {
            if !name.contains(&format!("_{version}_")) {
                return Err(wrong(format!("{name} is not of {version}")));
            }
            release
                .files
                .push(File::of(&name, &std::fs::read(dir.join(&name))?));
        }
    }
    if release.files.is_empty() {
        return Err(wrong(format!("there is no package in {}", dir.display())));
    }
    release.files.sort_by(|a, b| a.name.cmp(&b.name));
    let (text, pair) = (release.to_string(), key()?);
    // A release that no hub believes would only be noticed much later.
    let keys = Keys::built_in();
    if !keys.has(pair.public_key().as_ref()) {
        return Err(wrong(format!(
            "{KEY} is not the key of a line in crates/wardeon-update/release-keys.txt"
        )));
    }
    let signature = format!("{}\n", hex(pair.sign(text.as_bytes()).as_ref()));
    let signed = Signed::new(text.into_bytes(), signature.into_bytes(), &keys).map_err(wrong)?;
    signed.write(dir)?;
    check(dir)
}

fn check(dir: &Path) -> io::Result<()> {
    let release = Signed::read(dir, &Keys::built_in()).map_err(wrong)?.release;
    for f in &release.files {
        if !f.is(&std::fs::read(dir.join(&f.name))?) {
            return Err(wrong(format!("{} is not what was signed", f.name)));
        }
    }
    println!(
        "{} is signed, with {} file(s)",
        release.version,
        release.files.len()
    );
    Ok(())
}
