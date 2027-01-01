// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Makes the lists of known vulnerabilities that hubs fetch (ADR 0022), from
//! what OSV has of each system, what CISA says attackers use and what EPSS
//! says they will. What comes in has gigabytes, and what goes out megabytes.

#![forbid(unsafe_code)]

mod cvss;
mod gather;
mod known;
mod osv;
mod systems;
mod words;
mod zip;

use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use gather::{Gathered, Listed};
use wardeon_update::Keys;
use wardeon_update::signing::Key;
use wardeon_vuln::{ABOUT, About, Fix, INDEX, Index, Kind, MAX_VALUE_BYTES, Rows, Table, Writer};

const HELP: &str = "\
wardeon-vuln-list make FROM TO   make the lists in the folder TO, of what is in the folder FROM:
                                 each all.zip of OSV under any name that ends in .zip, and
                                 known_exploited_vulnerabilities.json of CISA and epss.csv of FIRST
wardeon-vuln-list new-key FILE   make a key, put it in FILE and print its public half
wardeon-vuln-list sign DIR       sign the lists in DIR; the key is in the environment variable
                                 WARDEON_LIST_KEY
wardeon-vuln-list check DIR      check what is in DIR as a hub built from here would
";
/// What CISA's list and that of EPSS are called.
const EXPLOITED: &str = "known_exploited_vulnerabilities.json";
const LIKELY: &str = "epss.csv";
const KEY: &str = "WARDEON_LIST_KEY";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args.as_slice() {
        ["make", from, to] => make(Path::new(from), Path::new(to)),
        ["new-key", file] => new_key(Path::new(file)),
        ["sign", dir] => sign(Path::new(dir)),
        ["check", dir] => check(Path::new(dir)),
        _ => Err(io::Error::other(HELP)),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wardeon-vuln-list: {e}");
            ExitCode::FAILURE
        }
    }
}

fn new_key(file: &Path) -> io::Result<()> {
    let key = Key::new(file)?;
    eprintln!(
        "The key is in {}. Its content is the secret {KEY} of the repository's environment \
         `lists`; keep the file somewhere safe and out of the repository.\n\
         This is its public half, a line for crates/wardeon-update/list-keys.txt:",
        file.display()
    );
    println!("{}", key.public());
    Ok(())
}

fn sign(dir: &Path) -> io::Result<()> {
    let (text, key) = (std::fs::read(dir.join(INDEX))?, Key::from_env(KEY)?);
    // A list that no hub believes would only be noticed much later.
    if !Keys::of_lists().has(&key.public()) {
        return Err(io::Error::other(format!(
            "{KEY} is not the key of a line in crates/wardeon-update/list-keys.txt"
        )));
    }
    let index = Index::parse(&text).map_err(io::Error::other)?;
    std::fs::write(dir.join(INDEX), index.signed(&key))?;
    check(dir)
}

fn check(dir: &Path) -> io::Result<()> {
    let wrong = |why: String| io::Error::other(why);
    let text = std::fs::read(dir.join(INDEX))?;
    let index = Index::verify(&text, &Keys::of_lists()).map_err(wrong)?;
    for (name, file) in &index.lists {
        if !file.is(&std::fs::read(dir.join(&file.name))?) {
            return Err(wrong(format!("{} is not what was signed", file.name)));
        }
        let broken = |e: io::Error| wrong(format!("{name}: {e}"));
        let table = Table::open(File::open(dir.join(&file.name))?);
        table.and_then(|mut t| t.each(|_, _| ())).map_err(broken)?;
    }
    println!("{} lists are signed", index.lists.len());
    Ok(())
}

fn make(from: &Path, to: &Path) -> io::Result<()> {
    let text = |name: &str| {
        let text = std::fs::read_to_string(from.join(name));
        text.map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
    };
    let wrong = |name: &str, why: String| io::Error::other(format!("{name}: {why}"));
    // Both have to be there: without them a list would say that nobody uses
    // anything, which is the one thing it is asked first.
    let exploited = known::exploited(&text(EXPLOITED)?).map_err(|e| wrong(EXPLOITED, e))?;
    let likely = known::likely(&text(LIKELY)?).map_err(|e| wrong(LIKELY, e))?;
    println!("{} are used, {} may be", exploited.len(), likely.len());

    let mut all = Gathered::default();
    for zip in zips(from)? {
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", zip.display()));
        let (read, broken) = all.zip(&zip).map_err(named)?;
        println!("{}: {read} records, {broken} broken", zip.display());
    }

    std::fs::create_dir_all(to)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let mut index = Index {
        made: now.map_or(0, |t| t.as_secs()),
        ..Index::default()
    };
    let mut cves = BTreeSet::new();
    for system in all.systems() {
        let kind = kind(&system);
        let listed = all.listed(&system, kind);
        let (bytes, rows) = list(&listed)?;
        cves.extend(listed.values().flatten().map(|(cve, _)| *cve));
        println!(
            "{system}: {} packages, {rows} rows, {} bytes",
            listed.len(),
            bytes.len()
        );
        std::fs::write(to.join(&index.add(&system, &bytes).name), bytes)?;
    }
    let mut about = Writer::default();
    for cve in &cves {
        let mut a = all.about(*cve);
        a.exploited = exploited.contains_key(cve);
        a.ransom = exploited.get(cve).copied().unwrap_or_default();
        a.likely = likely.get(cve).copied().unwrap_or_default();
        about.add(&About::key(*cve), &a.encode())?;
    }
    let bytes = about.finish()?;
    println!("{} vulnerabilities, {} bytes", cves.len(), bytes.len());
    std::fs::write(to.join(&index.add(ABOUT, &bytes).name), bytes)?;
    std::fs::write(to.join(INDEX), index.to_string())
}

/// Those in `from`, in the order of their names.
fn zips(from: &Path) -> io::Result<Vec<PathBuf>> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(from)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "zip") {
            all.push(path);
        }
    }
    all.sort();
    if all.is_empty() {
        return Err(io::Error::other("there is no zip to read"));
    }
    Ok(all)
}

fn kind(system: &str) -> Kind {
    if system.starts_with("debian-") || system.starts_with("ubuntu-") {
        Kind::Deb
    } else {
        Kind::Rpm
    }
}

/// The list of `listed`, and how many rows it has.
fn list(listed: &Listed) -> io::Result<(Vec<u8>, usize)> {
    let (mut to, mut rows) = (Writer::default(), 0);
    for (package, all) in listed {
        let of = all.iter().map(|(cve, fixed)| {
            let fix = fixed.as_ref().map(|f| Fix {
                version: &f.version,
                module: &f.module,
                paid: f.paid,
            });
            (*cve, fix)
        });
        let value = Rows::new(of).map(|r| r.encode());
        let value = value.filter(|v| v.len() <= MAX_VALUE_BYTES);
        let too = || io::Error::other(format!("{package} has too much"));
        to.add(package.as_bytes(), &value.ok_or_else(too)?)?;
        rows += all.len();
    }
    Ok((to.finish()?, rows))
}
