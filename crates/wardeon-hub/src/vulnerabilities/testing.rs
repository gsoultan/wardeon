// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Small lists of vulnerabilities, for the tests here and those of the whole
//! hub.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::Path;

use wardeon_update::testing::Signer;
use wardeon_vuln::{ABOUT, About, Cve, Fix, INDEX, Index, Level, Rows, Writer};

/// Lists as they are published.
#[derive(Default)]
pub struct Published {
    pub index: Index,
    pub files: Vec<(String, Vec<u8>)>,
}

impl Published {
    /// Some that were made `made` seconds after 1970.
    pub fn new(made: u64) -> Published {
        let index = Index {
            made,
            ..Index::default()
        };
        Published {
            index,
            files: Vec::new(),
        }
    }

    fn add(mut self, name: &str, bytes: Vec<u8>) -> Published {
        let name = self.index.add(name, &bytes).name.clone();
        self.files.push((name, bytes));
        self
    }

    /// Says what each vulnerability is: its number, its score in tenths and
    /// whether attackers use it.
    pub fn about(self, all: &[(&str, u8, bool)]) -> Published {
        let all = all.iter().map(|(name, score, exploited)| {
            let about = About {
                score: *score,
                level: Level::of_score(*score),
                exploited: *exploited,
                ransom: false,
                likely: u16::from(*score) * 10,
                published: 20_000,
                text: format!("A flaw of {score} tenths, in a parser of Größen"),
            };
            (name.parse().unwrap(), about)
        });
        let bytes = About::write_all(&all.collect()).unwrap();
        self.add(ABOUT, bytes)
    }

    /// Adds the list of `system`: of each vulnerability the package, its
    /// number and the version it is gone in, if it is in any. One that ends
    /// with `$` is for those who pay, and the module of one comes after `|`.
    pub fn list(self, system: &str, all: &[(&str, &str, &str)]) -> Published {
        let mut by: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for (package, cve, version) in all {
            let (version, module) = version.split_once('|').unwrap_or((version, ""));
            let plain = version.trim_end_matches('$');
            let fix = (!version.is_empty()).then_some(Fix {
                version: plain,
                module,
                paid: plain != version,
            });
            by.entry(package)
                .or_default()
                .push((cve.parse::<Cve>().unwrap(), fix));
        }
        let mut w = Writer::default();
        for (package, rows) in by {
            let rows = Rows::new(rows).unwrap().encode();
            w.add(package.as_bytes(), &rows).unwrap();
        }
        self.add(system, w.finish().unwrap())
    }

    /// Puts all into the folder `dir`, as nobody signed it.
    pub fn write(&self, dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        for (name, bytes) in &self.files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        std::fs::write(dir.join(INDEX), self.index.to_string()).unwrap();
    }

    /// Its index, signed by `signer`.
    pub fn signed(&self, signer: &Signer) -> String {
        let text = self.index.to_string();
        let signature = signer.sign(&text);
        format!("{text}signed {signature}\n")
    }
}
