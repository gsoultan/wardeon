// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the hub sees of what laws and standards ask for (ADR 0034).
//!
//! A framework lists the requirements Wardeon can see something of, each with
//! what it is held against: checks of how hosts are set up, rules that have to
//! run, and a few questions about the hub. [`Facts`] are gathered once when
//! somebody asks and every requirement is judged by them. Nothing of it is
//! stored.

mod facts;
mod framework;
#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;

use crate::state::folder;

pub use facts::{Facts, Scope};
pub use framework::{Framework, Requirement};

/// Those Wardeon ships, from `compliance/` at the root of the repository, in
/// the order in which they are shown.
const BUILT_IN: [(&str, &str); 8] = [
    (
        "cis-controls.yml",
        include_str!("../../../../compliance/cis-controls.yml"),
    ),
    ("gdpr.yml", include_str!("../../../../compliance/gdpr.yml")),
    (
        "hipaa.yml",
        include_str!("../../../../compliance/hipaa.yml"),
    ),
    (
        "iso-27001.yml",
        include_str!("../../../../compliance/iso-27001.yml"),
    ),
    (
        "nis-2.yml",
        include_str!("../../../../compliance/nis-2.yml"),
    ),
    (
        "nist-800-53.yml",
        include_str!("../../../../compliance/nist-800-53.yml"),
    ),
    (
        "pci-dss.yml",
        include_str!("../../../../compliance/pci-dss.yml"),
    ),
    (
        "soc-2.yml",
        include_str!("../../../../compliance/soc-2.yml"),
    ),
];
const MAX_FRAMEWORKS: usize = 50;

pub struct Compliance {
    all: Vec<Framework>,
}

impl Compliance {
    /// Those built in and those in `own`, which may replace them. `stands`
    /// says whether there is a check, or a control that one is part of, by a
    /// name.
    ///
    /// # Errors
    /// If a file cannot be read, or there are too many.
    pub fn open(own: Option<&Path>, stands: &dyn Fn(&str) -> bool) -> io::Result<Compliance> {
        let own = match own {
            Some(dir) => folder(dir, "frameworks")?,
            None => Vec::new(),
        };
        let own = { own.iter() }.map(|(name, text)| (name.as_str(), text.as_str()));
        let mut all: Vec<Framework> = Vec::new();
        for (name, text) in BUILT_IN.into_iter().chain(own) {
            match framework::read(text, stands) {
                Err(why) => eprintln!("wardeon-hub: the framework in {name} is not used: {why}"),
                Ok(f) => {
                    if let Some(same) = all.iter_mut().find(|a| a.id == f.id) {
                        *same = f;
                    } else if all.len() < MAX_FRAMEWORKS {
                        all.push(f);
                    } else {
                        let why = format!("there are more than {MAX_FRAMEWORKS} frameworks");
                        return Err(io::Error::other(why));
                    }
                }
            }
        }
        Ok(Compliance { all })
    }

    pub fn all(&self) -> &[Framework] {
        &self.all
    }

    pub fn find(&self, id: &str) -> Option<&Framework> {
        self.all.iter().find(|f| f.id == id)
    }
}
