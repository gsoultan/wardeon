// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A host with Linux, read from its files and from what its kernel shows as
//! files.

mod accounts;
mod network;
mod packages;
mod ports;
mod processes;
mod read;
mod settings;
mod system;
#[cfg(test)]
mod tests;

use std::io;
use std::path::{Path, PathBuf};

use accounts::Names;
pub use network::around;
use ports::Ports;
pub use processes::{Running, running};
use read::{Reader, Stamp};

use super::body::Body;
use super::{
    ACCOUNTS, NETWORK, PACKAGES, PORTS, PROCESSES, Part, SYSTEM, body, command, said, setting,
    sockets,
};

/// The files in which accounts are kept.
const ACCOUNT_FILES: [&str; 3] = ["etc/passwd", "etc/group", "etc/shadow"];

/// This host, and what is known of it from one look to the next.
#[derive(Debug)]
pub struct Host {
    root: PathBuf,
    reader: Reader,
    names: Names,
    /// Accounts may have other names than those that ports were told with.
    renamed: bool,
    ports: Ports,
    accounts: Option<[Stamp; 3]>,
    packages: Option<[Stamp; 6]>,
}

impl Host {
    /// The one whose files are below `root`.
    #[must_use]
    pub fn new(root: &Path) -> Host {
        Host {
            root: root.to_owned(),
            reader: Reader::default(),
            names: Names::default(),
            renamed: false,
            ports: Ports::default(),
            accounts: None,
            packages: None,
        }
    }

    /// Writes `part` as it is now, unless that is as it was the last time and
    /// it need not be written `again`. Says whether it did.
    ///
    /// # Errors
    /// If it cannot be read. What was written is then not all.
    pub(super) fn write(&mut self, part: Part, again: bool, to: &mut Body) -> io::Result<bool> {
        let Host {
            root,
            reader,
            names,
            ..
        } = self;
        match part {
            Part::Accounts => {
                let stamps = ACCOUNT_FILES.map(|f| Stamp::of(&root.join(f)));
                if !again && self.accounts == Some(stamps) {
                    return Ok(false);
                }
                // Who owns a port or a process is told by name.
                names.read(root, reader);
                self.renamed = true;
                accounts::write(root, reader, to)?;
                self.accounts = Some(stamps);
            }
            Part::Packages => {
                let stamps = packages::stamp(root);
                if !again && self.packages == Some(stamps) {
                    return Ok(false);
                }
                packages::write(root, reader, to)?;
                self.packages = Some(stamps);
            }
            Part::Ports => {
                let all = again | std::mem::take(&mut self.renamed);
                return self.ports.write(root, names, all, reader, to);
            }
            Part::System => system::write(root, reader, to),
            Part::Network => network::write(root, reader, to),
            Part::Settings => {
                // Whose a file is is told by name.
                names.read(root, reader);
                settings::write(root, names, reader, to)?;
            }
            Part::Processes => processes::write(root, names, reader, to),
            Part::Containers => return Ok(false),
        }
        Ok(true)
    }
}
