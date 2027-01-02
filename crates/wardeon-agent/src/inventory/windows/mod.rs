// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A host with Windows, as its registry and its own functions tell it.

mod accounts;
mod names;
mod network;
mod packages;
mod ports;
mod processes;
mod settings;
mod smbios;
mod system;
#[cfg(test)]
mod tests;

use std::io;
use std::path::PathBuf;

use wardeon_windows::registry::Room;

use names::Names;
pub use network::around;
use packages::Packages;
use ports::Ports;
use settings::Settings;

use super::body::Body;
use super::{
    ACCOUNTS, NETWORK, PACKAGES, PORTS, PROCESSES, Part, SYSTEM, body, command, said, setting,
    sockets,
};

/// This host, and what is known of it from one look to the next.
pub struct Host {
    room: Room,
    names: Names,
    /// Accounts may have other names than those that ports were told with.
    renamed: bool,
    accounts: Option<u64>,
    packages: Packages,
    ports: Ports,
    settings: Settings,
    /// When it was started, in nanoseconds since 1970.
    started: i64,
}

impl Host {
    /// This one. `saved` is the file in which it keeps the programs of people
    /// who are not signed in, for then nobody can look at them.
    #[must_use]
    pub fn new(saved: Option<PathBuf>) -> Host {
        Host {
            room: Room::default(),
            names: Names::default(),
            renamed: false,
            accounts: None,
            packages: Packages::new(saved),
            ports: Ports::default(),
            settings: Settings::default(),
            started: 0,
        }
    }

    /// Writes `part` as it is now, unless that is as it was the last time and
    /// it need not be written `again`. Says whether it did.
    ///
    /// # Errors
    /// If it cannot be read. What was written is then not all.
    pub(super) fn write(&mut self, part: Part, again: bool, to: &mut Body) -> io::Result<bool> {
        match part {
            Part::Accounts => {
                let look = accounts::look()?;
                let stamp = look.stamp();
                if !again && self.accounts == Some(stamp) {
                    return Ok(false);
                }
                // Who owns a port or a process is told by name.
                self.names.forget();
                self.renamed = true;
                accounts::write(look, &mut self.names, &mut self.room, to)?;
                self.accounts = Some(stamp);
            }
            Part::Packages => {
                let Host {
                    packages,
                    names,
                    room,
                    ..
                } = self;
                return packages.write(names, again, room, to);
            }
            Part::Ports => {
                let all = again | std::mem::take(&mut self.renamed);
                return self.ports.write(&mut self.names, all, to);
            }
            Part::System => system::write(&mut self.started, &mut self.room, to),
            Part::Network => network::write(to)?,
            Part::Processes => processes::write(&mut self.names, to)?,
            Part::Settings => self.settings.write(&mut self.room, to)?,
            Part::Containers => return Ok(false),
        }
        Ok(true)
    }
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host").finish_non_exhaustive()
    }
}
