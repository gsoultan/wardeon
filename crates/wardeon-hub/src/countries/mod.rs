// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The country of each address (ADR 0028): the hub gets a list of all of them
//! once a month, and says in each event where its addresses are.

mod keeper;
mod table;
#[cfg(test)]
mod tests;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use kinetio_http::compress::{InflateError, gunzip};
use wardeon_core::time::Civil;
use wardeon_core::{Event, ecs};

pub use keeper::Keeper;
pub use table::Table;

use crate::accounts::replace;
use crate::outside;
use crate::proto::wardeon::v1::CountryStatus;

/// The table, in the hub's data.
const FILE: &str = "countries";
/// The largest the file of a table can be, a list as it comes, and a list
/// that is unpacked: twice to three times what they are.
const MAX_FILE: u64 = 40 << 20;
const MAX_CAME: usize = 64 << 20;
const MAX_TEXT: usize = 96 << 20;

/// What stands for the month in the address of a list.
const MONTH: &str = "YYYY-MM";

/// Where the list is from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Off,
    /// An address on a web server.
    Web(String),
    /// A file on this host.
    File(PathBuf),
}

impl Source {
    /// Whether each month has a list of its own.
    fn is_monthly(&self) -> bool {
        match self {
            Source::Off => false,
            Source::Web(url) => url.contains(MONTH),
            Source::File(path) => path.to_string_lossy().contains(MONTH),
        }
    }

    /// Whether it is the list of DB-IP, from them or a copy of it.
    fn is_db_ip(&self) -> bool {
        let name = match self {
            Source::Off => return false,
            Source::Web(url) => url.to_lowercase(),
            Source::File(path) => path.to_string_lossy().to_lowercase(),
        };
        name.contains("dbip") || name.contains("db-ip")
    }

    /// The list of `month`, as it is published. Nothing if there is none.
    fn get(&self, month: &str) -> Result<Option<Vec<u8>>, String> {
        match self {
            Source::Off => Ok(None),
            Source::Web(url) => {
                let url = url.replace(MONTH, month);
                let asked = outside::on_a_runtime(async {
                    let client = outside::client(keeper::TIMEOUT, MAX_CAME)?;
                    outside::get(&client, &url).await
                });
                asked.unwrap_or_else(|e| Err(format!("cannot call anybody: {e}")))
            }
            Source::File(path) => {
                let path = path.to_string_lossy().replace(MONTH, month);
                let away = |e: io::Error| format!("{path}: {e}");
                match read(Path::new(&path), u64::try_from(MAX_CAME).unwrap_or(0)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    read => read.map(Some).map_err(away),
                }
            }
        }
    }
}

#[derive(Default)]
struct Live {
    /// Why there is nothing newer.
    problem: String,
    getting: bool,
}

/// The countries of all addresses, and how the hub is with them.
pub struct Countries {
    from: Source,
    data: PathBuf,
    table: RwLock<Arc<Table>>,
    live: Mutex<Live>,
}

impl Countries {
    /// What is in `data`. Waits for the disk. A file that is no table is as
    /// good as none: another one is got.
    ///
    /// # Errors
    /// If the file cannot be read.
    pub fn open(data: &Path, from: Source) -> io::Result<Arc<Countries>> {
        let table = match (&from, read(&data.join(FILE), MAX_FILE)) {
            (Source::Off, _) => Table::default(),
            (_, Ok(b)) => Table::of_bytes(&b).unwrap_or_default(),
            (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => Table::default(),
            (_, Err(e)) => return Err(e),
        };
        Ok(Arc::new(Countries {
            from,
            data: data.to_owned(),
            table: RwLock::new(Arc::new(table)),
            live: Mutex::default(),
        }))
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The table as it is now.
    pub fn table(&self) -> Arc<Table> {
        Arc::clone(&self.table.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn status(&self) -> CountryStatus {
        let (table, live) = (self.table(), self.live());
        CountryStatus {
            is_on: self.from != Source::Off,
            year: table.month / 12,
            month: if table.month == 0 {
                0
            } else {
                table.month % 12 + 1
            },
            ranges: u32::try_from(table.len()).unwrap_or(u32::MAX),
            got_unix_nanos: table.got,
            problem: live.problem.clone(),
            is_getting: live.getting,
            is_db_ip: self.from.is_db_ip(),
        }
    }

    /// Whether what is here is the newest there can be at `now`.
    fn is_new(&self, now: i64) -> bool {
        let table = self.table();
        self.from.is_monthly() && !table.is_empty() && table.month >= month(now)
    }

    /// Gets the list of this month, or the last one if there is none yet, and
    /// uses it from now on. Waits for the network and the disk.
    ///
    /// # Errors
    /// If there is neither, or it is no list, in words.
    fn refresh(&self, now: i64) -> Result<(), String> {
        let have = self.table().month;
        let this = month(now);
        let months: &[u32] = if self.from.is_monthly() {
            &[this, this.saturating_sub(1)]
        } else {
            &[0]
        };
        for &m in months {
            // The last one may be here already.
            if m != 0 && m == have {
                return Ok(());
            }
            let name = format!("{:04}-{:02}", m / 12, m % 12 + 1);
            let Some(came) = self.from.get(&name)? else {
                continue;
            };
            let mut table = Table::read(&text(came)?)?;
            (table.got, table.month) = (now, m);
            let kept = replace(&self.data, FILE, &table.bytes());
            *self.table.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(table);
            return kept.map_err(|e| format!("it cannot be kept: {e}"));
        }
        Err("there is none for this month nor for the last".into())
    }
}

/// The month of `now`, as year × 12 + month - 1.
fn month(now: i64) -> u32 {
    let c = Civil::of(now);
    u32::try_from(c.year * 12 + c.month - 1).unwrap_or(0)
}

fn read(path: &Path, most: u64) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut b = Vec::new();
    let n = std::fs::File::open(path)?
        .take(most + 1)
        .read_to_end(&mut b)?;
    if u64::try_from(n).unwrap_or(u64::MAX) > most {
        return Err(io::Error::other("it is too large"));
    }
    Ok(b)
}

/// What came, unpacked if it is.
fn text(came: Vec<u8>) -> Result<String, String> {
    let plain = if came.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        gunzip(&came, &mut out, MAX_TEXT).map_err(|e| match e {
            InflateError::TooLarge => "it is too large",
            _ => "it does not unpack",
        })?;
        out
    } else {
        came
    };
    String::from_utf8(plain).map_err(|_| "what is there is no list of addresses".into())
}

impl Table {
    /// Says in `e` in which country its addresses are. What the sender says
    /// of that stays only where nobody here knows better.
    pub fn mark(&self, e: &mut Event) {
        if self.is_empty() {
            return;
        }
        for (address, country) in [
            (ecs::SOURCE_IP, ecs::SOURCE_COUNTRY),
            (ecs::DESTINATION_IP, ecs::DESTINATION_COUNTRY),
        ] {
            if let Some(code) = e.field(address).and_then(|a| self.find(a)) {
                e.remove_field(country);
                e.push_field(country, code);
            }
        }
    }
}
