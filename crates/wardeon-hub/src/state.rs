// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the thread that takes events and the API have in common.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};

use talus::Talus;
use wardeon_detect::builtin;
use wardeon_detect::ruleset::{Ruleset, Source, State};
use wardeon_detect::sigma::MAX_FILE_BYTES;

use crate::actions::Actions;
use crate::alerts::work::Worked;
use crate::alerts::{self, Alerts};
use crate::config::Settings;
use crate::devices::Devices;
use crate::events;
use crate::exceptions::Exceptions;
use crate::incidents::Incidents;

/// The most files read from the operator's folder of rules.
const MAX_RULE_FILES: usize = 10_000;

/// Counters since the hub started.
#[derive(Default)]
pub struct Counts {
    pub events: AtomicU64,
    pub batches: AtomicU64,
    /// Batches refused as malformed.
    pub refused: AtomicU64,
    /// Batches that could not be stored and were given back.
    pub delayed: AtomicU64,
    /// Events cut to the limits.
    pub trimmed: AtomicU64,
    /// Matches over the bound of one drain, not followed.
    pub dropped: AtomicU64,
    /// Alerts open now.
    pub open: AtomicUsize,
    /// A store failed in a way only opening it again repairs.
    pub broken: AtomicBool,
    /// Reads of the stores under way.
    pub reads: AtomicUsize,
}

/// Everything the hub holds that outlives a request.
pub struct Shared {
    pub settings: Settings,
    pub rules: Ruleset,
    pub events: Talus,
    pub alerts: Talus,
    pub open: Mutex<Alerts>,
    /// What people did about alerts. Locked before `open`, if both are.
    pub worked: RwLock<Worked>,
    /// Which alerts belong together. Locked after both of those.
    pub incidents: Mutex<Incidents>,
    pub exceptions: Exceptions,
    pub devices: Arc<Devices>,
    pub actions: Actions,
    pub counts: Counts,
    /// Why events cannot be stored now, if they cannot.
    problem: Mutex<Option<String>>,
}

impl Shared {
    /// Opens the stores and loads the rules.
    ///
    /// # Errors
    /// If a folder in `settings` cannot be used.
    pub fn open(settings: Settings, now: i64) -> io::Result<Shared> {
        let rules = rules(&settings)?;
        let exceptions = Exceptions::open(&settings.data, &rules)?;
        let devices = Arc::new(Devices::open(&settings.data)?);
        let actions = Actions::open(&settings.data)?;
        let events = events::open(
            &settings.data.join("events"),
            settings.disk_bytes,
            settings.keep,
        )?;
        let alerts = alerts::open(&settings.data.join("alerts"))?;
        let unread = |e| io::Error::other(format!("cannot read the stored alerts: {e}"));
        let worked = Worked::load(&alerts).map_err(unread)?;
        let open = Alerts::load(&alerts, &rules, &worked, now).map_err(unread)?;
        let incidents = Incidents::load(&alerts, &worked, now).map_err(unread)?;
        let counts = Counts::default();
        counts.open.store(open.len(), Relaxed);
        Ok(Shared {
            settings,
            rules,
            events,
            alerts,
            open: Mutex::new(open),
            worked: RwLock::new(worked),
            incidents: Mutex::new(incidents),
            exceptions,
            devices,
            actions,
            counts,
            problem: Mutex::new(None),
        })
    }

    /// Why events cannot be stored now, if they cannot.
    pub fn problem(&self) -> Option<String> {
        self.problem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Records that storing failed or works again. Says so in the log when
    /// it changes, not for every batch.
    pub fn set_problem(&self, what: Option<String>) {
        let mut p = self
            .problem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *p != what {
            match &what {
                Some(w) => eprintln!("wardeon-hub: {w}"),
                None => eprintln!("wardeon-hub: storing events again"),
            }
            *p = what;
        }
    }
}

/// The files with `what` of the operator's in `dir`: the name of each and what
/// is in it, in the same order on every start.
///
/// # Errors
/// If one cannot be read, or there are too many.
pub fn folder(dir: &std::path::Path, what: &str) -> io::Result<Vec<(String, String)>> {
    let named = |e: io::Error| {
        let why = format!("cannot read {what} in {}: {e}", dir.display());
        io::Error::new(e.kind(), why)
    };
    let mut files = Vec::new();
    for f in std::fs::read_dir(dir).map_err(named)? {
        let path = f.map_err(named)?.path();
        if !path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
            continue;
        }
        if files.len() >= MAX_RULE_FILES {
            return Err(io::Error::other(format!(
                "more than {MAX_RULE_FILES} files of {what} in {}",
                dir.display()
            )));
        }
        files.push((path.display().to_string(), read(&path).map_err(named)?));
    }
    files.sort();
    Ok(files)
}

/// The built-in rules, then the operator's, which may replace them.
fn rules(settings: &Settings) -> io::Result<Ruleset> {
    let files = match &settings.rules {
        Some(dir) => folder(dir, "rules")?,
        None => Vec::new(),
    };
    let mut sources: Vec<Source<'_>> = builtin::sources().collect();
    sources.extend(files.iter().map(|(origin, text)| Source { origin, text }));
    let set = Ruleset::load(&sources);
    for i in set.infos() {
        if let State::Failed(why) = &i.state {
            eprintln!(
                "wardeon-hub: rule {:?} from {} does not run: {why}",
                i.title, i.origin
            );
        }
    }
    Ok(set)
}

/// Reads one file of rules, a little past the size at which it is refused
/// and no further.
fn read(path: &std::path::Path) -> io::Result<String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The time now, in nanoseconds since 1970.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}
