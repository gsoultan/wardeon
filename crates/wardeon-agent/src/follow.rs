// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The files that are followed: those the settings name, and the logs of the
//! containers there are at the time.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use wardeon_agent::container_logs::{Container, Folder, MAX_CONTAINERS, News, room};
use wardeon_agent::say;
use wardeon_agent::tail::{Start, Tail};
use wardeon_agent::watch::Watch;
use wardeon_core::audit::Reader;
use wardeon_core::{Event, Limits};

use crate::config::Config;
use crate::state::State;
use crate::{MAX_BATCH_BYTES, Pending, Shared, lock};

/// How long the lines of one event of the audit may take to come. The kernel
/// writes them at once.
const AUDIT_QUIET: Duration = Duration::from_millis(250);

/// The same files in the same order as in the [`Watch`] they are read with.
pub struct Files {
    all: Vec<Followed>,
    paths: Vec<PathBuf>,
    folder: Option<(PathBuf, Folder)>,
    max_line: usize,
    start: Start,
    /// Whether it was said that there are too many containers.
    said: bool,
}

impl Files {
    /// The files that `config` names, each from where `state` says.
    pub fn new(config: &Config, state: &State) -> Files {
        let all = config.files.iter().map(|p| Followed {
            tail: Tail::new(p, config.max_line, config.start, state.file(p)),
            label: p.to_string_lossy().into_owned(),
            failing: None,
            audit: config.audit.as_ref().filter(|a| a.path == **p).map(|a| {
                let reader = Reader::new(&config.name, &a.skip, Limits::DEFAULT);
                Audited {
                    reader,
                    done_at: None,
                }
            }),
            container: None,
            gone: Gone::No,
        });
        Files {
            all: all.collect(),
            paths: config.files.clone(),
            folder: config.container_logs.as_ref().map(|names| {
                let at = config.containers.clone();
                (at.clone(), Folder::new(at, names.clone()))
            }),
            max_line: config.max_line,
            start: config.start,
            said: false,
        }
    }

    /// Where each is.
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// When there is something to do though no file changes.
    pub fn due(&self) -> Option<Instant> {
        let open = self.all.iter().filter_map(|f| f.audit.as_ref()?.done_at);
        open.min()
    }

    /// Marks the files that changed, where the system does not say so.
    pub fn mark_changed(&self, watch: &mut Watch) {
        for (i, f) in self.all.iter().enumerate() {
            if f.tail.changed() {
                watch.mark(i);
            }
        }
    }

    /// Looks which containers there are. Those there are at the `first` look
    /// may have been there for long, and are read from where files are.
    pub fn look(&mut self, watch: &mut Watch, state: &mut State, first: bool) {
        let Some((at, folder)) = &mut self.folder else {
            return;
        };
        for f in &mut self.all {
            if let Some(c) = &mut f.container {
                folder.refresh(f.tail.path(), c);
            }
        }
        folder.look(|news| match news {
            News::Began(log, container) => {
                let start = if first { self.start } else { Start::Beginning };
                let new = Followed {
                    tail: Tail::new(&log, room(self.max_line), start, state.file(&log)),
                    label: format!("the log of container {}", container.name()),
                    failing: None,
                    audit: None,
                    container: Some(container),
                    gone: Gone::No,
                };
                let i = watch.add(log.clone());
                match (self.all.get_mut(i), self.paths.get_mut(i)) {
                    (Some(f), Some(p)) => (*f, *p) = (new, log),
                    _ => {
                        self.all.push(new);
                        self.paths.push(log);
                    }
                }
            }
            // What it wrote last is still to be read.
            News::Ended(log) => {
                let mut all = self.all.iter_mut().enumerate();
                if let Some((i, f)) = all.find(|(_, f)| f.tail.path() == log) {
                    f.gone = Gone::Yes;
                    watch.mark(i);
                }
            }
        });
        if folder.full && !self.said {
            say!(
                "there are more than {MAX_CONTAINERS} containers; the logs of the others are not read"
            );
        }
        self.said = folder.full;
        if first {
            for log in state.below(at) {
                if !log.parent().is_some_and(Path::exists) {
                    state.forget(&log);
                }
            }
        }
    }

    /// Lets go of the logs of containers that are gone and were read to their
    /// end. To be called when nothing that was read of any file is under way.
    pub fn release(&mut self, shared: &Shared, watch: &mut Watch, state: &mut State) {
        for (i, f) in self.all.iter_mut().enumerate() {
            if matches!(f.gone, Gone::Read) {
                state.forget(f.tail.path());
                watch.remove(i);
                *f = Followed::nothing();
                if let Some(p) = self.paths.get_mut(i) {
                    *p = PathBuf::new();
                }
                if let Some(slot) = lock(&shared.pending).files.get_mut(i) {
                    *slot = None;
                }
            }
        }
    }

    /// Reads the files that have something new into the pending batch, until it
    /// is full.
    pub fn read(
        &mut self,
        shared: &Shared,
        config: &Config,
        watch: &mut Watch,
        event: &mut Event,
        stopping: bool,
    ) -> bool {
        let mut read_any = false;
        let mut p = lock(&shared.pending);
        p.files.resize(self.paths.len(), None);
        if p.batch.is_empty() {
            p.batch.clear(&config.name);
        }
        for (i, f) in self.all.iter_mut().enumerate() {
            let ready = watch.take(i);
            let over = |a: &Audited| a.done_at.is_some_and(|t| Instant::now() >= t);
            if !ready && !f.audit.as_ref().is_some_and(over) {
                continue;
            }
            let Pending { batch, files, .. } = &mut *p;
            let label = &f.label;
            if let Some(a) = f.audit.as_mut().filter(|_| !ready) {
                a.done_at = None;
                a.reader.flush(|e| {
                    batch.push(e);
                    read_any = true;
                });
                if let Some(slot) = files.get_mut(i) {
                    *slot = Some(f.tail.position());
                }
                continue;
            }
            let result = f.tail.poll(|line, cut| {
                if batch.encoded_len() >= MAX_BATCH_BYTES {
                    return false;
                }
                if let Some(a) = &mut f.audit {
                    a.reader.line(line, cut, |e| {
                        batch.push(e);
                        read_any = true;
                    });
                } else if let Some(c) = &mut f.container {
                    if c.line(event, &config.name, line, cut) {
                        batch.push(event);
                        read_any = true;
                    }
                } else {
                    wardeon_agent::line::build(event, &config.name, label, line, cut);
                    batch.push(event);
                    read_any = true;
                }
                true
            });
            // Only once there was room for all of it.
            if matches!((&f.gone, &result), (Gone::Yes, Ok(false) | Err(_))) {
                f.gone = Gone::Read;
            }
            let failing = result.as_ref().err().map(io::Error::kind);
            match result {
                Ok(true) => watch.mark(i),
                Ok(false) => {}
                Err(e) if f.failing != failing => {
                    say!("cannot read {label}: {e}; trying again");
                }
                Err(_) => {}
            }
            f.failing = failing;
            if let Some(a) = &mut f.audit {
                if stopping {
                    a.reader.flush(|e| {
                        batch.push(e);
                        read_any = true;
                    });
                }
                a.done_at = a.reader.is_open().then(|| Instant::now() + AUDIT_QUIET);
                // Until it is all told, whoever starts again begins where this is
                // not: a few events may come twice then, and none is lost.
                if a.done_at.is_some() {
                    continue;
                }
            }
            if let Some(slot) = files.get_mut(i) {
                *slot = Some(f.tail.position());
            }
        }
        read_any
    }
}

/// A file being followed.
struct Followed {
    tail: Tail,
    /// Its path, as events carry it.
    label: String,
    /// Why it could not be read the last time, so that it is said once.
    failing: Option<io::ErrorKind>,
    /// What puts its lines together, if it is the log of the audit.
    audit: Option<Audited>,
    /// Whose log it is, if it is one that Docker keeps.
    container: Option<Box<Container>>,
    gone: Gone,
}

/// Whether the container is gone, and if so, whether all it wrote was read.
enum Gone {
    No,
    Yes,
    Read,
}

impl Followed {
    /// What is in the place of a file that is not followed any more.
    fn nothing() -> Followed {
        Followed {
            tail: Tail::new(Path::new(""), 0, Start::End, None),
            label: String::new(),
            failing: None,
            audit: None,
            container: None,
            gone: Gone::No,
        }
    }
}

/// The lines of the audit that belong together.
struct Audited {
    reader: Reader,
    /// When those that are here are all there are.
    done_at: Option<Instant>,
}
