// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Taking a new version of the agent from the hub (ADR 0012).
//!
//! The hub says in its answer to a push that there is one. The agent fetches
//! it beside its work, checks the signature itself, since a hub that was
//! broken into must not run programs on every host, and leaves it for the
//! service that installs it. What came of the last attempt is told to the hub
//! when it asks again.

use std::cell::Cell;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::say;
use aws_lc_rs::digest;
use kinetio_http::grpc::{Channel, Status};
use kinetio_http::protobuf::Message;
use wardeon_update::{File, Keys, Outcome, Report, Signed, Version, arch, empty};

/// What a package of the agent is called.
pub const AGENT: &str = "wardeon-agent";
/// The file with the number of the last attempt and when it was handed over.
const ATTEMPT: &str = "attempt";

/// The least time from one look to the next, however often the hub says so.
const LOOK: Duration = Duration::from_secs(10);
/// The same after the hub could not be reached.
const AGAIN: Duration = Duration::from_secs(60);
/// How long the service may take. The hub gives up after as long.
const TAKES: Duration = Duration::from_secs(15 * 60);

#[derive(Message, Default)]
struct GetOfferRequest {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    attempt: u64,
    #[proto(3)]
    problem: String,
}

#[derive(Message, Default)]
struct GetOfferResponse {
    #[proto(1)]
    attempt: u64,
    #[proto(2)]
    release: Vec<u8>,
    #[proto(3)]
    signature: Vec<u8>,
}

#[derive(Message, Default)]
struct ReadPackageRequest {
    #[proto(1)]
    sender: String,
    #[proto(2)]
    name: String,
    #[proto(3)]
    offset: u64,
}

#[derive(Message, Default)]
struct ReadPackageResponse {
    #[proto(1)]
    data: Vec<u8>,
}

/// What is said of a service that installs and was not heard of.
const NO_ANSWER: &str = if cfg!(windows) {
    "what installs updates did not answer; run `wardeon-agent apply-update` in the agent's folder \
     on that host as an administrator, and it says why"
} else {
    "the service that installs updates did not answer; see systemctl status wardeon-agent-update \
     on that host"
};

/// Why an attempt ended before the service was asked.
#[derive(Debug)]
enum Problem {
    /// It may go well in a minute.
    Later(String),
    /// It will not.
    Never(String),
}

fn later(s: &Status) -> Problem {
    Problem::Later(s.message().to_string())
}

/// What the agent needs to update itself.
pub struct Settings {
    /// Its name at the hub.
    pub name: String,
    /// The version it is.
    pub own: Version,
    /// Where the service looks that installs.
    pub dir: PathBuf,
    /// Where it says what came of it.
    pub report: PathBuf,
    /// Who signs releases.
    pub keys: Keys,
    /// Has what is in `dir` installed, and does not wait for it.
    pub install: fn(&Path) -> io::Result<()>,
}

/// The agent's updates.
pub struct Updates {
    channel: Channel,
    settings: Settings,
    /// Whether it is at it.
    busy: Cell<bool>,
    next: Cell<Option<Instant>>,
}

impl Updates {
    /// Those of an agent that calls over `channel`.
    #[must_use]
    pub fn new(channel: Channel, settings: Settings) -> Rc<Updates> {
        Rc::new(Updates {
            channel,
            settings,
            busy: Cell::new(false),
            next: Cell::new(None),
        })
    }

    /// The hub said that there is a new version. Returns at once: what is to
    /// be done happens beside the agent's work, and once at a time.
    pub fn begin(self: &Rc<Self>) {
        let soon = self.next.get().is_some_and(|t| Instant::now() < t);
        if self.busy.get() || soon {
            return;
        }
        self.busy.set(true);
        let this = Rc::clone(self);
        drop(kinetio::spawn(async move {
            let wait = this.update().await;
            this.next.set(Some(Instant::now() + wait));
            this.busy.set(false);
        }));
    }

    /// Does what there is to do now, and says how long to leave it alone.
    async fn update(&self) -> Duration {
        let (attempt, problem) = match self.last().await {
            Last::None => (0, String::new()),
            Last::Failed(attempt, why) => (attempt, why),
            Last::UnderWay => return LOOK,
        };
        let offer = match self.offer(attempt, problem).await {
            Ok(o) if o.attempt == 0 => return LOOK,
            Ok(o) => o,
            Err(e) => {
                say!("cannot ask for the new version: {e:?}");
                return AGAIN;
            }
        };
        let attempt = offer.attempt;
        match self.take(offer).await {
            Ok(version) => {
                say!("{version} is here and will be installed");
                LOOK
            }
            Err(Problem::Later(why)) => {
                say!("the new version did not arrive: {why}; trying again");
                AGAIN
            }
            Err(Problem::Never(why)) => {
                say!("not updated: {why}");
                // Should the hub not hear it, it gives up by itself.
                drop(self.offer(attempt, why).await);
                AGAIN
            }
        }
    }

    /// What came of the attempt before.
    async fn last(&self) -> Last {
        let (file, report) = (
            self.settings.dir.join(ATTEMPT),
            self.settings.report.clone(),
        );
        kinetio::spawn_blocking(move || {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            let words = text.trim().split_once(' ');
            let read = |(n, at): (&str, &str)| Some((n.parse().ok()?, at.parse().ok()?));
            let Some((attempt, at)) = words.and_then(read) else {
                return Last::None;
            };
            Last::of(attempt, at, Report::read(&report), now())
        })
        .await
    }

    async fn offer(&self, attempt: u64, problem: String) -> Result<GetOfferResponse, Problem> {
        let req = GetOfferRequest {
            sender: self.settings.name.clone(),
            attempt,
            problem,
        };
        let path = "/wardeon.v1.PackageService/GetOffer";
        self.channel.unary(path, &req).await.map_err(|e| later(&e))
    }

    /// Fetches what `offer` is about and asks the service to install it.
    async fn take(&self, offer: GetOfferResponse) -> Result<Version, Problem> {
        let s = &self.settings;
        let signed =
            Signed::new(offer.release, offer.signature, &s.keys).map_err(Problem::Never)?;
        let release = &signed.release;
        release.follows(s.own).map_err(Problem::Never)?;
        let version = release.version;
        let none = || Problem::Never(format!("{version} has no package for this host"));
        let file = release.package(AGENT, arch()).ok_or_else(none)?.clone();
        let dir = s.dir.clone();
        disk(move || empty(&dir)).await?;
        self.fetch(file).await?;
        let (dir, attempt, install) = (s.dir.clone(), offer.attempt, s.install);
        disk(move || {
            signed.write(&dir)?;
            std::fs::write(dir.join(ATTEMPT), format!("{attempt} {}\n", now()))?;
            install(&dir)
        })
        .await?;
        Ok(version)
    }

    /// Writes `file` as it comes, so that it is never whole in memory.
    async fn fetch(&self, file: File) -> Result<(), Problem> {
        let path = self.settings.dir.join(&file.name);
        let mut to = disk(move || std::fs::File::create(path)).await?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut req = ReadPackageRequest {
            sender: self.settings.name.clone(),
            name: file.name.clone(),
            offset: 0,
        };
        while req.offset < file.size {
            let path = "/wardeon.v1.PackageService/ReadPackage";
            let part = self.channel.unary::<_, ReadPackageResponse>(path, &req);
            let data = part.await.map_err(|e| later(&e))?.data;
            if data.is_empty() {
                break;
            }
            req.offset += data.len() as u64;
            (to, hash) = disk(move || {
                to.write_all(&data)?;
                hash.update(&data);
                Ok((to, hash))
            })
            .await?;
        }
        if !file.is_hashed(req.offset, &hash) {
            let why = format!("{} is not what was signed", file.name);
            return Err(Problem::Never(why));
        }
        disk(move || to.sync_all()).await
    }
}

/// Runs `what` where it may wait, for the agent's one thread has lines to
/// ship.
async fn disk<T: Send + 'static>(
    what: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, Problem> {
    let done = kinetio::spawn_blocking(what).await;
    done.map_err(|e| Problem::Never(format!("cannot write the new version: {e}")))
}

/// Nanoseconds since 1970.
fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

/// How the attempt before stands.
#[derive(Debug, PartialEq, Eq)]
enum Last {
    None,
    UnderWay,
    Failed(u64, String),
}

impl Last {
    /// The one with the number `attempt`, handed over at `at`.
    fn of(attempt: u64, at: i64, report: Option<Report>, now: i64) -> Last {
        match report.filter(|r| r.at >= at) {
            // Put back by hand, or of a release before the hub's.
            Some(r) if r.outcome == Outcome::Done => Last::None,
            Some(r) => Last::Failed(attempt, r.why),
            None if u128::from(now.abs_diff(at)) < TAKES.as_nanos() => Last::UnderWay,
            None => Last::Failed(attempt, NO_ANSWER.into()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn report(outcome: Outcome, at: i64) -> Option<Report> {
        Some(Report {
            outcome,
            from: None,
            to: None,
            at,
            why: "no".into(),
        })
    }

    #[test]
    fn what_came_of_the_attempt_before_is_told_once_it_is_known() {
        let of = |report, now| Last::of(7, 100, report, now);
        let failed = |why: &str| Last::Failed(7, why.into());
        assert_eq!(of(None, 101), Last::UnderWay);
        // What the report says is of an update before that.
        assert_eq!(of(report(Outcome::Refused, 99), 101), Last::UnderWay);
        assert_eq!(of(report(Outcome::Refused, 100), 101), failed("no"));
        assert_eq!(of(report(Outcome::Undone, 101), 102), failed("no"));
        assert_eq!(of(report(Outcome::Done, 101), 102), Last::None);
        let long = i64::try_from(TAKES.as_nanos()).unwrap();
        assert_eq!(of(None, 99 + long), Last::UnderWay);
        for late in [100 + long, -long] {
            let last = of(None, late);
            let told = matches!(&last, Last::Failed(7, w) if w.contains("did not answer"));
            assert!(told, "{last:?}");
        }
    }
}
