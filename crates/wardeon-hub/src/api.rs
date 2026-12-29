// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the console and API clients ask about events, alerts and rules:
//! `HubService` and `DetectionService`.
//!
//! Every read of a store runs on a thread of its own, so a slow disk or a
//! long search never holds up the threads that serve requests. How many run
//! at once is bounded.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Context, Status};
use wardeon_detect::correlate::EventRef;
use wardeon_detect::ruleset::{Info, State};

use crate::access::Access;
use crate::alerts::{self, List};
use crate::events::{self, MAX_QUERY_BYTES, Search, SearchError, severity};
use crate::ingest::Ingest;
use crate::proto::wardeon::v1::{
    DetectionService, GetAlertRequest, GetAlertResponse, GetStatusRequest, GetStatusResponse,
    HubService, ListAlertsRequest, ListAlertsResponse, ListRulesRequest, ListRulesResponse, Rule,
    RuleState, SearchEventsRequest, SearchEventsResponse,
};
use crate::state::{Shared, now};

/// Reads of the stores at once, across all clients.
const MAX_READS: usize = 4;
/// The longest filter for the list of rules.
const MAX_FILTER_BYTES: usize = 256;
/// How long one search looks before it returns what it has.
const SEARCH_TIME: Duration = Duration::from_secs(3);

/// Everything the console asks for: one per core that serves.
#[derive(Clone)]
pub struct Api {
    shared: Arc<Shared>,
    pub(crate) access: Arc<Access>,
    /// Takes what the hub itself has to report.
    pub(crate) ingest: Ingest,
}

/// One read under way, counted until it is over, even if whoever asked has
/// left.
struct Reading(Arc<Shared>);

impl Reading {
    fn start(shared: &Arc<Shared>) -> Option<Reading> {
        let reading = Reading(Arc::clone(shared));
        (shared.counts.reads.fetch_add(1, Relaxed) < MAX_READS).then_some(reading)
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.counts.reads.fetch_sub(1, Relaxed);
    }
}

impl Api {
    /// The services in front of `shared`.
    pub fn new(shared: Arc<Shared>, access: Arc<Access>, ingest: Ingest) -> Api {
        Api {
            shared,
            access,
            ingest,
        }
    }

    /// Whether the hub itself speaks TLS.
    pub(crate) fn tls(&self) -> bool {
        self.shared.settings.tls.is_some()
    }

    async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Shared) -> Result<T, SearchError> + Send + 'static,
    ) -> Result<T, Status> {
        let reading = Reading::start(&self.shared).ok_or_else(|| {
            Status::resource_exhausted("the hub is busy with other searches; try again")
        })?;
        kinetio::spawn_blocking(move || f(&reading.0))
            .await
            .map_err(|e| match e {
                SearchError::Text(why) => Status::invalid_argument(why),
                SearchError::Store(e) => {
                    eprintln!("wardeon-hub: a store could not be read: {e}");
                    Status::internal("the hub could not read its store; its log says why")
                }
            })
    }
}

/// `asked`, or `default` when it is unset, and at most `most`.
pub(crate) fn limit(asked: u32, default: u32, most: u32) -> usize {
    let n = if asked == 0 { default } else { asked.min(most) };
    usize::try_from(n).unwrap_or(0)
}

pub(crate) fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl HubService for Api {
    async fn get_status(
        &self,
        _ctx: Context<'_>,
        _req: GetStatusRequest,
    ) -> Result<GetStatusResponse, Status> {
        let (s, c) = (&self.shared, &self.shared.counts);
        let stored = s.events.stats();
        let problem = s.problem();
        let infos = s.rules.infos().iter();
        Ok(GetStatusResponse {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            healthy: problem.is_none(),
            workers: count(s.settings.workers),
            events_received: c.events.load(Relaxed),
            batches_received: c.batches.load(Relaxed),
            batches_refused: c.refused.load(Relaxed),
            events_trimmed: c.trimmed.load(Relaxed),
            events_stored: stored.file_rows + stored.memory_rows,
            stored_bytes: stored.file_bytes,
            stored_capacity_bytes: s.settings.disk_bytes,
            keep_days: u32::try_from(s.settings.keep.as_secs() / 86_400).unwrap_or(u32::MAX),
            batches_delayed: c.delayed.load(Relaxed),
            problem: problem.unwrap_or_default(),
            rules_running: count(s.rules.running()),
            rules_failed: count(
                infos
                    .filter(|i| matches!(i.state, State::Failed(_)))
                    .count(),
            ),
            alerts_open: count(c.open.load(Relaxed)),
            matches_dropped: c.dropped.load(Relaxed),
        })
    }

    async fn search_events(
        &self,
        _ctx: Context<'_>,
        req: SearchEventsRequest,
    ) -> Result<SearchEventsResponse, Status> {
        if req.query.len() > MAX_QUERY_BYTES {
            return Err(Status::invalid_argument(format!(
                "a search is at most {MAX_QUERY_BYTES} bytes"
            )));
        }
        self.read(move |s| {
            events::search(
                &s.events,
                &Search {
                    text: &req.query,
                    limit: limit(req.limit, 100, 500),
                    before: u64::try_from(req.before_unix_nanos).unwrap_or(0),
                    after: u64::try_from(req.after_unix_nanos).unwrap_or(0),
                    now: u64::try_from(now()).unwrap_or(0),
                    deadline: Instant::now() + SEARCH_TIME,
                },
            )
        })
        .await
    }
}

impl DetectionService for Api {
    async fn list_alerts(
        &self,
        _ctx: Context<'_>,
        req: ListAlertsRequest,
    ) -> Result<ListAlertsResponse, Status> {
        let q = List {
            limit: limit(req.limit, 50, 200),
            min_severity: req.min_severity,
            before: req.before_unix_nanos.max(0),
            after: req.after_unix_nanos.max(0),
        };
        self.read(move |s| alerts::list(&s.open, &s.alerts, q).map_err(SearchError::Store))
            .await
    }

    async fn get_alert(
        &self,
        _ctx: Context<'_>,
        req: GetAlertRequest,
    ) -> Result<GetAlertResponse, Status> {
        self.read(move |s| {
            let alert = alerts::get(&s.open, &s.alerts, req.id).map_err(SearchError::Store)?;
            let mut events = Vec::new();
            for r in alert.iter().flat_map(|a| &a.events) {
                let at = EventRef {
                    time: r.time_unix_nanos,
                    id: r.id,
                };
                events.extend(events::find(&s.events, at).map_err(SearchError::Store)?);
            }
            Ok(GetAlertResponse { alert, events })
        })
        .await
        .and_then(|r| match r.alert {
            Some(_) => Ok(r),
            None => Err(Status::not_found("no such alert; it may have been deleted")),
        })
    }

    async fn list_rules(
        &self,
        _ctx: Context<'_>,
        req: ListRulesRequest,
    ) -> Result<ListRulesResponse, Status> {
        if req.filter.len() > MAX_FILTER_BYTES {
            return Err(Status::invalid_argument(format!(
                "a filter is at most {MAX_FILTER_BYTES} bytes"
            )));
        }
        let offset = usize::try_from(req.offset).unwrap_or(usize::MAX);
        let most = limit(req.limit, 100, 500);
        self.read(move |s| {
            let failed = |i: &&Info| matches!(i.state, State::Failed(_));
            let infos = s.rules.infos();
            let all = infos.iter().filter(failed);
            let all = all.chain(infos.iter().filter(|i| !failed(i)));
            let filter = req.filter.to_lowercase();
            let mut res = ListRulesResponse::default();
            for i in all.filter(|i| has(i, &filter)) {
                let n = usize::try_from(res.total).unwrap_or(usize::MAX);
                if n >= offset && res.rules.len() < most {
                    res.rules.push(rule(i));
                }
                res.total += 1;
            }
            Ok(res)
        })
        .await
    }
}

/// Whether `text`, in lower case, is in what a person knows a rule by.
fn has(i: &Info, text: &str) -> bool {
    let tags = i.tags.iter().map(String::as_str);
    [i.title.as_str(), &i.id, &i.origin]
        .into_iter()
        .chain(tags)
        .any(|s| s.to_lowercase().contains(text))
}

fn rule(i: &Info) -> Rule {
    let (state, reason) = match &i.state {
        State::Running => (RuleState::Running, ""),
        State::Off => (RuleState::Off, ""),
        State::Failed(why) => (RuleState::Failed, why.as_str()),
    };
    Rule {
        id: i.id.clone(),
        title: i.title.clone(),
        description: i.description.clone(),
        severity: severity(i.level),
        tags: i.tags.clone(),
        false_positives: i.false_positives.clone(),
        origin: i.origin.clone(),
        state,
        reason: reason.to_owned(),
        attack_tests: count(i.attack_tests),
        benign_tests: count(i.benign_tests),
        correlation: i.correlation,
        raises: i.raises,
    }
}
