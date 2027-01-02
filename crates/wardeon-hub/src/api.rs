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
use crate::accounts::{MAX_NAME_BYTES, Role};
use crate::alerts::work::{self, Ask, MAX_AT_ONCE, MAX_NOTE_BYTES, Show, Undone};
use crate::alerts::{self, List};
use crate::events::{self, MAX_QUERY_BYTES, Search, SearchError, severity};
use crate::exceptions;
use crate::incidents::{self, To, Unmoved};
use crate::ingest::Ingest;
use crate::proto::wardeon::v1::{
    AlertStatus, DetectionService, GetAlertRequest, GetAlertResponse, GetCoverageRequest,
    GetCoverageResponse, GetIncidentRequest, GetIncidentResponse, GetStatusRequest,
    GetStatusResponse, HubService, ListAlertsRequest, ListAlertsResponse, ListIncidentsRequest,
    ListIncidentsResponse, ListOwnersRequest, ListOwnersResponse, ListRulesRequest,
    ListRulesResponse, MoveAlertsRequest, MoveAlertsResponse, Rule, RuleState, SearchEventsRequest,
    SearchEventsResponse, Verdict, WorkOnAlertsRequest, WorkOnAlertsResponse,
};
use crate::rules;
use crate::state::{Shared, now};
use crate::techniques;

/// Reads of the stores at once, across all clients.
const MAX_READS: usize = 4;
/// The longest filter for the list of rules.
const MAX_FILTER_BYTES: usize = 256;
/// How long one search looks before it returns what it has.
pub(crate) const SEARCH_TIME: Duration = Duration::from_secs(3);

/// Everything the console asks for: one per core that serves.
#[derive(Clone)]
pub struct Api {
    pub(crate) shared: Arc<Shared>,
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

    /// Runs `f`, which waits for the disk, unless too many do already.
    pub(crate) async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Shared) -> Result<T, SearchError> + Send + 'static,
    ) -> Result<T, Status> {
        let reading = Reading::start(&self.shared).ok_or_else(|| {
            Status::resource_exhausted("the hub is busy with other searches; try again")
        })?;
        kinetio::spawn_blocking(move || f(&reading.0))
            .await
            .map_err(unread)
    }
}

/// What whoever asked is told of `e`.
pub(crate) fn unread(e: SearchError) -> Status {
    match e {
        SearchError::Text(why) => Status::invalid_argument(why),
        SearchError::Store(e) => {
            eprintln!("wardeon-hub: a store could not be read: {e}");
            Status::internal("the hub could not read its store; its log says why")
        }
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
        let rules = s.rules.now();
        let infos = rules.infos().iter();
        Ok(GetStatusResponse {
            version: wardeon_core::VERSION.to_owned(),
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
            rules_running: count(rules.running()),
            rules_failed: count(
                infos
                    .filter(|i| matches!(i.state, State::Failed(_)))
                    .count(),
            ),
            alerts_open: count(c.open.load(Relaxed)),
            matches_dropped: c.dropped.load(Relaxed),
            countries: Some(self.ingest.countries.status()),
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
        if req.owner.len() > MAX_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "a name is at most {MAX_NAME_BYTES} bytes"
            )));
        }
        if !req.technique.is_empty() && !techniques::is(&req.technique) {
            return Err(Status::invalid_argument(
                "a technique of ATT&CK is written as T1110 or T1110.001",
            ));
        }
        let q = List {
            limit: limit(req.limit, 50, 200),
            min_severity: req.min_severity,
            before: req.before_unix_nanos.max(0),
            after: req.after_unix_nanos.max(0),
            show: Show {
                statuses: req.statuses,
                owner: req.owner,
            },
            technique: req.technique,
        };
        self.read(move |s| {
            alerts::list(&s.worked, &s.open, &s.alerts, &q).map_err(SearchError::Store)
        })
        .await
    }

    async fn get_alert(
        &self,
        _ctx: Context<'_>,
        req: GetAlertRequest,
    ) -> Result<GetAlertResponse, Status> {
        self.read(move |s| {
            let alert = alerts::get(&s.worked, &s.open, &s.alerts, req.id);
            let alert = alert.map_err(SearchError::Store)?;
            let mut events = Vec::new();
            for r in alert.iter().flat_map(|a| &a.events) {
                let at = EventRef {
                    time: r.time_unix_nanos,
                    id: r.id,
                };
                events.extend(events::find(&s.events, at).map_err(SearchError::Store)?);
            }
            let history = if alert.is_some() {
                work::history(&s.alerts, req.id).map_err(SearchError::Store)?
            } else {
                Vec::new()
            };
            let exception_fields = alert
                .as_ref()
                .map(|a| exceptions::fields(&s.rules.now(), a, &events));
            let incident = incidents::lock(&s.incidents).of(req.id, &work::read(&s.worked));
            Ok(GetAlertResponse {
                incident,
                alert,
                events,
                history,
                exception_fields: exception_fields.unwrap_or_default(),
            })
        })
        .await
        .and_then(|r| match r.alert {
            Some(_) => Ok(r),
            None => Err(Status::not_found("no such alert; it may have been deleted")),
        })
    }

    async fn work_on_alerts(
        &self,
        ctx: Context<'_>,
        req: WorkOnAlertsRequest,
    ) -> Result<WorkOnAlertsResponse, Status> {
        let who = self.access.who(&ctx, Role::Analyst)?;
        let owner = req.owner.as_deref().filter(|o| !o.is_empty());
        if let Some(why) = wrong(&req) {
            return Err(Status::invalid_argument(why));
        }
        if let Some(owner) = owner
            && !self.access.analysts().iter().any(|a| a == owner)
        {
            return Err(Status::invalid_argument(format!(
                "{owner} is no account that may work on alerts"
            )));
        }
        let message = said(&req, &who.name);
        let done = self.read(move |s| {
            let ask = Ask {
                ids: &req.ids,
                status: req.status,
                verdict: req.verdict,
                owner: req.owner.as_deref(),
                note: req.note.trim(),
                by: &who.name,
                now: now(),
            };
            let done = work::change(&s.worked, &s.open, &s.alerts, &ask);
            s.counts.open.store(alerts::lock(&s.open).len(), Relaxed);
            let worked = work::read(&s.worked);
            incidents::lock(&s.incidents).settle(&worked);
            Ok(done)
        });
        let work = done.await?.map_err(|e| match e {
            Undone::Missing(id) => Status::not_found(format!(
                "there is no alert {id} any more; nothing was changed"
            )),
            Undone::Names => Status::resource_exhausted(
                "alerts were handled by too many different accounts within a year",
            ),
            Undone::Store(e) => {
                eprintln!("wardeon-hub: what was done about alerts could not be stored: {e}");
                Status::internal("the hub could not store this; its log says why")
            }
        })?;
        self.did(&ctx, "intrusion_detection", "alerts-handled", message)
            .await;
        Ok(WorkOnAlertsResponse { work })
    }

    async fn list_incidents(
        &self,
        _ctx: Context<'_>,
        req: ListIncidentsRequest,
    ) -> Result<ListIncidentsResponse, Status> {
        if req.owner.len() > MAX_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "a name is at most {MAX_NAME_BYTES} bytes"
            )));
        }
        let q = List {
            limit: limit(req.limit, 50, 200),
            min_severity: req.min_severity,
            before: req.before_unix_nanos.max(0),
            after: req.after_unix_nanos.max(0),
            show: Show {
                statuses: req.statuses,
                owner: req.owner,
            },
            technique: String::new(),
        };
        self.read(move |s| {
            let worked = work::read(&s.worked);
            Ok(incidents::lock(&s.incidents).list(&q, &worked))
        })
        .await
    }

    async fn get_incident(
        &self,
        _ctx: Context<'_>,
        req: GetIncidentRequest,
    ) -> Result<GetIncidentResponse, Status> {
        let found = self.read(move |s| {
            let incident = {
                let worked = work::read(&s.worked);
                incidents::lock(&s.incidents).get(req.id, &worked)
            };
            let Some(incident) = incident else {
                return Ok(None);
            };
            let ids = &incident.alerts;
            let alerts = alerts::many(&s.worked, &s.open, &s.alerts, ids);
            let history = work::history_of(&s.alerts, ids).map_err(SearchError::Store)?;
            Ok(Some(GetIncidentResponse {
                alerts: alerts.map_err(SearchError::Store)?,
                history,
                incident: Some(incident),
            }))
        });
        found.await?.ok_or_else(|| {
            Status::not_found("no such incident; its alerts may have been moved elsewhere")
        })
    }

    async fn move_alerts(
        &self,
        ctx: Context<'_>,
        req: MoveAlertsRequest,
    ) -> Result<MoveAlertsResponse, Status> {
        self.access.who(&ctx, Role::Analyst)?;
        if req.ids.is_empty() || req.ids.len() > MAX_AT_ONCE {
            return Err(Status::invalid_argument(format!(
                "name 1 to {MAX_AT_ONCE} alerts"
            )));
        }
        let to = match (req.incident, req.none) {
            (0, false) => To::New,
            (0, true) => To::None,
            (id, false) => To::Incident(id),
            (_, true) => {
                return Err(Status::invalid_argument(
                    "alerts can go to an incident or to none, and not to both",
                ));
            }
        };
        let alerts = match req.ids.len() {
            1 => "an alert".to_owned(),
            n => format!("{n} alerts"),
        };
        let done = self.read(move |s| {
            let (all, worked) = (&s.incidents, &s.worked);
            let ids = &req.ids;
            Ok(incidents::change(
                all,
                worked,
                &s.open,
                &s.alerts,
                ids,
                to,
                now(),
            ))
        });
        let incident = done.await?.map_err(|e| match e {
            Unmoved::Alert(id) => Status::not_found(format!(
                "there is no alert {id} any more; nothing was moved"
            )),
            Unmoved::Incident => {
                Status::not_found("there is no such incident any more; nothing was moved")
            }
            Unmoved::Full => Status::failed_precondition(format!(
                "an incident has at most {MAX_AT_ONCE} alerts; nothing was moved"
            )),
            Unmoved::Store(e) => {
                eprintln!("wardeon-hub: where alerts were moved to could not be stored: {e}");
                Status::internal("the hub could not store this; its log says why")
            }
        })?;
        let message = match (to, &incident) {
            (To::None, _) => format!("took {alerts} out of every incident"),
            (To::New, _) => format!("made an incident of {alerts}"),
            (To::Incident(_), Some(i)) => {
                format!("put {alerts} into the incident {:?}", i.title)
            }
            (To::Incident(_), None) => format!("moved {alerts}"),
        };
        self.did(&ctx, "intrusion_detection", "alerts-moved", message)
            .await;
        Ok(MoveAlertsResponse { incident })
    }

    async fn list_owners(
        &self,
        _ctx: Context<'_>,
        _req: ListOwnersRequest,
    ) -> Result<ListOwnersResponse, Status> {
        Ok(ListOwnersResponse {
            names: self.access.analysts(),
        })
    }

    async fn get_coverage(
        &self,
        _ctx: Context<'_>,
        req: GetCoverageRequest,
    ) -> Result<GetCoverageResponse, Status> {
        let after = req.after_unix_nanos.max(0);
        self.read(move |s| {
            let deadline = Instant::now() + SEARCH_TIME;
            techniques::coverage(s.rules.now().infos(), &s.worked, &s.alerts, after, deadline)
                .map_err(SearchError::Store)
        })
        .await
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
            let rules = s.rules.now();
            let infos = rules.infos();
            let all = infos.iter().filter(failed);
            let all = all.chain(infos.iter().filter(|i| !failed(i)));
            let filter = req.filter.to_lowercase();
            let mut res = ListRulesResponse {
                unreadable: count(s.rules.unread()),
                ..ListRulesResponse::default()
            };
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

/// What is wrong with what somebody asks to be done about alerts.
fn wrong(req: &WorkOnAlertsRequest) -> Option<String> {
    let note = req.note.trim();
    if req.ids.is_empty() || req.ids.len() > MAX_AT_ONCE {
        return Some(format!("name 1 to {MAX_AT_ONCE} alerts"));
    }
    if note.len() > MAX_NOTE_BYTES {
        return Some(format!("a note is at most {MAX_NOTE_BYTES} bytes"));
    }
    let closes = req.status == AlertStatus::Closed;
    if closes && req.verdict == Verdict::Unspecified {
        return Some("say what the alerts turned out to be, to close them".into());
    }
    if !closes && req.verdict != Verdict::Unspecified {
        return Some("only an alert that is closed turned out to be something".into());
    }
    if req.status == AlertStatus::Unspecified && req.owner.is_none() && note.is_empty() {
        return Some("say what is to be done about the alerts".into());
    }
    None
}

/// What `by` did about alerts, after their name.
fn said(req: &WorkOnAlertsRequest, by: &str) -> String {
    let n = req.ids.len();
    let alerts = if n == 1 {
        "an alert".to_owned()
    } else {
        format!("{n} alerts")
    };
    match (req.status, req.owner.as_deref()) {
        (AlertStatus::Closed, _) => {
            let verdict = match req.verdict {
                Verdict::Expected => "expected",
                Verdict::FalseAlarm => "a false alarm",
                Verdict::Handled | Verdict::Unspecified => "handled",
            };
            format!("closed {alerts} as {verdict}")
        }
        (AlertStatus::New, _) => format!("put {alerts} back among the new"),
        (_, Some("")) => format!("took {alerts} from whoever had it"),
        (_, Some(owner)) if owner != by => format!("handed {alerts} to {owner}"),
        (_, Some(_)) | (AlertStatus::InProgress, None) => format!("took up {alerts}"),
        (AlertStatus::Unspecified, None) => format!("wrote a note on {alerts}"),
    }
}

/// Whether `text`, in lower case, is in what a person knows a rule by.
fn has(i: &Info, text: &str) -> bool {
    if techniques::is(text) {
        return techniques::names(&i.tags, text);
    }
    let tags = i.tags.iter().map(String::as_str);
    [i.title.as_str(), &i.id, &i.origin]
        .into_iter()
        .chain(tags)
        .any(|s| s.to_lowercase().contains(text))
}

pub(crate) fn rule(i: &Info) -> Rule {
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
        own: i.origin == rules::ORIGIN,
        replaces: i.replaced.clone().unwrap_or_default(),
    }
}
