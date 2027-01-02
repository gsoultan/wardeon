// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whether the hosts are set up as they should be, as the console asks for
//! it: `ConfigurationService`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, count, limit};
use crate::configuration::{self, Ask, Counts};
use crate::inventory::within;
use crate::inventory_api::{unread, words};
use crate::proto::wardeon::v1::{
    AcceptRiskRequest, AcceptRiskResponse, AcceptedRisk, Check, CheckResult, CheckedHost,
    ConfigurationService, GetCheckRequest, GetCheckResponse, ListCheckedHostsRequest,
    ListCheckedHostsResponse, ListChecksRequest, ListChecksResponse, RemoveAcceptedRiskRequest,
    RemoveAcceptedRiskResponse, Severity,
};
use crate::state::now;

/// What the hub's own events about accepted risks have as their action.
const ACCEPTED: &str = "risk-accepted";
const TAKEN_BACK: &str = "accepted-risk-removed";

/// How long one answer may take. Then it is of the hosts looked at by then.
const SEARCH_TIME: Duration = Duration::from_secs(3);
/// The most hosts that are told of for one check.
const MAX_RESULTS: usize = 500;

fn result(r: configuration::Result) -> CheckResult {
    CheckResult {
        host: r.host,
        state: r.outcome.state,
        found: r.outcome.found,
        more: count(r.outcome.more),
        accepted: r.accepted,
    }
}

pub(crate) fn severity(s: wardeon_core::Severity) -> Severity {
    match s {
        wardeon_core::Severity::Info => Severity::Info,
        wardeon_core::Severity::Low => Severity::Low,
        wardeon_core::Severity::Medium => Severity::Medium,
        wardeon_core::Severity::High => Severity::High,
        wardeon_core::Severity::Critical => Severity::Critical,
    }
}

fn check(c: &configuration::Check, n: Counts, one: Option<configuration::Result>) -> Check {
    Check {
        id: c.id.clone(),
        title: c.title.clone(),
        area: c.area.clone(),
        severity: severity(c.severity),
        why: c.why.clone(),
        fix: c.fix.clone(),
        controls: c.controls.clone(),
        passed: n.passed,
        failed: n.failed,
        unknown: n.unknown,
        accepted: n.accepted,
        result: one.map(result),
    }
}

impl ConfigurationService for Api {
    async fn list_checks(
        &self,
        _ctx: Context<'_>,
        req: ListChecksRequest,
    ) -> Result<ListChecksResponse, Status> {
        words(&req.filter)?;
        let hosts = self.names(&req.host)?;
        let all = Arc::clone(&self.ingest.configuration);
        self.read(move |_| {
            let page = all.list(&Ask {
                hosts: &hosts,
                one: !req.host.is_empty(),
                words: &words(&req.filter).unwrap_or_default(),
                state: req.state,
                skip: usize::try_from(req.offset).unwrap_or(usize::MAX),
                most: limit(req.limit, 100, 500),
                until: Instant::now() + SEARCH_TIME,
            });
            let page = page.map_err(unread)?;
            let checks = page.checks.into_iter().map(|(c, n, one)| check(c, n, one));
            Ok(ListChecksResponse {
                checks: checks.collect(),
                total: count(page.total),
                partial: page.partial,
            })
        })
        .await
    }

    async fn get_check(
        &self,
        _ctx: Context<'_>,
        req: GetCheckRequest,
    ) -> Result<GetCheckResponse, Status> {
        let hosts = self.names("")?;
        let all = Arc::clone(&self.ingest.configuration);
        self.read(move |_| {
            let Some(c) = all.find(&req.id) else {
                return Ok(GetCheckResponse::default());
            };
            let until = Instant::now() + SEARCH_TIME;
            let (results, counts, partial) = all.of(c, &hosts, until).map_err(unread)?;
            Ok(GetCheckResponse {
                check: Some(check(c, counts, None)),
                total: count(results.len()),
                results: { results.into_iter() }
                    .take(MAX_RESULTS)
                    .map(result)
                    .collect(),
                accepted: all.accepted(&c.id),
                partial,
            })
        })
        .await
    }

    async fn list_checked_hosts(
        &self,
        _ctx: Context<'_>,
        req: ListCheckedHostsRequest,
    ) -> Result<ListCheckedHostsResponse, Status> {
        let words = words(&req.filter)?;
        let mut names = self.names(&req.host)?;
        names.retain(|n| words.iter().all(|w| within(n, w)));
        let all = Arc::clone(&self.ingest.configuration);
        self.read(move |_| {
            let until = Instant::now() + SEARCH_TIME;
            let (total, mut rows) = (names.len(), Vec::with_capacity(names.len()));
            for name in names {
                if Instant::now() >= until {
                    break;
                }
                let s = all.score(&name).map_err(unread)?;
                rows.push(CheckedHost {
                    name,
                    told_unix_nanos: s.told,
                    passed: s.counts.passed,
                    failed: s.counts.failed,
                    critical: s.critical,
                    high: s.high,
                    unknown: s.counts.unknown,
                    accepted: s.counts.accepted,
                    left_out: s.left_out,
                });
            }
            let partial = rows.len() < total;
            // Those of equal standing stay in the order of their names.
            rows.sort_by_key(|h| std::cmp::Reverse((h.critical, h.high, h.failed)));
            let skip = usize::try_from(req.offset).unwrap_or(usize::MAX);
            Ok(ListCheckedHostsResponse {
                total: count(rows.len()),
                hosts: { rows.into_iter() }
                    .skip(skip)
                    .take(limit(req.limit, 100, 500))
                    .collect(),
                partial,
            })
        })
        .await
    }

    async fn accept_risk(
        &self,
        ctx: Context<'_>,
        req: AcceptRiskRequest,
    ) -> Result<AcceptRiskResponse, Status> {
        let risk = req.risk.unwrap_or_default();
        let (all, who) = (Arc::clone(&self.ingest.configuration), self.who(&ctx));
        let done = kinetio::spawn_blocking(move || all.accept(&risk, &who, now()));
        let new = done.await.map_err(failed)?;
        let text = format!("accepted a risk: {}", self.risk(&new));
        self.changed(&ctx, ACCEPTED, text).await;
        Ok(AcceptRiskResponse { id: new.id })
    }

    async fn remove_accepted_risk(
        &self,
        ctx: Context<'_>,
        req: RemoveAcceptedRiskRequest,
    ) -> Result<RemoveAcceptedRiskResponse, Status> {
        let all = Arc::clone(&self.ingest.configuration);
        let done = kinetio::spawn_blocking(move || all.take_back(req.id));
        let gone = done.await.map_err(failed)?;
        let text = format!("no longer accepts a risk: {}", self.risk(&gone));
        self.changed(&ctx, TAKEN_BACK, text).await;
        Ok(RemoveAcceptedRiskResponse {})
    }
}

impl Api {
    /// What `r` is about and why it is accepted, for a sentence.
    fn risk(&self, r: &AcceptedRisk) -> String {
        let found = self.ingest.configuration.find(&r.check_id);
        let title = found.map_or(r.check_id.as_str(), |c| c.title.as_str());
        let host = match r.host.as_str() {
            "" => "every host",
            h => h,
        };
        format!(
            "that {host} fails the check {title:?}. Reason: {}",
            r.reason
        )
    }
}
