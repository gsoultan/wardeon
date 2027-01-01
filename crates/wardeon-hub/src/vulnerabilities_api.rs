// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known to be wrong with the hosts, as the console asks for it:
//! `VulnerabilityService`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Context, Status};
use wardeon_vuln::{Cve, Level};

use crate::accounts::MAX_NAME_BYTES;
use crate::api::{Api, count, limit};
use crate::inventory::within;
use crate::inventory_api::{unread, words};
use crate::proto::wardeon::v1::{
    CheckVulnerabilitiesRequest, CheckVulnerabilitiesResponse, GetVulnerabilityRequest,
    GetVulnerabilityResponse, GetVulnerabilityStatusRequest, GetVulnerabilityStatusResponse,
    ListVulnerabilitiesRequest, ListVulnerabilitiesResponse, ListVulnerableHostsRequest,
    ListVulnerableHostsResponse, Vulnerability, VulnerabilityFix, VulnerabilityLevel,
    VulnerabilityService, VulnerableHost, VulnerableHostState, VulnerablePackage,
};
use crate::vulnerabilities::{Ask, Fix, On, Seen, Sum};

/// How long one search looks before it returns what it has.
const SEARCH_TIME: Duration = Duration::from_secs(3);
/// The most packages that are listed for one vulnerability.
const MAX_ON: usize = 500;
const SEC: i64 = 1_000_000_000;
const DAY: i64 = 86_400 * SEC;

fn level(l: Level) -> VulnerabilityLevel {
    match l {
        Level::Unknown => VulnerabilityLevel::Unspecified,
        Level::Low => VulnerabilityLevel::Low,
        Level::Medium => VulnerabilityLevel::Medium,
        Level::High => VulnerabilityLevel::High,
        Level::Critical => VulnerabilityLevel::Critical,
    }
}

fn at_least(l: VulnerabilityLevel) -> Level {
    let all = Level::ALL.into_iter();
    { all }.find(|known| level(*known) == l).unwrap_or_default()
}

fn fix(f: Fix) -> VulnerabilityFix {
    match f {
        Fix::None => VulnerabilityFix::None,
        Fix::Paid => VulnerabilityFix::Paid,
        Fix::Restart => VulnerabilityFix::Restart,
        Fix::Update => VulnerabilityFix::Update,
    }
}

fn package(on: On) -> VulnerablePackage {
    VulnerablePackage {
        host: on.host,
        name: on.name,
        version: on.version,
        installed: on.installed,
        fix: fix(on.fix),
        fixed_version: on.fixed,
        found_unix_nanos: i64::from(on.since) * SEC,
    }
}

fn vulnerability(s: Sum) -> Vulnerability {
    let a = s.about;
    Vulnerability {
        cve: s.cve.to_string(),
        level: level(a.level),
        score: f64::from(a.score) / 10.0,
        exploited: a.exploited,
        ransom: a.ransom,
        likelihood: f64::from(a.likely) / 10_000.0,
        published_unix_nanos: i64::from(a.published) * DAY,
        description: a.text,
        hosts: count(s.hosts),
        fixable_hosts: count(s.fixable),
        packages: s.packages,
        found_unix_nanos: i64::from(s.since) * SEC,
        on: Vec::new(),
    }
}

/// A row of the list of hosts.
fn host(name: String, seen: Option<Seen>) -> VulnerableHost {
    let state = match &seen {
        None => VulnerableHostState::Waiting,
        Some(Seen::NotListed) => VulnerableHostState::NotListed,
        Some(Seen::Compared(_)) => VulnerableHostState::Compared,
    };
    let Some(Seen::Compared(h)) = seen else {
        return VulnerableHost {
            name,
            state,
            ..VulnerableHost::default()
        };
    };
    VulnerableHost {
        name,
        state,
        compared_unix_nanos: h.at,
        total: h.total,
        critical: h.critical,
        high: h.high,
        exploited: h.exploited,
        fixable: h.fixable,
        restart: h.restart,
        left_out: h.left_out,
    }
}

impl Api {
    /// The names of the hosts there is an inventory of, in order, or `one` of
    /// them alone.
    pub(crate) fn names(&self, one: &str) -> Result<Vec<String>, Status> {
        if one.len() > MAX_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "a name is at most {MAX_NAME_BYTES} bytes"
            )));
        }
        let inventory = &self.ingest.inventory;
        if !one.is_empty() {
            let known = inventory.knows(one).then(|| vec![one.to_owned()]);
            return known.ok_or_else(|| {
                Status::not_found("there is no inventory of a host with this name")
            });
        }
        let mut names = inventory.names();
        names.sort_unstable();
        Ok(names)
    }
}

impl VulnerabilityService for Api {
    async fn get_vulnerability_status(
        &self,
        _ctx: Context<'_>,
        _req: GetVulnerabilityStatusRequest,
    ) -> Result<GetVulnerabilityStatusResponse, Status> {
        let all = &self.ingest.vulnerabilities;
        let view = all.view();
        let (mut compared, mut waiting, mut not_listed) = (0, 0, 0);
        for name in self.ingest.inventory.names() {
            match all.seen(&name) {
                None => waiting += 1,
                Some(Seen::Compared(_)) => compared += 1,
                Some(Seen::NotListed) => not_listed += 1,
            }
        }
        Ok(GetVulnerabilityStatusResponse {
            on: view.on,
            from: view.from,
            made_unix_nanos: i64::try_from(view.made).unwrap_or(0).saturating_mul(SEC),
            checked_unix_nanos: view.checked,
            checking: view.checking,
            problem: view.problem,
            compared,
            waiting,
            not_listed,
        })
    }

    async fn list_vulnerabilities(
        &self,
        _ctx: Context<'_>,
        req: ListVulnerabilitiesRequest,
    ) -> Result<ListVulnerabilitiesResponse, Status> {
        words(&req.filter)?;
        let hosts = self.names(&req.host)?;
        let all = Arc::clone(&self.ingest.vulnerabilities);
        self.read(move |_| {
            let page = all.list(&Ask {
                hosts: &hosts,
                words: &words(&req.filter).unwrap_or_default(),
                min_level: at_least(req.min_level),
                exploited: req.exploited,
                fixable: req.fixable,
                skip: usize::try_from(req.offset).unwrap_or(usize::MAX),
                most: limit(req.limit, 100, 500),
                until: Instant::now() + SEARCH_TIME,
            });
            let page = page.map_err(unread)?;
            let cves: Vec<Cve> = page.all.iter().map(|s| s.cve).collect();
            let mut on = if req.host.is_empty() {
                HashMap::new()
            } else {
                all.of_host(&req.host, &cves).map_err(unread)?
            };
            let vulnerabilities = page.all.into_iter().map(|s| {
                let on = on.remove(&s.cve).unwrap_or_default();
                Vulnerability {
                    on: on.into_iter().map(package).collect(),
                    ..vulnerability(s)
                }
            });
            Ok(ListVulnerabilitiesResponse {
                vulnerabilities: vulnerabilities.collect(),
                total: count(page.total),
                partial: page.partial,
            })
        })
        .await
    }

    async fn get_vulnerability(
        &self,
        _ctx: Context<'_>,
        req: GetVulnerabilityRequest,
    ) -> Result<GetVulnerabilityResponse, Status> {
        let Ok(cve) = req.cve.parse::<Cve>() else {
            return Err(Status::invalid_argument(
                "a vulnerability has a number such as CVE-2024-3094",
            ));
        };
        let hosts = self.names("")?;
        let all = Arc::clone(&self.ingest.vulnerabilities);
        self.read(move |_| {
            let (sum, on, total) = all.one(cve, &hosts, MAX_ON).map_err(unread)?;
            Ok(GetVulnerabilityResponse {
                vulnerability: sum.map(vulnerability),
                packages: on.into_iter().map(package).collect(),
                total: count(total),
            })
        })
        .await
    }

    async fn list_vulnerable_hosts(
        &self,
        _ctx: Context<'_>,
        req: ListVulnerableHostsRequest,
    ) -> Result<ListVulnerableHostsResponse, Status> {
        let words = words(&req.filter)?;
        let mut names = self.names(&req.host)?;
        names.retain(|n| words.iter().all(|w| within(n, w)));
        let all = &self.ingest.vulnerabilities;
        let rows = names.into_iter().map(|n| {
            let seen = all.seen(&n);
            host(n, seen)
        });
        let mut rows: Vec<VulnerableHost> = rows.collect();
        // Those of equal standing stay in the order of their names.
        rows.sort_by_key(|h| {
            std::cmp::Reverse((h.exploited, h.fixable, h.critical, h.high, h.total))
        });
        let skip = usize::try_from(req.offset).unwrap_or(usize::MAX);
        Ok(ListVulnerableHostsResponse {
            total: count(rows.len()),
            hosts: { rows.into_iter() }
                .skip(skip)
                .take(limit(req.limit, 100, 500))
                .collect(),
        })
    }

    async fn check_vulnerabilities(
        &self,
        _ctx: Context<'_>,
        _req: CheckVulnerabilitiesRequest,
    ) -> Result<CheckVulnerabilitiesResponse, Status> {
        let asked = self.ingest.vulnerabilities.check();
        asked.map_err(Status::failed_precondition)?;
        Ok(CheckVulnerabilitiesResponse {})
    }
}
