// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the hub sees of what laws and standards ask for, as the console asks
//! for it: `ComplianceService`.

use std::time::Instant;

use kinetio_http::grpc::{Context, Status};

use crate::api::{Api, SEARCH_TIME, count};
use crate::compliance::{Facts, Framework, Scope};
use crate::inventory_api::words;
use crate::proto::wardeon::v1::{
    self as pb, ComplianceService, GetFrameworkRequest, GetFrameworkResponse,
    ListFrameworksRequest, ListFrameworksResponse,
};
use crate::state::now;

/// How many hosts that told nothing are named.
const MAX_UNTOLD: usize = 10;

fn judged(facts: &Facts, f: &Framework) -> (pb::Framework, Vec<pb::Requirement>) {
    let all: Vec<_> = f.requirements.iter().map(|r| facts.judge(r)).collect();
    (facts.sum(f, &all), all)
}

impl Api {
    /// What is known of the hosts that `filter` is about, and of the alerts
    /// since `after`.
    async fn facts(&self, filter: String, after: Option<i64>) -> Result<Facts, Status> {
        words(&filter)?;
        let (ingest, access) = (self.ingest.clone(), self.access.clone());
        self.read(move |_| {
            let scope = Scope {
                words: &words(&filter).unwrap_or_default(),
                after,
                now: now(),
                until: Instant::now() + SEARCH_TIME,
            };
            Facts::gather(&ingest, &access, &scope)
        })
        .await
    }
}

impl ComplianceService for Api {
    async fn list_frameworks(
        &self,
        _ctx: Context<'_>,
        req: ListFrameworksRequest,
    ) -> Result<ListFrameworksResponse, Status> {
        let facts = self.facts(req.filter, None).await?;
        let all = self.ingest.compliance.all().iter();
        Ok(ListFrameworksResponse {
            frameworks: all.map(|f| judged(&facts, f).0).collect(),
            hosts: count(facts.hosts),
            partial: facts.partial,
            untold: count(facts.untold.len()),
            untold_hosts: facts.untold.into_iter().take(MAX_UNTOLD).collect(),
        })
    }

    async fn get_framework(
        &self,
        _ctx: Context<'_>,
        req: GetFrameworkRequest,
    ) -> Result<GetFrameworkResponse, Status> {
        let Some(f) = self.ingest.compliance.find(&req.id) else {
            return Ok(GetFrameworkResponse::default());
        };
        let facts = self.facts(req.filter, Some(req.after_unix_nanos)).await?;
        let (framework, requirements) = judged(&facts, f);
        Ok(GetFrameworkResponse {
            framework: Some(framework),
            requirements,
            hosts: count(facts.hosts),
            partial: facts.partial,
            untold: count(facts.untold.len()),
            untold_hosts: facts.untold.into_iter().take(MAX_UNTOLD).collect(),
        })
    }
}
