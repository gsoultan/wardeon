// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where to look first, as the console asks for it: `RiskService`.

use std::time::Instant;

use kinetio_http::grpc::{Context, Status};

use crate::accounts::MAX_NAME_BYTES;
use crate::api::{Api, SEARCH_TIME, count, limit};
use crate::inventory_api::words;
use crate::proto::wardeon::v1::{
    GetRiskRequest, GetRiskResponse, ListRisksRequest, ListRisksResponse, Risk, RiskKind,
    RiskService,
};
use crate::risk::{self, Ask};
use crate::state::now;

/// How many reasons go with each of a list, and with one.
const IN_LIST: usize = 3;
const WITH_ONE: usize = 100;

/// `r` with the first `most` of its reasons.
fn cut(mut r: Risk, most: usize) -> Risk {
    r.more_reasons = count(r.reasons.len().saturating_sub(most));
    r.reasons.truncate(most);
    r
}

fn kind(k: RiskKind) -> Result<RiskKind, Status> {
    match k {
        RiskKind::Host | RiskKind::Account => Ok(k),
        _ => Err(Status::invalid_argument("say whether hosts or accounts")),
    }
}

impl RiskService for Api {
    async fn list_risks(
        &self,
        _ctx: Context<'_>,
        req: ListRisksRequest,
    ) -> Result<ListRisksResponse, Status> {
        words(&req.filter)?;
        let kind = kind(req.kind)?;
        let ingest = self.ingest.clone();
        let (skip, most) = (limit(req.offset, 0, u32::MAX), limit(req.limit, 50, 200));
        let (all, partial) = self
            .read(move |_| {
                let ask = Ask {
                    kind,
                    words: &words(&req.filter).unwrap_or_default(),
                    name: None,
                    now: now(),
                    until: Instant::now() + SEARCH_TIME,
                };
                risk::all(&ingest, &ask)
            })
            .await?;
        Ok(ListRisksResponse {
            total: count(all.len()),
            risks: { all.into_iter().skip(skip).take(most) }
                .map(|r| cut(r, IN_LIST))
                .collect(),
            partial,
        })
    }

    async fn get_risk(
        &self,
        _ctx: Context<'_>,
        req: GetRiskRequest,
    ) -> Result<GetRiskResponse, Status> {
        let kind = kind(req.kind)?;
        if req.name.len() > MAX_NAME_BYTES.max(crate::alerts::MAX_VALUE_BYTES) {
            return Ok(GetRiskResponse::default());
        }
        let ingest = self.ingest.clone();
        let (all, partial) = self
            .read(move |_| {
                let ask = Ask {
                    kind,
                    words: &[],
                    name: Some(&req.name),
                    now: now(),
                    until: Instant::now() + SEARCH_TIME,
                };
                risk::all(&ingest, &ask)
            })
            .await?;
        Ok(GetRiskResponse {
            risk: all.into_iter().next().map(|r| cut(r, WITH_ONE)),
            partial,
        })
    }
}
