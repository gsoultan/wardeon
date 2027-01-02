// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The lists of what is known to be bad, as the console sets them up:
//! `ThreatService`. Each change is an event.

use std::sync::Arc;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, count};
use crate::proto::wardeon::v1::{
    ListThreatListsRequest, ListThreatListsResponse, ReadThreatEntriesRequest,
    ReadThreatEntriesResponse, RefreshThreatListRequest, RefreshThreatListResponse,
    RemoveThreatListRequest, RemoveThreatListResponse, SetThreatListRequest, SetThreatListResponse,
    ThreatService,
};
use crate::state::now;

impl ThreatService for Api {
    async fn list_threat_lists(
        &self,
        _ctx: Context<'_>,
        _req: ListThreatListsRequest,
    ) -> Result<ListThreatListsResponse, Status> {
        let (lists, unreadable) = self.ingest.threats.all();
        Ok(ListThreatListsResponse {
            lists,
            unreadable: count(unreadable),
        })
    }

    async fn read_threat_entries(
        &self,
        _ctx: Context<'_>,
        req: ReadThreatEntriesRequest,
    ) -> Result<ReadThreatEntriesResponse, Status> {
        let all = Arc::clone(&self.ingest.threats);
        let read = kinetio::spawn_blocking(move || all.entries(req.id));
        let entries = read.await.map_err(failed)?;
        Ok(ReadThreatEntriesResponse { entries })
    }

    async fn set_threat_list(
        &self,
        ctx: Context<'_>,
        req: SetThreatListRequest,
    ) -> Result<SetThreatListResponse, Status> {
        let given = req.list.unwrap_or_default();
        let (all, who) = (Arc::clone(&self.ingest.threats), self.who(&ctx));
        let done = kinetio::spawn_blocking(move || all.set(&given, &who, now()));
        let c = done.await.map_err(failed)?;
        let (action, did, name) = match &c.before {
            None => ("threat-list-added", "added", &c.name),
            Some(b) => ("threat-list-changed", "changed", b),
        };
        let called = if *name == c.name {
            String::new()
        } else {
            format!(", which is called {:?} now", c.name)
        };
        let from = match &c.origin {
            Some(o) => format!("it is from {o}"),
            None => "it is written here".to_owned(),
        };
        let off = if c.on { "" } else { " It is off." };
        let text = format!("{did} the threat list {name:?}{called}: {from}.{off}");
        self.changed(&ctx, action, text).await;
        Ok(SetThreatListResponse { id: c.id })
    }

    async fn refresh_threat_list(
        &self,
        _ctx: Context<'_>,
        req: RefreshThreatListRequest,
    ) -> Result<RefreshThreatListResponse, Status> {
        let asked = self.ingest.threats.refresh(req.id);
        asked.map_err(Status::invalid_argument)?;
        Ok(RefreshThreatListResponse::default())
    }

    async fn remove_threat_list(
        &self,
        ctx: Context<'_>,
        req: RemoveThreatListRequest,
    ) -> Result<RemoveThreatListResponse, Status> {
        let all = Arc::clone(&self.ingest.threats);
        let name = kinetio::spawn_blocking(move || all.remove(req.id));
        let name = name.await.map_err(failed)?;
        let text = format!("removed the threat list {name:?}");
        self.changed(&ctx, "threat-list-removed", text).await;
        Ok(RemoveThreatListResponse::default())
    }
}
