// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The accounts in clouds whose logs the hub reads, as the console sets them up:
//! `CloudService`. Each change is an event.

use std::sync::Arc;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::accounts::Failed;
use crate::api::{Api, count};
use crate::proto::wardeon::v1::{
    CloudService, ListCloudAccountsRequest, ListCloudAccountsResponse, ReadCloudAccountRequest,
    ReadCloudAccountResponse, RemoveCloudAccountRequest, RemoveCloudAccountResponse,
    SetCloudAccountRequest, SetCloudAccountResponse,
};
use crate::state::now;

impl CloudService for Api {
    async fn list_cloud_accounts(
        &self,
        _ctx: Context<'_>,
        _req: ListCloudAccountsRequest,
    ) -> Result<ListCloudAccountsResponse, Status> {
        let (accounts, unreadable) = self.ingest.clouds.all();
        Ok(ListCloudAccountsResponse {
            accounts,
            unreadable: count(unreadable),
        })
    }

    async fn set_cloud_account(
        &self,
        ctx: Context<'_>,
        req: SetCloudAccountRequest,
    ) -> Result<SetCloudAccountResponse, Status> {
        let given = req.account.unwrap_or_default();
        let (all, who) = (Arc::clone(&self.ingest.clouds), self.who(&ctx));
        let (shared, access) = (Arc::clone(&self.shared), Arc::clone(&self.access));
        let done = kinetio::spawn_blocking(move || {
            // Their events are told apart by this name.
            let name = given.name.trim();
            for (is, what) in [
                (access.is_agent(name), "an agent"),
                (shared.devices.is_device(name), "a device"),
            ] {
                if is {
                    return Err(Failed::Asked(format!(
                        "there is {what} called {name} already"
                    )));
                }
            }
            all.set(&given, &who, now())
        });
        let c = done.await.map_err(failed)?;
        let (action, did, name) = match &c.before {
            None => ("cloud-account-added", "added", &c.name),
            Some(b) => ("cloud-account-changed", "changed", b),
        };
        let called = if *name == c.name {
            String::new()
        } else {
            format!(" and called it {:?}", c.name)
        };
        let on = if c.on { "on" } else { "off" };
        let text = format!(
            "{did} the cloud account {name:?}{called}, which has {} and is {on}",
            c.what
        );
        self.changed(&ctx, action, text).await;
        Ok(SetCloudAccountResponse { id: c.id })
    }

    async fn read_cloud_account(
        &self,
        _ctx: Context<'_>,
        req: ReadCloudAccountRequest,
    ) -> Result<ReadCloudAccountResponse, Status> {
        let asked = self.ingest.clouds.refresh(req.id);
        asked.map_err(Status::invalid_argument)?;
        Ok(ReadCloudAccountResponse::default())
    }

    async fn remove_cloud_account(
        &self,
        ctx: Context<'_>,
        req: RemoveCloudAccountRequest,
    ) -> Result<RemoveCloudAccountResponse, Status> {
        let all = Arc::clone(&self.ingest.clouds);
        let name = kinetio::spawn_blocking(move || all.remove(req.id));
        let name = name.await.map_err(failed)?;
        let text = format!("removed the cloud account {name:?}");
        self.changed(&ctx, "cloud-account-removed", text).await;
        Ok(RemoveCloudAccountResponse::default())
    }
}
