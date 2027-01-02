// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is on each host, as its agent tells it and the console asks for it:
//! `InventoryService`.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Context, Status};

use crate::accounts::MAX_NAME_BYTES;
use crate::api::{Api, count, limit};
use crate::events::SearchError;
use crate::inventory::{Ask, Refused, within};
use crate::proto::wardeon::v1::{
    GetHostRequest, GetHostResponse, Host, InventoryPart, InventoryService, ListHostsRequest,
    ListHostsResponse, RefreshHostRequest, RefreshHostResponse, ReportInventoryRequest,
    ReportInventoryResponse, SearchInventoryRequest, SearchInventoryResponse,
};
use crate::state::now;

/// The longest filter, and the most words of it that are looked for.
const MAX_FILTER_BYTES: usize = 128;
const MAX_WORDS: usize = 8;
/// How long one search looks before it returns what it has.
const SEARCH_TIME: Duration = Duration::from_secs(3);

pub(crate) fn words(filter: &str) -> Result<Vec<&str>, Status> {
    if filter.len() > MAX_FILTER_BYTES {
        return Err(Status::invalid_argument(format!(
            "a filter is at most {MAX_FILTER_BYTES} bytes"
        )));
    }
    Ok(filter.split_whitespace().take(MAX_WORDS).collect())
}

pub(crate) fn unread(e: io::Error) -> SearchError {
    SearchError::Store(talus::Error::Io(e.kind()))
}

/// Whether the hub may look for `part` in every host.
fn is_list(part: InventoryPart) -> bool {
    use InventoryPart::{Accounts, Containers, Packages, Ports, Processes, Settings};
    [Packages, Ports, Processes, Accounts, Settings, Containers].contains(&part)
}

impl Api {
    /// The hosts there is an inventory of, by name, with how each agent does.
    /// Not all of each host is filled in.
    fn hosts(&self) -> Vec<Host> {
        let at = Instant::now();
        let all = self.access.agents().into_iter();
        let all = all.filter(|(name, ..)| self.ingest.inventory.knows(name));
        all.map(|(name, _, seen)| Host {
            name,
            system: None,
            state: seen.state(at),
        })
        .collect()
    }

    /// Forgets what is on the host of an agent that was removed.
    pub(crate) async fn forget(&self, name: &str) {
        let (all, name) = (Arc::clone(&self.ingest.inventory), name.to_owned());
        let weak = Arc::clone(&self.ingest.vulnerabilities);
        let checks = Arc::clone(&self.ingest.configuration);
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || {
            let done = all.remove(&name).and_then(|()| weak.remove(&name));
            let done = done.and_then(|()| checks.forget(&name));
            let done = done.and_then(|()| shared.actions.forget(&name, now()));
            done.map_err(|e| (name, e))
        });
        if let Err((name, e)) = done.await {
            eprintln!("wardeon-hub: cannot delete what is known of {name}: {e}");
        }
    }
}

impl InventoryService for Api {
    async fn report_inventory(
        &self,
        ctx: Context<'_>,
        req: ReportInventoryRequest,
    ) -> Result<ReportInventoryResponse, Status> {
        self.access.agent(&ctx)?;
        self.access.sender(&ctx, &req.sender)?;
        let all = &self.ingest.inventory;
        let taking = all.begin(&req.sender, req.part).ok_or_else(|| {
            Status::unavailable("the hub is busy with other inventories; send it again later")
        })?;
        let checks = Arc::clone(&self.ingest.configuration);
        let compared = kinetio::spawn_blocking(move || {
            let compared = taking.compare(&req.inventory, &checks, now());
            compared.map(|(new, events)| (taking, new, events))
        });
        let (taking, new, events) = compared.await.map_err(refused)?;
        // First, so that none is lost: what is not kept is found again.
        if !events.is_empty() {
            self.ingest.push(events).await?;
        }
        let kept = kinetio::spawn_blocking(move || taking.keep(&new)).await;
        kept.map_err(|e| refused(Refused::File(e)))?;
        self.ingest.vulnerabilities.changed(&req.sender, req.part);
        // It may have been removed since.
        if !self.access.is_agent(&req.sender) {
            self.forget(&req.sender).await;
        }
        Ok(ReportInventoryResponse {})
    }

    async fn list_hosts(
        &self,
        _ctx: Context<'_>,
        req: ListHostsRequest,
    ) -> Result<ListHostsResponse, Status> {
        words(&req.filter)?;
        let (mut hosts, all) = (self.hosts(), Arc::clone(&self.ingest.inventory));
        let skip = usize::try_from(req.offset).unwrap_or(usize::MAX);
        let most = limit(req.limit, 100, 500);
        self.read(move |_| {
            let words = words(&req.filter).unwrap_or_default();
            if !words.is_empty() {
                let mut error = None;
                hosts.retain_mut(|h| match all.system(&h.name) {
                    Ok(system) => {
                        h.system = system;
                        words.iter().all(|w| is(h, w))
                    }
                    Err(e) => {
                        error = Some(e);
                        false
                    }
                });
                if let Some(e) = error {
                    return Err(unread(e));
                }
            }
            let total = count(hosts.len());
            let mut hosts: Vec<Host> = hosts.into_iter().skip(skip).take(most).collect();
            for h in hosts.iter_mut().filter(|h| h.system.is_none()) {
                h.system = all.system(&h.name).map_err(unread)?;
            }
            Ok(ListHostsResponse { hosts, total })
        })
        .await
    }

    async fn get_host(
        &self,
        _ctx: Context<'_>,
        req: GetHostRequest,
    ) -> Result<GetHostResponse, Status> {
        let host = self.hosts().into_iter().find(|h| h.name == req.name);
        let Some(mut host) = host else {
            return Ok(GetHostResponse::default());
        };
        let all = Arc::clone(&self.ingest.inventory);
        self.read(move |_| {
            host.system = all.system(&host.name).map_err(unread)?;
            Ok(GetHostResponse {
                network: all.network(&host.name).map_err(unread)?,
                lists: all.lists(&host.name).map_err(unread)?,
                host: Some(host),
            })
        })
        .await
    }

    async fn search_inventory(
        &self,
        _ctx: Context<'_>,
        req: SearchInventoryRequest,
    ) -> Result<SearchInventoryResponse, Status> {
        words(&req.filter)?;
        if !is_list(req.part) {
            return Err(Status::invalid_argument(
                "ask for packages, ports, processes, accounts, settings or containers",
            ));
        }
        if req.host.len() > MAX_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "a name is at most {MAX_NAME_BYTES} bytes"
            )));
        }
        let mut hosts: Vec<String> = self.hosts().into_iter().map(|h| h.name).collect();
        if !req.host.is_empty() {
            hosts.retain(|h| *h == req.host);
            if hosts.is_empty() {
                return Err(unknown());
            }
        }
        let all = Arc::clone(&self.ingest.inventory);
        self.read(move |_| {
            let page = all.search(&Ask {
                part: req.part,
                hosts: &hosts,
                words: &words(&req.filter).unwrap_or_default(),
                skip: usize::try_from(req.offset).unwrap_or(usize::MAX),
                most: limit(req.limit, 100, 500),
                until: Instant::now() + SEARCH_TIME,
            });
            let page = page.map_err(unread)?;
            Ok(SearchInventoryResponse {
                items: page.items,
                total: count(page.total),
                partial: page.partial,
            })
        })
        .await
    }

    async fn refresh_host(
        &self,
        _ctx: Context<'_>,
        req: RefreshHostRequest,
    ) -> Result<RefreshHostResponse, Status> {
        if self.access.is_agent(&req.name) && self.ingest.inventory.ask(&req.name) {
            return Ok(RefreshHostResponse {});
        }
        Err(unknown())
    }
}

fn unknown() -> Status {
    Status::not_found("there is no inventory of a host with this name")
}

fn refused(why: Refused) -> Status {
    match why {
        Refused::Bad(why) => Status::invalid_argument(why),
        Refused::File(e) => {
            eprintln!("wardeon-hub: an inventory could not be kept: {e}");
            Status::unavailable("the hub could not keep the inventory; send it again later")
        }
    }
}

/// Whether `word` is in the name of `host` or in what its system is.
fn is(host: &Host, word: &str) -> bool {
    let system = host.system.as_ref();
    let of = system.map(|s| {
        [
            &s.os,
            &s.kernel,
            &s.architecture,
            &s.cpu,
            &s.vendor,
            &s.model,
        ]
    });
    within(&host.name, word) || of.is_some_and(|all| all.iter().any(|t| within(t, word)))
}
