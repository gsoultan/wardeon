// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `PlaybookService`: what people let the hub do by itself.

use std::sync::Arc;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, count};
use crate::events::SearchError;
use crate::playbooks::{self, sound, triggers};
use crate::proto::wardeon::v1::{
    ActionKind, ListPlaybooksRequest, ListPlaybooksResponse, ListTriggersRequest,
    ListTriggersResponse, Playbook, PlaybookScope, PlaybookService, RemovePlaybookRequest,
    RemovePlaybookResponse, SetPlaybookRequest, SetPlaybookResponse, TryPlaybookRequest,
    TryPlaybookResponse,
};
use crate::state::now;

/// What `p` does, for a sentence.
fn does(p: &Playbook) -> String {
    let what = match p.kind {
        ActionKind::BlockAddress => "blocks the address",
        ActionKind::LockAccount => "locks the account",
        _ => "cuts off the host",
    };
    let on = match p.scope {
        PlaybookScope::EveryHost => " on every host",
        _ => "",
    };
    let asks = if p.asks {
        "after an administrator agreed"
    } else {
        "without asking anybody"
    };
    let (rules, minutes) = (p.rule_ids.len(), p.minutes);
    let off = if p.enabled { "" } else { " It is off." };
    format!("it {what}{on} for {minutes} minutes at an alert of {rules} rule(s), {asks}.{off}")
}

impl PlaybookService for Api {
    async fn list_playbooks(
        &self,
        _ctx: Context<'_>,
        _req: ListPlaybooksRequest,
    ) -> Result<ListPlaybooksResponse, Status> {
        let (playbooks, unreadable) = self.ingest.playbooks.all(&self.shared.rules.now());
        Ok(ListPlaybooksResponse {
            playbooks,
            unreadable: count(unreadable),
        })
    }

    async fn list_triggers(
        &self,
        _ctx: Context<'_>,
        req: ListTriggersRequest,
    ) -> Result<ListTriggersResponse, Status> {
        Ok(ListTriggersResponse {
            triggers: triggers(req.kind, &self.shared.rules.now()),
        })
    }

    async fn try_playbook(
        &self,
        _ctx: Context<'_>,
        req: TryPlaybookRequest,
    ) -> Result<TryPlaybookResponse, Status> {
        let given = req.playbook.unwrap_or_default();
        let p = sound(&given, &self.shared.rules.now()).map_err(Status::invalid_argument)?;
        let access = Arc::clone(&self.access);
        self.read(move |shared| {
            let desk = &shared.actions.desk;
            let can = |host: &str| match host {
                "" => desk.responders().iter().any(|r| r.able.contains(&p.kind)),
                host => desk.can(host, p.kind),
            };
            let is_here = |a| access.comes_from(a);
            playbooks::past(&shared.alerts, &p, now(), is_here, can).map_err(SearchError::Store)
        })
        .await
    }

    async fn set_playbook(
        &self,
        ctx: Context<'_>,
        req: SetPlaybookRequest,
    ) -> Result<SetPlaybookResponse, Status> {
        let given = req.playbook.unwrap_or_default();
        let (shared, who) = (Arc::clone(&self.shared), self.who(&ctx));
        let all = Arc::clone(&self.ingest.playbooks);
        let done = kinetio::spawn_blocking(move || {
            let held = shared.rules.steady();
            all.set(&held.rules, &given, &who, now())
        });
        let c = done.await.map_err(failed)?;
        let (action, did, name) = match &c.before {
            None => ("playbook-added", "added", &c.now.name),
            Some(b) => ("playbook-changed", "changed", &b.name),
        };
        let called = if *name == c.now.name {
            String::new()
        } else {
            format!(", which is called {:?} now", c.now.name)
        };
        let text = format!("{did} the playbook {name:?}{called}: {}", does(&c.now));
        self.changed(&ctx, action, text).await;
        Ok(SetPlaybookResponse { id: c.now.id })
    }

    async fn remove_playbook(
        &self,
        ctx: Context<'_>,
        req: RemovePlaybookRequest,
    ) -> Result<RemovePlaybookResponse, Status> {
        let shared = Arc::clone(&self.shared);
        let all = Arc::clone(&self.ingest.playbooks);
        let done = kinetio::spawn_blocking(move || {
            let held = shared.rules.steady();
            all.remove(&held.rules, req.id)
        });
        let gone = done.await.map_err(failed)?;
        let text = format!("removed the playbook {:?}", gone.name);
        self.changed(&ctx, "playbook-removed", text).await;
        Ok(RemovePlaybookResponse::default())
    }
}
