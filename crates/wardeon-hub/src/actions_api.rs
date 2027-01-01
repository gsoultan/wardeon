// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is done on hosts, as people ask for it and agents do it:
//! `ResponseService`.
//!
//! Each step is an event, and a rule makes an alert of what failed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio_http::grpc::{Context, Status};

use crate::access::address;
use crate::access_api::{Deed, failed};
use crate::accounts::{Failed, Role};
use crate::actions::{self, Actions, Asked, Came, Over, how_long, what};
use crate::api::{Api, count, limit};
use crate::ingest::Ingest;
use crate::proto::wardeon::v1::{
    Action, ActionState, DecideActionRequest, DecideActionResponse, EndActionRequest,
    EndActionResponse, ListActionsRequest, ListActionsResponse, ListRespondersRequest,
    ListRespondersResponse, ResponseService, StartActionRequest, StartActionResponse,
    TakeActionsRequest, TakeActionsResponse,
};
use crate::state::now;

/// How long an agent waits for something to do before it is told that there
/// is nothing. Shorter than the agent's own patience.
const WAITS: Duration = Duration::from_secs(300);

pub(crate) const RESPONSE: &str = "intrusion_detection";

impl Api {
    /// Does `work` on the actions, on a thread that may wait for the disk,
    /// and records what time made of others meanwhile.
    async fn act<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Actions) -> Result<(T, Vec<(Came, Action)>), Failed> + Send + 'static,
    ) -> Result<T, Status> {
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || work(&shared.actions));
        let (done, news) = done.await.map_err(failed)?;
        tell(&self.ingest, news).await;
        Ok(done)
    }
}

/// Records what came of actions.
pub(crate) async fn tell(to: &Ingest, news: Vec<(Came, Action)>) {
    for (came, a) in news {
        let because = if a.problem.is_empty() {
            String::new()
        } else {
            format!(": {}", a.problem)
        };
        let (action, done, message) = match came {
            Came::Done => (
                "response-done",
                true,
                format!("the host did it: {}", what(&a)),
            ),
            Came::Ended => ("response-ended", true, format!("it is over: {}", what(&a))),
            Came::Failed => {
                let text = format!("the host could not {}{because}", what(&a));
                ("response-failed", false, text)
            }
            Came::Dropped => {
                let text = format!("nothing came of the request to {}{because}", what(&a));
                ("response-dropped", false, text)
            }
        };
        let deed = Deed {
            category: RESPONSE,
            action,
            done,
            account: None,
            from: None,
            message,
        };
        to.note(&deed.on(&a.host)).await;
    }
}

impl ResponseService for Api {
    async fn take_actions(
        &self,
        ctx: Context<'_>,
        req: TakeActionsRequest,
    ) -> Result<TakeActionsResponse, Status> {
        self.access.agent(&ctx)?;
        self.access.sender(&ctx, &req.sender)?;
        let desk = &self.shared.actions.desk;
        let until = Instant::now() + WAITS;
        let req = Arc::new(req);
        loop {
            let call = desk.wait(&req.sender, &req.able).ok_or_else(|| {
                Status::resource_exhausted("too many hosts wait for something to do")
            })?;
            let asks = Arc::clone(&req);
            let res = self.act(move |all| all.take(&asks, now())).await?;
            if !res.begin.is_empty() || !res.end.is_empty() || desk.stops() {
                return Ok(res);
            }
            desk.watch();
            let over = call
                .over(until.saturating_duration_since(Instant::now()))
                .await;
            // First, for the desk forgets one that is removed as it does one
            // that is replaced.
            if self.access.agent(&ctx).is_err() {
                return Err(Status::unauthenticated("this agent was removed"));
            }
            match over {
                // Nothing if the hub stops, or somebody took it back.
                Over::Woken => {}
                Over::Late => return Ok(res),
                Over::Replaced => {
                    return Err(Status::already_exists(
                        "another agent calls with this name; each host needs its own",
                    ));
                }
            }
        }
    }

    async fn list_actions(
        &self,
        _ctx: Context<'_>,
        req: ListActionsRequest,
    ) -> Result<ListActionsResponse, Status> {
        let now = now();
        let (all, waiting) = self.shared.actions.all(now, |a| {
            (req.host.is_empty() || a.host == req.host)
                && (!req.current || actions::concerns(a, now))
        });
        let total = count(all.len());
        let skip = usize::try_from(req.offset).unwrap_or(usize::MAX);
        let most = limit(req.limit, 50, 200);
        Ok(ListActionsResponse {
            actions: all.into_iter().skip(skip).take(most).collect(),
            total,
            waiting: count(waiting),
        })
    }

    async fn list_responders(
        &self,
        _ctx: Context<'_>,
        _req: ListRespondersRequest,
    ) -> Result<ListRespondersResponse, Status> {
        Ok(ListRespondersResponse {
            responders: self.shared.actions.desk.responders(),
        })
    }

    async fn start_action(
        &self,
        ctx: Context<'_>,
        req: StartActionRequest,
    ) -> Result<StartActionResponse, Status> {
        let who = self.access.who(&ctx, Role::Analyst)?;
        let target = Asked::new(&req, &who.name, who.role).map_err(Status::invalid_argument)?;
        if address(&ctx).is_some_and(|a| target.blocks(a)) {
            return Err(Status::invalid_argument(
                "this is the address that you come from yourself",
            ));
        }
        let actions = self
            .act(move |all| {
                let asked = Asked::new(&req, &who.name, who.role).map_err(Failed::Asked)?;
                all.start(&asked, now())
            })
            .await?;
        for a in &actions {
            // A rule tells the administrators of it.
            let (action, waits) = if a.state == ActionState::Waiting {
                ("response-waits", "; an administrator has to agree")
            } else {
                ("response-asked", "")
            };
            let text = format!("asked to {}{}: {}{waits}", what(a), how_long(a), a.reason);
            self.did_on(&a.host, &ctx, RESPONSE, action, text).await;
        }
        Ok(StartActionResponse { actions })
    }

    async fn decide_action(
        &self,
        ctx: Context<'_>,
        req: DecideActionRequest,
    ) -> Result<DecideActionResponse, Status> {
        let who = self.who(&ctx);
        let a = self
            .act(move |all| all.decide(req.id, req.agree, &who, now()))
            .await?;
        let (action, did) = if req.agree {
            ("response-approved", "agreed")
        } else {
            ("response-declined", "did not agree")
        };
        let by = match a.playbook.as_str() {
            "" => a.asked_by.clone(),
            name => format!("the playbook {name:?}"),
        };
        let text = format!("{did} to {}, which {by} asked for", what(&a));
        self.did_on(&a.host, &ctx, RESPONSE, action, text).await;
        Ok(DecideActionResponse { action: Some(a) })
    }

    async fn end_action(
        &self,
        ctx: Context<'_>,
        req: EndActionRequest,
    ) -> Result<EndActionResponse, Status> {
        let who = self.access.who(&ctx, Role::Analyst)?;
        let a = self
            .act(move |all| all.end(req.id, &who.name, who.role, now()))
            .await?;
        let text = if a.state == ActionState::Ending {
            format!("undid this: {}", what(&a))
        } else {
            format!("took back the request to {}", what(&a))
        };
        self.did_on(&a.host, &ctx, RESPONSE, "response-undone", text)
            .await;
        Ok(EndActionResponse { action: Some(a) })
    }
}
