// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where alerts are told, as the console sets it: `NotificationService`.
//!
//! Whoever may change this could stop the hub from telling anybody of what
//! they do next, or have it told to themselves. So each change is an event,
//! which a rule makes an alert, and where a channel led before is told too.

use std::sync::Arc;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, count};
use crate::notify::channel::{Channel, To};
use crate::notify::{Call, State, which};
use crate::proto::wardeon::v1::{
    ChannelStatus, DeleteChannelRequest, DeleteChannelResponse, ListChannelsRequest,
    ListChannelsResponse, ListTelegramChatsRequest, ListTelegramChatsResponse, NotificationService,
    SetChannelRequest, SetChannelResponse, TestChannelRequest, TestChannelResponse,
};

fn status((c, s): (Channel, State)) -> ChannelStatus {
    ChannelStatus {
        channel: Some(c.told()),
        sent_unix_nanos: s.sent,
        problem: s.problem,
        retry_unix_nanos: s.retry,
    }
}

/// What kind of channel it is, in a sentence.
fn kind(c: &Channel) -> &'static str {
    match c.to {
        To::Telegram { .. } => "Telegram",
        To::Email(_) => "email",
        To::Webhook { .. } => "a webhook",
    }
}

/// What is different about `now`, and what of it whoever read what came
/// through `before` should know.
fn difference(before: &Channel, now: &Channel) -> (String, Option<String>) {
    let mut all = Vec::new();
    let mut tell = None;
    if before.name != now.name {
        all.push(format!("its name is {:?} now", now.name));
    }
    if which(before) != which(now) {
        let what = format!("it sends {} now", which(now));
        let least = |c: &Channel| (c.only_reports, c.min as i32);
        if least(now) > least(before) {
            tell = Some(what.clone());
        }
        all.push(what);
    }
    if !before.leads_where(now) {
        let what = "it leads elsewhere now";
        all.push(what.to_owned());
        tell = Some(what.to_owned());
    } else if before.to != now.to {
        all.push("it signs in another way".to_owned());
    }
    if before.enabled != now.enabled {
        let what = if now.enabled { "it is on" } else { "it is off" };
        all.push(what.to_owned());
        if !now.enabled {
            tell = Some(what.to_owned());
        }
    }
    if before.console != now.console {
        all.push("its links lead elsewhere".to_owned());
    }
    if all.is_empty() {
        all.push("nothing is different".to_owned());
    }
    (all.join(", "), tell.filter(|_| before.enabled))
}

impl Api {
    /// Room for something that waits for somebody else's server.
    pub(crate) fn call(&self) -> Result<Call, Status> {
        let busy = "the hub waits for other messages to be taken; try again in a minute";
        let call = self.ingest.notices.call();
        call.ok_or_else(|| Status::resource_exhausted(busy))
    }

    /// Tells those who read what came through `c` that this changed. Nobody
    /// waits for it.
    fn part(&self, c: Channel, what: String) {
        let Ok(call) = self.call() else {
            eprintln!("wardeon-hub: {} was not told: {what}", c.name);
            return;
        };
        let notices = Arc::clone(&self.ingest.notices);
        drop(kinetio::spawn(async move {
            kinetio::spawn_blocking(move || notices.note(&c, &what)).await;
            drop(call);
        }));
    }
}

impl NotificationService for Api {
    async fn list_channels(
        &self,
        _ctx: Context<'_>,
        _req: ListChannelsRequest,
    ) -> Result<ListChannelsResponse, Status> {
        let (all, unreadable) = self.ingest.notices.all();
        Ok(ListChannelsResponse {
            channels: all.into_iter().map(status).collect(),
            unreadable: count(unreadable),
        })
    }

    async fn set_channel(
        &self,
        ctx: Context<'_>,
        req: SetChannelRequest,
    ) -> Result<SetChannelResponse, Status> {
        let given = req.channel.unwrap_or_default();
        let notices = Arc::clone(&self.ingest.notices);
        let done = kinetio::spawn_blocking(move || notices.set(given)).await;
        let c = done.map_err(failed)?;
        let (name, id) = (&c.now.name, c.now.id);
        let Some(before) = c.before else {
            let (kind, what) = (kind(&c.now), which(&c.now));
            let on = if c.now.enabled { "" } else { ", which is off" };
            let text = format!("added the channel {name:?}{on}, which sends {what} by {kind}");
            self.changed(&ctx, "channel-added", text).await;
            return Ok(SetChannelResponse {
                id,
                signing_secret: c.secret.unwrap_or_default(),
            });
        };
        let (what, tell) = difference(&before, &c.now);
        let text = format!("changed the channel {:?} for alerts: {what}", before.name);
        self.changed(&ctx, "channel-changed", text).await;
        if let Some(what) = tell {
            let who = self.who(&ctx);
            let text = format!("{who} changed the channel {:?}: {what}.", before.name);
            self.part(before, text);
        }
        Ok(SetChannelResponse {
            id,
            signing_secret: c.secret.unwrap_or_default(),
        })
    }

    async fn delete_channel(
        &self,
        ctx: Context<'_>,
        req: DeleteChannelRequest,
    ) -> Result<DeleteChannelResponse, Status> {
        let notices = Arc::clone(&self.ingest.notices);
        let done = kinetio::spawn_blocking(move || notices.remove(req.id)).await;
        let c = done.map_err(failed)?;
        let text = format!("removed the channel {:?} for alerts", c.name);
        self.changed(&ctx, "channel-removed", text).await;
        if c.enabled {
            let who = self.who(&ctx);
            let text = format!(
                "{who} removed the channel {:?}. No alerts come here from it any more.",
                c.name
            );
            self.part(c, text);
        }
        Ok(DeleteChannelResponse::default())
    }

    async fn test_channel(
        &self,
        _ctx: Context<'_>,
        req: TestChannelRequest,
    ) -> Result<TestChannelResponse, Status> {
        let notices = Arc::clone(&self.ingest.notices);
        let c = notices.get(req.id);
        let c = c.ok_or_else(|| Status::not_found("this channel is gone"))?;
        let call = self.call()?;
        let done = kinetio::spawn_blocking(move || notices.test(&c)).await;
        drop(call);
        done.map_err(Status::failed_precondition)?;
        Ok(TestChannelResponse::default())
    }

    async fn list_telegram_chats(
        &self,
        _ctx: Context<'_>,
        req: ListTelegramChatsRequest,
    ) -> Result<ListTelegramChatsResponse, Status> {
        let call = self.call()?;
        let notices = Arc::clone(&self.ingest.notices);
        let done = kinetio::spawn_blocking(move || notices.chats(&req.token, req.channel_id)).await;
        drop(call);
        let chats = done.map_err(Status::failed_precondition)?;
        Ok(ListTelegramChatsResponse { chats })
    }
}
