// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Dashboards that are sent on a schedule, as the console sets them up:
//! `ReportService`.
//!
//! A report sends what the hub knows to somebody else again and again, so
//! each change is an event, which a rule makes an alert.

use std::sync::Arc;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, count};
use crate::notify::channel::Channel;
use crate::proto::wardeon::v1::{
    Dashboard, Every, ListReportsRequest, ListReportsResponse, RemoveReportRequest,
    RemoveReportResponse, Report, ReportService, ReportStatus, SaveReportRequest,
    SaveReportResponse, SendReportRequest, SendReportResponse,
};
use crate::reports::{CHANNEL_OFF, NO_CHANNEL, NO_DASHBOARD, Standing, Times};
use crate::state::now;

/// When it is sent, in a sentence.
fn often(r: &Report) -> &'static str {
    match r.every {
        Every::Month => "every month",
        Every::Week => "every week",
        Every::Day | Every::Unspecified => "every day",
    }
}

/// What is different about `now`.
fn difference(before: &Report, now: &Report, dashboard: &str, channel: &str) -> String {
    let mut all = Vec::new();
    if before.name != now.name {
        all.push(format!("its name is {:?} now", now.name));
    }
    if before.dashboard_id != now.dashboard_id {
        all.push(format!("it shows the dashboard {dashboard:?} now"));
    }
    if before.channel_id != now.channel_id {
        all.push(format!("it goes through the channel {channel:?} now"));
    }
    let times = |r: &Report| (r.every, r.day, r.minute, r.zone_minutes);
    if times(before) != times(now) {
        all.push("it is sent at another time".to_owned());
    }
    if before.enabled != now.enabled {
        let what = if now.enabled { "it is on" } else { "it is off" };
        all.push(what.to_owned());
    }
    if all.is_empty() {
        all.push("nothing is different".to_owned());
    }
    all.join(", ")
}

impl Api {
    fn parts(&self, r: &Report) -> (Option<Dashboard>, Option<Channel>) {
        let dashboard = self.shared.dashboards.get(&r.dashboard_id);
        (dashboard, self.ingest.notices.get(r.channel_id))
    }

    fn standing(&self, s: Standing) -> ReportStatus {
        let (dashboard, channel) = self.parts(&s.report);
        let r = &s.report;
        let wrong = match (&dashboard, &channel) {
            _ if !r.enabled => "",
            (None, _) => NO_DASHBOARD,
            (_, None) => NO_CHANNEL,
            (_, Some(c)) if !c.enabled => CHANNEL_OFF,
            _ => "",
        };
        ReportStatus {
            dashboard: dashboard.map(|d| d.name).unwrap_or_default(),
            channel: channel.map(|c| c.name).unwrap_or_default(),
            next_unix_nanos: if r.enabled {
                Times::of(r).next(now())
            } else {
                0
            },
            sent_unix_nanos: s.sent,
            problem: if wrong.is_empty() {
                s.problem
            } else {
                wrong.to_owned()
            },
            retry_unix_nanos: s.retry,
            report: Some(s.report),
        }
    }
}

impl ReportService for Api {
    async fn list_reports(
        &self,
        _ctx: Context<'_>,
        _req: ListReportsRequest,
    ) -> Result<ListReportsResponse, Status> {
        let (all, unreadable) = self.ingest.reports.all();
        Ok(ListReportsResponse {
            reports: all.into_iter().map(|s| self.standing(s)).collect(),
            unreadable: count(unreadable),
        })
    }

    async fn save_report(
        &self,
        ctx: Context<'_>,
        req: SaveReportRequest,
    ) -> Result<SaveReportResponse, Status> {
        let given = req.report.unwrap_or_default();
        let (dashboard, channel) = self.parts(&given);
        // One that is off may be kept without, so that it can be turned off.
        if given.enabled && !given.dashboard_id.is_empty() && dashboard.is_none() {
            return Err(Status::invalid_argument(NO_DASHBOARD));
        }
        if given.enabled && given.channel_id != 0 && channel.is_none() {
            return Err(Status::invalid_argument(NO_CHANNEL));
        }
        let (reports, who) = (Arc::clone(&self.ingest.reports), self.who(&ctx));
        let save = move || reports.save(&given, &who, now());
        let (new, before) = kinetio::spawn_blocking(save).await.map_err(failed)?;
        let dashboard = dashboard.map(|d| d.name).unwrap_or_default();
        let channel = channel.map(|c| c.name).unwrap_or_default();
        let name = &new.name;
        if let Some(before) = before {
            let what = difference(&before, &new, &dashboard, &channel);
            let text = format!("changed the report {:?}: {what}", before.name);
            self.changed(&ctx, "report-changed", text).await;
        } else {
            let on = if new.enabled { "" } else { ", which is off" };
            let text = format!(
                "added the report {name:?}{on}, which sends the dashboard {dashboard:?} {} \
                 through the channel {channel:?}",
                often(&new)
            );
            self.changed(&ctx, "report-added", text).await;
        }
        Ok(SaveReportResponse { report: Some(new) })
    }

    async fn remove_report(
        &self,
        ctx: Context<'_>,
        req: RemoveReportRequest,
    ) -> Result<RemoveReportResponse, Status> {
        let reports = Arc::clone(&self.ingest.reports);
        let done = kinetio::spawn_blocking(move || reports.remove(req.id)).await;
        let gone = done.map_err(failed)?;
        let text = format!("removed the report {:?}", gone.name);
        self.changed(&ctx, "report-removed", text).await;
        Ok(RemoveReportResponse::default())
    }

    async fn send_report(
        &self,
        ctx: Context<'_>,
        req: SendReportRequest,
    ) -> Result<SendReportResponse, Status> {
        let reports = &self.ingest.reports;
        let r = reports.get(req.id);
        let r = r.ok_or_else(|| Status::not_found("this report is gone"))?;
        let call = self.call()?;
        let done = reports.send_now(&self.ingest, &r).await;
        drop(call);
        done.map_err(Status::failed_precondition)?;
        let text = format!("sent the report {:?}", r.name);
        self.changed(&ctx, "report-sent", text).await;
        Ok(SendReportResponse::default())
    }
}
