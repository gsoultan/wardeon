// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Updates as the console asks for them, and packages as agents do:
//! `UpdateService` and `PackageService`.

use std::io::{self, Read as _, Seek as _};
use std::path::Path;

use kinetio_http::grpc::{Context, Status};
use wardeon_update::{Outcome, Report, Version};

use crate::api::{Api, count};
use crate::proto::wardeon::v1::{
    AgentsUpdate, CheckForUpdatesRequest, CheckForUpdatesResponse, FailedAgent, GetOfferRequest,
    GetOfferResponse, GetUpdatesRequest, GetUpdatesResponse, InstallUpdateRequest,
    InstallUpdateResponse, LastUpdate, PackageService, ReadPackageRequest, ReadPackageResponse,
    StopUpdatingAgentsRequest, StopUpdatingAgentsResponse, UpdateAgentsRequest,
    UpdateAgentsResponse, UpdateMode, UpdateOutcome, UpdateService,
};
use crate::update::rollout::Program;
use crate::update::{Mode, View};

/// The most of a package in one answer.
const PART_BYTES: u64 = 256 * 1024;
/// The most agents listed that could not be updated.
const MAX_FAILED: usize = 100;
/// The longest reason an agent gives for that.
const MAX_WHY_CHARS: usize = 500;

fn last(r: Report) -> LastUpdate {
    let v = |v: Option<Version>| v.map(|v| v.to_string()).unwrap_or_default();
    LastUpdate {
        outcome: match r.outcome {
            Outcome::Done => UpdateOutcome::Done,
            Outcome::Undone => UpdateOutcome::Undone,
            Outcome::Refused => UpdateOutcome::Refused,
            Outcome::Broken => UpdateOutcome::Broken,
        },
        from: v(r.from),
        to: v(r.to),
        time_unix_nanos: r.at,
        why: r.why,
    }
}

fn refused(why: String) -> Status {
    Status::failed_precondition(why)
}

impl Api {
    /// How far the agents are, of which `view` knows those that were asked.
    fn agents_update(&self, view: &View) -> AgentsUpdate {
        let own = self.ingest.updates.own();
        let mut all = AgentsUpdate {
            under_way: count(view.under_way),
            going: view.going,
            stopped: view.stopped.clone(),
            ..AgentsUpdate::default()
        };
        for (_, _, seen) in self.access.agents() {
            match Program::of(&seen.client) {
                Some(p) if p.version >= own => all.current += 1,
                Some(p) if p.able => all.older += 1,
                Some(_) => all.by_hand += 1,
                None => {}
            }
        }
        let failed = view.failed.iter().take(MAX_FAILED);
        let failed = failed.map(|(name, why)| FailedAgent {
            name: name.clone(),
            why: why.clone(),
        });
        all.failed = failed.collect();
        all
    }
}

impl UpdateService for Api {
    async fn get_updates(
        &self,
        _ctx: Context<'_>,
        _req: GetUpdatesRequest,
    ) -> Result<GetUpdatesResponse, Status> {
        let u = &self.ingest.updates;
        let (view, told) = u.view();
        self.ingest.tell(&told).await;
        let agents = Some(self.agents_update(&view));
        Ok(GetUpdatesResponse {
            version: wardeon_core::VERSION.to_owned(),
            mode: match u.mode() {
                Mode::Off => UpdateMode::Off,
                Mode::Tell => UpdateMode::Tell,
                Mode::Install => UpdateMode::Install,
            },
            stage: view.stage,
            cannot: u.cannot().unwrap_or_default().to_owned(),
            latest: view.latest.map(|v| v.to_string()).unwrap_or_default(),
            newer: view.latest.is_some_and(|v| v > u.own()),
            checked_unix_nanos: view.checked,
            problem: view.problem,
            last: view.last.map(last),
            agents,
        })
    }

    async fn check_for_updates(
        &self,
        _ctx: Context<'_>,
        _req: CheckForUpdatesRequest,
    ) -> Result<CheckForUpdatesResponse, Status> {
        self.ingest.updates.check().map_err(refused)?;
        Ok(CheckForUpdatesResponse::default())
    }

    async fn install_update(
        &self,
        ctx: Context<'_>,
        req: InstallUpdateRequest,
    ) -> Result<InstallUpdateResponse, Status> {
        let u = &self.ingest.updates;
        u.install(&req.version, req.agents).map_err(refused)?;
        let agents = if req.agents { " and its agents" } else { "" };
        let what = format!("has the hub{agents} updated to {}", req.version);
        self.changed(&ctx, "update-asked", what).await;
        Ok(InstallUpdateResponse::default())
    }

    async fn update_agents(
        &self,
        ctx: Context<'_>,
        _req: UpdateAgentsRequest,
    ) -> Result<UpdateAgentsResponse, Status> {
        self.ingest.updates.update_agents().map_err(refused)?;
        let what = format!("has the agents updated to {}", wardeon_core::VERSION);
        self.changed(&ctx, "update-asked", what).await;
        Ok(UpdateAgentsResponse::default())
    }

    async fn stop_updating_agents(
        &self,
        ctx: Context<'_>,
        _req: StopUpdatingAgentsRequest,
    ) -> Result<StopUpdatingAgentsResponse, Status> {
        self.ingest.updates.stop_agents().map_err(refused)?;
        let what = "stopped the update of the agents".to_owned();
        self.changed(&ctx, "update-stopped", what).await;
        Ok(StopUpdatingAgentsResponse::default())
    }
}

impl PackageService for Api {
    async fn get_offer(
        &self,
        ctx: Context<'_>,
        req: GetOfferRequest,
    ) -> Result<GetOfferResponse, Status> {
        self.access.agent(&ctx)?;
        self.access.sender(&ctx, &req.sender)?;
        let why: String = req.problem.chars().take(MAX_WHY_CHARS).collect();
        let (offer, told) = self
            .ingest
            .updates
            .offer(&req.sender, req.attempt, why.trim());
        self.ingest.tell(told.as_slice()).await;
        Ok(
            offer.map_or_else(GetOfferResponse::default, |o| GetOfferResponse {
                attempt: o.attempt,
                release: o.release,
                signature: o.signature,
            }),
        )
    }

    async fn read_package(
        &self,
        ctx: Context<'_>,
        req: ReadPackageRequest,
    ) -> Result<ReadPackageResponse, Status> {
        self.access.agent(&ctx)?;
        self.access.sender(&ctx, &req.sender)?;
        let path = self.ingest.updates.package(&req.sender, &req.name);
        let path = path.ok_or_else(|| Status::not_found("there is no such package for you now"))?;
        let data = kinetio::spawn_blocking(move || part(&path, req.offset)).await;
        let data = data.map_err(|e| {
            eprintln!("wardeon-hub: cannot read a package: {e}");
            Status::internal("the hub could not read the package; its log says why")
        })?;
        Ok(ReadPackageResponse { data })
    }
}

fn part(path: &Path, offset: u64) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    file.seek(io::SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    file.take(PART_BYTES).read_to_end(&mut data)?;
    Ok(data)
}
