// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Counts for the console, and the dashboards and searches it keeps:
//! `DashboardService`.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, SEARCH_TIME, count, limit, unread};
use crate::dashboards::count::{self as counting, Ask, MAX_GROUPS};
use crate::dashboards::{REMOVED, SAVED, SEARCH_REMOVED, SEARCH_SAVED};
use crate::proto::wardeon::v1::{
    CountRequest, CountResponse, DashboardService, GetDashboardRequest, GetDashboardResponse,
    ListDashboardsRequest, ListDashboardsResponse, ListSearchesRequest, ListSearchesResponse,
    RemoveDashboardRequest, RemoveDashboardResponse, RemoveSearchRequest, RemoveSearchResponse,
    SaveDashboardRequest, SaveDashboardResponse, SaveSearchRequest, SaveSearchResponse, Subject,
};
use crate::state::{Shared, now};

/// Counts under way and waiting, across all clients. One is done at a time:
/// each may keep a core busy for [`SEARCH_TIME`], and a dashboard is many.
const MAX_COUNTS: usize = 16;

/// One count that waits or is under way.
struct Waiting(Arc<Shared>);

impl Waiting {
    fn start(shared: &Arc<Shared>) -> Option<Waiting> {
        let waiting = Waiting(Arc::clone(shared));
        (shared.counts.counting.fetch_add(1, Relaxed) < MAX_COUNTS).then_some(waiting)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.counts.counting.fetch_sub(1, Relaxed);
    }
}

impl DashboardService for Api {
    async fn count(&self, _ctx: Context<'_>, req: CountRequest) -> Result<CountResponse, Status> {
        let question = req.question.unwrap_or_default();
        let time = |t: i64| u64::try_from(t).ok().filter(|t| *t > 0);
        let now = time(now()).unwrap_or(0);
        counting::check(&question, now).map_err(Status::invalid_argument)?;
        // Nothing older than this is stored.
        let keep = u64::try_from(self.shared.settings.keep.as_nanos()).unwrap_or(u64::MAX);
        let oldest = now.saturating_sub(keep);
        let before = time(req.before_unix_nanos)
            .unwrap_or(now.saturating_add(1))
            .min(now + 1);
        let after = time(req.after_unix_nanos).unwrap_or(0).max(oldest);
        if after >= before {
            return Err(Status::invalid_argument(
                "the time to count ends before it begins, or before anything that is stored",
            ));
        }
        let here = Waiting::start(&self.shared).ok_or_else(|| {
            Status::resource_exhausted("the hub is busy with other dashboards; try again")
        })?;
        let (told, over_time) = (limit(req.limit, 10, MAX_GROUPS), req.over_time);
        let done = kinetio::spawn_blocking(move || {
            let s = &here.0;
            let turn = s.counting.lock();
            let _turn = turn.unwrap_or_else(std::sync::PoisonError::into_inner);
            let ask = Ask {
                question: &question,
                after,
                before,
                limit: told,
                over_time,
                zone: req.zone_minutes,
                now,
                deadline: Instant::now() + SEARCH_TIME,
            };
            match question.subject {
                Subject::Alerts => counting::alerts(&s.worked, &s.alerts, &ask),
                _ => counting::events(&s.events, &ask),
            }
        });
        done.await.map_err(unread)
    }

    async fn list_dashboards(
        &self,
        _ctx: Context<'_>,
        _req: ListDashboardsRequest,
    ) -> Result<ListDashboardsResponse, Status> {
        let (dashboards, unreadable) = self.shared.dashboards.list();
        Ok(ListDashboardsResponse {
            dashboards,
            unreadable: count(unreadable),
        })
    }

    async fn get_dashboard(
        &self,
        _ctx: Context<'_>,
        req: GetDashboardRequest,
    ) -> Result<GetDashboardResponse, Status> {
        let found = self.shared.dashboards.get(&req.id);
        let found =
            found.ok_or_else(|| Status::not_found("there is no such dashboard any more"))?;
        Ok(GetDashboardResponse {
            dashboard: Some(found),
        })
    }

    async fn save_dashboard(
        &self,
        ctx: Context<'_>,
        req: SaveDashboardRequest,
    ) -> Result<SaveDashboardResponse, Status> {
        let given = req.dashboard.unwrap_or_default();
        let did = if given.id.is_empty() {
            "added"
        } else {
            "changed"
        };
        let (shared, who) = (Arc::clone(&self.shared), self.who(&ctx));
        let done = kinetio::spawn_blocking(move || shared.dashboards.save(&given, &who, now()));
        let new = done.await.map_err(failed)?;
        let text = format!("{did} the dashboard {:?}", new.name);
        self.changed(&ctx, SAVED, text).await;
        Ok(SaveDashboardResponse {
            dashboard: Some(new),
        })
    }

    async fn remove_dashboard(
        &self,
        ctx: Context<'_>,
        req: RemoveDashboardRequest,
    ) -> Result<RemoveDashboardResponse, Status> {
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || shared.dashboards.remove(&req.id));
        let gone = done.await.map_err(failed)?;
        let text = format!("removed the dashboard {:?}", gone.name);
        self.changed(&ctx, REMOVED, text).await;
        Ok(RemoveDashboardResponse::default())
    }

    async fn list_searches(
        &self,
        _ctx: Context<'_>,
        _req: ListSearchesRequest,
    ) -> Result<ListSearchesResponse, Status> {
        let (searches, unreadable) = self.shared.dashboards.searches();
        Ok(ListSearchesResponse {
            searches,
            unreadable: count(unreadable),
        })
    }

    async fn save_search(
        &self,
        ctx: Context<'_>,
        req: SaveSearchRequest,
    ) -> Result<SaveSearchResponse, Status> {
        let given = req.search.unwrap_or_default();
        let did = if given.id == 0 { "kept" } else { "changed" };
        let (shared, who) = (Arc::clone(&self.shared), self.who(&ctx));
        let save = move || shared.dashboards.save_search(&given, &who, now());
        let new = kinetio::spawn_blocking(save).await.map_err(failed)?;
        let text = format!("{did} the search {:?}: {}", new.name, new.search);
        self.changed(&ctx, SEARCH_SAVED, text).await;
        Ok(SaveSearchResponse { search: Some(new) })
    }

    async fn remove_search(
        &self,
        ctx: Context<'_>,
        req: RemoveSearchRequest,
    ) -> Result<RemoveSearchResponse, Status> {
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || shared.dashboards.remove_search(req.id));
        let gone = done.await.map_err(failed)?;
        let text = format!("removed the search {:?}", gone.name);
        self.changed(&ctx, SEARCH_REMOVED, text).await;
        Ok(RemoveSearchResponse::default())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::testing::Dir;

    #[test]
    fn so_many_counts_wait_and_no_more() {
        let dir = Dir::new();
        let data = dir.path().display().to_string();
        let settings = Settings::read(|n| (n == "WARDEON_HUB_DATA").then(|| data.clone()));
        let shared = Arc::new(Shared::open(settings.unwrap(), now()).unwrap());
        let mut all: Vec<_> = (0..MAX_COUNTS).map(|_| Waiting::start(&shared)).collect();
        assert!(all.iter().all(Option::is_some));
        // Whoever is turned away takes no room.
        assert!(Waiting::start(&shared).is_none());
        assert!(Waiting::start(&shared).is_none());
        all.pop();
        assert!(Waiting::start(&shared).is_some());
        drop(all);
        assert_eq!(shared.counts.counting.load(Relaxed), 0);
    }
}
