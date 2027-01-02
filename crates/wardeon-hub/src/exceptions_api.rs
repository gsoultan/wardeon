// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What raises no alert, as the console sets it: `ExceptionService`.
//!
//! Each change is an event, and a rule that no exception covers makes it an
//! alert.

use std::sync::Arc;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::api::{Api, count};
use crate::exceptions::{ADDED, Exception, REMOVED};
use crate::notify::when;
use crate::proto::wardeon::v1::{
    AddExceptionRequest, AddExceptionResponse, ExceptionService, ListExceptionsRequest,
    ListExceptionsResponse, RemoveExceptionRequest, RemoveExceptionResponse,
};
use crate::state::now;

impl ExceptionService for Api {
    async fn list_exceptions(
        &self,
        _ctx: Context<'_>,
        _req: ListExceptionsRequest,
    ) -> Result<ListExceptionsResponse, Status> {
        let (exceptions, unreadable) = self.shared.exceptions.all(&self.shared.rules.now());
        Ok(ListExceptionsResponse {
            exceptions,
            unreadable: count(unreadable),
        })
    }

    async fn add_exception(
        &self,
        ctx: Context<'_>,
        req: AddExceptionRequest,
    ) -> Result<AddExceptionResponse, Status> {
        let given = req.exception.unwrap_or_default();
        let (shared, who) = (Arc::clone(&self.shared), self.who(&ctx));
        let done = kinetio::spawn_blocking(move || {
            let held = shared.rules.steady();
            shared.exceptions.add(&held.rules, &given, &who, now())
        });
        let new = done.await.map_err(failed)?;
        let end = match new.until() {
            0 => "for good".to_owned(),
            until => format!("until {}", when(until)),
        };
        let text = format!("added an exception {end}: {}", self.exception(&new));
        self.changed(&ctx, ADDED, text).await;
        Ok(AddExceptionResponse { id: new.id })
    }

    async fn remove_exception(
        &self,
        ctx: Context<'_>,
        req: RemoveExceptionRequest,
    ) -> Result<RemoveExceptionResponse, Status> {
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || {
            let held = shared.rules.steady();
            shared.exceptions.remove(&held.rules, req.id)
        });
        let gone = done.await.map_err(failed)?;
        let text = format!("removed an exception: {}", self.exception(&gone));
        self.changed(&ctx, REMOVED, text).await;
        Ok(RemoveExceptionResponse::default())
    }
}

impl Api {
    /// What `e` does and why there is one, for a sentence.
    fn exception(&self, e: &Exception) -> String {
        format!(
            "{}. Reason: {}",
            e.what(&self.shared.rules.now()),
            e.reason()
        )
    }
}
