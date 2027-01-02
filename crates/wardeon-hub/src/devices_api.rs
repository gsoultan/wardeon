// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The devices that send their log, as the console asks for them:
//! `DeviceService`.
//!
//! Each change is an event, and a rule makes an alert of a device that was
//! removed or sends from elsewhere now: that is how to have one looked away
//! from.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use kinetio_http::grpc::{Context, Status};

use crate::access_api::failed;
use crate::accounts::{Failed, MAX_NAME_BYTES};
use crate::api::{Api, count, limit};
use crate::proto::wardeon::v1::{
    AddDeviceRequest, AddDeviceResponse, ChangeDeviceRequest, ChangeDeviceResponse, DeviceService,
    ListDevicesRequest, ListDevicesResponse, RemoveDeviceRequest, RemoveDeviceResponse,
};
use crate::silence::long;
use crate::state::now;

/// When a device is missed, and whether it is a relay, for a sentence.
fn how(d: &crate::devices::Device) -> String {
    let missed = d.patience().map_or_else(
        || "never missed".to_owned(),
        |p| {
            let ns = i64::try_from(p.as_nanos()).unwrap_or(i64::MAX);
            format!("missed after {}", long(ns))
        },
    );
    let relay = ", and passes on the lines of others";
    missed + if d.relay { relay } else { "" }
}

impl DeviceService for Api {
    async fn list_devices(
        &self,
        _ctx: Context<'_>,
        req: ListDevicesRequest,
    ) -> Result<ListDevicesResponse, Status> {
        if req.filter.len() > MAX_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "a filter is at most {MAX_NAME_BYTES} bytes"
            )));
        }
        let (all, settings) = (&self.shared.devices, &self.shared.settings);
        let skip = usize::try_from(req.offset).unwrap_or(usize::MAX);
        let (devices, total) = all.list(&req.filter, skip, limit(req.limit, 100, 500));
        let (unknown_lines, unknown) = all.strangers();
        let tls = settings.syslog_tls.as_ref();
        Ok(ListDevicesResponse {
            devices,
            total: count(total),
            unknown,
            unknown_lines,
            listen: settings.syslog.clone().unwrap_or_default(),
            listen_tls: tls.map(|(at, _)| at.clone()).unwrap_or_default(),
            listen_netflow: settings.netflow.clone().unwrap_or_default(),
            overrun: all.overrun.load(Relaxed),
            unreadable: count(all.unread()),
        })
    }

    async fn add_device(
        &self,
        ctx: Context<'_>,
        req: AddDeviceRequest,
    ) -> Result<AddDeviceResponse, Status> {
        let given = req.device.unwrap_or_default();
        let (shared, access) = (Arc::clone(&self.shared), Arc::clone(&self.access));
        let (who, clouds) = (self.who(&ctx), Arc::clone(&self.ingest.clouds));
        let done = kinetio::spawn_blocking(move || {
            // Their events are told apart by this name.
            if access.is_agent(&given.name) {
                let why = format!("there is an agent called {} already", given.name);
                return Err(Failed::Asked(why));
            }
            if clouds.is_account(&given.name) {
                let why = format!("there is a cloud account called {} already", given.name);
                return Err(Failed::Asked(why));
            }
            shared.devices.add(&given, &who, now())
        });
        let d = done.await.map_err(failed)?;
        let text = format!(
            "added the device {}, which sends from {} and is {}",
            d.name,
            d.whence(),
            how(&d)
        );
        self.changed(&ctx, "device-added", text).await;
        Ok(AddDeviceResponse {})
    }

    async fn change_device(
        &self,
        ctx: Context<'_>,
        req: ChangeDeviceRequest,
    ) -> Result<ChangeDeviceResponse, Status> {
        let given = req.device.unwrap_or_default();
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || shared.devices.set(&given));
        let (was, is) = done.await.map_err(failed)?;
        let text = format!(
            "changed the device {}: it sends from {} and is {}, before from {} and {}",
            is.name,
            is.whence(),
            how(&is),
            was.whence(),
            how(&was)
        );
        self.changed(&ctx, "device-changed", text).await;
        Ok(ChangeDeviceResponse {})
    }

    async fn remove_device(
        &self,
        ctx: Context<'_>,
        req: RemoveDeviceRequest,
    ) -> Result<RemoveDeviceResponse, Status> {
        let shared = Arc::clone(&self.shared);
        let done = kinetio::spawn_blocking(move || shared.devices.remove(&req.name));
        let d = done.await.map_err(failed)?;
        let text = format!(
            "removed the device {}, which sent from {}",
            d.name,
            d.whence()
        );
        self.changed(&ctx, "device-removed", text).await;
        Ok(RemoveDeviceResponse {})
    }
}
