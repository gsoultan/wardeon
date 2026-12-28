// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `wardeon.v1.IngestService`, written by hand rather than generated so a
//! batch is read as bytes ([`Batch`]) instead of a `String` per field.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use kinetio_http::grpc::{Call, GrpcService, Status};
use wardeon_core::wire::{Batch, decode_event};
use wardeon_core::{Event, Limits};

use crate::proto::wardeon::v1::PushResponse;
use crate::store::{Store, encode};

/// One per worker core. The scratch buffers are reused for every batch the
/// core takes, so decoding allocates nothing per event once warm.
pub struct Ingest {
    store: Arc<Mutex<Store>>,
    scratch: RefCell<Scratch>,
}

struct Scratch {
    event: Event,
    encoded: Vec<u8>,
}

impl Ingest {
    /// A service writing into `store`.
    pub fn new(store: Arc<Mutex<Store>>) -> Ingest {
        Ingest {
            store,
            scratch: RefCell::new(Scratch {
                event: Event::new(0, "", Limits::DEFAULT),
                encoded: Vec::new(),
            }),
        }
    }

    /// Checks and stores one batch, all of it or none of it.
    fn push(&self, batch: &Batch) -> Result<PushResponse, Status> {
        // No await happens while the scratch is borrowed, so two calls on
        // one core cannot both hold it.
        let mut scratch = self
            .scratch
            .try_borrow_mut()
            .map_err(|_| Status::unavailable("ingest is busy; retry"))?;
        let Scratch { event, encoded } = &mut *scratch;
        encoded.clear();
        let mut trimmed = 0u32;
        for raw in batch.events() {
            let raw = raw.map_err(|_| Status::invalid_argument("malformed batch"))?;
            let cut = decode_event(raw, event)
                .map_err(|_| Status::invalid_argument("malformed event"))?;
            if cut > 0 {
                trimmed = trimmed.saturating_add(1);
            }
            encode(event, encoded);
        }
        // The lock covers one copy into the ring and nothing else.
        let mut store = self
            .store
            .lock()
            .map_err(|_| Status::internal("store unavailable"))?;
        store.append(encoded, u64::from(batch.len()), u64::from(trimmed));
        Ok(PushResponse {
            accepted: batch.len(),
            trimmed,
        })
    }
}

impl GrpcService for Ingest {
    const NAME: &'static str = "wardeon.v1.IngestService";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "Push" => {
                call.unary(async |batch: Batch| {
                    let res = self.push(&batch);
                    if res.is_err()
                        && let Ok(mut s) = self.store.lock()
                    {
                        s.refuse();
                    }
                    res
                })
                .await
            }
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}
